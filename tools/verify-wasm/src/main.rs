use serde::Deserialize;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use wasmi::{Engine, Linker, Memory, Module, Store, TypedFunc};

#[derive(Deserialize)]
struct Catalog {
    oneliners: Vec<Oneliner>,
}

#[derive(Deserialize)]
struct Oneliner {
    id: String,
    flags: Vec<String>,
    code: String,
    #[serde(default)]
    stdin: String,
}

#[derive(Deserialize, Debug)]
struct WasmStats {
    #[serde(default)]
    cycles_collected: u64,
    #[serde(default)]
    live: u64,
}

#[derive(Deserialize, Debug)]
struct WasmResult {
    exit_code: i32,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    disasm: Option<String>,
    #[serde(default)]
    stats: Option<WasmStats>,
}

struct WasmHost {
    store: Store<()>,
    memory: Memory,
    wasm_alloc: TypedFunc<u32, u32>,
    wasm_dealloc: TypedFunc<(u32, u32), ()>,
    wasm_run: TypedFunc<(u32, u32, u32, u32), i32>,
    wasm_result_ptr: TypedFunc<(), u32>,
    wasm_result_len: TypedFunc<(), u32>,
}

impl WasmHost {
    fn new(wasm_path: &PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let bytes = fs::read(wasm_path)?;
        let engine = Engine::default();
        let module = Module::new(&engine, &bytes[..])?;
        let mut store = Store::new(&engine, ());
        let mut linker = Linker::new(&engine);
        linker.func_wrap("env", "perlrs_now_ms", || -> f64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64() * 1000.0)
                .unwrap_or(0.0)
        })?;
        let instance = linker
            .instantiate(&mut store, &module)?
            .start(&mut store)?;
        let memory = instance
            .get_memory(&store, "memory")
            .ok_or("missing memory export")?;
        let wasm_alloc = instance.get_typed_func::<u32, u32>(&store, "wasm_alloc")?;
        let wasm_dealloc = instance.get_typed_func::<(u32, u32), ()>(&store, "wasm_dealloc")?;
        let wasm_run =
            instance.get_typed_func::<(u32, u32, u32, u32), i32>(&store, "wasm_run")?;
        let wasm_result_ptr = instance.get_typed_func::<(), u32>(&store, "wasm_result_ptr")?;
        let wasm_result_len = instance.get_typed_func::<(), u32>(&store, "wasm_result_len")?;
        Ok(Self {
            store,
            memory,
            wasm_alloc,
            wasm_dealloc,
            wasm_run,
            wasm_result_ptr,
            wasm_result_len,
        })
    }

    fn run(&mut self, args: &[String], stdin: &str) -> Result<WasmResult, Box<dyn std::error::Error>> {
        let arg_bytes = args.join("\0").into_bytes();
        let in_bytes = stdin.as_bytes();

        let ap = if !arg_bytes.is_empty() {
            let p = self.wasm_alloc.call(&mut self.store, arg_bytes.len() as u32)?;
            self.memory.write(&mut self.store, p as usize, &arg_bytes)?;
            p
        } else {
            0
        };
        let ip = if !in_bytes.is_empty() {
            let p = self.wasm_alloc.call(&mut self.store, in_bytes.len() as u32)?;
            self.memory.write(&mut self.store, p as usize, in_bytes)?;
            p
        } else {
            0
        };

        self.wasm_run.call(
            &mut self.store,
            (ap, arg_bytes.len() as u32, ip, in_bytes.len() as u32),
        )?;

        if ap != 0 {
            self.wasm_dealloc
                .call(&mut self.store, (ap, arg_bytes.len() as u32))?;
        }
        if ip != 0 {
            self.wasm_dealloc
                .call(&mut self.store, (ip, in_bytes.len() as u32))?;
        }

        let ptr = self.wasm_result_ptr.call(&mut self.store, ())? as usize;
        let len = self.wasm_result_len.call(&mut self.store, ())? as usize;
        let mut buf = vec![0u8; len];
        self.memory.read(&self.store, ptr, &mut buf)?;
        Ok(serde_json::from_slice(&buf)?)
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    let mut wasm_path = root.join("web/pkg/perlrs.wasm");
    let mut files_mode = false;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--wasm" if i + 1 < args.len() => {
                wasm_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--files" => {
                files_mode = true;
                files.extend_from_slice(&args[i + 1..]);
                break;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                process::exit(2);
            }
        }
    }

    let mut host = match WasmHost::new(&wasm_path) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to initialize WASM module {}: {e}", wasm_path.display());
            process::exit(1);
        }
    };

    if files_mode {
        let mut out = Vec::new();
        for fp in &files {
            let src = fs::read_to_string(fp).unwrap_or_default();
            let t0 = Instant::now();
            let res = host
                .run(&["-e".to_string(), src], "")
                .unwrap_or_else(|e| WasmResult {
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: e.to_string(),
                    disasm: None,
                    stats: None,
                });
            let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
            let name = PathBuf::from(fp)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| fp.clone());
            out.push(serde_json::json!({
                "file": name,
                "exit_code": res.exit_code,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "wall_ms": ms,
            }));
        }
        println!("{}", serde_json::to_string(&out).unwrap());
        return;
    }

    let catalog_path = root.join("web/data/oneliners.json");
    let catalog: Catalog = serde_json::from_str(
        &fs::read_to_string(&catalog_path).expect("failed to read web/data/oneliners.json"),
    )
    .expect("invalid oneliners.json");

    let mut fails = 0usize;
    for item in &catalog.oneliners {
        let mut run_args = item.flags.clone();
        run_args.push(item.code.clone());
        let r = match host.run(&run_args, &item.stdin) {
            Ok(r) => r,
            Err(e) => {
                fails += 1;
                eprintln!("[FAIL] {} wasm error: {e}", item.id);
                continue;
            }
        };
        let has_unexpected_stderr = !r.stderr.is_empty() && !item.flags.iter().any(|f| f == "--gc-stats");
        let mut ok = r.exit_code == 0 && !r.stdout.trim().is_empty() && !has_unexpected_stderr;
        let cycles = r.stats.as_ref().map(|s| s.cycles_collected).unwrap_or(0);
        let live = r.stats.as_ref().map(|s| s.live).unwrap_or(0);

        match item.id.as_str() {
            "prime-regex" if r.stdout != "2 3 5 7 11 13 17 19 23 29 31 37 41 43 47\n" => ok = false,
            "japh" if r.stdout != "Just another Perl hacker\n" => ok = false,
            "quine" if r.stdout.trim() != item.code => ok = false,
            "bf-oneliner" if r.stdout != "PERL!\n" => ok = false,
            "nqueens-oneliner" if !r.stdout.starts_with("solutions=92\n") => ok = false,
            "regex-3sat" if !r.stdout.starts_with("SAT: A=") => ok = false,
            "gc-cycles" | "gc-closures" if cycles == 0 => ok = false,
            _ => {}
        }

        if !ok {
            fails += 1;
            eprintln!("[FAIL] {} (exit={}) stdout={:?} stderr={:?}", item.id, r.exit_code, r.stdout, r.stderr);
        } else {
            println!("[PASS] {} (exit=0, out={}B, cycles={}, live={})", item.id, r.stdout.len(), cycles, live);
        }
    }

    let clock = host.run(
        &[
            "--with-disasm".to_string(),
            "-e".to_string(),
            r#"print time(), " ", scalar(localtime(0)), "\n""#.to_string(),
        ],
        "",
    );
    match clock {
        Ok(c)
            if c.exit_code == 0
                && c.stdout.contains("Thu Jan  1 00:00:00 1970")
                && c.disasm.as_deref().unwrap_or("").contains("CallBuiltin") =>
        {
            println!("[PASS] clock+disasm (disasm={}B)", c.disasm.unwrap().len());
        }
        other => {
            fails += 1;
            eprintln!("[FAIL] clock+disasm check: {other:?}");
        }
    }

    let total = catalog.oneliners.len() + 1;
    println!("TOTAL: {}/{} passed (fails={})", total - fails, total, fails);
    if fails > 0 {
        process::exit(1);
    }
}
