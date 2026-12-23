use std::fs;

use crate::bytecode::disassemble;
use crate::compiler::Compiler;
use crate::gc::GcStats;
use crate::intern::{Interner, SymId};
use crate::parser::Parser;
use crate::stdlib;
use crate::vm::Vm;

#[derive(Clone, Debug, Default)]
pub struct RunConfig {
    pub eval_exprs: Vec<String>,
    pub script_path: Option<String>,
    pub script_args: Vec<String>,
    pub loop_n: bool,
    pub loop_p: bool,
    pub autosplit: bool,
    pub field_sep: Option<String>,
    pub line_end: bool,
    pub irs_override: Option<Option<String>>, // Some(None) => slurp (-0777)
    pub inplace_ext: Option<String>,
    pub inc_dirs: Vec<String>,
    pub preload_mods: Vec<(String, Option<String>)>,
    pub warnings: bool,
    pub check_only: bool,
    pub show_version: bool,
    pub show_version_long: bool,
    pub gc_stats: bool,
    pub disasm: bool,
}

impl RunConfig {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut cfg = RunConfig::default();
        let mut i = 0;

        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                i += 1;
                break;
            }
            if arg == "--gc-stats" {
                cfg.gc_stats = true;
                i += 1;
                continue;
            }
            if arg == "--disasm" {
                cfg.disasm = true;
                i += 1;
                continue;
            }
            if arg == "-" || !arg.starts_with('-') {
                break;
            }

            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    'e' | 'E' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        if !rest.is_empty() {
                            cfg.eval_exprs.push(rest);
                        } else {
                            i += 1;
                            if i >= args.len() {
                                return Err("Missing argument to -e".to_owned());
                            }
                            cfg.eval_exprs.push(args[i].clone());
                        }
                        break;
                    }
                    'n' => cfg.loop_n = true,
                    'p' => cfg.loop_p = true,
                    'a' => {
                        cfg.autosplit = true;
                        cfg.loop_n = true;
                    }
                    'F' => {
                        cfg.autosplit = true;
                        cfg.loop_n = true;
                        let rest: String = chars[j + 1..].iter().collect();
                        let sep = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            if i >= args.len() {
                                return Err("Missing argument to -F".to_owned());
                            }
                            args[i].clone()
                        };
                        let sep = if sep.starts_with('/') && sep.ends_with('/') && sep.len() >= 2 {
                            sep[1..sep.len() - 1].to_owned()
                        } else {
                            sep
                        };
                        cfg.field_sep = Some(sep);
                        break;
                    }
                    'l' => cfg.line_end = true,
                    '0' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        if rest.is_empty() {
                            cfg.irs_override = Some(Some("\0".to_owned()));
                        } else if rest == "777" {
                            cfg.irs_override = Some(None);
                        } else if let Ok(code) = u32::from_str_radix(&rest, 8) {
                            if let Some(ch) = char::from_u32(code) {
                                cfg.irs_override = Some(Some(ch.to_string()));
                            }
                        }
                        break;
                    }
                    'i' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        cfg.inplace_ext = Some(rest);
                        break;
                    }
                    'I' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        if !rest.is_empty() {
                            cfg.inc_dirs.push(rest);
                        } else {
                            i += 1;
                            if i >= args.len() {
                                return Err("Missing argument to -I".to_owned());
                            }
                            cfg.inc_dirs.push(args[i].clone());
                        }
                        break;
                    }
                    'M' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let spec = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            if i >= args.len() {
                                return Err("Missing argument to -M".to_owned());
                            }
                            args[i].clone()
                        };
                        if let Some((m, imp)) = spec.split_once('=') {
                            cfg.preload_mods.push((m.to_owned(), Some(imp.to_owned())));
                        } else {
                            cfg.preload_mods.push((spec, None));
                        }
                        break;
                    }
                    'w' | 'W' => cfg.warnings = true,
                    'c' => cfg.check_only = true,
                    'v' => cfg.show_version = true,
                    'V' => cfg.show_version_long = true,
                    's' | 'T' | 'U' | 'C' => {}
                    other => {
                        return Err(format!("Unrecognized switch: -{}", other));
                    }
                }
                j += 1;
            }
            i += 1;
        }

        if cfg.eval_exprs.is_empty() && i < args.len() {
            cfg.script_path = Some(args[i].clone());
            i += 1;
        }
        if i < args.len() {
            cfg.script_args = args[i..].to_vec();
        }
        Ok(cfg)
    }

    pub fn build_source(&self) -> Result<(String, String), String> {
        let (mut body, name) = if !self.eval_exprs.is_empty() {
            (self.eval_exprs.join(";\n"), "-e".to_owned())
        } else if let Some(ref p) = self.script_path {
            if p == "-" {
                use std::io::Read;
                let mut s = String::new();
                std::io::stdin()
                    .read_to_string(&mut s)
                    .map_err(|e| format!("Failed reading stdin: {}", e))?;
                (s, "-".to_owned())
            } else {
                let s = fs::read_to_string(p)
                    .map_err(|e| format!("Can't open perl script \"{}\": {}", p, e))?;
                (s, p.clone())
            }
        } else {
            return Ok((String::new(), "-".to_owned()));
        };

        // Strip shebang line
        if body.starts_with("#!") {
            if let Some(nl) = body.find('\n') {
                body = body[nl..].to_owned();
            }
        }

        // Wrap body in `-n` / `-p` / `-a` / `-l` loop if requested
        if self.loop_n || self.loop_p {
            let mut preamble = String::new();
            if self.line_end {
                preamble.push_str("chomp;\n");
            }
            if self.autosplit {
                if let Some(ref sep) = self.field_sep {
                    let escaped = sep.replace('\'', "\\'");
                    preamble.push_str(&format!("@F = split('{}', $_);\n", escaped));
                } else {
                    preamble.push_str("@F = split(' ', $_);\n");
                }
            }
            let cont = if self.loop_p {
                " continue { print; }"
            } else {
                ""
            };
            body = format!("while (<>) {{\n{}{}\n}}{}\n", preamble, body, cont);
        }

        Ok((body, name))
    }
}

#[derive(Clone, Debug, Default)]
pub struct CapturedRun {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub disasm: Option<String>,
    pub stats: GcStats,
    pub regex_cache_len: usize,
}

/// Executes `perlrs` fully in-memory (no process exit, no host stdin/stdout/stderr),
/// suitable for embedding and WebAssembly.
pub fn execute_captured(
    args: &[String],
    stdin: &[u8],
    max_output_bytes: Option<usize>,
) -> CapturedRun {
    let cfg = match RunConfig::parse(args) {
        Ok(c) => c,
        Err(e) => {
            return CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: 2,
                ..Default::default()
            };
        }
    };

    if cfg.show_version {
        return CapturedRun {
            stdout: "\nThis is perlrs 0.1.0, a Classic Perl 5 runtime written in pure Rust\n\
                     (compatible with Perl 5 core semantics, Bacon-Rajan cycle collector, two-tier regex engine)\n\n"
                .to_owned(),
            exit_code: 0,
            ..Default::default()
        };
    }
    if cfg.show_version_long {
        return CapturedRun {
            stdout: format!(
                "Summary of perlrs 0.1.0 (os={}, arch={})\n",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            exit_code: 0,
            ..Default::default()
        };
    }

    let (source, file_name) = if !cfg.eval_exprs.is_empty() {
        let mut s = cfg.eval_exprs.join(";\n");
        if s.starts_with("#!") {
            if let Some(nl) = s.find('\n') {
                s = s[nl..].to_owned();
            }
        }
        if cfg.loop_n || cfg.loop_p {
            let mut preamble = String::new();
            if cfg.line_end {
                preamble.push_str("chomp;\n");
            }
            if cfg.autosplit {
                if let Some(ref sep) = cfg.field_sep {
                    let escaped = sep.replace('\'', "\\'");
                    preamble.push_str(&format!("@F = split('{}', $_);\n", escaped));
                } else {
                    preamble.push_str("@F = split(' ', $_);\n");
                }
            }
            let cont = if cfg.loop_p {
                " continue { print; }"
            } else {
                ""
            };
            s = format!("while (<>) {{\n{}{}\n}}{}\n", preamble, s, cont);
        }
        (s, "-e".to_owned())
    } else if cfg.script_path.as_deref() == Some("-") || cfg.script_path.is_none() {
        (String::new(), "-".to_owned())
    } else {
        match cfg.build_source() {
            Ok(pair) => pair,
            Err(e) => {
                return CapturedRun {
                    stderr: format!("{}\n", e),
                    exit_code: 2,
                    ..Default::default()
                };
            }
        }
    };

    if cfg.disasm {
        let prog = match Parser::parse_source(&source) {
            Ok(p) => p,
            Err(e) => {
                return CapturedRun {
                    stderr: format!("{}\n", e),
                    exit_code: 2,
                    ..Default::default()
                };
            }
        };
        let mut interner = Interner::new();
        let compiler = Compiler::new(&mut interner, &file_name);
        return match compiler.compile_program(&prog, SymId::MAIN) {
            Ok(compiled) => {
                let mut out = String::new();
                for sub in &compiled.subs {
                    out.push_str(&disassemble(sub, &interner));
                }
                CapturedRun {
                    disasm: Some(out),
                    exit_code: 0,
                    ..Default::default()
                }
            }
            Err(e) => CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: 2,
                ..Default::default()
            },
        };
    }

    if cfg.check_only {
        return match Parser::parse_source(&source) {
            Ok(_) => CapturedRun {
                stderr: format!("{} syntax OK\n", file_name),
                exit_code: 0,
                ..Default::default()
            },
            Err(e) => CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: 2,
                ..Default::default()
            },
        };
    }

    let mut vm = Vm::new();
    vm.set_program_name(&file_name);
    vm.set_argv(&cfg.script_args);
    vm.set_stdin_bytes(stdin.to_vec());
    vm.capture_stdout = Some(Vec::new());
    vm.capture_stderr = Some(Vec::new());
    vm.max_output_bytes = max_output_bytes;

    for dir in cfg.inc_dirs.iter().rev() {
        vm.prepend_inc(dir);
    }
    if cfg.line_end {
        let nl = vm.heap.alloc_str_slice("\n");
        vm.set_global_scalar(SymId::MAIN, SymId::ORS, nl);
        vm.heap.release(nl);
    }
    if let Some(ref irs) = cfg.irs_override {
        match irs {
            None => vm.set_global_scalar(SymId::MAIN, SymId::IRS, crate::value::Value::UNDEF),
            Some(s) => {
                let sv = vm.heap.alloc_str(s.clone());
                vm.set_global_scalar(SymId::MAIN, SymId::IRS, sv);
                vm.heap.release(sv);
            }
        }
    }
    for (mod_name, imp) in &cfg.preload_mods {
        let imp_args = imp.as_ref().map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(|x| vm.heap.alloc_str(x.to_owned()))
                .collect::<Vec<_>>()
        });
        if let Err(e) = stdlib::load_module(&mut vm, mod_name, false, imp_args, SymId::MAIN) {
            return CapturedRun {
                stderr: format!("{}\n", e),
                exit_code: 2,
                ..Default::default()
            };
        }
    }

    let res = vm.run_source(&source, &file_name);
    let stdout = String::from_utf8_lossy(&vm.capture_stdout.take().unwrap_or_default()).into_owned();
    let mut stderr =
        String::from_utf8_lossy(&vm.capture_stderr.take().unwrap_or_default()).into_owned();
    let stats = vm.heap.stats;
    let regex_cache_len = vm.regex_cache.len();
    if cfg.gc_stats {
        stderr.push_str(&format!(
            "[perlrs gc] allocs={} frees={} live={} peak_live={} cycles_collected={} cycle_runs={} destroys={} live_str_bytes={} regex_cache={}\n",
            stats.total_allocs,
            stats.total_frees,
            stats.live_objects,
            stats.peak_live_objects,
            stats.cycles_collected,
            stats.cycle_runs,
            stats.destroys_run,
            stats.live_string_bytes,
            regex_cache_len
        ));
    }
    let exit_code = match res {
        Ok(_) => vm.requested_exit.unwrap_or(0),
        Err(e) => {
            if let Some(code_str) = e.strip_prefix("\x00EXIT:") {
                code_str.parse().unwrap_or(0)
            } else {
                stderr.push_str(&if e.ends_with('\n') {
                    e
                } else {
                    format!("{}\n", e)
                });
                vm.requested_exit.unwrap_or(255)
            }
        }
    };
    CapturedRun {
        stdout,
        stderr,
        exit_code,
        disasm: None,
        stats,
        regex_cache_len,
    }
}

pub fn execute_cli(args: &[String]) -> i32 {
    let cfg = match RunConfig::parse(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };

    if cfg.show_version {
        println!(
            "\nThis is perlrs 0.1.0, a Classic Perl 5 runtime written in pure Rust\n\
             (compatible with Perl 5 core semantics, Bacon-Rajan cycle collector, two-tier regex engine)\n"
        );
        return 0;
    }
    if cfg.show_version_long {
        println!("Summary of perlrs 0.1.0 (os={}, arch={})", std::env::consts::OS, std::env::consts::ARCH);
        return 0;
    }

    let (source, file_name) = match cfg.build_source() {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };

    if cfg.disasm {
        let prog = match Parser::parse_source(&source) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{}", e);
                return 2;
            }
        };
        let mut interner = Interner::new();
        let compiler = Compiler::new(&mut interner, &file_name);
        match compiler.compile_program(&prog, SymId::MAIN) {
            Ok(compiled) => {
                for sub in &compiled.subs {
                    print!("{}", disassemble(sub, &interner));
                }
                return 0;
            }
            Err(e) => {
                eprintln!("{}", e);
                return 2;
            }
        }
    }

    if cfg.check_only {
        match Parser::parse_source(&source) {
            Ok(_) => {
                eprintln!("{} syntax OK", file_name);
                return 0;
            }
            Err(e) => {
                eprintln!("{}", e);
                return 2;
            }
        }
    }

    let mut vm = Vm::new();
    vm.set_program_name(&file_name);
    vm.set_argv(&cfg.script_args);
    vm.inplace_ext = cfg.inplace_ext.clone();

    for dir in cfg.inc_dirs.iter().rev() {
        vm.prepend_inc(dir);
    }
    if cfg.line_end {
        let nl = vm.heap.alloc_str_slice("\n");
        vm.set_global_scalar(SymId::MAIN, SymId::ORS, nl);
        vm.heap.release(nl);
    }
    if let Some(ref irs) = cfg.irs_override {
        match irs {
            None => vm.set_global_scalar(SymId::MAIN, SymId::IRS, crate::value::Value::UNDEF),
            Some(s) => {
                let sv = vm.heap.alloc_str(s.clone());
                vm.set_global_scalar(SymId::MAIN, SymId::IRS, sv);
                vm.heap.release(sv);
            }
        }
    }
    for (mod_name, imp) in &cfg.preload_mods {
        let imp_args = imp.as_ref().map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(|x| vm.heap.alloc_str(x.to_owned()))
                .collect::<Vec<_>>()
        });
        if let Err(e) = stdlib::load_module(&mut vm, mod_name, false, imp_args, SymId::MAIN) {
            eprintln!("{}", e);
            return 2;
        }
    }

    let res = vm.run_source(&source, &file_name);
    if cfg.gc_stats {
        let st = vm.heap.stats;
        eprintln!(
            "[perlrs gc] allocs={} frees={} live={} peak_live={} cycles_collected={} cycle_runs={} destroys={} live_str_bytes={} regex_cache={}",
            st.total_allocs,
            st.total_frees,
            st.live_objects,
            st.peak_live_objects,
            st.cycles_collected,
            st.cycle_runs,
            st.destroys_run,
            st.live_string_bytes,
            vm.regex_cache.len()
        );
    }
    match res {
        Ok(_) => vm.requested_exit.unwrap_or(0),
        Err(e) => {
            if let Some(code_str) = e.strip_prefix("\x00EXIT:") {
                return code_str.parse().unwrap_or(0);
            }
            eprint!("{}", if e.ends_with('\n') { e } else { format!("{}\n", e) });
            vm.requested_exit.unwrap_or(255)
        }
    }
}
