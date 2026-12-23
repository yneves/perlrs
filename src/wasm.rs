//! Zero-dependency C-ABI WebAssembly bindings for running `perlrs` in the browser or Node.js.

use std::sync::{Mutex, OnceLock};

use crate::cli::execute_captured;

fn result_buf() -> &'static Mutex<Vec<u8>> {
    static BUF: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
    BUF.get_or_init(|| Mutex::new(Vec::new()))
}

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let ptr = v.as_mut_ptr();
    std::mem::forget(v);
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        let _ = Vec::from_raw_parts(ptr, 0, len.max(1));
    }
}

#[no_mangle]
pub extern "C" fn wasm_result_ptr() -> *const u8 {
    let guard = result_buf().lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ptr()
}

#[no_mangle]
pub extern "C" fn wasm_result_len() -> usize {
    let guard = result_buf().lock().unwrap_or_else(|e| e.into_inner());
    guard.len()
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Runs `perlrs` with NUL-separated CLI arguments and raw stdin bytes.
/// If the sentinel arg `--with-disasm` is present, it is stripped before execution
/// and bytecode disassembly is included in the returned JSON object.
#[no_mangle]
pub unsafe extern "C" fn wasm_run(
    args_ptr: *const u8,
    args_len: usize,
    stdin_ptr: *const u8,
    stdin_len: usize,
) -> i32 {
    let args_bytes = if args_len == 0 || args_ptr.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(args_ptr, args_len)
    };
    let stdin_bytes = if stdin_len == 0 || stdin_ptr.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(stdin_ptr, stdin_len)
    };

    let mut with_disasm = false;
    let mut args = Vec::new();
    for part in args_bytes.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(part).into_owned();
        if s == "--with-disasm" {
            with_disasm = true;
        } else {
            args.push(s);
        }
    }

    let mut run = execute_captured(&args, stdin_bytes, Some(2 * 1024 * 1024));
    if with_disasm && run.disasm.is_none() {
        let mut dis_args = Vec::with_capacity(args.len() + 1);
        dis_args.push("--disasm".to_owned());
        dis_args.extend(args.iter().cloned());
        let dis_run = execute_captured(&dis_args, &[], Some(2 * 1024 * 1024));
        if let Some(d) = dis_run.disasm {
            run.disasm = Some(d);
        } else if !dis_run.stdout.is_empty() {
            run.disasm = Some(dis_run.stdout);
        }
    }

    let mut json = String::with_capacity(run.stdout.len() + run.stderr.len() + 256);
    json.push_str("{\"exit_code\":");
    json.push_str(&run.exit_code.to_string());
    json.push_str(",\"stdout\":");
    push_json_str(&mut json, &run.stdout);
    json.push_str(",\"stderr\":");
    push_json_str(&mut json, &run.stderr);
    json.push_str(",\"disasm\":");
    match &run.disasm {
        Some(d) => push_json_str(&mut json, d),
        None => json.push_str("null"),
    }
    json.push_str(",\"stats\":{");
    let st = run.stats;
    use std::fmt::Write;
    let _ = write!(
        json,
        "\"allocs\":{},\"frees\":{},\"live\":{},\"peak_live\":{},\"cycles_collected\":{},\"cycle_runs\":{},\"destroys\":{},\"live_str_bytes\":{},\"regex_cache\":{}",
        st.total_allocs,
        st.total_frees,
        st.live_objects,
        st.peak_live_objects,
        st.cycles_collected,
        st.cycle_runs,
        st.destroys_run,
        st.live_string_bytes,
        run.regex_cache_len
    );
    json.push_str("}}");

    let mut guard = result_buf().lock().unwrap_or_else(|e| e.into_inner());
    guard.clear();
    guard.extend_from_slice(json.as_bytes());
    run.exit_code
}
