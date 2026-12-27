//! Zero-dependency C-ABI WebAssembly bindings for running `perlrs` in the browser or Node.js.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};

use crate::cli::execute_captured_sandboxed;

/// Maximum single allocation allowed through `wasm_alloc` (16 MiB).
pub const MAX_WASM_ALLOC_BYTES: usize = 16 * 1024 * 1024;
/// Maximum combined input bytes (`args` + `stdin`) accepted by `wasm_run` (4 MiB).
pub const MAX_WASM_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum serialized JSON output size retained in the result buffer (4 MiB).
pub const MAX_WASM_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum captured stdout/disasm bytes requested from `execute_captured` (2 MiB).
const MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

/// Live allocation table mapping `ptr as usize` -> exact allocated byte length.
static ALLOC_TABLE: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();
/// Serialized JSON result buffer from the most recent `wasm_run` call.
static RESULT_BUF: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();

fn alloc_table() -> &'static Mutex<HashMap<usize, usize>> {
    ALLOC_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn result_buf() -> &'static Mutex<Vec<u8>> {
    RESULT_BUF.get_or_init(|| Mutex::new(Vec::new()))
}

/// Optional host-entropy hook allowing JS/WASI runtimes (e.g. `crypto.getRandomValues`)
/// to seed `PerlHash` against HashDoS before invoking `wasm_run`.
#[no_mangle]
pub extern "C" fn wasm_seed_hash(seed: u64) {
    crate::gc::set_hash_seed_config(seed, 1);
}

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_WASM_ALLOC_BYTES {
        return std::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `len` is non-zero and `align == 1` satisfies `Layout` invariants.
    let ptr = unsafe { alloc_zeroed(layout) };
    if ptr.is_null() {
        return std::ptr::null_mut();
    }
    let mut table = alloc_table().lock().unwrap_or_else(|e| e.into_inner());
    table.insert(ptr as usize, len);
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 || len > MAX_WASM_ALLOC_BYTES {
        return;
    }
    let addr = ptr as usize;
    let should_free = {
        let mut table = alloc_table().lock().unwrap_or_else(|e| e.into_inner());
        match table.get(&addr).copied() {
            Some(recorded_len) if recorded_len == len => {
                table.remove(&addr);
                true
            }
            _ => false,
        }
    };
    if should_free {
        if let Ok(layout) = Layout::from_size_align(len, 1) {
            // SAFETY: `(ptr, len)` was allocated by `wasm_alloc` with `Layout::from_size_align(len, 1)`
            // and removed from `ALLOC_TABLE` above before freeing, preventing double-free.
            dealloc(ptr, layout);
        }
    }
}

/// Returns a pointer to the current result JSON buffer for legacy single-threaded JS callers.
/// Prefer `wasm_result_copy` for race-free copying into a validated caller buffer.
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

/// Safely copies up to `max_len` bytes of the latest result JSON into a live `wasm_alloc`
/// buffer while holding both `ALLOC_TABLE` and `RESULT_BUF` locks.
/// Returns the number of bytes copied, or `0` if `dst` is null, untracked, or smaller than `max_len`.
#[no_mangle]
pub extern "C" fn wasm_result_copy(dst: *mut u8, max_len: usize) -> usize {
    if dst.is_null() || max_len == 0 || max_len > MAX_WASM_ALLOC_BYTES {
        return 0;
    }
    let table = alloc_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(&alloc_len) = table.get(&(dst as usize)) else {
        return 0;
    };
    if max_len > alloc_len {
        return 0;
    }
    let result = result_buf().lock().unwrap_or_else(|e| e.into_inner());
    let copy_len = result.len().min(max_len);
    if copy_len > 0 {
        // SAFETY: `dst` is verified live in `ALLOC_TABLE` with `alloc_len >= max_len >= copy_len`.
        // Holding `ALLOC_TABLE` prevents concurrent deallocation of `dst`, and `result` lives in
        // `RESULT_BUF` (disjoint from `ALLOC_TABLE`).
        unsafe {
            std::ptr::copy_nonoverlapping(result.as_ptr(), dst, copy_len);
        }
    }
    copy_len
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
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn store_result_bytes(bytes: &[u8]) {
    let mut guard = result_buf().lock().unwrap_or_else(|e| e.into_inner());
    guard.clear();
    guard.extend_from_slice(bytes);
}

fn store_error_json(message: &str) -> i32 {
    let mut json = String::with_capacity(message.len() + 256);
    json.push_str("{\"exit_code\":1,\"stdout\":\"\",\"stderr\":");
    push_json_str(&mut json, message);
    json.push_str(",\"disasm\":null,\"stats\":{\"allocs\":0,\"frees\":0,\"live\":0,\"peak_live\":0,\"cycles_collected\":0,\"cycle_runs\":0,\"destroys\":0,\"live_str_bytes\":0,\"regex_cache\":0},\"error\":");
    push_json_str(&mut json, message);
    json.push('}');
    store_result_bytes(json.as_bytes());
    1
}

fn read_validated_input(ptr: *const u8, len: usize, label: &str) -> Result<Vec<u8>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_WASM_INPUT_BYTES {
        return Err(format!(
            "{label} input length {len} exceeds maximum {MAX_WASM_INPUT_BYTES} bytes"
        ));
    }
    if ptr.is_null() {
        return Err(format!("{label} pointer is null for non-zero length {len}"));
    }
    let table = alloc_table().lock().unwrap_or_else(|e| e.into_inner());
    match table.get(&(ptr as usize)).copied() {
        Some(alloc_len) if len <= alloc_len => {
            let mut out = vec![0u8; len];
            // SAFETY: `ptr` is verified live in `ALLOC_TABLE` with `alloc_len >= len`,
            // and `ALLOC_TABLE` lock prevents concurrent deallocation during the copy.
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, out.as_mut_ptr(), len);
            }
            Ok(out)
        }
        _ => Err(format!(
            "{label} buffer is not a valid live wasm_alloc allocation of at least {len} bytes"
        )),
    }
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
    if args_len.saturating_add(stdin_len) > MAX_WASM_INPUT_BYTES {
        return store_error_json(&format!(
            "combined wasm input length {} exceeds maximum {} bytes",
            args_len.saturating_add(stdin_len),
            MAX_WASM_INPUT_BYTES
        ));
    }

    let args_bytes = match read_validated_input(args_ptr, args_len, "args") {
        Ok(bytes) => bytes,
        Err(msg) => return store_error_json(&msg),
    };
    let stdin_bytes = match read_validated_input(stdin_ptr, stdin_len, "stdin") {
        Ok(bytes) => bytes,
        Err(msg) => return store_error_json(&msg),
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

    let mut run = execute_captured_sandboxed(&args, &stdin_bytes, Some(MAX_CAPTURE_BYTES));
    if with_disasm && run.disasm.is_none() {
        let mut dis_args = Vec::with_capacity(args.len() + 1);
        dis_args.push("--disasm".to_owned());
        dis_args.extend(args.iter().cloned());
        let dis_run = execute_captured_sandboxed(&dis_args, &[], Some(MAX_CAPTURE_BYTES));
        if let Some(d) = dis_run.disasm {
            run.disasm = Some(d);
        } else if !dis_run.stdout.is_empty() {
            run.disasm = Some(dis_run.stdout);
        }
    }

    let raw_output_len = run
        .stdout
        .len()
        .saturating_add(run.stderr.len())
        .saturating_add(run.disasm.as_ref().map_or(0, |d| d.len()));
    if raw_output_len > MAX_WASM_OUTPUT_BYTES {
        return store_error_json(&format!(
            "wasm output length {raw_output_len} exceeds maximum {MAX_WASM_OUTPUT_BYTES} bytes"
        ));
    }

    let mut json = String::with_capacity(raw_output_len.saturating_add(256));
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

    if json.len() > MAX_WASM_OUTPUT_BYTES {
        return store_error_json(&format!(
            "serialized wasm output length {} exceeds maximum {} bytes",
            json.len(),
            MAX_WASM_OUTPUT_BYTES
        ));
    }

    store_result_bytes(json.as_bytes());
    run.exit_code
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_RESULT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    fn lock_result_tests() -> std::sync::MutexGuard<'static, ()> {
        TEST_RESULT_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn alloc_copy(bytes: &[u8]) -> (*mut u8, usize) {
        let len = bytes.len();
        let ptr = wasm_alloc(len);
        assert!(!ptr.is_null(), "wasm_alloc({len}) returned null");
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
        }
        (ptr, len)
    }

    fn copy_result_string() -> String {
        let len = wasm_result_len();
        assert!(len > 0, "expected non-empty result buffer");
        let dst = wasm_alloc(len);
        assert!(!dst.is_null());
        let copied = wasm_result_copy(dst, len);
        assert_eq!(copied, len);
        let bytes = unsafe { std::slice::from_raw_parts(dst, copied) }.to_vec();
        unsafe { wasm_dealloc(dst, len) };
        String::from_utf8(bytes).expect("result JSON must be valid UTF-8")
    }

    #[test]
    fn wasm_alloc_and_dealloc_happy_path() {
        let len = 64;
        let ptr = wasm_alloc(len);
        assert!(!ptr.is_null());
        {
            let table = alloc_table().lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(table.get(&(ptr as usize)).copied(), Some(len));
        }

        // Write and read back inside allocated region to verify validity under Miri.
        unsafe {
            let slice = std::slice::from_raw_parts_mut(ptr, len);
            assert!(slice.iter().all(|&b| b == 0));
            for (i, b) in slice.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(3);
            }
            assert_eq!(slice[10], 30);
        }

        unsafe { wasm_dealloc(ptr, len) };
        {
            let table = alloc_table().lock().unwrap_or_else(|e| e.into_inner());
            assert!(!table.contains_key(&(ptr as usize)));
        }
    }

    #[test]
    fn wasm_alloc_rejects_zero_and_oversized() {
        assert!(wasm_alloc(0).is_null());
        assert!(wasm_alloc(MAX_WASM_ALLOC_BYTES + 1).is_null());
        assert!(wasm_alloc(usize::MAX).is_null());
    }

    #[test]
    fn wasm_dealloc_rejects_double_free() {
        let len = 48;
        let ptr = wasm_alloc(len);
        assert!(!ptr.is_null());
        unsafe {
            wasm_dealloc(ptr, len);
            // Second free must be safely ignored with zero UB.
            wasm_dealloc(ptr, len);
        }
        let table = alloc_table().lock().unwrap_or_else(|e| e.into_inner());
        assert!(!table.contains_key(&(ptr as usize)));
    }

    #[test]
    fn wasm_dealloc_rejects_invalid_pointers() {
        let mut stack_buf = [0u8; 32];
        let forged = std::ptr::without_provenance_mut::<u8>(0x1000);
        unsafe {
            wasm_dealloc(std::ptr::null_mut(), 32);
            wasm_dealloc(forged, 32);
            wasm_dealloc(stack_buf.as_mut_ptr(), stack_buf.len());
            wasm_dealloc(stack_buf.as_mut_ptr(), 0);
        }
        assert_eq!(stack_buf[0], 0);
    }

    #[test]
    fn wasm_dealloc_rejects_mismatched_length() {
        let len = 64;
        let ptr = wasm_alloc(len);
        assert!(!ptr.is_null());
        unsafe {
            wasm_dealloc(ptr, 32);
            wasm_dealloc(ptr, 128);
            wasm_dealloc(ptr, 0);
        }
        {
            let table = alloc_table().lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                table.get(&(ptr as usize)).copied(),
                Some(len),
                "mismatched dealloc must leave live entry intact"
            );
        }
        // Clean up with the exact original length.
        unsafe { wasm_dealloc(ptr, len) };
        let table = alloc_table().lock().unwrap_or_else(|e| e.into_inner());
        assert!(!table.contains_key(&(ptr as usize)));
    }

    #[test]
    fn wasm_result_copy_validates_buffers_and_copies_json() {
        let _guard = lock_result_tests();

        let (args_ptr, args_len) = alloc_copy(b"-e\0print 42");
        let code = unsafe { wasm_run(args_ptr, args_len, std::ptr::null(), 0) };
        unsafe { wasm_dealloc(args_ptr, args_len) };
        assert_eq!(code, 0);

        let full_len = wasm_result_len();
        assert!(full_len > 16);

        // Reject null, forged, untracked stack buffer, and out-of-bounds max_len.
        assert_eq!(wasm_result_copy(std::ptr::null_mut(), full_len), 0);
        assert_eq!(wasm_result_copy(std::ptr::without_provenance_mut::<u8>(0x2000), full_len), 0);
        let mut stack_buf = [0u8; 64];
        assert_eq!(wasm_result_copy(stack_buf.as_mut_ptr(), stack_buf.len()), 0);

        let small = wasm_alloc(8);
        assert!(!small.is_null());
        // Requesting more than the allocated 8 bytes must be rejected.
        assert_eq!(wasm_result_copy(small, 16), 0);
        // Requesting exact 8 bytes copies an 8-byte prefix safely.
        assert_eq!(wasm_result_copy(small, 8), 8);
        let prefix = unsafe { std::slice::from_raw_parts(small, 8) };
        assert_eq!(&prefix[..1], b"{");
        unsafe { wasm_dealloc(small, 8) };

        // Full copy into a validly allocated buffer.
        let json = copy_result_string();
        assert!(json.contains("\"exit_code\":0"), "json={json}");
        assert!(json.contains("\"stdout\":\"42\""), "json={json}");
    }

    #[test]
    fn wasm_run_rejects_oversized_and_invalid_inputs() {
        let _guard = lock_result_tests();

        // Oversized args length.
        let code = unsafe { wasm_run(std::ptr::null(), MAX_WASM_INPUT_BYTES + 1, std::ptr::null(), 0) };
        assert_eq!(code, 1);
        let json = copy_result_string();
        assert!(json.contains("\"exit_code\":1"), "json={json}");
        assert!(json.contains("exceeds maximum"), "json={json}");

        // Null pointer with non-zero length.
        let code = unsafe { wasm_run(std::ptr::null(), 8, std::ptr::null(), 0) };
        assert_eq!(code, 1);
        let json = copy_result_string();
        assert!(json.contains("pointer is null"), "json={json}");

        // Untracked stack pointer with non-zero length.
        let stack_args = b"-e\0print 1";
        let code = unsafe { wasm_run(stack_args.as_ptr(), stack_args.len(), std::ptr::null(), 0) };
        assert_eq!(code, 1);
        let json = copy_result_string();
        assert!(json.contains("not a valid live wasm_alloc"), "json={json}");
    }

    #[test]
    fn wasm_run_enforces_sandbox_sysops_and_step_budget() {
        let _guard = lock_result_tests();

        // DenyAllSysOps: host FS & %ENV must be denied inside wasm_run.
        let (args_ptr, args_len) =
            alloc_copy(b"-e\0my $o = open(my $fh, '<', '/etc/hosts') ? 1 : 0; my $e = scalar(keys %ENV); print \"$o:$e\"");
        let code = unsafe { wasm_run(args_ptr, args_len, std::ptr::null(), 0) };
        unsafe { wasm_dealloc(args_ptr, args_len) };
        assert_eq!(code, 0);
        let json = copy_result_string();
        assert!(json.contains("\"stdout\":\"0:0\""), "json={json}");

        // Bounded step budget: infinite loop must terminate cleanly under --max-steps.
        let (loop_ptr, loop_len) = alloc_copy(b"--max-steps\0500\0-e\0while (1) {}");
        let code = unsafe { wasm_run(loop_ptr, loop_len, std::ptr::null(), 0) };
        unsafe { wasm_dealloc(loop_ptr, loop_len) };
        assert_ne!(code, 0);
        let json = copy_result_string();
        assert!(json.contains("step limit exceeded"), "json={json}");
    }
}
