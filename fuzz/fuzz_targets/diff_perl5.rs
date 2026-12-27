#![no_main]

use libfuzzer_sys::fuzz_target;
use perlrs::{DenyAllSysOps, ResourceBudget, RunConfig};
use std::process::{Command, Stdio};
use std::sync::Arc;

/// Differential fuzzer comparing sandboxed `perlrs` execution (under `DenyAllSysOps`
/// and bounded `ResourceBudget`) against classic Perl 5 (`/usr/bin/perl`) for
/// pure-compute programs, asserting zero panics, zero UB, and bounded resource use.
fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    if src.contains('\0') {
        return;
    }

    let mut budget = ResourceBudget::default();
    budget.max_steps = 50_000;
    budget.max_str_bytes = 256 * 1024;
    budget.max_arr_len = 4096;
    budget.max_depth = 64;
    budget.max_threads = 0;
    budget.max_output_bytes = 16 * 1024;

    let mut cfg = RunConfig::hardened().with_eval(src);
    cfg.sysops = Arc::new(DenyAllSysOps);
    cfg.budget = budget;
    cfg.max_heap_bytes = 4 * 1024 * 1024;

    let res = perlrs::execute_captured_with_config(cfg, b"", Some(16 * 1024));

    if res.exit_code == 0 && std::env::var_os("PERLRS_DIFF_PERL5").is_some() {
        let lower = src.to_ascii_lowercase();
        let unsafe_kw = [
            "system", "exec", "open", "unlink", "rename", "mkdir", "rmdir", "qx", "`", "fork",
            "kill", "socket", "use ", "require", "do ", "eval", "chmod", "chown", "symlink",
        ];
        if !unsafe_kw.iter().any(|k| lower.contains(k)) {
            if let Ok(out) = Command::new("/usr/bin/perl")
                .args(["-e", src])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
            {
                if out.status.success() {
                    let perl_out = String::from_utf8_lossy(&out.stdout);
                    if perl_out.len() <= 16 * 1024 {
                        assert_eq!(
                            res.stdout, perl_out,
                            "differential divergence on pure input: {src:?}"
                        );
                    }
                }
            }
        }
    }
});
