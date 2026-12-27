use std::sync::Arc;

pub use perlrs_compiler::compiler;
pub use perlrs_core::{bytecode, gc, intern, jit, regex_engine, regex_vm, value};
pub use perlrs_frontend::{ast, lexer, parser};
pub use perlrs_sys::{perlfunc_ext, platform, sysops};
pub use perlrs_vm::{builtins, vm};
pub mod cli;
pub mod stdlib;
#[cfg(any(target_arch = "wasm32", test))]
pub mod wasm;

pub use cli::{
    actual_hash_name, execute, execute_captured, execute_captured_sandboxed,
    execute_captured_with_config, execute_cli, hardened_resource_budget,
    sandboxed_resource_budget, should_auto_enable_taint, CapturedRun, RunConfig,
    HARDENED_MAX_HEAP_BYTES, SANDBOXED_MAX_HEAP_BYTES,
};
pub use gc::{GcId, GcStats, Heap, HeapObj};
pub use intern::{Interner, SymId};
pub use perlrs_sys::sysops::{DenyAllSysOps, HostSysOps, RestrictedSysOps, SysOps};
pub use perlrs_vm::vm::ResourceBudget;
pub use value::Value;

/// Wrapper around `perlrs_vm::vm::Vm` that automatically registers runtime hooks on construction.
#[repr(transparent)]
pub struct Vm(pub vm::Vm);

impl Vm {
    pub fn new() -> Self {
        stdlib::ensure_hooks();
        Self(vm::Vm::new())
    }

    /// Construct a fail-closed hardened VM (`DenyAllSysOps`, conservative `ResourceBudget`,
    /// capped heap bytes, JIT disabled, and taint mode enabled).
    pub fn hardened() -> Self {
        stdlib::ensure_hooks();
        let mut vm = Self(vm::Vm::new_with_sysops(
            Interner::new(),
            Arc::new(DenyAllSysOps),
            1,
        ));
        vm.0.budget = hardened_resource_budget();
        vm.0.heap.max_heap_bytes = HARDENED_MAX_HEAP_BYTES;
        vm.0.disable_jit = true;
        vm
    }

    /// Construct a restricted VM (`RestrictedSysOps`, conservative `ResourceBudget`,
    /// capped heap bytes, and JIT disabled).
    pub fn restricted() -> Self {
        stdlib::ensure_hooks();
        let mut vm = Self(vm::Vm::new_with_sysops(
            Interner::new(),
            Arc::new(RestrictedSysOps),
            0,
        ));
        vm.0.budget = hardened_resource_budget();
        vm.0.heap.max_heap_bytes = HARDENED_MAX_HEAP_BYTES;
        vm.0.disable_jit = true;
        vm
    }

    /// Replace the OS capability provider (`SysOps`) used by this VM.
    pub fn with_sysops(mut self, sysops: Arc<dyn SysOps>) -> Self {
        self.0.set_sysops(sysops);
        self
    }

    /// Override the [`ResourceBudget`] enforced by this VM.
    pub fn with_budget(mut self, budget: ResourceBudget) -> Self {
        self.0.budget = budget;
        self
    }
}

impl Default for Vm {
    fn default() -> Self {
        Self::new()
    }
}

impl std::ops::Deref for Vm {
    type Target = vm::Vm;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Vm {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Convenience helper: execute a Perl 5 snippet capturing stdout into a String.
pub fn eval_capture(source: &str) -> Result<(String, i32, GcStats), String> {
    stdlib::ensure_hooks();
    let mut vm = Vm::new();
    vm.capture_stdout = Some(Vec::new());
    let res = vm.run_source(source, "-e");
    let stdout = String::from_utf8_lossy(&vm.capture_stdout.take().unwrap_or_default()).into_owned();
    let stats = vm.heap.stats;
    match res {
        Ok(_) => Ok((stdout, vm.requested_exit.unwrap_or(0), stats)),
        Err(e) => {
            if let Some(code_s) = e.strip_prefix("\x00EXIT:") {
                Ok((stdout, code_s.parse().unwrap_or(0), stats))
            } else {
                Err(e)
            }
        }
    }
}

/// Execute a Perl 5 snippet under [`RunConfig::hardened()`] defaults
/// (`DenyAllSysOps`, conservative [`ResourceBudget`], capped heap, JIT disabled, taint enabled).
pub fn eval_capture_hardened(source: &str) -> Result<(String, i32, GcStats), String> {
    let cfg = RunConfig::hardened().with_eval(source);
    let run = execute(cfg, b"");
    if run.exit_code == 0 || run.stderr.is_empty() {
        Ok((run.stdout, run.exit_code, run.stats))
    } else {
        Err(run.stderr)
    }
}
