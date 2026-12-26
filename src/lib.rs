pub use perlrs_compiler::compiler;
pub use perlrs_core::{bytecode, gc, intern, jit, regex_engine, regex_vm, value};
pub use perlrs_frontend::{ast, lexer, parser};
pub use perlrs_sys::{perlfunc_ext, platform};
pub use perlrs_vm::{builtins, vm};
pub mod cli;
pub mod stdlib;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

pub use cli::{execute_captured, execute_cli, CapturedRun, RunConfig};
pub use gc::{GcId, GcStats, Heap, HeapObj};
pub use intern::{Interner, SymId};
pub use value::Value;

/// Wrapper around `perlrs_vm::vm::Vm` that automatically registers runtime hooks on construction.
#[repr(transparent)]
pub struct Vm(pub vm::Vm);

impl Vm {
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    pub fn new() -> Self {
        stdlib::ensure_hooks();
        Self(vm::Vm::new())
    }
}

impl Default for Vm {
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    fn default() -> Self {
        Self::new()
    }
}

impl std::ops::Deref for Vm {
    type Target = vm::Vm;
    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Vm {
    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Convenience helper: execute a Perl 5 snippet capturing stdout into a String.
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
