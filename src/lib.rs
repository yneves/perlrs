pub use perlrs_frontend::ast;
pub mod builtins;
pub mod bytecode;
pub mod cli;
pub mod compiler;
pub mod gc;
pub mod intern;
pub mod jit;
pub use perlrs_frontend::lexer;
pub use perlrs_frontend::parser;
pub mod perlfunc_ext;
pub mod platform;
pub mod regex_engine;
pub mod stdlib;
pub mod value;
pub mod vm;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

pub use cli::{execute_captured, execute_cli, CapturedRun, RunConfig};
pub use gc::{GcId, GcStats, Heap, HeapObj};
pub use intern::{Interner, SymId};
pub use value::Value;
pub use vm::Vm;

/// Convenience helper: execute a Perl 5 snippet capturing stdout into a String.
pub fn eval_capture(source: &str) -> Result<(String, i32, GcStats), String> {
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
