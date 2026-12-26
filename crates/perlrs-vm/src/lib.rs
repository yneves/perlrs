pub use perlrs_compiler::compiler;
pub use perlrs_core::{bytecode, gc, intern, jit, regex_engine, regex_vm, value};
pub use perlrs_frontend::{ast, lexer, parser};
pub use perlrs_sys::{perlfunc_ext, platform};

pub mod stdlib;

#[path = "../../../src/builtins.rs"]
pub mod builtins;
#[path = "../../../src/vm.rs"]
pub mod vm;
