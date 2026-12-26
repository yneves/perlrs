pub use perlrs_vm::{ast, builtins, bytecode, compiler, gc, intern, jit, lexer, parser, perlfunc_ext, platform, regex_engine, stdlib, value, vm};

#[path = "../../../src/vm_hot.rs"]
pub mod vm_hot;
