#![forbid(unsafe_code)]

pub use perlrs_core::{bytecode, intern, value};
pub use perlrs_frontend::{ast, lexer, parser};

#[path = "../../../src/compiler.rs"]
pub mod compiler;
