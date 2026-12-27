pub use perlrs_frontend::{ast, lexer, parser};
pub use perlrs_sys::{perlfunc_ext, platform};

#[path = "../../../src/bytecode.rs"]
pub mod bytecode;
#[path = "../../../src/gc.rs"]
pub mod gc;
#[path = "../../../src/intern.rs"]
pub mod intern;
#[cfg(feature = "jit")]
#[path = "../../../src/jit.rs"]
pub mod jit;

#[cfg(not(feature = "jit"))]
pub mod jit {
    use crate::bytecode::Op;
    use crate::gc::Heap;
    use crate::value::Value;

    pub struct CompiledLoop;

    impl CompiledLoop {
        #[inline]
        pub fn run(
            &self,
            _regs: &mut [Value],
            _consts: &[Value],
            _heap: &mut Heap,
            _allow_arrays: bool,
        ) -> bool {
            false
        }
    }

    #[inline]
    pub fn try_compile_for_loop(
        _ops: &[Op],
        _body_start: usize,
        _back_edge_ip: usize,
    ) -> Option<CompiledLoop> {
        None
    }

    #[inline]
    pub fn try_compile_for_loop_with_consts(
        _ops: &[Op],
        _body_start: usize,
        _back_edge_ip: usize,
        _consts: Option<&[Value]>,
    ) -> Option<CompiledLoop> {
        None
    }

    #[inline]
    pub fn try_compile_float_while_loop(
        _ops: &[Op],
        _loop_start: usize,
        _back_edge_ip: usize,
        _const_vals: &[Value],
    ) -> Option<CompiledLoop> {
        None
    }

    #[inline]
    pub fn try_compile_float_for_loop(
        _ops: &[Op],
        _body_start: usize,
        _back_edge_ip: usize,
        _const_vals: &[Value],
    ) -> Option<CompiledLoop> {
        None
    }
}
pub use perlrs_regex_vm::{regex_engine, regex_vm};
#[path = "../../../src/value.rs"]
pub mod value;
