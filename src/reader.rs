pub use crate::platform::{read_trace, symbolicate_trace};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SymbolRequest {
    pub thread_id: u64,
    pub address: u64,
    pub process_id: i32,
}
