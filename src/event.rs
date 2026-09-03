#[derive(Clone, Debug)]
pub struct Event {
    pub timestamp_ns: u64,
    pub args: [u64; 4],
    pub thread_id: u64,
    pub debug_id: u32,
    pub cpu_id: u32,
    pub process_id: i32,
    pub process_name: String,
    pub thread_name: String,
}

impl Event {
    pub fn event_id(&self) -> u32 {
        self.debug_id & !3
    }
}

pub const MACH_SCHED: u32 = 0x0140_0000;
pub const MACH_STKHANDOFF: u32 = 0x0140_0008;
pub const MACH_MKRUNNABLE: u32 = 0x0140_0018;
pub const MACH_IDLE: u32 = 0x0140_0024;
pub const MACH_BLOCK: u32 = 0x0140_003c;
pub const MACH_WAIT: u32 = 0x0140_0040;
pub const MACH_DISPATCH: u32 = 0x0140_0080;

pub const TRACE_LOST_EVENTS: u32 = 0x0702_0008;
pub const TRACE_RETROGRADE_EVENTS: u32 = 0x0702_0014;
pub const TRACE_PAST_EVENTS: u32 = 0x0702_0018;

pub const PERF_STK_KDATA: u32 = 0x2502_000c;
pub const PERF_STK_UDATA: u32 = 0x2502_0010;
pub const PERF_STK_KHDR: u32 = 0x2502_0014;
pub const PERF_STK_UHDR: u32 = 0x2502_0018;
pub const PERF_STK_ERROR: u32 = 0x2502_001c;

pub const THREAD_AWAKENED: u64 = 0;
pub const THREAD_TIMED_OUT: u64 = 1;

pub const AST_PREEMPTION: u64 = 0x07;
pub const AST_YIELD: u64 = 0x10;

pub const DBG_FUNC_START: u32 = 1;
pub const DBG_FUNC_END: u32 = 2;

pub fn is_switch(event_id: u32) -> bool {
    matches!(event_id, MACH_SCHED | MACH_STKHANDOFF)
}
