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

    pub fn pends_user_stack(&self) -> bool {
        self.debug_id == (PERF_SAMPLE | DBG_FUNC_END) && self.args[1] & SAMPLE_META_UPEND != 0
    }

    pub fn finishes_kernel_user_sample(&self) -> bool {
        // The deferred delivery samples user frames only; this is the request.
        const KERNEL_AND_USER: u64 = (1 << 2) | (1 << 3);
        self.debug_id == (PERF_SAMPLE | DBG_FUNC_END)
            && self.args[0] & KERNEL_AND_USER == KERNEL_AND_USER
    }

    pub fn wake_reason(&self) -> WakeReason {
        match self.args[2] {
            THREAD_AWAKENED => WakeReason::Awakened,
            THREAD_TIMED_OUT => WakeReason::TimedOut,
            2 => WakeReason::Interrupted,
            3 => WakeReason::Restart,
            result => WakeReason::Other(result),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeReason {
    Awakened,
    TimedOut,
    Interrupted,
    Restart,
    Other(u64),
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

pub const PERF_SAMPLE: u32 = 0x2500_0000;
pub const SAMPLE_META_UPEND: u64 = 0x2;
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
