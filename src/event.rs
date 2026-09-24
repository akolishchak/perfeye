//! Events consumed by analysis, independent of a trace format or OS.
//!
//! A switch names its outgoing thread in `thread_id` and its incoming thread
//! in `kind`. A wake names its recipient and its known causal waker separately.
//! Recording context alone is not evidence that a thread caused a wake.

#[derive(Clone, Debug)]
pub struct Event {
    pub timestamp_ns: u64,
    /// Lifetime-unique analysis key; may differ from the OS-reported TID.
    pub thread_id: u64,
    pub native_thread_id: u64,
    pub cpu_id: u32,
    pub process_id: i32,
    pub process_name: String,
    pub thread_name: String,
    pub kind: EventKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    Switch {
        incoming: u64,
        reason: RunEnd,
        handoff: bool,
    },
    Wake {
        wakee: u64,
        waker: Option<u64>,
        reason: Option<WakeReason>,
    },
    /// Optional announcement before a blocking switch. Preserve its timestamp.
    Block,
    Wait,
    Dispatch,
    Idle {
        entered: bool,
    },
    Lost,
    OutOfOrder,
    Past,
    StackError,
    /// Confirmed process termination, after its final running thread stops.
    ProcessExit,
    /// Retains timing and thread metadata from otherwise unused records.
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunEnd {
    Blocked,
    Preempted,
    Yielded,
    RunnableOther,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeReason {
    Awakened,
    /// A notification for a different condition than the observed wait.
    /// It schedules the thread but does not establish an episode boundary.
    ConditionRecheck,
    /// A terminating thread can release a join, but does not start a request.
    ThreadExit,
    /// The wake ran in interrupt context, not on behalf of a causal thread.
    InterruptContext,
    TimedOut,
    Interrupted,
    Restart,
    Other(u64),
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StackKind {
    Kernel,
    User,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackTiming {
    AtEvent,
    /// User context collected later, before returning to user code.
    Deferred,
    /// Legacy capture with no explicit sample-timing information.
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub enum StackStatus {
    /// With no handles, applies to the thread's most recently closed RUN.
    Expected(StackKind),
    Header(StackKind),
    Orphan(StackKind),
    Replaced,
    Incomplete,
}

/// The consumer returns an opaque handle for an event that can receive stacks.
/// The reader retains it only while correlating samples; it never needs graph
/// node IDs or a second copy of the scheduler history.
pub trait EventConsumer {
    type StackTarget: Copy + Eq;
    fn event(&mut self, event: Event) -> Result<Option<Self::StackTarget>, String>;
    fn stack(
        &mut self,
        targets: &[Self::StackTarget],
        kind: StackKind,
        frames: Vec<u64>,
        timing: StackTiming,
    );
    fn stack_status(
        &mut self,
        _thread_id: u64,
        _targets: &[Self::StackTarget],
        _status: StackStatus,
    ) {
    }
}

#[cfg(test)]
pub mod test_events {
    use super::*;
    pub fn event(timestamp_ns: u64, thread_id: u64, kind: EventKind) -> Event {
        Event {
            timestamp_ns,
            thread_id,
            native_thread_id: thread_id,
            kind,
            cpu_id: 0,
            process_id: if matches!(thread_id, 10 | 11) { 1 } else { 2 },
            process_name: String::new(),
            thread_name: String::new(),
        }
    }
    pub fn wake(time: u64, waker: u64, wakee: u64) -> Event {
        event(
            time,
            waker,
            EventKind::Wake {
                wakee,
                waker: Some(waker),
                reason: Some(WakeReason::Awakened),
            },
        )
    }
}
