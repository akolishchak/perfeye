//! Events consumed by analysis, independent of a trace format or OS.
//!
//! Thread IDs identify one thread lifetime, even if the OS later reuses its ID.
//! Timestamps are nanoseconds on the recording's clock, not offsets from zero.
//! A switch names the outgoing thread in `thread_id` and the incoming thread in
//! `kind`. A wake records who was made runnable and, when known, who woke it.
//! The thread interrupted during a wake is not necessarily the thread causing it.

/// One scheduler event and the thread context recorded with it.
#[derive(Clone, Debug)]
pub struct Event {
    /// Time on the recording's clock, in nanoseconds.
    pub timestamp_ns: u64,
    /// Internal ID for this thread lifetime; may differ from the OS thread ID.
    pub thread_id: u64,
    /// Original OS thread ID, used in reports.
    pub native_thread_id: u64,
    /// Logical CPU on which the event was recorded.
    pub cpu_id: u32,
    /// Process owning the recorded thread context; negative if unknown.
    pub process_id: i32,
    /// Recorded process name, or an empty string if unavailable.
    pub process_name: String,
    /// Recorded thread name, or an empty string if unavailable.
    pub thread_name: String,
    /// Scheduler action or recording-quality marker.
    pub kind: EventKind,
}

/// Scheduler actions normalized across recording formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    /// One thread stops running and another starts on the same CPU.
    Switch {
        /// Internal ID of the thread starting to run.
        incoming: u64,
        /// Why the outgoing thread stopped running.
        reason: RunEnd,
        /// The OS recorded a kernel-stack handoff between threads.
        handoff: bool,
    },
    /// A thread is made runnable; it may still wait for CPU time.
    Wake {
        /// Internal ID of the thread made runnable.
        wakee: u64,
        /// Internal ID of the thread causing the wake, if identified.
        waker: Option<u64>,
        /// Recorded cause of the wake, if available.
        reason: Option<WakeReason>,
    },
    /// Optional announcement before a blocking switch. Preserve its timestamp.
    Block,
    /// Additional wait marker; the switch establishes the start of WAIT time.
    Wait,
    /// Confirms which thread the scheduler dispatched on this CPU.
    Dispatch,
    /// The CPU enters or leaves its idle state.
    Idle {
        /// True on entry to idle, false on exit.
        entered: bool,
    },
    /// The recording reports lost events.
    Lost,
    /// The reader reports an event recorded out of order.
    OutOfOrder,
    /// The recording reports an event outside its expected time range.
    Past,
    /// The recording reports a stack-capture error.
    StackError,
    /// Confirmed process termination, after its final running thread stops.
    ProcessExit,
    /// Retains timing and thread metadata from otherwise unused records.
    Other,
}

/// Whether a thread blocked or remained runnable when it stopped using the CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunEnd {
    /// Waits for an event before it can run again.
    Blocked,
    /// Involuntarily displaced while still runnable.
    Preempted,
    /// Voluntarily gave up the CPU while remaining runnable.
    Yielded,
    /// Remained runnable, but the recording gives no more specific reason.
    RunnableOther,
}

/// Recorded reason a waiting thread became runnable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeReason {
    /// Ordinary notification from a thread or the OS.
    Awakened,
    /// A notification for a different condition than the observed wait.
    /// The resumed thread must recheck its wait; this does not start a new request.
    ConditionRecheck,
    /// A terminating thread can release a join, but does not start a request.
    ThreadExit,
    /// The wake ran in interrupt context, not on behalf of a causal thread.
    InterruptContext,
    /// The wait's timeout expired.
    TimedOut,
    /// The OS interrupted the wait.
    Interrupted,
    /// The OS requested that the interrupted wait be restarted.
    Restart,
    /// Unrecognized reason, retaining its original numeric value.
    Other(u64),
}

/// Which execution context a stack describes. Addresses run from leaf to caller.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StackKind {
    /// OS kernel and driver frames.
    Kernel,
    /// User-space frames.
    User,
}

/// When stack frames were captured relative to their scheduler event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackTiming {
    /// Captured at the event itself.
    AtEvent,
    /// User context collected later, before returning to user code.
    Deferred,
    /// Legacy capture with no explicit sample-timing information.
    Unknown,
}

/// Stack-capture coverage or a problem matching a capture to its event.
#[derive(Clone, Copy, Debug)]
pub enum StackStatus {
    /// A capture is expected. With no handles, refers to the thread's last closed RUN.
    Expected(StackKind),
    /// A stack header was recorded, whether or not frames are complete.
    Header(StackKind),
    /// A stack header could not be matched to an event.
    Orphan(StackKind),
    /// A new stack capture replaced an unfinished one.
    Replaced,
    /// A stack capture ended before all its frames arrived.
    Incomplete,
}

/// Receives events, then any stack captures matched to those events.
/// Return a handle from `event` to identify where later frames should be stored;
/// the reader treats the handle only as an identifier.
pub trait EventConsumer {
    /// Identifies stored event data that can receive a stack capture.
    type StackTarget: Copy + Eq;
    /// Store an event, returning its stack handle or `None` if no stack is needed.
    /// An error stops reading and is returned to the caller.
    fn event(&mut self, event: Event) -> Result<Option<Self::StackTarget>, String>;
    /// Attach raw leaf-first addresses to the listed event handles.
    /// One capture can match several events; kernel and user frames arrive separately.
    fn stack(
        &mut self,
        targets: &[Self::StackTarget],
        kind: StackKind,
        frames: Vec<u64>,
        timing: StackTiming,
    );
    /// Receive capture-quality information. The default implementation ignores it.
    /// `thread_id` is an internal thread identity; `targets` may be empty.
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
