//! Read recordings into an [`EventConsumer`] and resolve selected stack addresses.
//!
//! `.etl` files use the Windows reader on any supported host. Other files use
//! the host's native reader: Linux `perf.data` or macOS scheduler recordings.
//! Reading and analysis keep raw addresses; symbol lookup is a separate operation.
//!
//! # Resolve a selected stack
//!
//! This example first selects the busiest thread and one observed preemption
//! site, then resolves only that site's frames. Each address keeps its original
//! process and internal thread identity for module lookup. The resulting locations
//! follow request order; retain the raw address when no location is available.
//!
//! ```no_run
//! use perfeye::{Trace, findings::{cpu_findings, observed_cpu_site}, reader::SymbolRequest};
//! use std::path::Path;
//!
//! # fn main() -> Result<(), String> {
//! let trace = Trace::open(Path::new("trace.etl"), 0)?;
//! let target = trace.analyze_target(1234)?;
//! let cpu = cpu_findings(&target.graph);
//! if let Some(thread) = cpu.threads.first() {
//!     if let Some(sample) = observed_cpu_site(thread, &target.graph) {
//!         let node = &target.graph.nodes[sample.node];
//!         let requests: Vec<_> = node.kernel_stack.iter().chain(&node.user_stack)
//!             .map(|&address| SymbolRequest {
//!                 thread_id: node.thread_id, process_id: node.process_id, address,
//!             }).collect();
//!         let locations = trace.prepared_trace().symbolicate(&requests)?;
//!         for (request, location) in requests.iter().zip(&locations) {
//!             println!("0x{:x}: {}", request.address,
//!                 location.as_deref().unwrap_or("<unresolved>"));
//!         }
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Lookup can read debug files, invoke platform tools, or download symbols;
//! grouping and CPU measurement require none of those operations.

pub use crate::platform::{
    PreparedTrace, prepare_trace, read_trace, symbolicate_trace, symbolicate_trace_with,
};

use crate::event::{Event, EventConsumer, StackKind, StackStatus, StackTiming};
use std::path::Path;

/// Replay a selected time window while the platform reader still validates and
/// correlates the entire file. Only events in the window can receive handles.
/// `start_ns` is an absolute recording timestamp, not an offset from its first event.
pub fn read_trace_from<C: EventConsumer>(
    path: &Path,
    consumer: &mut C,
    start_ns: u64,
) -> Result<(), String> {
    read_trace(path, &mut FromTime { consumer, start_ns })
}

/// Replay a prepared recording's events at or after the absolute timestamp `start_ns`.
/// Earlier records are still read to match delayed stacks to their original events.
pub fn read_prepared_from<C: EventConsumer>(
    trace: &PreparedTrace,
    consumer: &mut C,
    start_ns: u64,
) -> Result<(), String> {
    trace.read(&mut FromTime { consumer, start_ns })
}

struct FromTime<'a, C> {
    consumer: &'a mut C,
    start_ns: u64,
}

impl<C: EventConsumer> EventConsumer for FromTime<'_, C> {
    type StackTarget = C::StackTarget;

    fn event(&mut self, event: Event) -> Result<Option<Self::StackTarget>, String> {
        if event.timestamp_ns < self.start_ns {
            Ok(None)
        } else {
            self.consumer.event(event)
        }
    }

    fn stack(
        &mut self,
        targets: &[Self::StackTarget],
        kind: StackKind,
        frames: Vec<u64>,
        timing: StackTiming,
    ) {
        // A delayed capture from before the window must not attach to a later
        // event merely because the consumer has no handle for the earlier one.
        if !targets.is_empty() {
            self.consumer.stack(targets, kind, frames, timing);
        }
    }

    fn stack_status(&mut self, tid: u64, targets: &[Self::StackTarget], status: StackStatus) {
        if !targets.is_empty() {
            self.consumer.stack_status(tid, targets, status);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
/// An instruction address and the recorded context needed to find its module.
pub struct SymbolRequest {
    /// Internal ID of the thread whose stack contains the address.
    pub thread_id: u64,
    /// Raw instruction address from the recording.
    pub address: u64,
    /// Process whose loaded modules should be used for lookup.
    pub process_id: i32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{EventKind, RunEnd, test_events::event};
    use crate::inventory::Inventory;

    #[test]
    fn window_keeps_delayed_stacks_only_for_retained_events() {
        let mut inventory = Inventory::default();
        let mut window = FromTime {
            consumer: &mut inventory,
            start_ns: 20,
        };
        let switch = |time, old, incoming| {
            event(
                time,
                old,
                EventKind::Switch {
                    incoming,
                    reason: RunEnd::Preempted,
                    handoff: false,
                },
            )
        };
        assert_eq!(window.event(switch(10, 20, 10)).unwrap(), None);
        assert_eq!(window.event(switch(20, 10, 20)).unwrap(), None);
        let target = window.event(switch(30, 20, 10)).unwrap().unwrap();
        window.stack(&[], StackKind::User, vec![0xbad], StackTiming::Deferred);
        window.stack(
            &[target],
            StackKind::User,
            vec![0xabc],
            StackTiming::Deferred,
        );
        assert_eq!(inventory.first_timestamp_ns, Some(20));
        assert_eq!(inventory.run_slices.len(), 1);
        assert_eq!(inventory.run_slices[0].user_stack, [0xabc]);
        assert_eq!(inventory.run_slices[0].start_ns, 20);
        assert_eq!(inventory.run_slices[0].end_ns, 30);
    }
}
