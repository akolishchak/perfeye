//! Positions in immutable trace arrays, ordered within each thread.
use crate::trace_index::TraceIndex;
use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct ThreadEvents {
    pub(crate) runs: Vec<usize>,
    pub(crate) wakes: Vec<usize>,
}

// Store references to existing records; stacks and intervals stay in TraceIndex.
pub(crate) struct ThreadIndex(pub(crate) HashMap<u64, ThreadEvents>);

impl ThreadIndex {
    pub(crate) fn new(index: &TraceIndex) -> Self {
        let mut threads = HashMap::<u64, ThreadEvents>::new();
        for (i, run) in index.run_slices.iter().enumerate() {
            threads.entry(run.thread_id).or_default().runs.push(i);
        }
        for (i, wake) in index.wakes.iter().enumerate() {
            threads
                .entry(wake.wakee_thread_id)
                .or_default()
                .wakes
                .push(i);
        }
        for events in threads.values_mut() {
            // Usually already ordered. Retain record order for equal timestamps.
            if events
                .runs
                .windows(2)
                .any(|p| index.run_slices[p[0]].start_ns > index.run_slices[p[1]].start_ns)
            {
                events.runs.sort_by_key(|&i| index.run_slices[i].start_ns);
            }
            if events
                .wakes
                .windows(2)
                .any(|p| index.wakes[p[0]].timestamp_ns > index.wakes[p[1]].timestamp_ns)
            {
                events.wakes.sort_by_key(|&i| index.wakes[i].timestamp_ns);
            }
        }
        Self(threads)
    }
}
