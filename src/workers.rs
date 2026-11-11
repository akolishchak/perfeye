//! Identify repeated receive waits, then delimit jobs and their delegated replies.
//! All matches use recorded thread identities, timestamps, and raw stack addresses.

use crate::event::WakeReason;
use crate::trace_index::{RunSlice, TraceIndex};
use std::collections::{HashMap, HashSet};

type WakeKey = (u64, u64, u64); // waker, recipient, timestamp

/// Trace evidence reused by analysis; identities refer to individual waits and wakes.
#[derive(Default)]
pub(crate) struct Workers {
    pub activations: HashSet<WakeKey>,
    pub replies: HashSet<WakeKey>,
    // Job activation -> a demonstrated delegated reply, after any early acknowledgement.
    pub returns: HashMap<WakeKey, WakeKey>,
    pub job_ends: HashSet<(u64, u64)>, // thread, return to its dispatch wait
    pub job_waits: HashSet<(u64, u64)>, // waits inside an activated worker job
}

fn wait_stack(slice: &RunSlice) -> (bool, &[u64]) {
    if slice.user_stack.is_empty() {
        (false, &slice.kernel_stack)
    } else {
        (true, &slice.user_stack)
    }
}

impl Workers {
    pub fn discover(trace_index: &TraceIndex) -> Self {
        // First identify receive loops from repeated blocking stacks and recorded
        // replies. A repeated wait alone could be a client waiting on a service.
        let mut blocked = HashMap::<u64, Vec<&RunSlice>>::new();
        let mut incoming = HashMap::<u64, Vec<usize>>::new();
        let mut outgoing = HashMap::<u64, Vec<usize>>::new();
        let mut first_calls = HashMap::new();
        let mut replies = HashSet::new();
        let mut reply_waits = HashSet::new();
        for slice in trace_index.run_slices.iter().filter(|slice| slice.blocked) {
            blocked.entry(slice.thread_id).or_default().push(slice);
        }
        for (index, wake) in trace_index.wakes.iter().enumerate() {
            incoming
                .entry(wake.wakee_thread_id)
                .or_default()
                .push(index);
            if let Some(waker) = wake.waker_thread_id {
                first_calls
                    .entry((waker, wake.wakee_thread_id))
                    .or_insert(wake.timestamp_ns);
                outgoing.entry(waker).or_default().push(index);
            }
        }

        struct Cycle<'a> {
            wake: usize,
            end_ns: u64,
            stack: (bool, &'a [u64]),
            parent: Option<usize>,
        }
        let mut cycles = Vec::<Cycle<'_>>::new();
        for (&thread, slices) in &blocked {
            let Some(received) = incoming.get(&thread) else {
                continue;
            };
            let mut previous = HashMap::new();
            for (position, &after) in slices.iter().enumerate() {
                let stack = wait_stack(after);
                // A syscall leaf with one return address does not locate the
                // worker's dispatch loop. Leave such short captures unchanged.
                if stack.1.len() < 3 {
                    continue;
                }
                let first =
                    received.partition_point(|&i| trace_index.wakes[i].timestamp_ns < after.end_ns);
                let since = position
                    .checked_sub(1)
                    .map_or(after.start_ns, |i| slices[i].end_ns);
                // A reply can return through several threads. Follow captured
                // wakes back to an outgoing call at this exact blocking stack.
                if let Some(&index) = received.get(first).filter(|&&index| {
                    let wake = &trace_index.wakes[index];
                    wake.reason != Some(WakeReason::ConditionRecheck)
                        && (wake.kernel_stack.is_some() || wake.user_stack.is_some())
                }) {
                    let wake = &trace_index.wakes[index];
                    let mut source = index;
                    while let Some(sender) = trace_index.wakes[source].waker_thread_id {
                        if sender == thread {
                            let (kernel, user) = trace_index.wake_stacks(source);
                            if stack.1 == if stack.0 { user } else { kernel } {
                                replies.insert((
                                    wake.waker_thread_id.unwrap(),
                                    thread,
                                    wake.timestamp_ns,
                                ));
                                reply_waits.insert((thread, after.end_ns));
                            }
                            break;
                        }
                        let Some(sent) = incoming.get(&sender) else {
                            break;
                        };
                        let end = sent.partition_point(|&i| {
                            trace_index.wakes[i].timestamp_ns
                                < trace_index.wakes[source].timestamp_ns
                        });
                        let Some(&prior) = end.checked_sub(1).and_then(|i| sent.get(i)) else {
                            break;
                        };
                        let previous = &trace_index.wakes[prior];
                        if previous.timestamp_ns < since
                            || previous.reason == Some(WakeReason::ConditionRecheck)
                            || (previous.kernel_stack.is_none() && previous.user_stack.is_none())
                        {
                            break;
                        }
                        source = prior;
                    }
                }

                // Two waits at this full stack bound a possible job. Its possible
                // caller is the first recorded waker after the earlier wait began.
                let Some(before) = previous.insert(stack, after) else {
                    continue;
                };
                let first = received
                    .partition_point(|&i| trace_index.wakes[i].timestamp_ns < before.end_ns);
                let Some(&index) = received.get(first) else {
                    continue;
                };
                let wake = &trace_index.wakes[index];
                let Some(caller) = wake.waker_thread_id else {
                    continue;
                };
                if replies.contains(&(caller, thread, wake.timestamp_ns)) {
                    continue;
                }
                // A client that calls a service, waits for its reply, and calls
                // again is not a worker receiving jobs from that service.
                if first_calls
                    .get(&(thread, caller))
                    .is_some_and(|&sent| sent < first_calls[&(caller, thread)])
                {
                    continue;
                }
                if wake.timestamp_ns >= after.end_ns
                    || wake.reason == Some(WakeReason::ConditionRecheck)
                {
                    continue;
                }
                cycles.push(Cycle {
                    wake: index,
                    end_ns: after.end_ns,
                    stack,
                    parent: None,
                });
            }
        }
        cycles.sort_unstable_by_key(|cycle| (cycle.wake, cycle.end_ns));
        let mut current = HashMap::<u64, usize>::new();
        for index in 0..cycles.len() {
            let wake = &trace_index.wakes[cycles[index].wake];
            // Delegation belongs to the sender's job only until that sender
            // returns to its receive wait; later jobs must get a different parent.
            cycles[index].parent = current
                .get(&wake.waker_thread_id.unwrap())
                .copied()
                .filter(|&parent| cycles[parent].end_ns >= wake.timestamp_ns);
            current.insert(wake.wakee_thread_id, index);
        }
        // A delegated worker may reply directly to an earlier caller, not
        // to its dispatcher. Follow the recorded activation parents as well.
        let mut sites = HashMap::<u64, HashSet<(bool, &[u64])>>::new();
        for (index, cycle) in cycles.iter().enumerate() {
            let wake = &trace_index.wakes[cycle.wake];
            let thread = wake.wakee_thread_id;
            if let Some(outgoing) = outgoing.get(&thread) {
                let first = outgoing
                    .partition_point(|&i| trace_index.wakes[i].timestamp_ns < wake.timestamp_ns);
                let returned = outgoing[first..]
                    .iter()
                    .map(|&i| &trace_index.wakes[i])
                    .take_while(|reply| reply.timestamp_ns <= cycle.end_ns)
                    .any(|reply| {
                        if reply.reason == Some(WakeReason::ConditionRecheck)
                            || (reply.kernel_stack.is_none() && reply.user_stack.is_none())
                        {
                            return false;
                        }
                        let mut parent = Some(index);
                        while let Some(index) = parent {
                            let cycle = &cycles[index];
                            if trace_index.wakes[cycle.wake].waker_thread_id
                                == Some(reply.wakee_thread_id)
                            {
                                return true;
                            }
                            parent = cycle.parent;
                        }
                        false
                    });
                if returned {
                    sites.entry(thread).or_default().insert(cycle.stack);
                }
            }
        }
        let mut waits = HashSet::new();
        // The same full user receive stack in another thread of this process
        // is the same dispatch loop, even if that thread serves only one job.
        let mut receive_sites = HashMap::<i32, HashSet<&[u64]>>::new();
        for (&thread, stacks) in &sites {
            if let Some(info) = trace_index.threads.get(&thread) {
                for &(user, stack) in stacks {
                    if user {
                        receive_sites
                            .entry(info.process_id)
                            .or_default()
                            .insert(stack);
                    }
                }
            }
        }
        for (&thread, slices) in &blocked {
            if let Some(stacks) = trace_index
                .threads
                .get(&thread)
                .and_then(|info| receive_sites.get(&info.process_id))
            {
                for slice in slices {
                    let stack = wait_stack(slice);
                    if stack.0 && stacks.contains(stack.1) {
                        sites.entry(thread).or_default().insert(stack);
                    }
                }
            }
        }
        for (&thread, slices) in &blocked {
            if let Some(stacks) = sites.get(&thread) {
                waits.extend(
                    slices
                        .iter()
                        .filter(|slice| {
                            stacks.contains(&wait_stack(slice))
                                && !reply_waits.contains(&(thread, slice.end_ns))
                        })
                        .map(|slice| (thread, slice.end_ns)),
                );
            }
        }
        // Receive sites are now known. Release these scan indexes before building
        // the per-job histories, which can also be large on a busy trace.
        drop((blocked, incoming, outgoing, cycles, current, first_calls));
        let mut workers = Self {
            replies,
            ..Self::default()
        };
        struct Activation {
            // Exact wake starting this job: (caller, receiving worker, timestamp).
            key: WakeKey,
            caller: u64,
            // Job that handed work to this worker, indexed in activations.
            parent: Option<usize>,
            // (job that sent the reply, its received-result count at that time, reply wake).
            // Keep these together to distinguish an acknowledgement from a later result.
            reply: Option<(usize, usize, WakeKey)>,
            // Accepted delegate replies received by this job's thread.
            results: usize,
        }
        let mut activations = Vec::<Activation>::new();
        let mut active = HashMap::<u64, usize>::new();
        let mut waiting = HashSet::new();
        let mut slices = trace_index.run_slices.iter().peekable();
        // Replay the known receive sites in time order. Keep ordinary waits inside
        // a job, but end that job when its thread returns to receiving new work.
        for wake in &trace_index.wakes {
            // Process switch-outs first, including those at this wake's timestamp.
            // The receive wait must be known before the wake can start its next job.
            while slices
                .peek()
                .is_some_and(|slice| slice.end_ns <= wake.timestamp_ns)
            {
                let slice = slices.next().unwrap();
                if slice.blocked
                    && active.contains_key(&slice.thread_id)
                    && !waits.contains(&(slice.thread_id, slice.end_ns))
                    && sites.get(&slice.thread_id).is_some_and(|sites| {
                        let stack = wait_stack(slice);
                        stack.1.len() >= 3 && sites.iter().any(|site| stack.0 == site.0)
                    })
                {
                    workers.job_waits.insert((slice.thread_id, slice.end_ns));
                }
                if waits.contains(&(slice.thread_id, slice.end_ns)) {
                    workers.job_ends.insert((slice.thread_id, slice.end_ns));
                    active.remove(&slice.thread_id);
                    waiting.insert(slice.thread_id);
                }
            }
            let idle = waiting.remove(&wake.wakee_thread_id);
            let Some(waker) = wake.waker_thread_id else {
                continue;
            };
            if wake.reason == Some(WakeReason::ConditionRecheck) {
                continue;
            }
            let key = (waker, wake.wakee_thread_id, wake.timestamp_ns);
            let job = active.get(&waker).copied();
            let results = job.map_or(0, |index| activations[index].results);
            let mut parent = job;
            let mut returned = None;
            while let Some(index) = parent {
                let activation = &mut activations[index];
                if activation.caller == wake.wakee_thread_id {
                    returned = Some(index);
                    workers.replies.insert(key);
                    let job = job.unwrap();
                    // A -> B -> C can reply directly C -> A or through C -> B -> A.
                    // Replace B's early B -> A acknowledgement only after delegation
                    // supplies a result; repeating B -> A alone must not extend the job.
                    if activation
                        .reply
                        .is_none_or(|(previous_job, previous_results, _)| {
                            // Only the job's own reply before receiving any results
                            // can be an early acknowledgement. Keep the first
                            // delegated result; the graph follows other branches separately.
                            previous_job == index
                                && previous_results == 0
                                && (previous_job != job || previous_results != results)
                        })
                    {
                        activation.reply = Some((job, results, key));
                        if let Some(caller_job) = activation.parent
                            && activations[caller_job].key.1 == wake.wakee_thread_id
                        {
                            activations[caller_job].results += 1;
                        }
                    }
                    break;
                }
                parent = activation.parent;
            }
            if idle {
                // A reply to the original caller must not turn that caller's
                // next work into a descendant of the completed job. A result
                // returning through its dispatcher still carries that job.
                let dispatcher = returned
                    .and_then(|index| activations[index].parent)
                    .filter(|&parent| activations[parent].key.1 == wake.wakee_thread_id);
                if let Some(dispatcher) = dispatcher {
                    active.insert(wake.wakee_thread_id, dispatcher);
                } else if returned.is_none() {
                    activations.push(Activation {
                        key,
                        caller: waker,
                        parent: job.filter(|&index| activations[index].reply.is_none()),
                        reply: None,
                        results: 0,
                    });
                    active.insert(wake.wakee_thread_id, activations.len() - 1);
                    workers.activations.insert(key);
                }
            }
        }
        // Save only demonstrated delegated returns. They let the graph distinguish
        // an early dispatcher acknowledgement from the worker's result.
        workers.returns = activations
            .iter()
            .enumerate()
            .filter_map(|(index, activation)| {
                activation
                    .reply
                    .filter(|&(job, results, _)| job != index || results > 0)
                    .map(|(_, _, reply)| (activation.key, reply))
            })
            .collect();
        workers
    }
}
