//! Measure CPU usage and trace latency across threads and processes using scheduler events.
//!
//! A trace shows when a thread runs on a CPU, waits for a CPU (READY), or
//! blocks (WAIT). A wake makes a blocked thread ready to run. Perfeye follows
//! these wakes across threads and processes, from the start of a call to the
//! reply that wakes the caller. The library returns measurements and errors.
//!
//! # Find a process and inspect its calls
//!
//! [`Trace::processes`] lists processes in descending order of measured CPU time.
//! This example picks the busiest process with a positive PID and prints its three
//! busiest threads. Perfeye distinguishes threads whose OS IDs were reused.
//! [`native_thread_id`](trace_index::TraceIndex::native_thread_id) gives the ID
//! you would see in an OS tool.
//!
//! [`Analysis::completed_calls`] groups matching calls and ranks the groups by
//! total duration. [`CallGroup::statistics`] covers every call in a group.
//! [`CallGroup::path`] shows the steps of **one recorded call** at the 95th
//! percentile (p95). Its step durations add up to the group's p95 duration.
//!
//! ```no_run
//! use perfeye::{Error, Trace};
//! use std::path::Path;
//!
//! # fn main() -> Result<(), Error> {
//! let trace = Trace::open(Path::new("trace.etl"), 0)?;
//! let Some(process) = trace.processes().iter().find(|p| p.process_id > 0) else {
//!     return Ok(());
//! };
//! let pid = process.process_id;
//! let cpu = trace.cpu_usage(&[pid], 3);
//! println!("{} (PID {pid}) used {} ns CPU", process.process_name, cpu.total_ns());
//! for thread in cpu.threads() {
//!     let tid = trace.index().native_thread_id(thread.thread_id);
//!     println!("  TID {tid} used {} ns CPU", thread.cpu);
//! }
//!
//! let analysis = trace.analyze_target(pid)?;
//! for group in analysis.completed_calls(3) {
//!     let stats = group.statistics();
//!     println!("Calls: {}, total {} ns, median {} ns, p95 {} ns",
//!         stats.count, stats.total_ns, stats.median_ns, stats.p95_ns);
//!     println!("  Steps of the p95 call:");
//!     for step in group.path() {
//!         let tid = trace.index().native_thread_id(step.thread_id);
//!         println!("    PID {} TID {tid} {:?} for {} ns",
//!             step.process_id, step.kind, step.end_ns - step.start_ns);
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Measure an interceptor
//!
//! Choose the application PID and interceptor PID from [`Trace::processes`].
//! Perfeye starts at the wake that ends an application wait, follows the chain
//! of wakes backward, and measures the interceptor's time along that path.
//!
//! Suppose two application threads both wait on the same 5 ms of interceptor
//! work. The **sum across waits** is 10 ms. **Counting overlaps once** gives
//! 5 ms of elapsed time. Predicting how much faster the application would run
//! without the interceptor requires a separate comparison.
//!
//! ```no_run
//! use perfeye::{Error, Trace, contribution::InterceptorSelection};
//!
//! fn measure_interceptor(trace: &Trace, app_pid: i32, interceptor_pid: i32) -> Result<(), Error> {
//!     let query = trace.interceptor_contributions(InterceptorSelection {
//!         applications: &[app_pid], interceptors: &[interceptor_pid], threads: &[],
//!     })?;
//!     let totals = query.totals();
//!     println!("{} ns summed across waits, {} ns with overlaps counted once",
//!         totals.totals.times.total_ns(), totals.overlap_adjusted_ns);
//!     Ok(())
//! }
//! ```
//!
//! To analyze cooperating processes together, use [`Trace::analyze_targets`].
//! For individual CPU intervals and wakes, use [`Trace::index`]. The [`reader`]
//! example shows how to resolve captured stack addresses to function names.
pub mod analyze;
pub mod error;
pub use error::Error;
pub mod contribution;
pub mod event;
pub mod findings;
pub mod graph;
mod platform;
pub mod reader;
pub mod stack;
pub mod statistics;
pub mod symbol;
mod thread_index;
pub mod trace_index;
mod workers;

pub use analyze::{Analysis, CallGroup, CpuThread, CpuUsage, PathStep, Trace};
