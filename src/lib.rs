//! Scheduler trace reading and performance analysis.
//!
//! [`Trace::open`] reads thread metadata, CPU intervals, and wakes.
//! [`Trace::index`] provides these measurements through [`trace_index::TraceIndex`].
//! [`Trace::analyze_target`] reconstructs linked activity for a chosen process.
//! [`Trace::analyze_targets`] treats several selected processes as one target,
//! building their states and calls in a single graph.
//! [`findings`] groups completed paths and measures CPU usage. READY is time
//! a thread could run but had to wait for a CPU; its competition evidence is optional.
//! The library returns data and errors without printing. Stacks remain raw
//! addresses until the caller explicitly requests symbol lookup through [`reader`].
//!
//! # Measure CPU and calls
//!
//! CPU measurements use the trace index directly. Call analysis builds one graph
//! for the selected processes and returns read-only groups with their evidence.
//!
//! ```no_run
//! use perfeye::{Trace, Error};
//! use std::path::Path;
//!
//! # fn main() -> Result<(), Error> {
//! let trace = Trace::open(Path::new("trace.etl"), 0)?;
//! let cpu = trace.cpu_usage(&[1234], 3);
//! println!("Selected processes used {} ns CPU", cpu.total_ns());
//! for thread in cpu.threads() {
//!     println!("thread {}: {} ns", thread.thread_id, thread.cpu);
//!     let captured_stack = thread.stack();
//! }
//! let analysis = trace.analyze_target(1234)?;
//! for group in analysis.completed_calls(3) {
//!     let stats = group.statistics();
//!     println!("{} calls: total {}, median {}, p95 {} ns",
//!         stats.count, stats.total_ns, stats.median_ns, stats.p95_ns);
//!     for step in group.path() {
//!         println!("pid {}: {:?} for {} ns", step.process_id, step.kind,
//!             step.end_ns - step.start_ns);
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Measure an interceptor
//!
//! ```no_run
//! use perfeye::{Trace, Error, contribution::InterceptorSelection};
//! # fn main() -> Result<(), Error> {
//! let trace = Trace::open(std::path::Path::new("trace.etl"), 0)?;
//! let query = trace.interceptor_contributions(InterceptorSelection {
//!     applications: &[1234], interceptors: &[5678], threads: &[],
//! })?;
//! let summary = query.summary(3);
//! println!("{} ns summed, {} ns with overlaps counted once",
//!     summary.totals.times.total_ns(), summary.overlap_adjusted_ns);
//! if let Some(wait) = query.waits().next() {
//!     let intervals = wait.path();
//! }
//! # Ok(())
//! # }
//! ```
//!
//! [`reader::PreparedTrace::resolve`] resolves selected addresses to structured
//! [`symbol::Symbol`] values. Low-level event readers and [`findings`] remain
//! available for custom inspection; the library itself never prints.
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
