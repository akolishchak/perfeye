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
//! # Analyze one process
//!
//! Supply a PID from the trace. This example's application prints the results;
//! the library calls themselves do not. CPU totals describe the process, while
//! latency groups describe linked calls and may include work in other processes.
//!
//! ```no_run
//! use perfeye::{Trace, findings};
//! use std::path::Path;
//!
//! # fn main() -> Result<(), String> {
//! let trace = Trace::open(Path::new("trace.etl"), 0)?;
//! let target = trace.analyze_target(1234)?;
//! let cpu = findings::cpu_findings(&target.graph);
//! println!("Target CPU: {} ns across {} threads", cpu.total_ns, cpu.threads.len());
//! let latency = findings::latency_findings(&target.graph);
//! if let Some(group) = latency.patterns.first() {
//!     println!("{} calls: median {} ns, p95 {} ns",
//!         group.count, group.median_ns(), group.p95_span_ns);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! See [`findings`] for inspecting completed paths, [`findings::cpu_findings`]
//! for CPU stack evidence, and [`reader`] for resolving a selected stack.
pub mod analyze;
pub mod contribution;
pub mod event;
pub mod findings;
pub mod graph;
mod platform;
pub mod reader;
pub mod trace_index;
mod workers;

pub use analyze::{AnalysisSummary, TargetAnalysis, Trace};
