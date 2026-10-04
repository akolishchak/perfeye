//! Scheduler trace reading and performance analysis.
//!
//! [`Trace::open`] reads thread metadata, CPU intervals, and wakes.
//! [`Trace::analyze_target`] reconstructs linked activity for a chosen process.
//! [`findings`] groups completed paths and measures CPU usage. READY is time
//! a thread could run but had to wait for a CPU; its competition evidence is optional.
//! The library returns data and errors without printing. Stacks remain raw
//! addresses until the caller explicitly requests symbol lookup through [`reader`].
//!
//! ```no_run
//! use perfeye::{Trace, findings};
//! use std::path::Path;
//!
//! # fn main() -> Result<(), String> {
//! let trace = Trace::open(Path::new("trace.etl"), 0)?;
//! let target = trace.analyze_target(1234)?;
//! let cpu = findings::cpu_findings(&target.graph);
//! let latency = findings::latency_findings(&target.graph);
//! # Ok(())
//! # }
//! ```
pub mod analyze;
pub mod event;
pub mod findings;
pub mod graph;
pub mod inventory;
mod platform;
pub mod reader;
mod workers;

pub use analyze::{AnalysisSummary, TargetAnalysis, Trace};
