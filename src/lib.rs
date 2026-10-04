//! Scheduler trace reading and performance analysis.
//!
//! Use [`Trace::open`] to inventory a recording, then [`Trace::analyze_target`]
//! to reconstruct latency paths for a chosen process. Lower-level normalized
//! events and scheduler graphs are available for custom analysis.
pub mod analyze;
pub mod event;
pub mod graph;
pub mod inventory;
mod platform;
pub mod reader;
mod workers;

pub use analyze::{AnalysisSummary, TargetAnalysis, Trace};
