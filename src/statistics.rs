//! Duration statistics use nanoseconds and the same quantiles throughout analysis.

/// Statistics for a set of measured durations; empty input yields zeros.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DurationStats {
    /// Number of measurements.
    pub count: usize,
    /// Sum of all durations.
    pub total_ns: u64,
    /// Median, averaging the middle pair when the count is even.
    pub median_ns: u64,
    /// Value at ceil((count - 1) * 0.95).
    pub p95_ns: u64,
    /// Largest duration.
    pub max_ns: u64,
}
impl DurationStats {
    /// Sort the supplied measurements in place and calculate their statistics.
    pub fn from_samples(values: &mut [u64]) -> Self {
        values.sort_unstable();
        Self::from_sorted(values)
    }
    pub(crate) fn from_sorted(values: &[u64]) -> Self {
        if values.is_empty() {
            return Self::default();
        }
        let n = values.len();
        Self {
            count: n,
            total_ns: values.iter().fold(0u64, |sum, &v| sum.saturating_add(v)),
            median_ns: median_sorted(values),
            p95_ns: percentile_sorted(values, 0.95),
            max_ns: values[n - 1],
        }
    }
}
pub(crate) fn percentile_sorted(values: &[u64], quantile: f64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let index = ((values.len() - 1) as f64 * quantile).ceil() as usize;
    values[index.min(values.len() - 1)]
}

pub(crate) fn median_sorted(values: &[u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let low = values[(values.len() - 1) / 2];
    low + (values[values.len() / 2] - low) / 2
}
