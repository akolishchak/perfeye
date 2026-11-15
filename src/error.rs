//! Errors returned by the high-level analysis interface.

/// An operation failed; the contained message retains reader or selection context.
#[derive(Debug)]
pub enum Error {
    /// The trace could not be opened, decoded, or replayed.
    Trace(String),
    /// Selected processes, threads, or time bounds are invalid.
    InvalidSelection(String),
    /// Explicit symbol lookup failed.
    Symbols(String),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Trace(s) | Self::InvalidSelection(s) | Self::Symbols(s) => f.write_str(s),
        }
    }
}
impl std::error::Error for Error {}
impl From<String> for Error {
    fn from(message: String) -> Self {
        Self::Trace(message)
    }
}
// Existing applications returning String can migrate their error handling independently.
impl From<Error> for String {
    fn from(error: Error) -> Self {
        error.to_string()
    }
}
