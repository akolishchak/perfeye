#[cfg(any(target_os = "macos", test))]
pub mod macos;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{read_trace, symbolicate_trace};

#[cfg(target_os = "macos")]
pub use macos::reader::{read_trace, symbolicate_trace};

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn read_trace<C: crate::event::EventConsumer>(
    _path: &std::path::Path,
    _consumer: &mut C,
) -> Result<(), String> {
    Err("this build has no native trace reader for the current operating system".into())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn symbolicate_trace(
    _path: &std::path::Path,
    requests: &[crate::reader::SymbolRequest],
) -> Result<Vec<Option<String>>, String> {
    Ok(vec![None; requests.len()])
}
