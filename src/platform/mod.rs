#[cfg(any(target_os = "macos", test))]
pub mod macos;

#[cfg(target_os = "linux")]
mod linux;

mod windows;

#[cfg(target_os = "linux")]
use linux as native;

#[cfg(target_os = "macos")]
use macos::reader as native;

pub fn read_trace<C: crate::event::EventConsumer>(
    path: &std::path::Path,
    consumer: &mut C,
) -> Result<(), String> {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("etl"))
    {
        return windows::read_trace(path, consumer);
    }
    native::read_trace(path, consumer)
}

pub fn symbolicate_trace(
    path: &std::path::Path,
    requests: &[crate::reader::SymbolRequest],
) -> Result<Vec<Option<String>>, String> {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("etl"))
    {
        return windows::symbolicate_trace(path, requests);
    }
    native::symbolicate_trace(path, requests)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod native {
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
}
