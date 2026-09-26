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

pub struct PreparedTrace {
    path: std::path::PathBuf,
    source: PreparedSource,
}

enum PreparedSource {
    Windows(windows::PreparedTrace),
    Native(native::PreparedTrace),
}

impl PreparedTrace {
    pub fn read<C: crate::event::EventConsumer>(&self, consumer: &mut C) -> Result<(), String> {
        match &self.source {
            PreparedSource::Windows(trace) => trace.read(consumer),
            PreparedSource::Native(trace) => trace.read(consumer),
        }
    }

    pub fn symbolicate(
        &self,
        requests: &[crate::reader::SymbolRequest],
    ) -> Result<Vec<Option<String>>, String> {
        self.symbolicate_with(requests, &mut |_| {})
    }

    /// Deliver optional progress and diagnostics to the caller; never print.
    pub fn symbolicate_with(
        &self,
        requests: &[crate::reader::SymbolRequest],
        diagnostic: &mut dyn FnMut(&str),
    ) -> Result<Vec<Option<String>>, String> {
        match &self.source {
            PreparedSource::Windows(trace) => {
                trace.symbolicate_with(&self.path, requests, diagnostic)
            }
            PreparedSource::Native(trace) => trace.symbolicate(requests),
        }
    }
}

pub fn prepare_trace<C: crate::event::EventConsumer>(
    path: &std::path::Path,
    consumer: &mut C,
) -> Result<PreparedTrace, String> {
    let source = if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("etl"))
    {
        PreparedSource::Windows(windows::prepare_trace(path, consumer)?)
    } else {
        PreparedSource::Native(native::prepare_trace(path, consumer)?)
    };
    Ok(PreparedTrace {
        path: path.to_owned(),
        source,
    })
}

pub fn symbolicate_trace(
    path: &std::path::Path,
    requests: &[crate::reader::SymbolRequest],
) -> Result<Vec<Option<String>>, String> {
    symbolicate_trace_with(path, requests, &mut |_| {})
}

pub fn symbolicate_trace_with(
    path: &std::path::Path,
    requests: &[crate::reader::SymbolRequest],
    diagnostic: &mut dyn FnMut(&str),
) -> Result<Vec<Option<String>>, String> {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("etl"))
    {
        return windows::symbolicate_trace_with(path, requests, diagnostic);
    }
    native::symbolicate_trace(path, requests)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod native {
    #[derive(Clone)]
    pub struct PreparedTrace;

    impl PreparedTrace {
        pub fn read<C: crate::event::EventConsumer>(
            &self,
            _consumer: &mut C,
        ) -> Result<(), String> {
            Err("this build has no native trace reader for the current operating system".into())
        }

        pub fn symbolicate(
            &self,
            requests: &[crate::reader::SymbolRequest],
        ) -> Result<Vec<Option<String>>, String> {
            Ok(vec![None; requests.len()])
        }
    }

    pub fn prepare_trace<C: crate::event::EventConsumer>(
        _path: &std::path::Path,
        _consumer: &mut C,
    ) -> Result<PreparedTrace, String> {
        Err("this build has no native trace reader for the current operating system".into())
    }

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
