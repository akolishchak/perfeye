#[cfg(any(target_os = "macos", test))]
pub mod macos;

#[cfg(target_os = "linux")]
mod linux;

mod windows;

#[cfg(target_os = "linux")]
use linux as native;

#[cfg(target_os = "macos")]
use macos::reader as native;

/// Read events and matched stacks into a consumer. Use [`prepare_trace`] to obtain
/// a reusable trace handle as well.
/// `.etl` selects the Windows reader; other files use the host's native reader.
/// File, decoding, and consumer errors are returned to the caller.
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

/// A trace with cached data for repeated event replay and selected symbol lookup.
/// Created by [`prepare_trace`]; preparing or replaying it does not resolve symbols.
pub struct PreparedTrace {
    path: std::path::PathBuf,
    source: PreparedSource,
}

enum PreparedSource {
    Windows(windows::PreparedTrace),
    Native(native::PreparedTrace),
}

impl PreparedTrace {
    /// Replay events and matched stacks into a consumer. Errors stop the replay.
    pub fn read<C: crate::event::EventConsumer>(&self, consumer: &mut C) -> Result<(), String> {
        match &self.source {
            PreparedSource::Windows(trace) => trace.read(consumer),
            PreparedSource::Native(trace) => trace.read(consumer),
        }
    }

    /// Resolve selected addresses as structured symbols, preserving request order.
    /// Lookup is explicit and may access local debug files or download symbols.
    pub fn resolve(
        &self,
        requests: &[crate::reader::SymbolRequest],
    ) -> Result<Vec<Option<crate::symbol::Symbol>>, crate::Error> {
        self.resolve_with(requests, &mut |_| {})
    }
    /// Structured lookup with optional progress and diagnostic messages.
    pub fn resolve_with(
        &self,
        requests: &[crate::reader::SymbolRequest],
        diagnostic: &mut dyn FnMut(&str),
    ) -> Result<Vec<Option<crate::symbol::Symbol>>, crate::Error> {
        match &self.source {
            PreparedSource::Windows(trace) => {
                trace.symbolicate_with(&self.path, requests, diagnostic)
            }
            PreparedSource::Native(trace) => trace.symbolicate(requests),
        }
        .map_err(crate::Error::Symbols)
    }

    /// Resolve only the requested addresses, returning one entry per request in order.
    /// `None` means no location was found; a location may contain only a module and offset.
    /// Symbol lookup may read local files, invoke native tools, or download Windows symbols.
    pub fn symbolicate(
        &self,
        requests: &[crate::reader::SymbolRequest],
    ) -> Result<Vec<Option<String>>, String> {
        self.symbolicate_with(requests, &mut |_| {})
    }

    /// Like [`Self::symbolicate`], sending available progress and diagnostics to `diagnostic`.
    /// The library itself never prints; native readers may emit no diagnostics.
    pub fn symbolicate_with(
        &self,
        requests: &[crate::reader::SymbolRequest],
        diagnostic: &mut dyn FnMut(&str),
    ) -> Result<Vec<Option<String>>, String> {
        self.resolve_with(requests, diagnostic)
            .map(symbol_text)
            .map_err(|error| error.to_string())
    }
}

fn symbol_text(symbols: Vec<Option<crate::symbol::Symbol>>) -> Vec<Option<String>> {
    symbols
        .into_iter()
        .map(|symbol| symbol.map(|symbol| symbol.to_string()))
        .collect()
}

/// Read events into a consumer and keep the trace ready for further replays.
/// Uses the same format selection and error handling as [`read_trace`].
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

/// Resolve selected addresses directly from a file, with results in request order.
/// See [`PreparedTrace::symbolicate`] for result meanings and external dependencies.
/// Reuse a prepared trace when performing multiple lookups.
pub fn symbolicate_trace(
    path: &std::path::Path,
    requests: &[crate::reader::SymbolRequest],
) -> Result<Vec<Option<String>>, String> {
    symbolicate_trace_with(path, requests, &mut |_| {})
}

/// Like [`symbolicate_trace`], sending available lookup diagnostics to `diagnostic`.
pub fn symbolicate_trace_with(
    path: &std::path::Path,
    requests: &[crate::reader::SymbolRequest],
    diagnostic: &mut dyn FnMut(&str),
) -> Result<Vec<Option<String>>, String> {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("etl"))
    {
        return windows::symbolicate_trace_with(path, requests, diagnostic).map(symbol_text);
    }
    native::symbolicate_trace(path, requests).map(symbol_text)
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
        ) -> Result<Vec<Option<crate::symbol::Symbol>>, String> {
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
    ) -> Result<Vec<Option<crate::symbol::Symbol>>, String> {
        Ok(vec![None; requests.len()])
    }
}

// Used by standalone lookup when no prepared handle is held by the caller.
#[cfg(target_os = "linux")]
struct Discard;
#[cfg(target_os = "linux")]
impl crate::event::EventConsumer for Discard {
    type StackTarget = ();
    fn event(&mut self, _: crate::event::Event) -> Result<Option<()>, String> {
        Ok(None)
    }
    fn stack(
        &mut self,
        _: &[()],
        _: crate::event::StackKind,
        _: Vec<u64>,
        _: crate::event::StackTiming,
    ) {
    }
}
