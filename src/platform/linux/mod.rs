//! Native Linux perf.data ingestion.
mod format;
mod native;
#[cfg(test)]
mod native_test;
mod replay;
mod unwind;

use std::cell::RefCell;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::SystemTime;

use crate::event::EventConsumer;
use crate::reader::SymbolRequest;

#[derive(PartialEq)]
struct TraceKey(PathBuf, u64, SystemTime);

impl TraceKey {
    fn read(path: &Path) -> Result<Self, String> {
        let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
        Ok(Self(
            fs::canonicalize(path).map_err(|e| e.to_string())?,
            metadata.len(),
            metadata.modified().map_err(|e| e.to_string())?,
        ))
    }
}

struct CachedTrace {
    key: TraceKey,
    trace: PreparedTrace,
}

#[derive(Clone)]
pub struct PreparedTrace(Arc<PreparedData>);

struct PreparedData {
    resolver: native::Resolver,
    replay: TemporaryFile,
}

impl PreparedTrace {
    pub fn read<C: EventConsumer>(&self, consumer: &mut C) -> Result<(), String> {
        replay::read(
            fs::File::open(&self.0.replay.0).map_err(|e| e.to_string())?,
            consumer,
        )
    }

    pub fn symbolicate(&self, requests: &[SymbolRequest]) -> Result<Vec<Option<String>>, String> {
        Ok(self.0.resolver.symbolicate(requests))
    }
}

// Legacy path-based calls retain the prepared trace on their current thread.
// Multi-target analysis holds its own clone and shares the replay directly.
thread_local! {
    static CACHE: RefCell<Option<CachedTrace>> = const { RefCell::new(None) };
}

struct TemporaryFile(PathBuf);

impl TemporaryFile {
    fn open(suffix: &str) -> Result<(Self, fs::File), String> {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        for _ in 0..100 {
            let path = std::env::temp_dir().join(format!(
                "perfscan-{}-{}{suffix}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok((Self(path), file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("could not create the temporary perf adapter".into())
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn prepare_trace<C: EventConsumer>(
    path: &Path,
    consumer: &mut C,
) -> Result<PreparedTrace, String> {
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return Err("the Linux reader currently supports x86-64 and arm64 traces".into());
    }
    let key = TraceKey::read(path)?;
    let cached = CACHE.with(|cache| {
        cache
            .borrow()
            .as_ref()
            .filter(|cached| cached.key == key)
            .map(|cached| cached.trace.clone())
    });
    if let Some(trace) = cached {
        trace.read(consumer)?;
        return Ok(trace);
    }
    let (replay_file, output) = TemporaryFile::open(".bin")?;
    let mut replay = replay::Writer::new(output)?;
    let resolver = {
        let mut recording = replay::Recording::new(consumer, &mut replay);
        native::read(path, &mut recording)?
    };
    replay.finish()?;
    let trace = PreparedTrace(Arc::new(PreparedData {
        resolver,
        replay: replay_file,
    }));
    CACHE.with(|cache| {
        *cache.borrow_mut() = Some(CachedTrace {
            key,
            trace: trace.clone(),
        });
    });
    Ok(trace)
}

pub fn read_trace<C: EventConsumer>(path: &Path, consumer: &mut C) -> Result<(), String> {
    prepare_trace(path, consumer).map(drop)
}

pub fn symbolicate_trace(
    path: &Path,
    requests: &[SymbolRequest],
) -> Result<Vec<Option<String>>, String> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let key = TraceKey::read(path)?;
    CACHE.with(|cache| {
        let cache = cache.borrow();
        let cached = cache
            .as_ref()
            .filter(|cached| cached.key == key)
            .ok_or("read this Linux trace before requesting its symbols")?;
        cached.trace.symbolicate(requests)
    })
}
