//! Linux perf.data ingestion. The bundled perf script uses perf's native event
//! formats and unwinder; this module only translates scheduler meanings.
mod decode;
#[cfg(test)]
mod native_test;
mod replay;
#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::SystemTime;

use crate::event::EventConsumer;
use crate::reader::SymbolRequest;

type Symbols = HashMap<(i32, u64), String>;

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
    symbols: Symbols,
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
        Ok(requests
            .iter()
            .map(|request| {
                self.0
                    .symbols
                    .get(&(request.process_id, request.address))
                    .cloned()
            })
            .collect())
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

    fn create(contents: &[u8]) -> Result<Self, String> {
        let (temporary, mut file) = Self::open(".py")?;
        file.write_all(contents).map_err(|e| e.to_string())?;
        Ok(temporary)
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

// perf's Python interface exposes LOST and throttling, but silently tolerates
// small LOST_SAMPLES counts. Check container framing first, without decoding
// any sample payload. Only uncompressed, seekable native recordings are used.
fn check_integrity(path: &Path) -> Result<(), String> {
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let length = file.metadata().map_err(|e| e.to_string())?.len();
    let mut input = BufReader::with_capacity(256 * 1024, file);
    let mut header = [0; 72];
    input
        .read_exact(&mut header)
        .map_err(|e| format!("incomplete perf header: {e}"))?;
    if &header[..8] != b"PERFILE2" || u64::from_le_bytes(header[8..16].try_into().unwrap()) < 72 {
        return Err("expected a native little-endian perf.data file, not a pipe export or another trace format".into());
    }
    let offset = u64::from_le_bytes(header[40..48].try_into().unwrap());
    let mut remaining = u64::from_le_bytes(header[48..56].try_into().unwrap());
    if offset < 72 || offset.checked_add(remaining).is_none_or(|end| end > length) {
        return Err("perf.data event section is truncated or invalid".into());
    }
    input
        .seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    while remaining > 0 {
        let mut event = [0; 8];
        input
            .read_exact(&mut event)
            .map_err(|e| format!("incomplete perf record: {e}"))?;
        let kind = u32::from_le_bytes(event[..4].try_into().unwrap());
        let size = u64::from(u16::from_le_bytes(event[6..8].try_into().unwrap()));
        if size < 8 || size > remaining {
            return Err("invalid perf record size".into());
        }
        match kind {
            2 | 13 => return Err("Linux trace reports lost events or samples; recapture with a larger buffer or a shorter duration".into()),
            5 => return Err("perf throttled recording; scheduler coverage is incomplete".into()),
            81 => return Err("compressed perf recordings are not supported; record without -z".into()),
            _ => {}
        }
        input
            .seek_relative((size - 8) as i64)
            .map_err(|e| e.to_string())?;
        remaining -= size;
    }
    Ok(())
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
    check_integrity(path)?;
    let script = TemporaryFile::create(include_bytes!("export.py"))?;
    // GNU addr2line can spend several seconds loading Rust's standard-library
    // DWARF. perf's 1s default kills it before initialization can finish.
    let config = TemporaryFile::create(
        b"[call-graph]\norder = callee\nsort-key = srcline\n[core]\naddr2line-timeout = 10000\n",
    )?;
    let mut command = Command::new("perf");
    command
        .args([
            "--no-pager",
            "script",
            "--ns",
            "--demangle",
            "--show-task-events",
            "--show-lost-events",
            "--max-stack",
            "127",
            "-F",
            "time,ip,srcline",
            "-i",
        ])
        .arg(path)
        .arg("-s")
        .arg(&script.0)
        .env("PERF_CONFIG", &config.0)
        .env("DEBUGINFOD_URLS", "")
        .env("LC_ALL", "C")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut kallsyms = path.as_os_str().to_owned();
    kallsyms.push(".kallsyms");
    if Path::new(&kallsyms).is_file() {
        command.arg("--kallsyms").arg(kallsyms);
    }
    let mut child = command.spawn().map_err(|e| {
        format!("cannot start perf script: {e}; install Linux perf with Python and DWARF support")
    })?;
    // Drain stderr concurrently: unwinding warnings must not block the pipe.
    let mut stderr = child.stderr.take().unwrap();
    let diagnostics = std::thread::spawn(move || {
        let mut message = Vec::new();
        let mut buffer = [0; 4096];
        while let Ok(size) = stderr.read(&mut buffer) {
            if size == 0 {
                break;
            }
            let keep = size.min(64 * 1024 - message.len());
            message.extend_from_slice(&buffer[..keep]);
        }
        String::from_utf8_lossy(&message).into_owned()
    });
    let mut symbols = Symbols::new();
    let (replay_file, output) = TemporaryFile::open(".bin")?;
    let mut replay = replay::Writer::new(output)?;
    let result = {
        let mut recording = replay::Recording::new(consumer, &mut replay);
        decode::read(
            BufReader::new(child.stdout.take().unwrap()),
            &mut recording,
            &mut symbols,
        )
    };
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    let diagnostics = diagnostics
        .join()
        .map_err(|_| "perf diagnostics reader failed")?;
    if !status.success() && result.is_ok() {
        return Err(format!(
            "perf script failed ({status}): {}",
            diagnostics.trim()
        ));
    }
    result.map_err(|e| {
        if diagnostics.is_empty() {
            e
        } else {
            format!("{e}\n{}", diagnostics.trim())
        }
    })?;
    replay.finish()?;
    if !diagnostics.trim().is_empty() {
        eprintln!("perfscan: perf: {}", diagnostics.trim());
    }
    let trace = PreparedTrace(Arc::new(PreparedData {
        symbols,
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
