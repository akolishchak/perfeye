//! Resolve recorded image-relative addresses using matching local PDBs.
use super::raw::{self, Trace, bytes, u32_at, u64_at, utf8, utf16};
use crate::reader::SymbolRequest;
use crate::symbol::{Symbol, SymbolMatch};
use pdb::{FallibleIterator, SymbolData};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    path::{Path, PathBuf},
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(windows)]
use std::{
    ffi::{OsStr, c_void},
    os::windows::ffi::OsStrExt,
};

static DOWNLOADS: Mutex<()> = Mutex::new(());
static DOWNLOAD_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PdbId {
    guid: [u8; 16],
    age: u32,
    name: String,
}

static UNAVAILABLE_PDBS: LazyLock<Mutex<HashSet<PdbId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

impl PdbId {
    fn key(&self) -> String {
        // Symbol-server keys use GUID display order (not on-disk byte order).
        let g = self.guid;
        format!(
            "{:08X}{:04X}{:04X}{}{:X}",
            u32::from_le_bytes(g[..4].try_into().unwrap()),
            u16::from_le_bytes(g[4..6].try_into().unwrap()),
            u16::from_le_bytes(g[6..8].try_into().unwrap()),
            g[8..]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>(),
            self.age
        )
    }
}

pub(super) struct Image {
    pid: i32,
    base: u64,
    size: u64,
    name: String,
    pdb: Option<PdbId>,
    pdb_ambiguous: bool,
}
struct Function {
    start: u32,
    end: u32,
    name: String,
}
struct Line {
    start: u32,
    end: u32,
    source: String,
}
struct Symbols {
    functions: Vec<Function>,
    lines: Vec<Line>,
}

fn basename(value: &str) -> &str {
    value.rsplit(['\\', '/']).next().unwrap_or(value)
}

fn unresolved_image(image: &Image, address: u64) -> Symbol {
    Symbol::module(basename(&image.name), address - image.base)
}

fn is_etw_capture_frame(name: &str) -> bool {
    matches!(
        name,
        "EtwpTraceStackWalk" | "EtwpLogKernelEvent" | "EtwTraceReadyThread"
    )
}

fn read_public_pdb(
    id: &PdbId,
    cache: &Path,
    diagnostic: &mut dyn FnMut(&str),
) -> Result<Option<Symbols>, String> {
    let _guard = DOWNLOADS
        .lock()
        .map_err(|_| "symbol download lock was poisoned".to_owned())?;
    if UNAVAILABLE_PDBS
        .lock()
        .map_err(|_| "unavailable-symbol cache lock was poisoned".to_owned())?
        .contains(id)
    {
        return Ok(None);
    }
    let key = id.key();
    let target = cache.join(&id.name).join(&key).join(&id.name);
    if target.is_file() {
        return Symbols::read(&target, id).map(Some);
    }
    let parent = target.parent().unwrap();
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("cannot create symbol cache {}: {e}", parent.display()))?;
    let url = format!(
        "https://msdl.microsoft.com/download/symbols/{}/{key}/{}",
        id.name, id.name
    );
    let temporary = parent.join(format!(
        ".perfeye-{}-{}.tmp",
        std::process::id(),
        DOWNLOAD_ID.fetch_add(1, Ordering::Relaxed)
    ));
    diagnostic(&format!("downloading Microsoft symbols: {}", id.name));
    #[cfg(windows)]
    let downloaded = {
        #[link(name = "urlmon")]
        unsafe extern "system" {
            fn URLDownloadToFileW(
                caller: *mut c_void,
                url: *const u16,
                file: *const u16,
                reserved: u32,
                callback: *mut c_void,
            ) -> i32;
        }
        let url: Vec<_> = OsStr::new(&url).encode_wide().chain(Some(0)).collect();
        let file: Vec<_> = temporary.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            URLDownloadToFileW(
                std::ptr::null_mut(),
                url.as_ptr(),
                file.as_ptr(),
                0,
                std::ptr::null_mut(),
            ) >= 0
        }
    };
    #[cfg(not(windows))]
    let downloaded = std::process::Command::new("curl")
        .args([
            "--fail",
            "--location",
            "--silent",
            "--connect-timeout",
            "5",
            "--max-time",
            "60",
            "--output",
        ])
        .arg(&temporary)
        .arg(&url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("cannot run curl to download Microsoft symbols: {e}"))?
        .success();
    if downloaded
        && temporary.is_file()
        && let Ok(symbols) = Symbols::read(&temporary, id)
    {
        match std::fs::rename(&temporary, &target) {
            Ok(()) => {
                diagnostic(&format!("cached {} at {}", id.name, target.display()));
                return Ok(Some(symbols));
            }
            Err(_) if target.is_file() => {
                let _ = std::fs::remove_file(&temporary);
                return Symbols::read(&target, id).map(Some);
            }
            Err(e) => {
                let _ = std::fs::remove_file(&temporary);
                return Err(format!("cannot populate symbol cache: {e}"));
            }
        }
    }
    let _ = std::fs::remove_file(&temporary);
    diagnostic(&format!("Microsoft symbols unavailable for {}", id.name));
    UNAVAILABLE_PDBS
        .lock()
        .map_err(|_| "unavailable-symbol cache lock was poisoned".to_owned())?
        .insert(id.clone());
    Ok(None)
}

impl Symbols {
    fn read(path: &Path, id: &PdbId) -> Result<Self, String> {
        let mut pdb = pdb::PDB::open(File::open(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let info = pdb.pdb_information().map_err(|e| e.to_string())?;
        let dbi = pdb.debug_information().map_err(|e| e.to_string())?;
        if info.guid.to_bytes_le() != id.guid || dbi.age().unwrap_or(info.age) != id.age {
            return Err(format!(
                "{} does not match the PDB identity recorded in the ETL",
                path.display()
            ));
        }
        let map = pdb.address_map().map_err(|e| e.to_string())?;
        let mut result = Self {
            functions: Vec::new(),
            lines: Vec::new(),
        };
        let globals = pdb.global_symbols().map_err(|e| e.to_string())?;
        let mut iter = globals.iter();
        while let Some(symbol) = iter.next().map_err(|e| e.to_string())? {
            if let Ok(SymbolData::Public(p)) = symbol.parse()
                && p.function
                && let Some(rva) = p.offset.to_rva(&map)
            {
                result.functions.push(Function {
                    start: rva.0,
                    end: u32::MAX,
                    name: p.name.to_string().into_owned(),
                });
            }
        }
        let strings = pdb.string_table().ok();
        let mut modules = dbi.modules().map_err(|e| e.to_string())?;
        while let Some(module) = modules.next().map_err(|e| e.to_string())? {
            let Some(info) = pdb.module_info(&module).map_err(|e| e.to_string())? else {
                continue;
            };
            let mut symbols = info.symbols().map_err(|e| e.to_string())?;
            while let Some(symbol) = symbols.next().map_err(|e| e.to_string())? {
                if let Ok(SymbolData::Procedure(p)) = symbol.parse()
                    && let Some(rva) = p.offset.to_rva(&map)
                {
                    result.functions.push(Function {
                        start: rva.0,
                        end: rva.0.saturating_add(p.len),
                        name: p.name.to_string().into_owned(),
                    });
                }
            }
            if let (Some(strings), Ok(program)) = (strings.as_ref(), info.line_program()) {
                let mut lines = program.lines();
                while let Some(line) = lines.next().map_err(|e| e.to_string())? {
                    let Some(rva) = line.offset.to_rva(&map) else {
                        continue;
                    };
                    let file = program
                        .get_file_info(line.file_index)
                        .map_err(|e| e.to_string())?;
                    let name = file
                        .name
                        .to_string_lossy(strings)
                        .map_err(|e| e.to_string())?;
                    if line.line_start != 0 {
                        result.lines.push(Line {
                            start: rva.0,
                            end: rva.0.saturating_add(line.length.unwrap_or(1)),
                            source: format!("{}:{}", basename(&name), line.line_start),
                        });
                    }
                }
            }
        }
        // Prefer bounded private procedures over public nearest-symbol entries.
        result.functions.sort_by_key(|f| (f.start, f.end));
        result.functions.dedup_by_key(|f| f.start);
        for i in 0..result.functions.len().saturating_sub(1) {
            result.functions[i].end = result.functions[i].end.min(result.functions[i + 1].start);
        }
        if let Some(last) = result.functions.last_mut()
            && last.end == u32::MAX
        {
            // No symbol size/next boundary: do not name an arbitrary tail address.
            last.end = last.start.saturating_add(1);
        }
        result.lines.sort_by_key(|line| line.start);
        Ok(result)
    }

    fn resolve(&self, rva: u32, image: &str) -> Option<Symbol> {
        let i = self
            .functions
            .partition_point(|f| f.start <= rva)
            .checked_sub(1)?;
        let f = &self.functions[i];
        let exact = rva < f.end;
        let name = rustc_demangle::try_demangle(&f.name)
            .map(|n| format!("{n:#}"))
            .unwrap_or_else(|_| f.name.clone());
        // These functions perform ETW's stack capture. They are not part of
        // the operation being sampled, so retain their position while asking
        // the common reporter not to display them.
        if exact && is_etw_capture_frame(&name) {
            return Some(Symbol {
                matched: SymbolMatch::Capture,
                function: None,
                ..Symbol::function("", "")
            });
        }
        let module = basename(image);
        let mut value = Symbol::function(module, name);
        value.qualified = true;
        if !exact {
            value.matched = SymbolMatch::Nearest;
            value.displacement = Some(u64::from(rva - f.start));
        }
        if exact
            && let Some(line) = self
                .lines
                .partition_point(|line| line.start <= rva)
                .checked_sub(1)
                .map(|i| &self.lines[i])
            && rva < line.end
        {
            value.source = Some(line.source.clone());
        }
        Some(value)
    }
}

pub(super) fn images(trace: &Trace) -> Result<Vec<Image>, String> {
    let mut images = HashMap::<(i32, u64), Image>::new();
    let mut ids = HashMap::new();
    let mut ambiguous = HashSet::new();
    for &r in &trace.records {
        let p = trace.payload(r);
        if matches!((r.group, r.opcode), (20, 2..=4) | (3, 10)) {
            if !(2..=3).contains(&r.version) {
                return Err("unsupported ETL image layout".into());
            }
            let base = u64_at(p, 0)?;
            let pid = u32_at(p, 16)? as i32;
            let mut image = Image {
                pid,
                base,
                size: u64_at(p, 8)?,
                name: utf16(p, 56)?,
                pdb: None,
                pdb_ambiguous: false,
            };
            if let Some(old) = images.get(&(pid, base)) {
                if !basename(&old.name).eq_ignore_ascii_case(basename(&image.name)) {
                    ambiguous.insert((pid, base));
                }
                // Loader/rundown may disagree on mapped size. Resolve only
                // their common range, never the uncertain tail.
                image.size = image.size.min(old.size);
            }
            images.insert((pid, base), image);
        } else if (r.group, r.opcode) == (raw::SYMBOL, 36) {
            let id = PdbId {
                guid: bytes(p, 12, 16)?.try_into().unwrap(),
                age: u32_at(p, 28)?,
                name: basename(&utf8(p, 32)?).into(),
            };
            let key = (r.pid.unwrap_or(u32_at(p, 8)?) as i32, u64_at(p, 0)?);
            if ids.get(&key).is_some_and(|old| *old != id) {
                ambiguous.insert(key);
            }
            ids.insert(key, id);
        }
    }
    for (key, image) in &mut images {
        if ambiguous.contains(key) {
            image.pdb_ambiguous = true;
        } else {
            image.pdb = ids.remove(key);
        }
    }
    let mut images: Vec<_> = images.into_values().collect();
    images.sort_by_key(|i| (i.pid, i.base));
    Ok(images)
}

pub(super) fn symbolicate_trace(
    path: &Path,
    trace: &Trace,
    requests: &[SymbolRequest],
    diagnostic: &mut dyn FnMut(&str),
) -> Result<Vec<Option<Symbol>>, String> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    resolve_images(path, &images(trace)?, requests, diagnostic)
}

pub(super) fn resolve_images(
    path: &Path,
    images: &[Image],
    requests: &[SymbolRequest],
    diagnostic: &mut dyn FnMut(&str),
) -> Result<Vec<Option<Symbol>>, String> {
    let directory = path.parent().unwrap_or(Path::new("."));
    let mut roots = vec![directory.to_owned(), directory.join("symbols")];
    if let Some(value) = std::env::var_os("PERFEYE_SYMBOL_PATH") {
        roots.extend(std::env::split_paths(&value));
    }
    let public_cache = std::env::temp_dir().join("perfeye-symbols");
    roots.push(public_cache.clone());
    let mut cache = HashMap::<PdbId, Option<Symbols>>::new();
    let mut no_image = Vec::new();
    let mut no_pdb = BTreeMap::<String, usize>::new();
    let mut ambiguous_pdb = BTreeMap::<String, usize>::new();
    let mut uncovered = BTreeMap::<(String, String), usize>::new();
    let mut output = Vec::with_capacity(requests.len());
    for request in requests {
        let pid = if request.address >> 63 != 0 {
            0
        } else {
            request.process_id
        };
        let image = images
            .partition_point(|image| (image.pid, image.base) <= (pid, request.address))
            .checked_sub(1)
            .map(|i| &images[i])
            .filter(|image| image.pid == pid && request.address - image.base < image.size);
        let Some(image) = image else {
            if no_image.len() < 3 {
                no_image.push(*request);
            }
            output.push(None);
            continue;
        };
        let module = basename(&image.name).to_owned();
        let Some(id) = &image.pdb else {
            let counts = if image.pdb_ambiguous {
                &mut ambiguous_pdb
            } else {
                &mut no_pdb
            };
            *counts.entry(module).or_default() += 1;
            output.push(Some(unresolved_image(image, request.address)));
            continue;
        };
        if !cache.contains_key(id) {
            let key = id.key();
            let paths: Vec<PathBuf> = roots
                .iter()
                .flat_map(|root| {
                    [
                        root.join(&id.name),
                        root.join(&id.name).join(&key).join(&id.name),
                    ]
                })
                .collect();
            let mut found = None;
            for candidate in paths.iter().filter(|p| p.is_file()) {
                match Symbols::read(candidate, id) {
                    Ok(symbols) => {
                        if !candidate.starts_with(&public_cache) {
                            diagnostic(&format!("loaded local symbols: {}", candidate.display()));
                        }
                        found = Some(symbols);
                        break;
                    }
                    Err(e) => {
                        if !candidate.starts_with(&public_cache) {
                            diagnostic(&format!(
                                "rejected local symbols {}: {e}",
                                candidate.display()
                            ));
                        }
                    }
                }
            }
            if found.is_none() {
                match read_public_pdb(id, &public_cache, diagnostic) {
                    Ok(symbols) => found = symbols,
                    Err(e) => diagnostic(&format!("{}: {e}", id.name)),
                }
            }
            cache.insert(id.clone(), found);
        }
        let symbol = cache[id]
            .as_ref()
            .and_then(|s| s.resolve((request.address - image.base) as u32, &image.name));
        if symbol.is_none() && cache[id].is_some() {
            *uncovered.entry((module, id.name.clone())).or_default() += 1;
        }
        output.push(Some(
            symbol.unwrap_or_else(|| unresolved_image(image, request.address)),
        ));
    }
    for ((module, pdb), count) in uncovered {
        diagnostic(&format!(
            "{pdb} loaded, but no function covers {count} selected stack address(es) in {module}"
        ));
    }
    for (module, count) in no_pdb {
        diagnostic(&format!(
            "no PDB identity was recorded for {module}; {count} selected stack address(es) remain unresolved"
        ));
    }
    for (module, count) in ambiguous_pdb {
        diagnostic(&format!(
            "conflicting image or PDB metadata for {module}; {count} selected stack address(es) remain unresolved"
        ));
    }
    if !no_image.is_empty() {
        let examples = no_image
            .iter()
            .map(|request| format!("pid {} at {:#018x}", request.process_id, request.address))
            .collect::<Vec<_>>()
            .join(", ");
        diagnostic(&format!(
            "no recorded image mapping for selected stack address(es); examples: {examples}"
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_server_key_uses_guid_display_order() {
        let id = PdbId {
            guid: [
                0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 1, 2, 3, 4, 5, 6, 7, 8,
            ],
            age: 10,
            name: "sample.pdb".into(),
        };
        assert_eq!(id.key(), "123456789ABCDEF00102030405060708A");
        assert_eq!(basename(r"C:\symbols\sample.pdb"), "sample.pdb");
    }

    #[test]
    fn unresolved_address_retains_its_module_and_offset() {
        let image = Image {
            pid: 7,
            base: 0x1000,
            size: 0x1000,
            name: r"C:\Program Files\example.dll".into(),
            pdb: None,
            pdb_ambiguous: false,
        };
        assert_eq!(
            unresolved_image(&image, 0x1234).to_string(),
            "example.dll+0x234 <unresolved> (in example.dll)"
        );
    }

    #[test]
    fn symbols_and_source_lines_are_bounded() {
        let symbols = Symbols {
            functions: vec![Function {
                start: 100,
                end: 200,
                name: "work".into(),
            }],
            lines: vec![Line {
                start: 110,
                end: 120,
                source: "work.rs:7".into(),
            }],
        };
        assert_eq!(
            symbols
                .resolve(115, "test.exe")
                .map(|s| s.to_string())
                .as_deref(),
            Some("test.exe!work (in test.exe) (work.rs:7)")
        );
        assert_eq!(
            symbols
                .resolve(121, "test.exe")
                .map(|s| s.to_string())
                .as_deref(),
            Some("test.exe!work (in test.exe)")
        );
        assert!(symbols.resolve(99, "test.exe").is_none());
        assert_eq!(
            symbols
                .resolve(200, "test.exe")
                .map(|s| s.to_string())
                .as_deref(),
            Some("test.exe!work+0x64 [nearest] (in test.exe)")
        );
    }

    #[test]
    fn etw_capture_frames_are_hidden() {
        for name in [
            "EtwpTraceStackWalk",
            "EtwpLogKernelEvent",
            "EtwTraceReadyThread",
        ] {
            let symbols = Symbols {
                functions: vec![Function {
                    start: 100,
                    end: 200,
                    name: name.into(),
                }],
                lines: Vec::new(),
            };
            assert_eq!(
                symbols
                    .resolve(115, "ntoskrnl.exe")
                    .map(|s| s.to_string())
                    .as_deref(),
                Some("")
            );
        }
    }
}
