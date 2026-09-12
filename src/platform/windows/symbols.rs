//! Resolve recorded image-relative addresses using matching local PDBs.
use super::raw::{self, Trace, bytes, u32_at, u64_at, utf8, utf16};
use crate::reader::SymbolRequest;
use pdb::{FallibleIterator, SymbolData};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    path::{Path, PathBuf},
};

#[cfg(windows)]
use std::{
    ffi::{OsString, c_void},
    os::windows::ffi::{OsStrExt, OsStringExt},
    sync::Mutex,
};

#[cfg(windows)]
static DBGHELP: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PdbId {
    guid: [u8; 16],
    age: u32,
    name: String,
}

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

struct Image {
    pid: i32,
    base: u64,
    size: u64,
    name: String,
    pdb: Option<PdbId>,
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

#[cfg(windows)]
fn find_pdb_on_nt_symbol_path(id: &PdbId) -> Option<PathBuf> {
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    type Handle = *mut c_void;
    type FindCallback = unsafe extern "system" fn(*const u16, *mut c_void) -> i32;

    #[link(name = "dbghelp")]
    unsafe extern "system" {
        fn SymInitializeW(handle: Handle, search_path: *const u16, invade: i32) -> i32;
        fn SymCleanup(handle: Handle) -> i32;
        fn SymFindFileInPathW(
            handle: Handle,
            search_path: *const u16,
            file: *const u16,
            id: *mut c_void,
            two: u32,
            three: u32,
            flags: u32,
            found: *mut u16,
            callback: Option<FindCallback>,
            context: *mut c_void,
        ) -> i32;
        fn SymGetOptions() -> u32;
        fn SymSetOptions(options: u32) -> u32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
    }

    let search = std::env::var_os("_NT_SYMBOL_PATH")?;
    let search: Vec<_> = search.encode_wide().chain(Some(0)).collect();
    let file: Vec<_> = std::ffi::OsStr::new(&id.name)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let guid = Guid {
        data1: u32::from_le_bytes(id.guid[..4].try_into().unwrap()),
        data2: u16::from_le_bytes(id.guid[4..6].try_into().unwrap()),
        data3: u16::from_le_bytes(id.guid[6..8].try_into().unwrap()),
        data4: id.guid[8..].try_into().unwrap(),
    };
    let _guard = DBGHELP.lock().ok()?;
    let handle = unsafe { GetCurrentProcess() };
    const SYMOPT_EXACT_SYMBOLS: u32 = 0x0000_0400;
    const SYMOPT_FAIL_CRITICAL_ERRORS: u32 = 0x0000_0200;
    const SYMOPT_NO_PROMPTS: u32 = 0x0008_0000;
    const SSRVOPT_GUIDPTR: u32 = 0x0008;
    unsafe {
        SymSetOptions(
            SymGetOptions()
                | SYMOPT_EXACT_SYMBOLS
                | SYMOPT_FAIL_CRITICAL_ERRORS
                | SYMOPT_NO_PROMPTS,
        );
        if SymInitializeW(handle, search.as_ptr(), 0) == 0 {
            return None;
        }
    }
    let mut found = vec![0u16; 32_768];
    let ok = unsafe {
        SymFindFileInPathW(
            handle,
            std::ptr::null(),
            file.as_ptr(),
            (&raw const guid).cast_mut().cast(),
            id.age,
            0,
            SSRVOPT_GUIDPTR,
            found.as_mut_ptr(),
            None,
            std::ptr::null_mut(),
        )
    };
    unsafe { SymCleanup(handle) };
    (ok != 0).then(|| {
        let end = found.iter().position(|&c| c == 0).unwrap_or(found.len());
        PathBuf::from(OsString::from_wide(&found[..end]))
    })
}

#[cfg(not(windows))]
fn find_pdb_on_nt_symbol_path(_id: &PdbId) -> Option<PathBuf> {
    None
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

    fn resolve(&self, rva: u32, image: &str) -> Option<String> {
        let i = self
            .functions
            .partition_point(|f| f.start <= rva)
            .checked_sub(1)?;
        let f = &self.functions[i];
        if rva >= f.end {
            return None;
        }
        let name = rustc_demangle::try_demangle(&f.name)
            .map(|n| format!("{n:#}"))
            .unwrap_or_else(|_| f.name.clone());
        let mut value = format!("{name} (in {})", basename(image));
        if let Some(line) = self
            .lines
            .partition_point(|line| line.start <= rva)
            .checked_sub(1)
            .map(|i| &self.lines[i])
            && rva < line.end
        {
            value.push_str(&format!(" ({})", line.source));
        }
        Some(value)
    }
}

fn images(trace: &Trace) -> Result<Vec<Image>, String> {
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
        if !ambiguous.contains(key) {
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
) -> Result<Vec<Option<String>>, String> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let images = images(trace)?;
    let directory = path.parent().unwrap_or(Path::new("."));
    let mut roots = vec![directory.to_owned(), directory.join("symbols")];
    if let Some(value) = std::env::var_os("PERFSCAN_SYMBOL_PATH") {
        roots.extend(std::env::split_paths(&value));
    }
    let mut cache = HashMap::<PdbId, Option<Symbols>>::new();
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
        let symbol = if let Some(image) = image
            && let Some(id) = &image.pdb
        {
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
                let mut mismatch = None;
                for candidate in paths.iter().filter(|p| p.is_file()) {
                    match Symbols::read(candidate, id) {
                        Ok(symbols) => {
                            found = Some(symbols);
                            break;
                        }
                        Err(e) => mismatch = Some(e),
                    }
                }
                if found.is_none()
                    && let Some(candidate) = find_pdb_on_nt_symbol_path(id)
                {
                    match Symbols::read(&candidate, id) {
                        Ok(symbols) => found = Some(symbols),
                        Err(e) => mismatch = Some(e),
                    }
                }
                if found.is_none()
                    && let Some(e) = mismatch
                {
                    return Err(e);
                }
                cache.insert(id.clone(), found);
            }
            cache[id]
                .as_ref()
                .and_then(|s| s.resolve((request.address - image.base) as u32, &image.name))
        } else {
            None
        };
        output.push(symbol);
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
            symbols.resolve(115, "test.exe").as_deref(),
            Some("work (in test.exe) (work.rs:7)")
        );
        assert_eq!(
            symbols.resolve(121, "test.exe").as_deref(),
            Some("work (in test.exe)")
        );
        assert!(symbols.resolve(99, "test.exe").is_none());
        assert!(symbols.resolve(200, "test.exe").is_none());
    }
}
