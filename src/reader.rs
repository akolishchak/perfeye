use std::path::Path;

use crate::event::Event;

pub trait EventConsumer {
    fn event(&mut self, event: Event) -> Result<(), String>;
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SymbolRequest {
    pub thread_id: u64,
    pub address: u64,
    pub process_id: i32,
}

#[cfg(target_os = "macos")]
mod platform {
    use std::collections::{HashMap, HashSet};
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::fs;
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::process::Command;

    use super::{Event, EventConsumer, Path, SymbolRequest};

    #[repr(C)]
    struct RawEvent {
        timestamp_ns: u64,
        args: [u64; 4],
        thread_id: u64,
        debug_id: u32,
        cpu_id: u32,
        process_id: i32,
        process_name: *const c_char,
        thread_name: *const c_char,
    }

    #[repr(C)]
    struct RawSymbolRequest {
        thread_id: u64,
        address: u64,
        process_id: i32,
    }

    unsafe extern "C" {
        fn atr_macos_read_trace(
            path: *const c_char,
            callback: extern "C" fn(*mut c_void, *const RawEvent) -> c_int,
            context: *mut c_void,
        ) -> c_int;
        fn atr_macos_symbolicate_trace(
            path: *const c_char,
            requests: *const RawSymbolRequest,
            request_count: u64,
            callback: extern "C" fn(*mut c_void, u64, *const c_char) -> c_int,
            context: *mut c_void,
        ) -> c_int;
    }

    struct Context<'a> {
        consumer: &'a mut dyn EventConsumer,
        error: Option<String>,
        first_timestamp_ns: Option<u64>,
    }

    extern "C" fn callback(context: *mut c_void, raw: *const RawEvent) -> c_int {
        let context = unsafe { &mut *context.cast::<Context<'_>>() };
        if context.error.is_some() {
            return 1;
        }
        let raw = unsafe { &*raw };
        let process_name = if raw.process_name.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(raw.process_name) }
                .to_string_lossy()
                .into_owned()
        };
        let thread_name = if raw.thread_name.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(raw.thread_name) }
                .to_string_lossy()
                .into_owned()
        };
        let first = *context.first_timestamp_ns.get_or_insert(raw.timestamp_ns);
        let event = Event {
            timestamp_ns: raw.timestamp_ns.saturating_sub(first),
            args: raw.args,
            thread_id: raw.thread_id,
            debug_id: raw.debug_id,
            cpu_id: raw.cpu_id,
            process_id: raw.process_id,
            process_name,
            thread_name,
        };
        match context.consumer.event(event) {
            Ok(()) => 0,
            Err(error) => {
                context.error = Some(error);
                1
            }
        }
    }

    pub fn read_trace(path: &Path, consumer: &mut dyn EventConsumer) -> Result<(), String> {
        let path_string = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "trace path contains a NUL byte".to_owned())?;
        let mut context = Context {
            consumer,
            error: None,
            first_timestamp_ns: None,
        };
        let error = unsafe {
            atr_macos_read_trace(
                path_string.as_ptr(),
                callback,
                (&mut context as *mut Context<'_>).cast(),
            )
        };
        if let Some(error) = context.error {
            Err(error)
        } else if error != 0 {
            Err(format!("macOS ktrace reader failed with error {error}"))
        } else {
            Ok(())
        }
    }

    extern "C" fn symbol_callback(
        context: *mut c_void,
        index: u64,
        description: *const c_char,
    ) -> c_int {
        if description.is_null() {
            return 0;
        }
        let symbols = unsafe { &mut *context.cast::<Vec<Option<String>>>() };
        let Some(slot) = symbols.get_mut(index as usize) else {
            return 22;
        };
        *slot = Some(
            unsafe { CStr::from_ptr(description) }
                .to_string_lossy()
                .into_owned(),
        );
        0
    }

    pub fn symbolicate_trace(
        path: &Path,
        requests: &[SymbolRequest],
    ) -> Result<Vec<Option<String>>, String> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let path_string = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "trace path contains a NUL byte".to_owned())?;
        let raw_requests: Vec<_> = requests
            .iter()
            .map(|request| RawSymbolRequest {
                thread_id: request.thread_id,
                address: request.address,
                process_id: request.process_id,
            })
            .collect();
        let mut symbols = vec![None; requests.len()];
        let error = unsafe {
            atr_macos_symbolicate_trace(
                path_string.as_ptr(),
                raw_requests.as_ptr(),
                raw_requests.len() as u64,
                symbol_callback,
                (&mut symbols as *mut Vec<Option<String>>).cast(),
            )
        };
        if error == 0 {
            resolve_local_uuid_offsets(&mut symbols);
            Ok(symbols)
        } else {
            Err(format!(
                "macOS ktrace symbolication failed with error {error}"
            ))
        }
    }

    fn raw_uuid_offset(description: &str) -> Option<(String, u64)> {
        let (uuid, offset) = description.trim().split_once('`')?;
        if uuid.len() != 36 {
            return None;
        }
        let normalized: String = uuid.chars().filter(|character| *character != '-').collect();
        if normalized.len() != 32
            || !normalized
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            return None;
        }
        let offset = u64::from_str_radix(offset.strip_prefix("0x")?, 16).ok()?;
        Some((uuid.to_ascii_uppercase(), offset))
    }

    fn resolve_local_uuid_offsets(symbols: &mut [Option<String>]) {
        let unresolved: Vec<_> = symbols
            .iter()
            .enumerate()
            .filter_map(|(index, symbol)| {
                raw_uuid_offset(symbol.as_deref()?).map(|(uuid, offset)| (index, uuid, offset))
            })
            .collect();
        if unresolved.is_empty() {
            return;
        }
        for (index, _, _) in &unresolved {
            symbols[*index] = None;
        }

        let Ok(cwd) = std::env::current_dir() else {
            return;
        };
        let wanted: HashSet<_> = unresolved.iter().map(|(_, uuid, _)| uuid.clone()).collect();
        let images = local_images_by_uuid(&cwd, &wanted);
        let mut requests_by_uuid: HashMap<String, Vec<(usize, u64)>> = HashMap::new();
        for (index, uuid, offset) in unresolved {
            if images.contains_key(&uuid) {
                requests_by_uuid
                    .entry(uuid)
                    .or_default()
                    .push((index, offset));
            }
        }
        for (uuid, requests) in requests_by_uuid {
            let Some(image) = images.get(&uuid) else {
                continue;
            };
            let Some(load_address) = text_vm_address(image) else {
                continue;
            };
            let mut command = Command::new("xcrun");
            command
                .arg("atos")
                .arg("-o")
                .arg(image)
                .arg("-l")
                .arg(format!("{load_address:#x}"));
            for (_, offset) in &requests {
                command.arg(format!("{:#x}", load_address.saturating_add(*offset)));
            }
            let Ok(output) = command.output() else {
                continue;
            };
            if !output.status.success() {
                continue;
            }
            let descriptions = String::from_utf8_lossy(&output.stdout);
            for ((index, _), description) in requests.iter().zip(descriptions.lines()) {
                let description = description.trim();
                if !description.is_empty() && !description.starts_with("0x") {
                    symbols[*index] = Some(description.to_owned());
                }
            }
        }
    }

    fn local_images_by_uuid(
        root: &Path,
        wanted: &HashSet<String>,
    ) -> HashMap<String, std::path::PathBuf> {
        let mut candidates = Vec::new();
        let mut visited = HashSet::new();
        collect_macho_files(root, 0, &mut visited, &mut candidates);
        if candidates.is_empty() {
            return HashMap::new();
        }
        let Ok(output) = Command::new("xcrun")
            .arg("dwarfdump")
            .arg("--uuid")
            .args(&candidates)
            .output()
        else {
            return HashMap::new();
        };
        let mut images = HashMap::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let Some(rest) = line.strip_prefix("UUID: ") else {
                continue;
            };
            let Some((uuid, remainder)) = rest.split_once(' ') else {
                continue;
            };
            let uuid = uuid.to_ascii_uppercase();
            if !wanted.contains(&uuid) {
                continue;
            }
            let Some((_, path)) = remainder.split_once(") ") else {
                continue;
            };
            let path = std::path::PathBuf::from(path);
            let replace = images
                .get(&uuid)
                .is_none_or(|current: &std::path::PathBuf| {
                    current
                        .to_string_lossy()
                        .contains("/Contents/Resources/DWARF/")
                        && !path
                            .to_string_lossy()
                            .contains("/Contents/Resources/DWARF/")
                });
            if replace {
                images.insert(uuid, path);
            }
        }
        images
    }

    fn collect_macho_files(
        directory: &Path,
        depth: usize,
        visited: &mut HashSet<std::path::PathBuf>,
        files: &mut Vec<std::path::PathBuf>,
    ) {
        if depth > 8 || files.len() >= 256 {
            return;
        }
        let Ok(canonical) = directory.canonicalize() else {
            return;
        };
        if !visited.insert(canonical) {
            return;
        }
        let Ok(entries) = fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(
                name.as_ref(),
                ".git" | "lab-output" | "incremental" | ".fingerprint" | "build"
            ) {
                continue;
            }
            let Ok(metadata) = fs::metadata(&path) else {
                continue;
            };
            if metadata.is_dir() {
                collect_macho_files(&path, depth + 1, visited, files);
            } else if metadata.is_file() && is_macho(&path) {
                files.push(path);
                if files.len() >= 256 {
                    return;
                }
            }
        }
    }

    fn is_macho(path: &Path) -> bool {
        let Ok(mut file) = fs::File::open(path) else {
            return false;
        };
        let mut magic = [0_u8; 4];
        if file.read_exact(&mut magic).is_err() {
            return false;
        }
        matches!(
            magic,
            [0xcf, 0xfa, 0xed, 0xfe]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
                | [0xca, 0xfe, 0xba, 0xbf]
                | [0xbf, 0xba, 0xfe, 0xca]
        )
    }

    fn text_vm_address(image: &Path) -> Option<u64> {
        let output = Command::new("xcrun")
            .arg("otool")
            .arg("-l")
            .arg(image)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let mut saw_text = false;
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut fields = line.split_whitespace();
            match (fields.next(), fields.next()) {
                (Some("segname"), Some("__TEXT")) => saw_text = true,
                (Some("vmaddr"), Some(address)) if saw_text => {
                    return u64::from_str_radix(address.trim_start_matches("0x"), 16).ok();
                }
                _ => {}
            }
        }
        None
    }

    #[cfg(test)]
    mod tests {
        use super::raw_uuid_offset;

        #[test]
        fn recognizes_only_unresolved_uuid_offsets() {
            assert_eq!(
                raw_uuid_offset("406EC5D6-9BA1-37D2-99F8-E7DBB445AB76`0x7538"),
                Some(("406EC5D6-9BA1-37D2-99F8-E7DBB445AB76".to_owned(), 0x7538))
            );
            assert_eq!(raw_uuid_offset("libsystem_kernel.dylib`__wait4"), None);
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use super::{EventConsumer, Path, SymbolRequest};

    pub fn read_trace(_path: &Path, _consumer: &mut dyn EventConsumer) -> Result<(), String> {
        Err("this build has no native trace reader for the current operating system".to_owned())
    }

    pub fn symbolicate_trace(
        _path: &Path,
        requests: &[SymbolRequest],
    ) -> Result<Vec<Option<String>>, String> {
        Ok(vec![None; requests.len()])
    }
}

pub use platform::{read_trace, symbolicate_trace};
