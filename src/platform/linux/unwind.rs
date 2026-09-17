//! Offline user-stack unwinding from perf's register and stack snapshots.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use framehop::{ExplicitModuleSectionInfo, Module, Unwinder};

#[cfg(target_arch = "aarch64")]
use framehop::aarch64::{
    CacheAarch64 as NativeCache, UnwindRegsAarch64 as NativeRegs, UnwinderAarch64 as NativeUnwinder,
};
#[cfg(target_arch = "x86_64")]
use framehop::x86_64::{
    CacheX86_64 as NativeCache, UnwindRegsX86_64 as NativeRegs, UnwinderX86_64 as NativeUnwinder,
};

type Bytes = Arc<[u8]>;

#[derive(Clone)]
pub(super) struct Mapping {
    pub(super) range: Range<u64>,
    pub(super) base: u64,
    pub(super) path: PathBuf,
    pub(super) trusted: bool,
}

pub(super) struct Registers {
    pub(super) ip: u64,
    pub(super) sp: u64,
    #[cfg(target_arch = "x86_64")]
    pub(super) bp: u64,
    #[cfg(target_arch = "aarch64")]
    pub(super) fp: u64,
    #[cfg(target_arch = "aarch64")]
    pub(super) lr: u64,
}

pub(super) struct Stacks {
    processes: HashMap<i32, Process>,
    images: HashMap<PathBuf, Option<Arc<Image>>>,
    mappings: HashMap<i32, Vec<Mapping>>,
    build_ids: HashMap<PathBuf, Vec<u8>>,
}

impl Stacks {
    pub(super) fn new(build_ids: HashMap<PathBuf, Vec<u8>>) -> Self {
        Self {
            processes: HashMap::new(),
            images: HashMap::new(),
            mappings: HashMap::new(),
            build_ids,
        }
    }

    pub(super) fn clear_process(&mut self, pid: i32) {
        self.processes.remove(&pid);
        self.mappings.remove(&pid);
    }

    pub(super) fn map(
        &mut self,
        pid: i32,
        address: u64,
        length: u64,
        file_offset: u64,
        path: &Path,
        executable: bool,
    ) {
        if pid <= 0 || length == 0 || path.as_os_str().as_encoded_bytes().starts_with(b"[") {
            return;
        }
        let range = address..address.saturating_add(length);
        let image = executable
            .then(|| {
                self.images
                    .entry(path.to_owned())
                    .or_insert_with(|| Image::read(path).ok().map(Arc::new))
                    .clone()
            })
            .flatten();
        let trusted = self.build_ids.get(path).is_none_or(|expected| {
            image
                .as_ref()
                .is_some_and(|image| image.build_id.as_ref() == Some(expected))
        });
        let image = trusted.then_some(image).flatten();
        let base = image
            .as_ref()
            .and_then(|image| image.load_base(address, file_offset))
            .unwrap_or_else(|| address.saturating_sub(file_offset));
        self.mappings.entry(pid).or_default().push(Mapping {
            range: range.clone(),
            base,
            path: path.to_owned(),
            trusted,
        });
        if !executable {
            return;
        }
        let process = self.processes.entry(pid).or_default();
        process.unwinder.remove_module(address);
        if let Some(image) = image {
            process.unwinder.add_module(Module::new(
                path.to_string_lossy().into_owned(),
                range,
                base,
                image.sections(),
            ));
        }
    }

    pub(super) fn unwind(&mut self, pid: i32, registers: Registers, stack: &[u8]) -> Vec<u64> {
        if registers.ip == 0 || registers.sp == 0 || stack.len() < 8 {
            return Vec::new();
        }
        let process = self.processes.entry(pid).or_default();
        let start = registers.sp;
        let end = start.saturating_add(stack.len() as u64);
        let mut read_stack = |address: u64| {
            let offset = address.checked_sub(start).ok_or(())?;
            let bytes = stack
                .get(
                    usize::try_from(offset).map_err(|_| ())?
                        ..usize::try_from(offset + 8).map_err(|_| ())?,
                )
                .ok_or(())?;
            (address < end)
                .then(|| u64::from_ne_bytes(bytes.try_into().unwrap()))
                .ok_or(())
        };
        #[cfg(target_arch = "x86_64")]
        let native = NativeRegs::new(registers.ip, registers.sp, registers.bp);
        #[cfg(target_arch = "aarch64")]
        let native = NativeRegs::new(registers.lr, registers.sp, registers.fp);
        let mut frames = Vec::with_capacity(32);
        let mut iterator =
            process
                .unwinder
                .iter_frames(registers.ip, native, &mut process.cache, &mut read_stack);
        while frames.len() < 127 {
            match iterator.next() {
                Ok(Some(frame)) => frames.push(frame.address_for_lookup()),
                Ok(None) | Err(_) => break,
            }
        }
        frames
    }

    pub(super) fn into_mappings(mut self) -> HashMap<i32, Vec<Mapping>> {
        for mappings in self.mappings.values_mut() {
            mappings.sort_unstable_by_key(|mapping| mapping.range.start);
        }
        self.mappings
    }
}

struct Process {
    unwinder: NativeUnwinder<Bytes>,
    cache: NativeCache,
}

impl Default for Process {
    fn default() -> Self {
        Self {
            unwinder: NativeUnwinder::new(),
            cache: NativeCache::new(),
        }
    }
}

struct Image {
    loads: Vec<(u64, u64, u64)>, // file offset, virtual address, file size
    sections: HashMap<String, (Range<u64>, Option<Bytes>)>,
    build_id: Option<Vec<u8>>,
}

impl Image {
    fn read(path: &Path) -> Result<Self, String> {
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let mut header = [0; 64];
        file.read_exact(&mut header).map_err(|e| e.to_string())?;
        if header.get(..6) != Some(b"\x7fELF\x02\x01") {
            return Err("not a little-endian ELF64 image".into());
        }
        let phoff = integer(&header, 32, 8)?;
        let shoff = integer(&header, 40, 8)?;
        let phentsize = integer(&header, 54, 2)?;
        let phnum = integer(&header, 56, 2)?;
        let shentsize = integer(&header, 58, 2)?;
        let shnum = integer(&header, 60, 2)?;
        let shstrndx = integer(&header, 62, 2)?;
        let programs = read_at(&mut file, phoff, phentsize * phnum)?;
        let mut loads = Vec::new();
        for index in 0..phnum {
            let at = usize::try_from(index * phentsize).map_err(|_| "invalid ELF program table")?;
            if integer(&programs, at, 4)? == 1 {
                loads.push((
                    integer(&programs, at + 8, 8)?,
                    integer(&programs, at + 16, 8)?,
                    integer(&programs, at + 32, 8)?,
                ));
            }
        }
        let section_table = read_at(&mut file, shoff, shentsize * shnum)?;
        let string_header =
            usize::try_from(shstrndx * shentsize).map_err(|_| "invalid ELF section names")?;
        let names_offset = integer(&section_table, string_header + 24, 8)?;
        let names_size = integer(&section_table, string_header + 32, 8)?;
        let names = read_at(&mut file, names_offset, names_size)?;
        let mut sections = HashMap::new();
        for index in 0..shnum {
            let at = usize::try_from(index * shentsize).map_err(|_| "invalid ELF section table")?;
            let name = c_string(&names, integer(&section_table, at, 4)? as usize)?;
            if !matches!(
                name,
                ".text" | ".got" | ".eh_frame" | ".eh_frame_hdr" | ".note.gnu.build-id"
            ) {
                continue;
            }
            let address = integer(&section_table, at + 16, 8)?;
            let offset = integer(&section_table, at + 24, 8)?;
            let size = integer(&section_table, at + 32, 8)?;
            let contents = matches!(name, ".eh_frame" | ".eh_frame_hdr" | ".note.gnu.build-id")
                .then(|| read_at(&mut file, offset, size).map(Arc::from))
                .transpose()?;
            sections.insert(
                name.to_owned(),
                (address..address.saturating_add(size), contents),
            );
        }
        let build_id = sections
            .get(".note.gnu.build-id")
            .and_then(|(_, data)| data.as_deref())
            .and_then(note_build_id);
        Ok(Self {
            loads,
            sections,
            build_id,
        })
    }

    fn load_base(&self, address: u64, file_offset: u64) -> Option<u64> {
        let &(offset, virtual_address, _size) = self
            .loads
            .iter()
            .find(|&&(offset, _, _)| offset & !4095 == file_offset)
            .or_else(|| {
                self.loads.iter().find(|&&(offset, _, size)| {
                    file_offset >= offset & !4095
                        && file_offset < offset.saturating_add(size).saturating_add(4095) & !4095
                })
            })?;
        let stated = if file_offset >= offset {
            virtual_address.checked_add(file_offset - offset)?
        } else {
            virtual_address.checked_sub(offset - file_offset)?
        };
        address.checked_sub(stated)
    }

    fn sections(&self) -> ExplicitModuleSectionInfo<Bytes> {
        let section = |name: &str| self.sections.get(name).cloned();
        let (text_svma, text) = unzip(section(".text"));
        let (eh_frame_svma, eh_frame) = unzip(section(".eh_frame"));
        let (eh_frame_hdr_svma, eh_frame_hdr) = unzip(section(".eh_frame_hdr"));
        let (got_svma, _) = unzip(section(".got"));
        ExplicitModuleSectionInfo {
            base_svma: 0,
            text_svma,
            text,
            got_svma,
            eh_frame_svma,
            eh_frame,
            eh_frame_hdr_svma,
            eh_frame_hdr,
            ..Default::default()
        }
    }
}

fn unzip(value: Option<(Range<u64>, Option<Bytes>)>) -> (Option<Range<u64>>, Option<Bytes>) {
    value.map_or((None, None), |(range, data)| (Some(range), data))
}

fn integer(data: &[u8], offset: usize, size: u64) -> Result<u64, String> {
    let bytes = data
        .get(offset..offset + size as usize)
        .ok_or("truncated ELF image")?;
    Ok(match size {
        2 => u64::from(u16::from_le_bytes(bytes.try_into().unwrap())),
        4 => u64::from(u32::from_le_bytes(bytes.try_into().unwrap())),
        8 => u64::from_le_bytes(bytes.try_into().unwrap()),
        _ => return Err("invalid ELF integer size".into()),
    })
}

fn read_at(file: &mut File, offset: u64, size: u64) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut data = vec![0; usize::try_from(size).map_err(|_| "oversized ELF section")?];
    file.read_exact(&mut data).map_err(|e| e.to_string())?;
    Ok(data)
}

fn c_string(data: &[u8], offset: usize) -> Result<&str, String> {
    let remaining = data.get(offset..).ok_or("invalid ELF string")?;
    let end = remaining
        .iter()
        .position(|&byte| byte == 0)
        .ok_or("invalid ELF string")?;
    std::str::from_utf8(&remaining[..end]).map_err(|_| "invalid ELF string".into())
}

fn note_build_id(data: &[u8]) -> Option<Vec<u8>> {
    let name_size = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?) as usize;
    let value_size = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?) as usize;
    let kind = u32::from_le_bytes(data.get(8..12)?.try_into().ok()?);
    let value = 12 + ((name_size + 3) & !3);
    (kind == 3 && data.get(12..12 + name_size)?.starts_with(b"GNU"))
        .then(|| data.get(value..value + value_size).map(ToOwned::to_owned))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_build_id_rejects_a_different_local_image() {
        let path = std::env::current_exe().unwrap();
        let image = Image::read(&path).unwrap();
        let build_id = image.build_id.expect("test executable has a build ID");

        let mut matching = Stacks::new(HashMap::from([(path.clone(), build_id.clone())]));
        matching.map(1, 0x400000, 0x100000, 0, &path, true);
        assert!(matching.into_mappings()[&1][0].trusted);

        let mut wrong = build_id;
        wrong[0] ^= 0xff;
        let mut mismatching = Stacks::new(HashMap::from([(path.clone(), wrong)]));
        mismatching.map(1, 0x400000, 0x100000, 0, &path, true);
        assert!(!mismatching.into_mappings()[&1][0].trusted);
    }
}
