//! Small reader for the perf.data subset emitted by perfscan's Linux capture.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::format::{self, EventFormat};
use super::unwind::{Mapping, Registers, Stacks};
use crate::event::{
    Event, EventConsumer, EventKind, RunEnd, StackKind, StackStatus, StackTiming, WakeReason,
};
use crate::reader::SymbolRequest;

const SAMPLE_IDENTIFIER: u64 = 1 << 16;
const SUPPORTED_SAMPLE: u64 = (1 << 0)
    | (1 << 1)
    | (1 << 2)
    | (1 << 3)
    | (1 << 5)
    | (1 << 6)
    | (1 << 7)
    | (1 << 8)
    | (1 << 9)
    | (1 << 10)
    | (1 << 12)
    | (1 << 13)
    | (1 << 14)
    | (1 << 15)
    | SAMPLE_IDENTIFIER;

pub(super) struct Resolver {
    mappings: HashMap<i32, Vec<Mapping>>,
    kernel: KernelSymbols,
}

impl Resolver {
    pub(super) fn symbolicate(&self, requests: &[SymbolRequest]) -> Vec<Option<String>> {
        let mut answer = vec![None; requests.len()];
        let mut images: HashMap<&Path, Vec<(usize, u64)>> = HashMap::new();
        for (index, request) in requests.iter().enumerate() {
            if request.address >> 63 != 0 {
                answer[index] = self.kernel.describe(request.address);
                continue;
            }
            let Some(mapping) = self.mappings.get(&request.process_id).and_then(|mappings| {
                mappings
                    .iter()
                    .rev()
                    .find(|mapping| mapping.trusted && mapping.range.contains(&request.address))
            }) else {
                continue;
            };
            images
                .entry(&mapping.path)
                .or_default()
                .push((index, request.address.saturating_sub(mapping.base)));
        }
        for (path, addresses) in images {
            for chunk in addresses.chunks(512) {
                symbolize_image(path, chunk, &mut answer);
            }
        }
        answer
    }
}

pub(super) fn read<C: EventConsumer>(path: &Path, consumer: &mut C) -> Result<Resolver, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let length = file.metadata().map_err(|e| e.to_string())?.len();
    let mut input = BufReader::with_capacity(1024 * 1024, file);
    let header = Header::read(&mut input, length)?;
    let attributes = read_attributes(&mut input, &header)?;
    let ids: HashMap<u64, usize> = attributes
        .iter()
        .enumerate()
        .flat_map(|(index, attribute)| attribute.ids.iter().map(move |&id| (id, index)))
        .collect();
    let tracing = read_tracing_data(&mut input, &header)?;
    let formats = format::parse(&tracing)?;
    let build_ids = read_build_ids(&mut input, &header)?;
    let kernel = KernelSymbols::read(path);
    let mut decoder = Decoder {
        attributes,
        ids,
        formats,
        metadata: Metadata::default(),
        socket_readers: HashSet::new(),
        stacks: Stacks::new(build_ids),
        kernel,
        switches: 0,
        wakes: 0,
        last_time: 0,
        consumer,
    };
    input
        .seek(SeekFrom::Start(header.data_offset))
        .map_err(|e| e.to_string())?;
    let end = header.data_offset + header.data_size;
    let mut sorter = Sorter::default();
    while input.stream_position().map_err(|e| e.to_string())? < end {
        let record = Record::read(&mut input, end)?;
        match record.kind {
            2 | 13 => return Err("Linux trace reports lost events or samples; recapture with a larger buffer or a shorter duration".into()),
            5 => return Err("perf throttled recording; scheduler coverage is incomplete".into()),
            68 => {
                for record in sorter.finish_round(false) {
                    decoder.record(record)?;
                }
            }
            81 => return Err("compressed perf recordings are not supported; record without -z".into()),
            _ => {
                let timestamp = record
                    .timestamp(&decoder.attributes, &decoder.ids)
                    .unwrap_or(0);
                sorter.insert(timestamp, record);
            }
        }
    }
    for record in sorter.finish_round(true) {
        decoder.record(record)?;
    }
    if decoder.switches == 0 || decoder.wakes == 0 {
        return Err(
            "trace needs sched:sched_switch and sched:sched_waking events with call chains".into(),
        );
    }
    Ok(Resolver {
        mappings: decoder.stacks.into_mappings(),
        kernel: decoder.kernel,
    })
}

#[derive(Default)]
struct Sorter {
    records: Vec<(u64, Record)>,
    previous_max: u64,
    current_max: u64,
}

impl Sorter {
    fn insert(&mut self, timestamp: u64, record: Record) {
        self.current_max = self.current_max.max(timestamp);
        self.records.push((timestamp, record));
    }

    fn finish_round(&mut self, final_round: bool) -> Vec<Record> {
        self.records.sort_unstable_by_key(|record| record.0);
        let split = if final_round {
            self.records.len()
        } else {
            self.records
                .partition_point(|record| record.0 <= self.previous_max)
        };
        let pending = self.records.split_off(split);
        let ready = std::mem::replace(&mut self.records, pending);
        self.previous_max = self.current_max;
        ready.into_iter().map(|(_, record)| record).collect()
    }
}

struct Decoder<'a, C> {
    attributes: Vec<Attribute>,
    ids: HashMap<u64, usize>,
    formats: HashMap<u64, EventFormat>,
    metadata: Metadata,
    socket_readers: HashSet<u64>,
    stacks: Stacks,
    kernel: KernelSymbols,
    switches: u64,
    wakes: u64,
    last_time: u64,
    consumer: &'a mut C,
}

impl<C: EventConsumer> Decoder<'_, C> {
    fn record(&mut self, record: Record) -> Result<(), String> {
        match record.kind {
            1 | 10 => self.mmap(&record),
            3 => self.comm(&record),
            4 | 7 => self.task(&record),
            9 => self.sample(&record),
            _ => Ok(()),
        }
    }

    fn comm(&mut self, record: &Record) -> Result<(), String> {
        let mut input = Bytes::new(&record.body);
        let pid = input.u32()? as i32;
        let tid = u64::from(input.u32()?);
        let name = input.c_string()?.to_owned();
        if record.misc & 0x2000 != 0 {
            self.stacks.clear_process(pid);
        }
        self.metadata.thread_process.insert(tid, pid);
        self.metadata.thread_names.insert(tid, name.clone());
        if i64::from(pid) == tid as i64 {
            self.metadata.processes.insert(pid, name);
        }
        Ok(())
    }

    fn task(&mut self, record: &Record) -> Result<(), String> {
        let mut input = Bytes::new(&record.body);
        let pid = input.u32()? as i32;
        input.u32()?; // parent process
        let tid = u64::from(input.u32()?);
        self.metadata.thread_process.insert(tid, pid);
        Ok(())
    }

    fn mmap(&mut self, record: &Record) -> Result<(), String> {
        let mut input = Bytes::new(&record.body);
        let pid = input.u32()? as i32;
        input.u32()?; // tid
        let address = input.u64()?;
        let length = input.u64()?;
        let offset = input.u64()?;
        let executable = if record.kind == 10 {
            input.skip(24)?; // device, inode and generation
            let protection = input.u32()?;
            input.u32()?; // mmap flags
            protection & 4 != 0
        } else {
            true
        };
        let path = PathBuf::from(input.c_string()?);
        self.stacks
            .map(pid, address, length, offset, &path, executable);
        Ok(())
    }

    fn sample(&mut self, record: &Record) -> Result<(), String> {
        let mut input = Bytes::new(&record.body);
        let (attribute_index, identifier_first) =
            sample_attribute(&record.body, &self.attributes, &self.ids)
                .ok_or("perf sample has an unknown event identifier")?;
        if identifier_first {
            input.u64()?;
        }
        let attribute = &self.attributes[attribute_index];
        let Some(format) = self.formats.get(&attribute.config).cloned() else {
            return Ok(());
        };
        let sample = Sample::read(&mut input, attribute)?;
        let common_pid = format.field("common_pid")?.integer(sample.raw)?;
        let mut tid = sample.tid;
        let mut pid = sample.pid;
        if tid == u64::from(u32::MAX) {
            tid = common_pid as u64;
        }
        if tid as i64 != common_pid || common_pid < 0 {
            return Err("scheduler sample TID differs from tracepoint context".into());
        }
        if pid == u32::MAX as i32 {
            pid = self
                .metadata
                .thread_process
                .get(&tid)
                .copied()
                .unwrap_or(-1);
        } else {
            self.metadata.thread_process.insert(tid, pid);
        }
        if sample.time < self.last_time {
            return Err(format!(
                "Linux scheduler samples are out of timestamp order: {} after {}",
                sample.time, self.last_time
            ));
        }
        self.last_time = sample.time;
        let thread_name = if format.name == "sched_switch" {
            format.field("prev_comm")?.text(sample.raw)?
        } else {
            self.metadata
                .thread_names
                .get(&tid)
                .cloned()
                .unwrap_or_default()
        };
        let event = if format.name == "sched_switch" {
            self.switches += 1;
            self.switch(&format, &sample, pid, tid, thread_name)?
        } else {
            self.wakes += 1;
            self.wake(&format, &sample, pid, tid, thread_name)?
        };
        let is_switch = matches!(event.kind, EventKind::Switch { .. });
        let target = self.consumer.event(event)?;
        let targets = target.as_slice();
        if is_switch && pid > 0 && !targets.is_empty() {
            self.consumer
                .stack_status(tid, targets, StackStatus::Expected(StackKind::User));
        }
        let kernel: Vec<u64> = sample
            .callchain
            .iter()
            .copied()
            .filter(|&address| address >> 63 != 0 && address < u64::MAX - 4095)
            .collect();
        if !kernel.is_empty() {
            self.consumer
                .stack_status(tid, targets, StackStatus::Header(StackKind::Kernel));
            self.consumer
                .stack(targets, StackKind::Kernel, kernel, StackTiming::AtEvent);
        }
        let mut user = sample
            .registers
            .map(|registers| self.stacks.unwind(pid, registers, sample.stack))
            .unwrap_or_default();
        user.retain(|address| address >> 63 == 0);
        if user.is_empty() {
            user.extend(
                sample
                    .callchain
                    .iter()
                    .copied()
                    .filter(|&address| address != 0 && address >> 63 == 0),
            );
        }
        if !user.is_empty() {
            self.consumer
                .stack_status(tid, targets, StackStatus::Header(StackKind::User));
            self.consumer
                .stack(targets, StackKind::User, user, StackTiming::AtEvent);
        }
        if format.name == "sched_switch" && format.field("next_pid")?.integer(sample.raw)? == 0 {
            self.consumer.event(Event {
                timestamp_ns: sample.time,
                thread_id: idle_tid(0, sample.cpu),
                native_thread_id: idle_tid(0, sample.cpu),
                cpu_id: sample.cpu,
                process_id: 0,
                process_name: "idle".into(),
                thread_name: String::new(),
                kind: EventKind::Idle { entered: true },
            })?;
        }
        Ok(())
    }

    fn switch(
        &mut self,
        format: &EventFormat,
        sample: &Sample<'_>,
        pid: i32,
        tid: u64,
        thread_name: String,
    ) -> Result<Event, String> {
        let previous = format.field("prev_pid")?.integer(sample.raw)? as u64;
        let next = format.field("next_pid")?.integer(sample.raw)? as u64;
        if previous != tid {
            return Err("sched_switch stack owner differs from outgoing thread".into());
        }
        self.socket_readers.remove(&next);
        self.socket_readers.remove(&previous);
        let state = format.field("prev_state")?.integer(sample.raw)? as u64;
        let preempt_bit = 1u64
            .checked_shl(64 - format.blocked_mask.leading_zeros())
            .unwrap_or(0);
        if state & !(preempt_bit | format.blocked_mask) != 0 {
            return Err(format!("unknown sched_switch state: {state}"));
        }
        let functions = || {
            sample
                .callchain
                .iter()
                .filter_map(|&ip| self.kernel.function(ip))
        };
        let blocked = state & format.blocked_mask != 0;
        if blocked && functions().any(|name| base_function(name) == "unix_stream_data_wait") {
            self.socket_readers.insert(previous);
        }
        let reason = if state & preempt_bit != 0 {
            RunEnd::Preempted
        } else if blocked {
            RunEnd::Blocked
        } else if rescheduled_on_user_return(functions()) {
            RunEnd::Preempted
        } else {
            RunEnd::RunnableOther
        };
        if previous == 0 {
            self.consumer.event(self.metadata.event(
                sample,
                pid,
                tid,
                thread_name.clone(),
                EventKind::Idle { entered: false },
            ))?;
        }
        Ok(self.metadata.event(
            sample,
            pid,
            tid,
            thread_name,
            EventKind::Switch {
                incoming: idle_tid(next, sample.cpu),
                reason,
                handoff: false,
            },
        ))
    }

    fn wake(
        &mut self,
        format: &EventFormat,
        sample: &Sample<'_>,
        pid: i32,
        tid: u64,
        thread_name: String,
    ) -> Result<Event, String> {
        let wakee = format.field("pid")?.integer(sample.raw)? as u64;
        let flags = format.field("common_flags")?.integer(sample.raw)? as u64;
        let interrupt = flags & 0x58 != 0;
        let waker = (!interrupt && tid > 0).then_some(tid);
        let read_wait = self.socket_readers.remove(&wakee);
        let write_space = sample
            .callchain
            .iter()
            .filter_map(|&ip| self.kernel.function(ip))
            .any(|name| base_function(name) == "unix_write_space");
        let reason = if interrupt {
            Some(WakeReason::InterruptContext)
        } else if read_wait && write_space {
            Some(WakeReason::ConditionRecheck)
        } else {
            None
        };
        Ok(self.metadata.event(
            sample,
            pid,
            tid,
            thread_name,
            EventKind::Wake {
                wakee,
                waker,
                reason,
            },
        ))
    }
}

#[derive(Default)]
struct Metadata {
    processes: HashMap<i32, String>,
    thread_process: HashMap<u64, i32>,
    thread_names: HashMap<u64, String>,
}

impl Metadata {
    fn event(
        &self,
        sample: &Sample<'_>,
        pid: i32,
        tid: u64,
        thread_name: String,
        kind: EventKind,
    ) -> Event {
        Event {
            timestamp_ns: sample.time,
            thread_id: idle_tid(tid, sample.cpu),
            native_thread_id: idle_tid(tid, sample.cpu),
            cpu_id: sample.cpu,
            process_id: pid,
            process_name: if tid == 0 {
                "idle".into()
            } else {
                self.processes.get(&pid).cloned().unwrap_or_default()
            },
            thread_name,
            kind,
        }
    }
}

struct Sample<'a> {
    pid: i32,
    tid: u64,
    time: u64,
    cpu: u32,
    callchain: Vec<u64>,
    raw: &'a [u8],
    registers: Option<Registers>,
    stack: &'a [u8],
}

impl<'a> Sample<'a> {
    fn read(input: &mut Bytes<'a>, attribute: &Attribute) -> Result<Self, String> {
        if attribute.sample_type & !SUPPORTED_SAMPLE != 0 {
            return Err("perf recording uses unsupported sample fields".into());
        }
        let field = |bit: u32, input: &mut Bytes<'a>| -> Result<Option<u64>, String> {
            (attribute.sample_type & (1 << bit) != 0)
                .then(|| input.u64())
                .transpose()
        };
        let ip = field(0, input)?.unwrap_or(0);
        let (pid, tid) = if attribute.sample_type & (1 << 1) != 0 {
            (input.u32()? as i32, u64::from(input.u32()?))
        } else {
            (-1, 0)
        };
        let time = field(2, input)?.ok_or("perf sample has no timestamp")?;
        field(3, input)?;
        field(6, input)?;
        field(9, input)?;
        let cpu = if attribute.sample_type & (1 << 7) != 0 {
            let cpu = input.u32()?;
            input.u32()?;
            cpu
        } else {
            0
        };
        field(8, input)?;
        let callchain = if attribute.sample_type & (1 << 5) != 0 {
            let count = usize::try_from(input.u64()?).map_err(|_| "oversized call chain")?;
            (0..count).map(|_| input.u64()).collect::<Result<_, _>>()?
        } else {
            Vec::new()
        };
        let raw = if attribute.sample_type & (1 << 10) != 0 {
            let size = input.u32()? as usize;
            let value = input.take(size)?;
            input.align(8)?;
            value
        } else {
            &[]
        };
        let registers = if attribute.sample_type & (1 << 12) != 0 {
            let abi = input.u64()?;
            let mut values = [0u64; 64];
            if abi != 0 {
                for (register, value) in values.iter_mut().enumerate() {
                    if attribute.register_mask & (1 << register) != 0 {
                        *value = input.u64()?;
                    }
                }
            }
            (abi != 0).then(|| native_registers(ip, &values))
        } else {
            None
        };
        let stack = if attribute.sample_type & (1 << 13) != 0 {
            let size = usize::try_from(input.u64()?).map_err(|_| "oversized user stack")?;
            if size == 0 {
                &[]
            } else {
                let bytes = input.take(size)?;
                input.align(8)?;
                let used = usize::try_from(input.u64()?).map_err(|_| "oversized used stack")?;
                &bytes[..used.min(bytes.len())]
            }
        } else {
            &[]
        };
        field(14, input)?;
        field(15, input)?;
        Ok(Self {
            pid,
            tid,
            time,
            cpu,
            callchain,
            raw,
            registers,
            stack,
        })
    }
}

#[cfg(target_arch = "x86_64")]
fn native_registers(_ip: u64, values: &[u64; 64]) -> Registers {
    Registers {
        ip: values[8],
        bp: values[6],
        sp: values[7],
    }
}

#[cfg(target_arch = "aarch64")]
fn native_registers(_ip: u64, values: &[u64; 64]) -> Registers {
    Registers {
        ip: values[32],
        fp: values[29],
        lr: values[30],
        sp: values[31],
    }
}

struct Attribute {
    config: u64,
    sample_type: u64,
    register_mask: u64,
    ids: Vec<u64>,
}

struct Header {
    attribute_size: u64,
    attributes_offset: u64,
    attributes_size: u64,
    data_offset: u64,
    data_size: u64,
    flags: [u64; 4],
}

impl Header {
    fn read(input: &mut (impl Read + Seek), length: u64) -> Result<Self, String> {
        let mut bytes = [0u8; 104];
        input
            .read_exact(&mut bytes)
            .map_err(|e| format!("incomplete perf header: {e}"))?;
        if &bytes[..8] != b"PERFILE2" || get_u64(&bytes, 8)? < 104 {
            return Err("expected a native little-endian perf.data file".into());
        }
        let header = Self {
            attribute_size: get_u64(&bytes, 16)?,
            attributes_offset: get_u64(&bytes, 24)?,
            attributes_size: get_u64(&bytes, 32)?,
            data_offset: get_u64(&bytes, 40)?,
            data_size: get_u64(&bytes, 48)?,
            flags: [
                get_u64(&bytes, 72)?,
                get_u64(&bytes, 80)?,
                get_u64(&bytes, 88)?,
                get_u64(&bytes, 96)?,
            ],
        };
        if header.attribute_size < 56
            || header
                .data_offset
                .checked_add(header.data_size)
                .is_none_or(|end| end > length)
        {
            return Err("invalid or truncated perf.data header".into());
        }
        Ok(header)
    }
}

fn read_attributes(
    input: &mut (impl Read + Seek),
    header: &Header,
) -> Result<Vec<Attribute>, String> {
    if !header.attributes_size.is_multiple_of(header.attribute_size) {
        return Err("invalid perf attribute table".into());
    }
    let mut attributes = Vec::new();
    for index in 0..header.attributes_size / header.attribute_size {
        input
            .seek(SeekFrom::Start(
                header.attributes_offset + index * header.attribute_size,
            ))
            .map_err(|e| e.to_string())?;
        let mut bytes = vec![0; header.attribute_size as usize];
        input.read_exact(&mut bytes).map_err(|e| e.to_string())?;
        let (ids_offset, ids_size) = (
            get_u64(&bytes, bytes.len() - 16)?,
            get_u64(&bytes, bytes.len() - 8)?,
        );
        input
            .seek(SeekFrom::Start(ids_offset))
            .map_err(|e| e.to_string())?;
        let mut ids = Vec::new();
        for _ in 0..ids_size / 8 {
            let mut value = [0; 8];
            input.read_exact(&mut value).map_err(|e| e.to_string())?;
            ids.push(u64::from_le_bytes(value));
        }
        attributes.push(Attribute {
            config: get_u64(&bytes, 8)?,
            sample_type: get_u64(&bytes, 24)?,
            register_mask: get_u64(&bytes, 80)?,
            ids,
        });
    }
    Ok(attributes)
}

fn read_tracing_data(input: &mut (impl Read + Seek), header: &Header) -> Result<Vec<u8>, String> {
    read_feature(input, header, 1)?
        .ok_or_else(|| "perf.data has no embedded tracepoint descriptions".into())
}

fn read_build_ids(
    input: &mut (impl Read + Seek),
    header: &Header,
) -> Result<HashMap<PathBuf, Vec<u8>>, String> {
    let Some(data) = read_feature(input, header, 2)? else {
        return Ok(HashMap::new());
    };
    let mut result = HashMap::new();
    let mut at = 0;
    while at < data.len() {
        let remaining = data.get(at..).ok_or("invalid perf build-ID record")?;
        let size = usize::from(u16::from_le_bytes(
            remaining
                .get(6..8)
                .ok_or("truncated perf build-ID record")?
                .try_into()
                .unwrap(),
        ));
        let record = remaining
            .get(..size)
            .filter(|_| size >= 32)
            .ok_or("invalid perf build-ID record size")?;
        let extended = u16::from_le_bytes(record[4..6].try_into().unwrap()) & 0x8000 != 0;
        let (id_size, name_offset) = if extended {
            let size = record.get(32..36).ok_or("truncated perf build-ID record")?;
            (u32::from_le_bytes(size.try_into().unwrap()) as usize, 36)
        } else {
            (20, 32)
        };
        let id = record
            .get(12..12 + id_size)
            .ok_or("truncated perf build ID")?;
        let name = c_string_at(record, name_offset)?;
        if !name.is_empty() && !name.starts_with('[') {
            result.insert(PathBuf::from(name), id.to_vec());
        }
        at += size;
    }
    Ok(result)
}

fn read_feature(
    input: &mut (impl Read + Seek),
    header: &Header,
    bit: u32,
) -> Result<Option<Vec<u8>>, String> {
    let word = usize::try_from(bit / 64).unwrap();
    let mask = 1u64 << (bit % 64);
    if header.flags.get(word).is_none_or(|flags| flags & mask == 0) {
        return Ok(None);
    }
    let before = header.flags[..word]
        .iter()
        .map(|flags| u64::from(flags.count_ones()))
        .sum::<u64>()
        + u64::from((header.flags[word] & (mask - 1)).count_ones());
    let table = header.data_offset + header.data_size + before * 16;
    input
        .seek(SeekFrom::Start(table))
        .map_err(|e| e.to_string())?;
    let mut section = [0; 16];
    input.read_exact(&mut section).map_err(|e| e.to_string())?;
    let offset = get_u64(&section, 0)?;
    let size = get_u64(&section, 8)?;
    input
        .seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut data = vec![0; usize::try_from(size).map_err(|_| "oversized tracing data")?];
    input.read_exact(&mut data).map_err(|e| e.to_string())?;
    Ok(Some(data))
}

fn c_string_at(data: &[u8], offset: usize) -> Result<&str, String> {
    let remaining = data.get(offset..).ok_or("invalid perf string offset")?;
    let end = remaining
        .iter()
        .position(|&byte| byte == 0)
        .ok_or("unterminated perf string")?;
    std::str::from_utf8(&remaining[..end]).map_err(|_| "invalid perf string".into())
}

struct Record {
    kind: u32,
    misc: u16,
    body: Vec<u8>,
}

impl Record {
    fn read(input: &mut (impl Read + Seek), end: u64) -> Result<Self, String> {
        let mut header = [0; 8];
        input
            .read_exact(&mut header)
            .map_err(|e| format!("incomplete perf record: {e}"))?;
        let size = u64::from(u16::from_le_bytes(header[6..8].try_into().unwrap()));
        if size < 8 || input.stream_position().map_err(|e| e.to_string())? + size - 8 > end {
            return Err("invalid perf record size".into());
        }
        let mut body = vec![0; size as usize - 8];
        input.read_exact(&mut body).map_err(|e| e.to_string())?;
        Ok(Self {
            kind: u32::from_le_bytes(header[..4].try_into().unwrap()),
            misc: u16::from_le_bytes(header[4..6].try_into().unwrap()),
            body,
        })
    }

    fn timestamp(&self, attributes: &[Attribute], ids: &HashMap<u64, usize>) -> Option<u64> {
        if self.kind == 9 {
            let (index, identifier_first) = sample_attribute(&self.body, attributes, ids)?;
            let attribute = &attributes[index];
            let mut offset = usize::from(identifier_first) * 8;
            offset += usize::from(attribute.sample_type & 1 != 0) * 8;
            offset += usize::from(attribute.sample_type & 2 != 0) * 8;
            return (attribute.sample_type & 4 != 0)
                .then(|| get_u64(&self.body, offset).ok())
                .flatten();
        }
        let identifier = get_u64(&self.body, self.body.len().checked_sub(8)?).ok()?;
        let attribute = attributes.get(*ids.get(&identifier)?)?;
        let fields = [1u64 << 1, 1 << 2, 1 << 6, 1 << 9, 1 << 7, SAMPLE_IDENTIFIER];
        let count = fields
            .iter()
            .filter(|&&bit| attribute.sample_type & bit != 0)
            .count();
        let start = self.body.len().checked_sub(count * 8)?;
        let before_time = usize::from(attribute.sample_type & (1 << 1) != 0) * 8;
        (attribute.sample_type & (1 << 2) != 0)
            .then(|| get_u64(&self.body, start + before_time).ok())
            .flatten()
    }
}

fn sample_attribute(
    body: &[u8],
    attributes: &[Attribute],
    ids: &HashMap<u64, usize>,
) -> Option<(usize, bool)> {
    if let Some(&index) = get_u64(body, 0).ok().and_then(|id| ids.get(&id)) {
        return Some((index, true));
    }
    attributes
        .iter()
        .enumerate()
        .find_map(|(index, attribute)| {
            if attribute.sample_type & (1 << 6) == 0 {
                return None;
            }
            let mut offset = 0;
            for bit in 0..5 {
                offset += usize::from(attribute.sample_type & (1 << bit) != 0) * 8;
            }
            let id = get_u64(body, offset).ok()?;
            ids.get(&id)
                .is_some_and(|&owner| owner == index)
                .then_some((index, false))
        })
}

struct Bytes<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Bytes<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }
    fn take(&mut self, size: usize) -> Result<&'a [u8], String> {
        let value = self
            .data
            .get(self.at..self.at + size)
            .ok_or("truncated perf record")?;
        self.at += size;
        Ok(value)
    }
    fn skip(&mut self, size: usize) -> Result<(), String> {
        self.take(size).map(|_| ())
    }
    fn align(&mut self, alignment: usize) -> Result<(), String> {
        let aligned = (self.at + alignment - 1) & !(alignment - 1);
        self.skip(aligned - self.at)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn c_string(&mut self) -> Result<&'a str, String> {
        let rest = &self.data[self.at..];
        let length = rest
            .iter()
            .position(|&byte| byte == 0)
            .ok_or("unterminated perf string")?;
        std::str::from_utf8(self.take(length)?).map_err(|_| "invalid perf string".into())
    }
}

fn get_u64(data: &[u8], offset: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(
        data.get(offset..offset + 8)
            .ok_or("truncated perf value")?
            .try_into()
            .unwrap(),
    ))
}

fn idle_tid(tid: u64, cpu: u32) -> u64 {
    if tid == 0 {
        u64::MAX - u64::from(cpu)
    } else {
        tid
    }
}

fn base_function(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

fn rescheduled_on_user_return<'a>(mut functions: impl Iterator<Item = &'a str>) -> bool {
    let mut previous = functions.next();
    for current in functions {
        if previous.map(base_function) == Some("schedule")
            && matches!(
                base_function(current),
                "irqentry_exit_to_user_mode"
                    | "syscall_exit_to_user_mode"
                    | "exit_to_user_mode_loop"
            )
        {
            return true;
        }
        previous = Some(current);
    }
    false
}

#[derive(Default)]
struct KernelSymbols(Vec<(u64, String)>);

impl KernelSymbols {
    fn read(trace: &Path) -> Self {
        let mut path = trace.as_os_str().to_owned();
        path.push(".kallsyms");
        let Ok(text) = std::fs::read_to_string(PathBuf::from(path)) else {
            return Self::default();
        };
        let mut symbols = text
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                Some((
                    u64::from_str_radix(parts.next()?, 16).ok()?,
                    parts.nth(1)?.to_owned(),
                ))
            })
            .filter(|(address, _)| *address != 0)
            .collect::<Vec<_>>();
        symbols.sort_unstable_by_key(|symbol| symbol.0);
        Self(symbols)
    }

    fn function(&self, address: u64) -> Option<&str> {
        let index = self
            .0
            .partition_point(|symbol| symbol.0 <= address)
            .checked_sub(1)?;
        Some(&self.0[index].1)
    }

    fn describe(&self, address: u64) -> Option<String> {
        self.function(address)
            .map(|name| format!("{name} (in [kernel.kallsyms])"))
    }
}

fn symbolize_image(path: &Path, requests: &[(usize, u64)], answer: &mut [Option<String>]) {
    let mut command = Command::new("addr2line");
    command
        .args(["--functions", "--demangle", "--exe"])
        .arg(path);
    for &(_, address) in requests {
        command.arg(format!("0x{address:x}"));
    }
    let Ok(output) = command.stdin(Stdio::null()).stderr(Stdio::null()).output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let image = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("<image>");
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines = text.lines().map(str::to_owned);
    for &(index, _) in requests {
        let (Some(function), Some(source)) = (lines.next(), lines.next()) else {
            break;
        };
        if function == "??" {
            continue;
        }
        let mut description = format!("{function} (in {image})");
        if source != "??:0" && source != "??:?" {
            description.push_str(&format!(
                " ({})",
                source.rsplit('/').next().unwrap_or(&source)
            ));
        }
        answer[index] = Some(description);
    }
}

#[cfg(test)]
mod feature_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_extended_build_id_feature() {
        let name = "/tmp/program";
        let id = [7u8; 20];
        let size = 36 + name.len() + 1;
        let padded = (size + 7) & !7;
        let mut bytes = vec![0u8; 16 + padded];
        bytes[..8].copy_from_slice(&16u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&(padded as u64).to_le_bytes());
        bytes[20..22].copy_from_slice(&0x8001u16.to_le_bytes());
        bytes[22..24].copy_from_slice(&(padded as u16).to_le_bytes());
        bytes[28..48].copy_from_slice(&id);
        bytes[48..52].copy_from_slice(&20u32.to_le_bytes());
        bytes[52..52 + name.len()].copy_from_slice(name.as_bytes());
        let header = Header {
            attribute_size: 0,
            attributes_offset: 0,
            attributes_size: 0,
            data_offset: 0,
            data_size: 0,
            flags: [1 << 2, 0, 0, 0],
        };
        let ids = read_build_ids(&mut Cursor::new(bytes), &header).unwrap();
        assert_eq!(ids[Path::new(name)], id);
    }
}
