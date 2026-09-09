//! Uncompressed, 64-bit ETL framing. Payload layouts are decoded separately.
//! References: Microsoft TRACE_LOGFILE_HEADER / EVENT_TRACE_HEADER and the
//! kernel event definitions in microsoft/perfview's KernelTraceEventParser.
use std::{fs, path::Path};

pub(super) const SYMBOL: u8 = 0xff;
const IMAGE_ID: [u8; 16] = [
    0xd7, 0x75, 0xe6, 0xb3, 0x54, 0x25, 0x18, 0x4f, 0x83, 0x0b, 0x27, 0x62, 0x73, 0x25, 0x60, 0xde,
];

#[derive(Clone, Copy, Debug)]
pub(super) struct Record {
    pub time: u64,
    pub cpu: u32,
    pub group: u8,
    pub opcode: u8,
    pub version: u16,
    pub pid: Option<u32>,
    offset: usize,
    length: usize,
}

pub(super) struct Trace {
    data: Vec<u8>,
    pub records: Vec<Record>,
    pub frequency: u64,
    pub cpus: u32,
}

pub(super) fn u16_at(data: &[u8], offset: usize) -> Result<u16, String> {
    Ok(u16::from_le_bytes(
        bytes(data, offset, 2)?.try_into().unwrap(),
    ))
}
pub(super) fn u32_at(data: &[u8], offset: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(
        bytes(data, offset, 4)?.try_into().unwrap(),
    ))
}
pub(super) fn u64_at(data: &[u8], offset: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(
        bytes(data, offset, 8)?.try_into().unwrap(),
    ))
}
pub(super) fn bytes(data: &[u8], offset: usize, length: usize) -> Result<&[u8], String> {
    data.get(offset..offset.checked_add(length).ok_or("ETL offset overflow")?)
        .ok_or_else(|| "truncated ETL record".into())
}
pub(super) fn utf8(data: &[u8], offset: usize) -> Result<String, String> {
    let tail = bytes(data, offset, data.len().saturating_sub(offset))?;
    let end = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated ETL string")?;
    Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
}
pub(super) fn utf16(data: &[u8], offset: usize) -> Result<String, String> {
    let tail = bytes(data, offset, data.len().saturating_sub(offset))?;
    let mut units = Vec::new();
    for &pair in tail.as_chunks::<2>().0 {
        let value = u16::from_le_bytes(pair);
        if value == 0 {
            return Ok(String::from_utf16_lossy(&units));
        }
        units.push(value);
    }
    Err("unterminated ETL UTF-16 string".into())
}

impl Trace {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::parse(fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
    }

    pub(super) fn parse(data: Vec<u8>) -> Result<Self, String> {
        let mut trace = Self {
            data,
            records: Vec::new(),
            frequency: 0,
            cpus: 0,
        };
        let mut buffer = 0;
        let mut buffer_count = 0;
        let mut expected_buffers = 0;
        while buffer < trace.data.len() {
            let header = bytes(&trace.data, buffer, 72)?;
            let size = u32_at(header, 0)? as usize;
            let used = u32_at(header, 4)? as usize;
            let flags = u16_at(header, 52)?;
            if flags & 0x40 != 0 {
                return Err(
                    "compressed ETL buffers are not supported; use the supplied WPR profile".into(),
                );
            }
            if flags & 0x0e != 0 {
                return Err("ETL reports lost events/buffers or corrupt recording".into());
            }
            if used < 72 || used > size || size < 72 || !size.is_multiple_of(8) {
                return Err("invalid ETL buffer size".into());
            }
            bytes(&trace.data, buffer, size)?;
            let cpu = u32::from(u16_at(header, 40)?);
            let mut offset = buffer + 72;
            while offset < buffer + used {
                let head = bytes(&trace.data, offset, 8)?;
                if head[3] != 0xc0 {
                    return Err(format!("unsupported ETL record marker at byte {offset}"));
                }
                let format = head[2];
                let (size, payload, group, opcode, version, time, pid) = match format {
                    2 | 4 | 0x11 => {
                        let size = u16_at(head, 4)? as usize;
                        let header_size = match format {
                            2 => 32,
                            4 => 24,
                            _ => 16,
                        };
                        let record = bytes(&trace.data, offset, size)?;
                        let time = u64_at(record, if format == 0x11 { 8 } else { 16 })?;
                        let pid = if format == 0x11 {
                            None
                        } else {
                            Some(u32_at(record, 12)?)
                        };
                        (
                            size,
                            header_size,
                            head[7],
                            head[6],
                            u16_at(head, 0)?,
                            time,
                            pid,
                        )
                    }
                    0x14 => {
                        let size = u16_at(head, 0)? as usize;
                        let record = bytes(&trace.data, offset, size)?;
                        let group = if bytes(record, 24, 16)? == IMAGE_ID {
                            SYMBOL
                        } else {
                            0xfe
                        };
                        (
                            size,
                            48,
                            group,
                            head[4],
                            u16_at(head, 6)?,
                            u64_at(record, 16)?,
                            Some(u32_at(record, 12)?),
                        )
                    }
                    // Manifest events are unrelated to the kernel scheduler
                    // profile. Validate framing, but do not interpret payloads.
                    0x13 => {
                        let size = u16_at(head, 0)? as usize;
                        let record = bytes(&trace.data, offset, size)?;
                        (size, 80, 0xfe, 0, 0, u64_at(record, 16)?, None)
                    }
                    _ => {
                        return Err(format!(
                            "unsupported ETL header type {format:#x}; expected a 64-bit WPR recording"
                        ));
                    }
                };
                if size < payload || offset + size > buffer + used {
                    return Err("ETL event crosses its buffer boundary".into());
                }
                let record = Record {
                    time,
                    cpu,
                    group,
                    opcode,
                    version,
                    pid,
                    offset: offset + payload,
                    length: size - payload,
                };
                if group == 0 && opcode == 0 {
                    if trace.frequency != 0 {
                        return Err("multiple ETL clock headers are not supported".into());
                    }
                    let p = trace.payload(record);
                    if u32_at(p, 44)? != 8 || u32_at(p, 272)? != 1 {
                        return Err(
                            "expected a 64-bit ETL recording using the performance-counter clock"
                                .into(),
                        );
                    }
                    if u32_at(p, 48)? != 0 || u32_at(p, 276)? != 0 {
                        return Err("ETL file header reports lost events or buffers".into());
                    }
                    let frequency = u64_at(p, 256)?;
                    let cpus = u32_at(p, 12)?;
                    expected_buffers = u32_at(p, 36)?;
                    trace.frequency = frequency;
                    trace.cpus = cpus;
                }
                if matches!(group, 3 | 5 | 20 | 24 | SYMBOL) {
                    trace.records.push(record);
                }
                offset += (size + 7) & !7;
            }
            if offset != buffer + used {
                return Err("ETL buffer ends in a partial event".into());
            }
            buffer += size;
            buffer_count += 1;
        }
        if trace.frequency == 0 || trace.cpus == 0 {
            return Err("missing or invalid ETL clock header".into());
        }
        if buffer_count != expected_buffers {
            return Err(format!(
                "ETL header declares {expected_buffers} buffers, but {buffer_count} are present"
            ));
        }
        // ETL stores per-CPU buffers, not a globally ordered event stream.
        // Retain file order for equal timestamps, including deferred stacks.
        trace.records.sort_by_key(|r| r.time);
        Ok(trace)
    }

    pub fn payload(&self, record: Record) -> &[u8] {
        &self.data[record.offset..record.offset + record.length]
    }

    pub fn ns(&self, ticks: u64) -> Result<u64, String> {
        u64::try_from(u128::from(ticks) * 1_000_000_000 / u128::from(self.frequency))
            .map_err(|_| "ETL timestamp overflow".into())
    }
}
