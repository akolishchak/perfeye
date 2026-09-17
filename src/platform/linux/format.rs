//! Field layouts embedded by perf in HEADER_TRACING_DATA.

use std::collections::HashMap;

#[derive(Clone, Copy)]
pub(super) struct Field {
    offset: usize,
    size: usize,
    signed: bool,
}

impl Field {
    pub(super) fn integer(self, data: &[u8]) -> Result<i64, String> {
        let bytes = data
            .get(self.offset..self.offset + self.size)
            .ok_or("truncated tracepoint field")?;
        let unsigned = match self.size {
            1 => u64::from(bytes[0]),
            2 => u64::from(u16::from_le_bytes(bytes.try_into().unwrap())),
            4 => u64::from(u32::from_le_bytes(bytes.try_into().unwrap())),
            8 => u64::from_le_bytes(bytes.try_into().unwrap()),
            _ => return Err("unsupported tracepoint integer size".into()),
        };
        if !self.signed || self.size == 8 {
            return Ok(unsigned as i64);
        }
        let shift = 64 - self.size * 8;
        Ok(((unsigned << shift) as i64) >> shift)
    }

    pub(super) fn text(self, data: &[u8]) -> Result<String, String> {
        let bytes = data
            .get(self.offset..self.offset + self.size)
            .ok_or("truncated tracepoint string")?;
        let end = bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(bytes.len());
        Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }
}

#[derive(Clone)]
pub(super) struct EventFormat {
    pub(super) name: String,
    pub(super) fields: HashMap<String, Field>,
    pub(super) blocked_mask: u64,
}

impl EventFormat {
    pub(super) fn field(&self, name: &str) -> Result<Field, String> {
        self.fields
            .get(name)
            .copied()
            .ok_or_else(|| format!("tracepoint {} has no {name} field", self.name))
    }
}

pub(super) fn parse(data: &[u8]) -> Result<HashMap<u64, EventFormat>, String> {
    let mut input = Cursor::new(data);
    if input.take(10)? != b"\x17\x08Dtracing" {
        return Err("invalid perf tracing-data header".into());
    }
    input.c_string()?; // tracing-data version
    if input.u8()? != 0 || input.u8()? != 8 {
        return Err("only little-endian 64-bit Linux traces are supported".into());
    }
    input.u32()?; // page size
    for expected in ["header_page", "header_event"] {
        if input.c_string()? != expected {
            return Err("invalid perf tracing-data section".into());
        }
        input.sized()?;
    }
    for _ in 0..input.u32()? {
        input.sized()?; // ftrace formats
    }
    let mut formats = HashMap::new();
    for _ in 0..input.u32()? {
        let system = input.c_string()?;
        for _ in 0..input.u32()? {
            let description = String::from_utf8_lossy(input.sized()?).into_owned();
            if system == "sched" {
                let (id, format) = parse_event(&description)?;
                if matches!(
                    format.name.as_str(),
                    "sched_switch" | "sched_waking" | "sched_wakeup_new"
                ) {
                    formats.insert(id, format);
                }
            }
        }
    }
    if formats.values().all(|format| format.name != "sched_switch")
        || formats.values().all(|format| format.name != "sched_waking")
    {
        return Err("trace needs sched_switch and sched_waking metadata".into());
    }
    Ok(formats)
}

fn parse_event(text: &str) -> Result<(u64, EventFormat), String> {
    let name = line_value(text, "name:")?.to_owned();
    let id = line_value(text, "ID:")?
        .parse()
        .map_err(|_| "invalid tracepoint ID")?;
    let mut fields = HashMap::new();
    for line in text.lines() {
        let Some(field) = line.trim().strip_prefix("field:") else {
            continue;
        };
        let Some((declaration, attributes)) = field.split_once(';') else {
            continue;
        };
        let name = declaration
            .split_whitespace()
            .last()
            .ok_or("invalid tracepoint field")?
            .split('[')
            .next()
            .unwrap()
            .trim_start_matches('*')
            .to_owned();
        let value = |key: &str| -> Result<usize, String> {
            attributes
                .split(';')
                .find_map(|part| part.trim().strip_prefix(key))
                .ok_or_else(|| format!("tracepoint field {name} has no {key}"))?
                .trim()
                .parse()
                .map_err(|_| format!("invalid tracepoint field {key}"))
        };
        let field = Field {
            offset: value("offset:")?,
            size: value("size:")?,
            signed: value("signed:")? != 0,
        };
        fields.insert(name, field);
    }
    let blocked_mask = if name == "sched_switch" {
        text.lines()
            .find_map(|line| line.trim().strip_prefix("print fmt:"))
            .map(flag_mask)
            .unwrap_or(0)
    } else {
        0
    };
    if name == "sched_switch" && blocked_mask == 0 {
        return Err("sched_switch state definitions are missing".into());
    }
    Ok((
        id,
        EventFormat {
            name,
            fields,
            blocked_mask,
        },
    ))
}

fn line_value<'a>(text: &'a str, prefix: &str) -> Result<&'a str, String> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix(prefix))
        .map(str::trim)
        .ok_or_else(|| format!("tracepoint format has no {prefix}"))
}

fn flag_mask(text: &str) -> u64 {
    let mut mask = 0;
    let mut rest = text;
    while let Some((_, after)) = rest.split_once('{') {
        rest = after;
        let number = rest.trim_start().split(',').next().unwrap_or("").trim();
        let value = number
            .strip_prefix("0x")
            .map(|number| u64::from_str_radix(number, 16))
            .unwrap_or_else(|| number.parse());
        if let Ok(value) = value {
            mask |= value;
        }
    }
    mask
}

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    fn take(&mut self, size: usize) -> Result<&'a [u8], String> {
        let value = self
            .data
            .get(self.at..self.at + size)
            .ok_or("truncated perf tracing data")?;
        self.at += size;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn c_string(&mut self) -> Result<&'a str, String> {
        let remaining = &self.data[self.at..];
        let size = remaining
            .iter()
            .position(|&byte| byte == 0)
            .ok_or("unterminated perf tracing string")?;
        let value = std::str::from_utf8(self.take(size)?).map_err(|_| "invalid tracing string")?;
        self.at += 1;
        Ok(value)
    }

    fn sized(&mut self) -> Result<&'a [u8], String> {
        let size = usize::try_from(self.u64()?).map_err(|_| "oversized tracing section")?;
        self.take(size)
    }
}

#[cfg(test)]
mod tests {
    use super::flag_mask;

    #[test]
    fn state_mask_comes_from_recorded_format() {
        assert_eq!(flag_mask(r#"{ 1, "S" }, { 2, "D" }, { 128, "I" }"#), 131);
    }
}
