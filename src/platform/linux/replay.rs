use std::fs::File;
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};

use crate::event::{
    Event, EventConsumer, EventKind, RunEnd, StackKind, StackStatus, StackTiming, WakeReason,
};

const MAGIC: &[u8; 8] = b"PFSLNX02";

/// Feeds the first consumer normally while retaining the exact EventConsumer
/// call stream for the second analysis pass.
pub(super) struct Recording<'a, C> {
    consumer: &'a mut C,
    writer: &'a mut Writer,
}

impl<'a, C> Recording<'a, C> {
    pub(super) fn new(consumer: &'a mut C, writer: &'a mut Writer) -> Self {
        Self { consumer, writer }
    }
}

impl<C: EventConsumer> EventConsumer for Recording<'_, C> {
    type StackTarget = C::StackTarget;

    fn event(&mut self, event: Event) -> Result<Option<Self::StackTarget>, String> {
        self.writer.event(&event)?;
        self.consumer.event(event)
    }

    fn stack(
        &mut self,
        targets: &[Self::StackTarget],
        kind: StackKind,
        frames: Vec<u64>,
        timing: StackTiming,
    ) {
        self.writer.stack(kind, &frames, timing);
        self.consumer.stack(targets, kind, frames, timing);
    }

    fn stack_status(&mut self, thread_id: u64, targets: &[Self::StackTarget], status: StackStatus) {
        self.writer.stack_status(thread_id, status);
        self.consumer.stack_status(thread_id, targets, status);
    }
}

pub(super) struct Writer {
    output: BufWriter<File>,
    pending_header: Option<(u64, StackKind)>,
    error: Option<String>,
}

impl Writer {
    pub(super) fn new(file: File) -> Result<Self, String> {
        let mut output = BufWriter::new(file);
        output.write_all(MAGIC).map_err(|e| e.to_string())?;
        Ok(Self {
            output,
            pending_header: None,
            error: None,
        })
    }

    pub(super) fn finish(mut self) -> Result<(), String> {
        if self.pending_header.is_some() && self.error.is_none() {
            self.error = Some("Linux replay stack header has no frames".into());
        }
        if let Some(error) = self.error {
            return Err(error);
        }
        self.output.flush().map_err(|e| e.to_string())
    }

    fn event(&mut self, event: &Event) -> Result<(), String> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let (kind, reason, first, second, flags) = encode_event(event.kind)?;
        let process_len =
            u16::try_from(event.process_name.len()).map_err(|_| "process name is too long")?;
        let thread_len =
            u16::try_from(event.thread_name.len()).map_err(|_| "thread name is too long")?;
        self.output
            .write_all(&[0, kind, reason, flags])
            .map_err(|e| e.to_string())?;
        for value in [event.timestamp_ns, event.thread_id, first, second] {
            self.output
                .write_all(&value.to_le_bytes())
                .map_err(|e| e.to_string())?;
        }
        self.output
            .write_all(&event.cpu_id.to_le_bytes())
            .and_then(|_| self.output.write_all(&event.process_id.to_le_bytes()))
            .and_then(|_| self.output.write_all(&process_len.to_le_bytes()))
            .and_then(|_| self.output.write_all(event.process_name.as_bytes()))
            .and_then(|_| self.output.write_all(&thread_len.to_le_bytes()))
            .and_then(|_| self.output.write_all(event.thread_name.as_bytes()))
            .map_err(|e| e.to_string())
    }

    fn stack(&mut self, kind: StackKind, frames: &[u64], timing: StackTiming) {
        let result = (|| {
            if timing != StackTiming::AtEvent {
                return Err("Linux replay received a deferred stack".into());
            }
            let (thread_id, header_kind) = self
                .pending_header
                .take()
                .ok_or("Linux replay stack has no header")?;
            if header_kind != kind {
                return Err("Linux replay stack kind differs from its header".into());
            }
            let count = u16::try_from(frames.len()).map_err(|_| "trace stack is too deep")?;
            self.output
                .write_all(&[1, encode_stack_kind(kind)])
                .and_then(|_| self.output.write_all(&thread_id.to_le_bytes()))
                .and_then(|_| self.output.write_all(&count.to_le_bytes()))
                .map_err(|e| e.to_string())?;
            for address in frames {
                self.output
                    .write_all(&address.to_le_bytes())
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        })();
        self.save_error(result);
    }

    fn stack_status(&mut self, thread_id: u64, status: StackStatus) {
        match status {
            // Expected(User) is implied by a user-space switch; whether it
            // applies is decided independently by each EventConsumer.
            StackStatus::Expected(_) => {}
            StackStatus::Header(kind) if self.pending_header.is_none() => {
                self.pending_header = Some((thread_id, kind));
            }
            _ if self.error.is_none() => {
                self.error = Some("Linux replay received an invalid stack header".into());
            }
            _ => {}
        }
    }

    fn save_error(&mut self, result: Result<(), String>) {
        if self.error.is_none() {
            self.error = result.err();
        }
    }
}

pub(super) fn read<C: EventConsumer>(file: File, consumer: &mut C) -> Result<(), String> {
    let mut input = BufReader::new(file);
    let mut magic = [0; 8];
    input.read_exact(&mut magic).map_err(|e| e.to_string())?;
    if &magic != MAGIC {
        return Err("invalid Linux replay cache".into());
    }
    let mut target = None;
    loop {
        let Some(record) = optional_u8(&mut input)? else {
            return Ok(());
        };
        match record {
            0 => {
                let kind = read_u8(&mut input)?;
                let reason = read_u8(&mut input)?;
                let flags = read_u8(&mut input)?;
                let timestamp_ns = read_u64(&mut input)?;
                let thread_id = read_u64(&mut input)?;
                let first = read_u64(&mut input)?;
                let second = read_u64(&mut input)?;
                let cpu_id = read_u32(&mut input)?;
                let process_id = read_i32(&mut input)?;
                let process_name = read_string(&mut input)?;
                let thread_name = read_string(&mut input)?;
                let expected_user_stack = kind == 0 && process_id > 0;
                // Ask this consumer for a fresh handle; TraceIndex and target
                // graphs store the same recorded event at different indices.
                target = consumer.event(Event {
                    timestamp_ns,
                    thread_id,
                    native_thread_id: thread_id,
                    cpu_id,
                    process_id,
                    process_name,
                    thread_name,
                    kind: decode_event(kind, reason, first, second, flags)?,
                })?;
                if expected_user_stack && !target.as_slice().is_empty() {
                    consumer.stack_status(
                        thread_id,
                        target.as_slice(),
                        StackStatus::Expected(StackKind::User),
                    );
                }
            }
            1 => {
                let kind = decode_stack_kind(read_u8(&mut input)?)?;
                let thread_id = read_u64(&mut input)?;
                let mut frames = Vec::with_capacity(read_u16(&mut input)? as usize);
                for _ in 0..frames.capacity() {
                    frames.push(read_u64(&mut input)?);
                }
                consumer.stack_status(thread_id, target.as_slice(), StackStatus::Header(kind));
                consumer.stack(target.as_slice(), kind, frames, StackTiming::AtEvent);
            }
            _ => return Err("invalid Linux replay record".into()),
        }
    }
}

fn encode_event(kind: EventKind) -> Result<(u8, u8, u64, u64, u8), String> {
    match kind {
        EventKind::Switch {
            incoming,
            reason,
            handoff: false,
        } => Ok((
            0,
            match reason {
                RunEnd::Blocked => 0,
                RunEnd::Preempted => 1,
                RunEnd::RunnableOther => 2,
                RunEnd::Yielded => return Err("Linux replay received a yielded switch".into()),
            },
            incoming,
            0,
            0,
        )),
        EventKind::Wake {
            wakee,
            waker,
            reason,
        } => Ok((
            1,
            match reason {
                None => 0,
                Some(WakeReason::ConditionRecheck) => 1,
                Some(WakeReason::InterruptContext) => 2,
                _ => return Err("Linux replay received an unsupported wake reason".into()),
            },
            wakee,
            waker.unwrap_or(0),
            u8::from(waker.is_some()),
        )),
        EventKind::Idle { entered } => Ok((2, 0, 0, 0, u8::from(entered))),
        _ => Err("Linux replay received an unsupported event".into()),
    }
}

fn decode_event(
    kind: u8,
    reason: u8,
    first: u64,
    second: u64,
    flags: u8,
) -> Result<EventKind, String> {
    match kind {
        0 => Ok(EventKind::Switch {
            incoming: first,
            reason: match reason {
                0 => RunEnd::Blocked,
                1 => RunEnd::Preempted,
                2 => RunEnd::RunnableOther,
                _ => return Err("invalid Linux replay switch reason".into()),
            },
            handoff: false,
        }),
        1 => Ok(EventKind::Wake {
            wakee: first,
            waker: (flags != 0).then_some(second),
            reason: match reason {
                0 => None,
                1 => Some(WakeReason::ConditionRecheck),
                2 => Some(WakeReason::InterruptContext),
                _ => return Err("invalid Linux replay wake reason".into()),
            },
        }),
        2 => Ok(EventKind::Idle {
            entered: flags != 0,
        }),
        _ => Err("invalid Linux replay event kind".into()),
    }
}

fn encode_stack_kind(kind: StackKind) -> u8 {
    u8::from(kind == StackKind::User)
}

fn decode_stack_kind(kind: u8) -> Result<StackKind, String> {
    match kind {
        0 => Ok(StackKind::Kernel),
        1 => Ok(StackKind::User),
        _ => Err("invalid Linux replay stack kind".into()),
    }
}

fn read_string(input: &mut impl Read) -> Result<String, String> {
    let mut value = vec![0; read_u16(input)? as usize];
    input.read_exact(&mut value).map_err(|e| e.to_string())?;
    String::from_utf8(value).map_err(|_| "invalid Linux replay string".into())
}

fn optional_u8(input: &mut impl Read) -> Result<Option<u8>, String> {
    let mut bytes = [0];
    match input.read_exact(&mut bytes) {
        Ok(()) => Ok(Some(bytes[0])),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn read_u8(input: &mut impl Read) -> Result<u8, String> {
    optional_u8(input)?.ok_or_else(|| "truncated Linux replay cache".into())
}

macro_rules! read_number {
    ($name:ident, $type:ty) => {
        fn $name(input: &mut impl Read) -> Result<$type, String> {
            let mut bytes = [0; std::mem::size_of::<$type>()];
            input.read_exact(&mut bytes).map_err(|e| e.to_string())?;
            Ok(<$type>::from_le_bytes(bytes))
        }
    };
}

read_number!(read_u16, u16);
read_number!(read_u32, u32);
read_number!(read_u64, u64);
read_number!(read_i32, i32);
