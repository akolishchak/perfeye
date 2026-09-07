"""perf script adapter. perf owns file decoding, build-ID lookup and unwinding.

One JSON line per scheduler sample keeps stacks attached to their exact event.
COMM/FORK/LOST records are printed by perf itself (--show-task/lost-events).
"""
import ctypes
import json
import os

from perf_trace_context import common_flags

_flush = ctypes.CDLL(None).fflush
_flush.argtypes = [ctypes.c_void_p]
_blocked_mask = 0


def emit(record):
    # C's metadata output and Python's sample output share stdout. Flush both
    # buffers at each boundary so neither can reorder or split the other's lines.
    _flush(None)
    print(json.dumps(record, separators=(",", ":")), flush=True)


def trace_begin():
    emit({"format": "perfscan-linux-1"})


def trace_end():
    emit({"end": True})


def throttle(time, event_id, stream_id, cpu, pid, tid):
    emit({"error": "perf throttled scheduler recording; events may be missing"})


def define_flag_value(event, field, value, text):
    global _blocked_mask
    if event == "sched__sched_switch" and field == "prev_state":
        _blocked_mask |= value


def thread_name(value):
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).split(b"\0", 1)[0].decode("utf-8", "replace")
    return value


def trace_unhandled(event, context, fields, data):
    if event not in ("sched__sched_switch", "sched__sched_waking",
                     "sched__sched_wakeup_new"):
        return
    sample = data["sample"]
    record = {key: sample[key] for key in ("time", "pid", "tid", "cpu")}
    record["comm"] = data["comm"]
    # After exit detaches a task's PID, PERF_SAMPLE_TID can be UINT32_MAX.
    # The tracepoint still records current->pid, including exit-time wakes.
    if record["tid"] == 0xffffffff:
        record["tid"] = fields["common_pid"]
        record["comm"] = ""  # perf's ":-1" is not the original thread's name
    if record["tid"] != fields["common_pid"] or record["tid"] < 0:
        raise RuntimeError("scheduler sample TID differs from tracepoint context")
    # The process ID can disappear too. Resolve it from recorded task metadata
    # in the reader; common_pid is a TID, not necessarily the process ID.
    if record["pid"] == 0xffffffff:
        record["pid"] = -1
    if event == "sched__sched_switch":
        if not _blocked_mask:
            raise RuntimeError("perf did not export sched_switch state definitions")
        state = fields["prev_state"]
        # Derive the preemption bit from the recorded format, not this host's
        # kernel headers. Zero means runnable, but does not prove preemption.
        preempt_bit = 1 << _blocked_mask.bit_length()
        if state & ~(preempt_bit | _blocked_mask):
            raise RuntimeError("unknown sched_switch state: %d" % state)
        record.update(kind="switch", prev=fields["prev_pid"],
                      next=fields["next_pid"], comm=thread_name(fields["prev_comm"]),
                      reason=("preempted" if state & preempt_bit else
                              "blocked" if state else "runnable"))
    else:
        flags = common_flags(context)
        # HARDIRQ, SOFTIRQ, NMI: the interrupted task is not the waking cause.
        waker = (fields["common_pid"] if flags >= 0 and not flags & 0x58
                 and fields["common_pid"] > 0 else None)
        record.update(kind="wake", wakee=fields["pid"], waker=waker,
                      interrupt=flags >= 0 and bool(flags & 0x58))
    record["frames"] = [
        {"ip": frame["ip"], "symbol": frame.get("sym", {}).get("name"),
         "image": os.path.basename(frame.get("dso", "")),
         "source": frame.get("sym_srcline")}
        for frame in data["callchain"]
    ]
    emit(record)
