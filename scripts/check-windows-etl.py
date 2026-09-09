#!/usr/bin/env python3
"""Independent ETL CPU/count oracle, for development only.

Requires etl-parser==1.0.1 in a separate Python environment. It is not imported
or invoked by perfscan. Usage: python check-windows-etl.py capture.etl
Redirect output to capture.reference.tsv, then use the ignored windows_recording
Rust test with PERFSCAN_WINDOWS_TRACE=capture.etl to compare exact values.
"""
import struct
import sys
from collections import Counter
from pathlib import Path

from etl.etl import ChunkParser, EtlLogFile


def check(path):
    data = path.read_bytes()
    chunks = EtlLogFile.parse(data)
    # GreedyRange may stop at corrupt trailing data. Never accept a partial parse.
    assert sum(c.header.wnode.buffer_size for c in chunks) == len(data), "partial ETL parse"
    events, threads = [], {}
    frequency = switches = wakes = stacks = 0
    for chunk in chunks:
        flags = chunk.header.buffer_flag
        assert not (flags.ETW_BUFFER_FLAG_EVENTS_LOST or flags.ETW_BUFFER_FLAG_BUFFER_LOST
                    or flags.ETW_BUFFER_FLAG_RTBACKUP_CORRUPT or flags.ETW_BUFFER_FLAG_COMPRESSED)
        cpu = chunk.header.wnode.client_context.processor_index
        for item in ChunkParser.parse(chunk.payload):
            event = item.value
            if item.type == "PerfInfoTraceRecord":
                header = event.header
                time, payload = event.timestamp, event.mof_data
            elif item.type == "SystemTraceRecord":
                header = event.system_header.header
                time, payload = event.system_header.system_time, event.mof_data
            else:
                continue
            kind = int(header.group), header.type
            if kind == (0, 0):
                # etl-parser's decoded header has a timezone/alignment bug for
                # this 64-bit layout. Read these fields at Microsoft's published
                # TRACE_LOGFILE_HEADER offsets in the independently framed body.
                assert struct.unpack_from("<I", payload, 44)[0] == 8
                assert struct.unpack_from("<I", payload, 272)[0] == 1
                assert struct.unpack_from("<I", payload, 48)[0] == 0
                assert struct.unpack_from("<I", payload, 276)[0] == 0
                frequency = struct.unpack_from("<Q", payload, 256)[0]
            elif kind == (5, 36):
                incoming, outgoing = struct.unpack_from("<II", payload)
                events.append((time, cpu, outgoing, incoming))
                switches += 1
            elif kind == (5, 50):
                wakes += 1
            elif kind == (24, 32):
                stacks += 1
            elif kind[0] == 5 and kind[1] in (1, 2, 3, 4):
                pid, tid = struct.unpack_from("<II", payload)
                assert tid not in threads or threads[tid] == pid, "reused TID"
                threads[tid] = pid
    assert frequency and switches and wakes
    running, work = {}, Counter()
    # Python's stable timestamp sort preserves within-buffer order for ties.
    for time, cpu, outgoing, incoming in sorted(events, key=lambda e: e[0]):
        if cpu in running:
            previous, start = running[cpu]
            assert previous == outgoing, "broken CPU context-switch sequence"
            assert outgoing in threads, "unknown thread process"
            if outgoing != incoming:
                work[threads[outgoing]] += time * 1_000_000_000 // frequency - start * 1_000_000_000 // frequency
        if outgoing != incoming:
            running[cpu] = incoming, time
    print("switches", switches, sep="\t")
    print("wakes", wakes, sep="\t")
    print("stack_records", stacks, sep="\t")
    for pid, ns in sorted(work.items()):
        print("cpu", pid, ns, sep="\t")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check-windows-etl.py capture.etl")
    check(Path(sys.argv[1]))
