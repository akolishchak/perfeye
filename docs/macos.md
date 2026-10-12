# macOS reader

Perfeye reads `.atrc` traces on macOS through Apple's `ktrace` framework.
Build requirements and capture commands are in
[the README](../README.md#build-capture-and-run).

## Reading passes

The first pass reads the trace and converts its records into common events
to build `TraceIndex`. The current reader retains only the trace's
path, not converted events. For each target graph, it reopens the trace and
converts its records again; the TraceIndex and worker information are shared,
not rebuilt.
