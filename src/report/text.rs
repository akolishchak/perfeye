use super::*;

// Styling is confined to rendering; redirected reports stay plain by default.
pub(super) fn color(text: impl std::fmt::Display, style: &str) -> String {
    use std::io::IsTerminal;
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let enabled = ENABLED.get_or_init(|| {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
        let force = std::env::var_os("CLICOLOR_FORCE")
            .is_some_and(|value| !value.is_empty() && value != "0");
        !no_color
            && std::env::var_os("TERM").is_none_or(|value| value != "dumb")
            && (std::io::stdout().is_terminal() || force)
    });
    if *enabled {
        format!("\x1b[{style}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub(super) fn state_color(kind: StateKind) -> &'static str {
    match kind {
        StateKind::Run => CPU,
        StateKind::Ready => READY,
        StateKind::Wait => WAIT,
    }
}

pub(super) fn thread_label(
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    process_id: i32,
    thread_id: u64,
) -> String {
    let process = graph.process_name(process_id);
    let native_id = trace_index.native_thread_id(thread_id);
    match trace_index
        .thread_names
        .get(&thread_id)
        .filter(|name| !name.is_empty() && name.as_str() != process)
    {
        Some(name) => format!("{process} (pid {process_id}), tid {native_id} {name:?}"),
        None => format!("{process} (pid {process_id}), tid {native_id}"),
    }
}

pub(super) fn percent(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 * 100.0 / total as f64
    }
}

/// Format nanoseconds as `ns`, `us`, `ms`, or `s`, with three fractional digits above `ns`.
pub(crate) fn format_duration(ns: u64) -> String {
    if ns >= 1_000_000_000 {
        format!("{:.3} s", ns as f64 / 1_000_000_000.0)
    } else if ns >= 1_000_000 {
        format!("{:.3} ms", ns as f64 / 1_000_000.0)
    } else if ns >= 1_000 {
        format!("{:.3} us", ns as f64 / 1_000.0)
    } else {
        format!("{ns} ns")
    }
}
