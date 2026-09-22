use super::*;

pub(super) fn stack_signature<'a>(frames: impl IntoIterator<Item = &'a u64>) -> Option<u64> {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut count = 0;
    for address in frames {
        count += 1;
        for byte in address.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
    }
    (count > 0).then_some(hash)
}

pub(super) fn raw_stack_signature(user: bool, frames: &[u64]) -> Option<u64> {
    let mut hash = stack_signature(frames)?;
    hash ^= if user {
        0x5555_5555_5555_5555
    } else {
        0xaaaa_aaaa_aaaa_aaaa
    };
    Some(hash)
}

pub(super) fn preferred_stack(node: &crate::graph::Node) -> (bool, &[u64]) {
    if !node.user_stack.is_empty() {
        (true, &node.user_stack)
    } else {
        (false, &node.kernel_stack)
    }
}

pub(super) fn slice_stack_signature(slice: &RunSlice) -> Option<u64> {
    if slice.user_stack.is_empty() {
        raw_stack_signature(false, &slice.kernel_stack)
    } else {
        raw_stack_signature(true, &slice.user_stack)
    }
}

pub(super) fn append_stack_requests(
    thread_id: u64,
    process_id: i32,
    kernel_stack: &[u64],
    user_stack: &[u64],
    requests: &mut Vec<SymbolRequest>,
) {
    requests.extend(
        kernel_stack
            .iter()
            .chain(user_stack.iter().take(REPORTED_FRAME_COUNT))
            .map(|&address| SymbolRequest {
                thread_id,
                process_id,
                address,
            }),
    );
}

pub(super) fn display_kernel_symbol(symbol: &str) -> bool {
    let Some((function, image)) = symbol.split_once(" (in ") else {
        return false;
    };
    let image = image.split_once(')').map_or(image, |(image, _)| image);
    if image.eq_ignore_ascii_case("[kernel.kallsyms]") {
        let function = function.split_once('+').map_or(function, |(name, _)| name);
        return !matches!(
            function,
            "__schedule"
                | "schedule"
                | "schedule_timeout"
                | "do_syscall_64"
                | "x64_sys_call"
                | "try_to_wake_up"
                | "default_wake_function"
                | "autoremove_wake_function"
                | "__wake_up_common"
                | "__wake_up_sync_key"
        ) && !function.starts_with("preempt_schedule")
            && !function.starts_with("finish_task_switch")
            && !function.starts_with("context_switch")
            && !function.starts_with("wait_for_completion")
            && !function.starts_with("irqentry_")
            && !function.starts_with("syscall_exit_")
            && !function.starts_with("exit_to_user_")
            && !function.starts_with("entry_SYSCALL")
            && !function.starts_with("__x64_sys_")
            && !function.starts_with("__arm64_sys_")
            && !function.starts_with("asm_")
            && !function.starts_with("sysvec_");
    }
    let function = function
        .rsplit_once('!')
        .map_or(function, |(_, function)| function);
    let function = function
        .split_once('+')
        .map_or(function, |(function, _)| function);
    !matches!(
        function,
        "KeExpandKernelStackAndCalloutInternal"
            | "EtwpStackTraceDispatcher"
            | "EtwpLogContextSwapEvent"
            | "EtwTraceContextSwap"
            | "SwapContext"
            | "KiSwapContext"
    )
}

pub(super) fn source_location(symbol: &str) -> Option<&str> {
    let (_, location) = symbol.rsplit_once(") (")?;
    let location = location.strip_suffix(')')?;
    location
        .rsplit_once(':')
        .filter(|(_, line)| line.parse::<u32>().is_ok())
        .map(|_| location)
}

pub(super) fn compact_symbol(symbol: &str) -> String {
    let function = color(compact_function(symbol), BOLD);
    match source_location(symbol) {
        Some(location) => format!("{function} {}", color(format_args!("[{location}]"), DIM)),
        None => function,
    }
}

pub(super) fn compact_function(symbol: &str) -> String {
    let function = symbol
        .split_once(" (in ")
        .map_or(symbol, |(function, _)| function);
    let function = try_demangle(function)
        .map(|name| format!("{name:#}"))
        .unwrap_or_else(|_| function.replace('`', "::"));
    if function.chars().count() <= REPORTED_SYMBOL_CHARS {
        function
    } else {
        let mut compact: String = function.chars().take(REPORTED_SYMBOL_CHARS - 1).collect();
        compact.push('…');
        compact
    }
}

pub(super) fn print_compact_stack(
    thread_id: u64,
    process_id: i32,
    kernel_stack: &[u64],
    user_stack: &[u64],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
    indent: &str,
) {
    if kernel_stack.is_empty() && user_stack.is_empty() {
        println!("{indent}code: <no stack captured>");
        return;
    }
    let kernel_frames: Vec<_> = kernel_stack
        .iter()
        .copied()
        .filter(|&address| {
            resolved
                .get(&SymbolRequest {
                    thread_id,
                    address,
                    process_id,
                })
                .and_then(|symbol| symbol.as_deref())
                .is_none_or(display_kernel_symbol)
        })
        .collect();
    if kernel_frames.is_empty() && user_stack.is_empty() {
        println!(
            "{indent}code not localized: captured stack contains only tracing/context-switch frames"
        );
        return;
    }
    println!("{indent}{}", color("code (leaf first):", DIM));
    for (frames, kind) in [(&kernel_frames[..], "kernel"), (user_stack, "user")] {
        for &address in frames.iter().take(REPORTED_FRAME_COUNT) {
            let request = SymbolRequest {
                thread_id,
                address,
                process_id,
            };
            match resolved.get(&request).and_then(|symbol| symbol.as_deref()) {
                Some("") => {}
                Some(symbol) => println!("{indent}  → {}", compact_symbol(symbol)),
                None => println!(
                    "{indent}  → {}",
                    color(format_args!("{address:#018x} <unresolved>"), DIM)
                ),
            }
        }
        if frames.len() > REPORTED_FRAME_COUNT {
            println!(
                "{indent}  … {} {kind} frame(s) omitted …",
                frames.len() - REPORTED_FRAME_COUNT
            );
        }
    }
}

pub(super) fn has_resolved_frame(
    thread_id: u64,
    process_id: i32,
    frames: &[u64],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> bool {
    frames.iter().take(REPORTED_FRAME_COUNT).any(|&address| {
        resolved
            .get(&SymbolRequest {
                thread_id,
                process_id,
                address,
            })
            .and_then(|symbol| symbol.as_deref())
            .is_some_and(|symbol| !symbol.is_empty() && !symbol.contains("<unresolved>"))
    })
}

pub(super) fn has_resolved_stack(
    thread_id: u64,
    process_id: i32,
    kernel_stack: &[u64],
    user_stack: &[u64],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> bool {
    if user_stack.is_empty() {
        kernel_stack.iter().any(|&address| {
            resolved
                .get(&SymbolRequest {
                    thread_id,
                    process_id,
                    address,
                })
                .and_then(|symbol| symbol.as_deref())
                .is_some_and(|symbol| {
                    !symbol.is_empty()
                        && !symbol.contains("<unresolved>")
                        && display_kernel_symbol(symbol)
                })
        })
    } else {
        has_resolved_frame(thread_id, process_id, user_stack, resolved)
    }
}
