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
    stack_signature(slice.kernel_stack.iter().chain(&slice.user_stack))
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
            .take(REPORTED_FRAME_COUNT)
            .chain(user_stack.iter().take(REPORTED_FRAME_COUNT))
            .map(|&address| SymbolRequest {
                thread_id,
                process_id,
                address,
            }),
    );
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
    try_demangle(function)
        .map(|name| format!("{name:#}"))
        .unwrap_or_else(|_| function.replace('`', "::"))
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
    println!("{indent}{}", color("code (leaf first):", DIM));
    for (frames, kind) in [(kernel_stack, "kernel"), (user_stack, "user")] {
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
    has_resolved_frame(thread_id, process_id, kernel_stack, resolved)
        || has_resolved_frame(thread_id, process_id, user_stack, resolved)
}
