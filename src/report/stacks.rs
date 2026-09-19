use super::*;

pub(super) fn stack_signature(frames: &[u64]) -> Option<u64> {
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

pub(super) fn preferred_slice_stack(slice: &RunSlice) -> &[u64] {
    if !slice.user_stack.is_empty() {
        &slice.user_stack
    } else {
        &slice.kernel_stack
    }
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
    frames: &[u64],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
    indent: &str,
) {
    if frames.is_empty() {
        println!("{indent}code: <no stack captured>");
        return;
    }
    let descriptions: Vec<_> = frames
        .iter()
        .take(REPORTED_FRAME_COUNT)
        .map(|&address| {
            let request = SymbolRequest {
                thread_id,
                address,
                process_id,
            };
            resolved.get(&request).and_then(|symbol| symbol.as_deref())
        })
        .collect();
    println!("{indent}{}", color("code (leaf first):", DIM));
    for (index, description) in descriptions.into_iter().enumerate() {
        match description {
            Some("") => {}
            Some(symbol) => println!("{indent}  → {}", compact_symbol(symbol)),
            None => println!(
                "{indent}  → {}",
                color(format_args!("{:#018x} <unresolved>", frames[index]), DIM)
            ),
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
