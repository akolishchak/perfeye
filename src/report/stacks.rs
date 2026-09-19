use super::*;

pub(super) fn short_stack_signature(frames: &[u64], depth: usize) -> Option<u64> {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut count = 0;
    for address in frames.iter().take(depth) {
        count += 1;
        for byte in address.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
    }
    (count > 0).then_some(hash)
}

pub(super) fn raw_stack_signature(user: bool, frames: &[u64], depth: usize) -> Option<u64> {
    let mut hash = short_stack_signature(frames, depth)?;
    hash ^= if user {
        0x5555_5555_5555_5555
    } else {
        0xaaaa_aaaa_aaaa_aaaa
    };
    Some(hash)
}

pub(super) fn normalized_stack_hash(
    thread_id: u64,
    process_id: i32,
    user: bool,
    frames: &[u64],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> Option<u64> {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    hash ^= u64::from(if user { b'U' } else { b'K' });
    hash = hash.wrapping_mul(0x100_0000_01b3);
    for &address in frames {
        let request = SymbolRequest {
            thread_id,
            address,
            process_id,
        };
        if let Some(symbol) = resolved.get(&request).and_then(|symbol| symbol.as_deref()) {
            hash ^= u64::from(b'S');
            hash = hash.wrapping_mul(0x100_0000_01b3);
            for byte in grouping_frame(symbol).bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100_0000_01b3);
            }
        } else {
            hash ^= u64::from(b'A');
            hash = hash.wrapping_mul(0x100_0000_01b3);
            for byte in address.to_le_bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100_0000_01b3);
            }
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    (!frames.is_empty()).then_some(hash)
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

pub(super) fn runtime_location(location: &str) -> bool {
    matches!(
        location
            .rsplit('/')
            .next()
            .unwrap_or(location)
            .split(':')
            .next(),
        Some("backtrace.rs" | "function.rs" | "unix.rs" | "rt.rs")
    )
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

pub(super) fn grouping_frame(symbol: &str) -> String {
    let mut function = compact_function(symbol);
    if let Some(without_marker) = function.strip_suffix(" [nearest]")
        && let Some((name, offset)) = without_marker.rsplit_once("+0x")
        && !offset.is_empty()
        && offset.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        function.truncate(name.len());
    }
    let Some((_, image_and_source)) = symbol.split_once(" (in ") else {
        return function;
    };
    let Some((image, _)) = image_and_source.split_once(')') else {
        return function;
    };
    format!("{function} (in {image})")
}

pub(super) fn compact_frame_indices(symbols: &[Option<&str>], kernel: bool) -> Vec<usize> {
    let visible: Vec<_> = symbols
        .iter()
        .enumerate()
        .filter_map(|(index, symbol)| (symbol != &Some("")).then_some(index))
        .collect();
    if visible.is_empty() {
        return Vec::new();
    }
    let mut selected = vec![visible[0]];
    let source_frames: Vec<_> = symbols
        .iter()
        .enumerate()
        .filter_map(|(index, symbol)| {
            let location = source_location(symbol.as_ref()?)?;
            (!runtime_location(location)).then_some(index)
        })
        .collect();
    for index in source_frames
        .iter()
        .take(2)
        .chain(source_frames.last())
        .copied()
    {
        if selected.len() == COMPACT_FRAME_COUNT {
            break;
        }
        if !selected.contains(&index) {
            selected.push(index);
        }
    }
    if source_frames.is_empty() {
        // Kernel waits need deeper callers beyond scheduler entry points.
        // Source-less user stacks keep their original leaf-first selection.
        for &index in &visible {
            if kernel && index >= 2 && index + 2 < symbols.len() {
                continue;
            }
            if selected.len() == COMPACT_FRAME_COUNT {
                break;
            }
            if !selected.contains(&index) {
                selected.push(index);
            }
        }
    }
    selected.sort_unstable();
    selected
}

pub(super) fn print_compact_stack(
    thread_id: u64,
    process_id: i32,
    frames: &[u64],
    kernel: bool,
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
    for index in compact_frame_indices(&descriptions, kernel) {
        match descriptions[index] {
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
            .is_some_and(|symbol| !symbol.is_empty())
    })
}
