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
