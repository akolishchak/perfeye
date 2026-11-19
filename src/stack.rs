//! Shared raw stack frames. Captures retain their own kind and timing.
use std::{
    borrow::Borrow,
    collections::HashSet,
    hash::{BuildHasher, RandomState},
    ops::{Deref, DerefMut},
    sync::Arc,
};

/// Leaf-first addresses shared by equal captures. Mutation uses copy-on-write.
#[derive(Clone, Debug, Eq, Hash)]
pub struct StackFrames(Arc<Vec<u64>>);
impl Default for StackFrames {
    fn default() -> Self {
        static EMPTY: std::sync::LazyLock<Arc<Vec<u64>>> =
            std::sync::LazyLock::new(|| Arc::new(Vec::new()));
        Self(Arc::clone(&EMPTY))
    }
}
impl<T: AsRef<[u64]> + ?Sized> PartialEq<T> for StackFrames {
    fn eq(&self, other: &T) -> bool {
        self.as_slice() == other.as_ref()
    }
}
impl AsRef<[u64]> for StackFrames {
    fn as_ref(&self) -> &[u64] {
        self.as_slice()
    }
}
impl Deref for StackFrames {
    type Target = Vec<u64>;
    fn deref(&self) -> &Vec<u64> {
        &self.0
    }
}
impl DerefMut for StackFrames {
    fn deref_mut(&mut self) -> &mut Vec<u64> {
        Arc::make_mut(&mut self.0)
    }
}
impl From<Vec<u64>> for StackFrames {
    fn from(frames: Vec<u64>) -> Self {
        Self(Arc::new(frames))
    }
}

impl Borrow<[u64]> for StackFrames {
    fn borrow(&self) -> &[u64] {
        self.as_slice()
    }
}

#[derive(Default)]
pub(crate) struct StackPool<S = RandomState>(HashSet<StackFrames, S>);
impl<S: BuildHasher> StackPool<S> {
    pub(crate) fn get(&self, frames: &[u64]) -> Option<StackFrames> {
        self.0.get(frames).cloned()
    }
    pub(crate) fn intern(&mut self, frames: Vec<u64>) -> StackFrames {
        if frames.is_empty() {
            return StackFrames::default();
        }
        if let Some(stack) = self.get(&frames) {
            return stack;
        }
        let stack = StackFrames::from(frames);
        self.0.insert(stack.clone());
        stack
    }
}

impl<'a> IntoIterator for &'a StackFrames {
    type Item = &'a u64;
    type IntoIter = std::slice::Iter<'a, u64>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn equal_captures_share_frames_and_mutation_is_isolated() {
        let mut pool: StackPool = StackPool::default();
        let mut a = pool.intern(vec![1, 2, 3]);
        let b = pool.intern(vec![1, 2, 3]);
        assert!(std::ptr::eq(a.as_slice(), b.as_slice()));
        a.push(4);
        assert_eq!(b, [1, 2, 3]);
        assert_eq!(pool.get(&[1, 2, 3]).unwrap(), b);
    }
    #[test]
    fn hash_collisions_do_not_merge_different_stacks() {
        use std::hash::{BuildHasherDefault, Hasher};
        #[derive(Default)]
        struct Collision;
        impl Hasher for Collision {
            fn write(&mut self, _: &[u8]) {}
            fn finish(&self) -> u64 {
                0
            }
        }
        let mut pool = StackPool::<BuildHasherDefault<Collision>>::default();
        pool.intern(vec![1, 2]);
        assert!(pool.get(&[3, 4]).is_none());
        pool.intern(vec![3, 4]);
        for key in [[1, 2], [3, 4]] {
            assert_eq!(pool.get(&key).unwrap(), key);
        }
    }
}
