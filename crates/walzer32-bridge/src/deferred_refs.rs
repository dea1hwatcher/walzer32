//! Bounded FIFO deferral queue for JNI reference releases (`DeleteLocalRef` /
//! temporary global references held across a native call).
//!
//! Prevents long-running native calls that allocate and delete objects in a loop
//! from exhausting ART's global reference limit (51,200) while keeping the most
//! recently deleted handles alive briefly in case guest code reuses them before
//! returning (matching the behavior of `armbat`'s `DeferredReleases`).

use std::collections::VecDeque;

/// Default maximum number of deleted references kept alive per active call.
pub const DEFAULT_DEFERRED_RELEASE_LIMIT: usize = 256;

#[derive(Debug, Clone)]
pub struct DeferredReleases<T> {
    items: VecDeque<T>,
    limit: usize,
}

impl<T> Default for DeferredReleases<T> {
    fn default() -> Self {
        Self::new(DEFAULT_DEFERRED_RELEASE_LIMIT)
    }
}

impl<T> DeferredReleases<T> {
    pub fn new(limit: usize) -> Self {
        Self {
            items: VecDeque::with_capacity(limit.min(DEFAULT_DEFERRED_RELEASE_LIMIT)),
            limit,
        }
    }

    /// Defers releasing `item`, evicting and releasing the oldest entry (FIFO)
    /// once the queue exceeds `limit`. A limit of `0` releases immediately.
    pub fn defer(&mut self, item: T, mut release: impl FnMut(T)) {
        if self.limit == 0 {
            release(item);
            return;
        }
        self.items.push_back(item);
        while self.items.len() > self.limit {
            if let Some(oldest) = self.items.pop_front() {
                release(oldest);
            }
        }
    }

    /// Releases every remaining deferred entry in FIFO order.
    pub fn drain_all(&mut self, mut release: impl FnMut(T)) {
        while let Some(item) = self.items.pop_front() {
            release(item);
        }
    }

    /// Drops queued entries without invoking `release` (use when the enclosing
    /// call frame already released all live references).
    pub fn clear(&mut self) {
        self.items.clear();
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[inline]
    pub fn limit(&self) -> usize {
        self.limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct RefHandle {
        id: u64,
        generation: u64,
    }

    #[derive(Default)]
    struct MockRefTable {
        next_id: u64,
        live: HashMap<u64, u64>,
        high_water: usize,
        double_releases: usize,
    }

    impl MockRefTable {
        fn make(&mut self) -> RefHandle {
            self.next_id += 1;
            let h = RefHandle { id: self.next_id, generation: 1 };
            self.live.insert(h.id, h.generation);
            self.high_water = self.high_water.max(self.live.len());
            h
        }

        fn release(&mut self, h: RefHandle) {
            if self.live.get(&h.id).copied() == Some(h.generation) {
                self.live.remove(&h.id);
            } else {
                self.double_releases += 1;
            }
        }

        fn release_frame(&mut self, frame: &[RefHandle]) {
            for &h in frame {
                if self.live.get(&h.id).copied() == Some(h.generation) {
                    self.live.remove(&h.id);
                }
            }
        }
    }

    #[test]
    fn test_long_call_stays_bounded_below_art_limit() {
        const LIMIT: usize = 256;
        const PASSES: usize = 120_000;
        let mut table = MockRefTable::default();
        let mut deferred = DeferredReleases::new(LIMIT);
        let mut frame = Vec::with_capacity(PASSES);

        for _ in 0..PASSES {
            let made = table.make();
            frame.push(made);
            deferred.defer(made, |oldest| table.release(oldest));
        }

        assert!(table.high_water <= LIMIT + 1);
        assert_eq!(table.live.len(), LIMIT);
        assert_eq!(deferred.len(), LIMIT);
        assert!(table.live.contains_key(&table.next_id));
        assert!(table.live.contains_key(&(table.next_id - LIMIT as u64 + 1)));
        assert!(!table.live.contains_key(&(table.next_id - LIMIT as u64)));

        table.release_frame(&frame);
        deferred.clear();
        assert!(table.live.is_empty());
        assert_eq!(table.double_releases, 0);
    }

    #[test]
    fn test_short_call_fifo_and_zero_limit() {
        let mut d = DeferredReleases::new(3);
        let mut released = Vec::new();
        for v in 1..=6 {
            d.defer(v, |oldest| released.push(oldest));
        }
        assert_eq!(released, vec![1, 2, 3]);
        assert_eq!(d.len(), 3);
        assert_eq!(d.limit(), 3);
        d.clear();
        assert!(d.is_empty());
        assert_eq!(released.len(), 3);

        let mut immediate = DeferredReleases::new(0);
        let mut got = Vec::new();
        immediate.defer(42, |x| got.push(x));
        assert_eq!(got, vec![42]);
        assert!(immediate.is_empty());

        let mut drain = DeferredReleases::new(4);
        drain.defer(10, |_| {});
        drain.defer(20, |_| {});
        let mut drained = Vec::new();
        drain.drain_all(|x| drained.push(x));
        assert_eq!(drained, vec![10, 20]);
        assert!(drain.is_empty());
    }
}
