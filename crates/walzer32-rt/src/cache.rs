use std::collections::{HashMap, HashSet};
use walzer32_core::GuestAddr;
use walzer32_emitter_a64::{CompiledBlock, PatchTarget, PROLOGUE_BYTE_SIZE};
use crate::jit_dispatch;
use crate::jit_pool::{HostCodePtr, JitPool};

/// A fresh tag also distinguishes two different shared caches at the same PC.
/// Only writers allocate tags. Readers compare them under the cache read lock.
#[derive(Clone, Copy, PartialEq, Eq)]
struct DispatchEpoch(u64);

impl Default for DispatchEpoch {
    fn default() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

#[derive(Clone, Copy)]
struct HotBlock {
    epoch: DispatchEpoch,
    pc: GuestAddr,
    thumb: bool,
    code: (HostCodePtr, u64),
    is_superblock: bool,
}

/// Per-thread entries are valid only while the shared cache keeps the same
/// translations. Adding an unrelated block does not change existing pointers.
#[derive(Default)]
pub(crate) struct ThreadDispatch {
    counts: HashMap<GuestAddr, (Option<HostCodePtr>, u32)>,
    hot: Vec<Option<HotBlock>>,
}

pub(crate) struct DispatchHit {
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub code: Option<(HostCodePtr, u64)>,
    pub became_hot: bool,
    pub is_superblock: bool,
}

impl ThreadDispatch {
    const SLOTS: usize = 2048;

    #[inline]
    pub fn lookup(&mut self, cache: &JitCache, pc: GuestAddr, thumb: bool) -> Option<DispatchHit> {
        let slot = (pc.as_u32() as usize >> 1) & (Self::SLOTS - 1);
        if let Some(Some(hit)) = self.hot.get(slot) {
            if hit.epoch == cache.epoch && hit.pc == pc && hit.thumb == thumb {
                return Some(DispatchHit { code: Some(hit.code), became_hot: false, is_superblock: hit.is_superblock });
            }
        }
        let block = cache.peek(pc).filter(|b| b.is_thumb == thumb)?;
        let ptr = cache.peek_ptr(pc);
        let (old, count) = self.counts.entry(pc).or_default();
        if *old != ptr {
            *old = ptr;
            *count = 0;
        }
        *count = count.saturating_add(1);
        let code = ptr.map(|ptr| (ptr, block.inst_count as u64));
        let is_superblock = cache.has_superblock(pc);
        if *count >= JitCache::HOT_THRESHOLD {
            if let Some(code) = code {
                if self.hot.is_empty() {
                    self.hot.resize(Self::SLOTS, None);
                }
                self.hot[slot] = Some(HotBlock { epoch: cache.epoch, pc, thumb, code, is_superblock });
            }
        }
        Some(DispatchHit { code, became_hot: *count == JitCache::HOT_THRESHOLD, is_superblock })
    }
}

/// Direct JIT Code Cache managing compiled blocks, inter-block jump chaining,
/// page tracking for Self-Modifying Code (SMC), and reverse unchaining.
#[derive(Default)]
pub struct JitCache {
    epoch: DispatchEpoch,
    /// Mapping from Guest entry address to compiled block metadata
    pub blocks: HashMap<GuestAddr, CompiledBlock>,
    /// Mapping from Guest entry address to executable code pointer in JIT pool
    pub code_ptrs: HashMap<GuestAddr, HostCodePtr>,
    /// Control-flow graph edges (source guest address -> target guest addresses)
    pub outgoing_edges: HashMap<GuestAddr, Vec<GuestAddr>>,
    /// Reverse control-flow graph edges (target guest address -> set of source guest addresses)
    pub incoming_edges: HashMap<GuestAddr, HashSet<GuestAddr>>,
    /// Sources whose destination has not been compiled yet (or was invalidated).
    pub pending_callers: HashMap<GuestAddr, HashSet<GuestAddr>>,
    /// Page table mapping 4KB page PFN (`addr >> 12`) to guest block entry addresses spanning that page
    pub page_to_blocks: HashMap<u32, HashSet<GuestAddr>>,
    /// Hit, miss, and chaining statistics
    pub hits: u64,
    pub misses: u64,
    pub chained_jumps: u64,
    pub unchained_jumps: u64,
    pub smc_invalidations: u64,
    /// Execution profile hit counters per guest block address
    pub exec_counts: HashMap<GuestAddr, u32>,
    /// Tier-2 compiled Superblocks (multi-block optimized traces)
    pub superblocks: HashMap<GuestAddr, CompiledBlock>,
    /// Tier-2 statistics
    pub tier2_dispatches: u64,
    pub tier2_compilations: u64,
}

impl JitCache {
    pub const HOT_THRESHOLD: u32 = 20;

    pub fn new() -> Self {
        crate::jit_dispatch::init();
        Self::default()
    }

    /// Key for the in-JIT indirect dispatch table: guest pc with the Thumb bit.
    #[inline]
    fn dispatch_key(addr: GuestAddr, is_thumb: bool) -> u32 {
        (addr.as_u32() & !1) | (is_thumb as u32)
    }

    /// Records block execution and returns true if it reaches the hotness threshold
    #[inline]
    pub fn record_exec(&mut self, addr: GuestAddr) -> bool {
        let count = self.exec_counts.entry(addr).or_insert(0);
        *count = count.saturating_add(1);
        *count == Self::HOT_THRESHOLD
    }

    /// Checks if a guest address has already been compiled into a Tier-2 Superblock
    #[inline]
    pub fn has_superblock(&self, addr: GuestAddr) -> bool {
        self.superblocks.contains_key(&addr)
    }

    /// Inserts a compiled Tier-2 Superblock, seamlessly replacing the Tier-1 block
    pub fn insert_superblock(&mut self, addr: GuestAddr, block: CompiledBlock, ptr: HostCodePtr) {
        self.tier2_compilations += 1;
        let key = Self::dispatch_key(addr, block.is_thumb);
        self.prepare_insert(addr, &block, Some(ptr));
        self.superblocks.insert(addr, block.clone());
        self.blocks.insert(addr, block);
        self.resolve_chaining_for(addr);
        jit_dispatch::publish(key, ptr.0 as u64 + PROLOGUE_BYTE_SIZE as u64);
    }

    #[inline(always)]
    pub fn lookup(&mut self, addr: GuestAddr) -> Option<&CompiledBlock> {
        if let Some(block) = self.blocks.get(&addr) {
            self.hits += 1;
            Some(block)
        } else {
            self.misses += 1;
            None
        }
    }

    #[inline(always)]
    pub fn peek(&self, addr: GuestAddr) -> Option<&CompiledBlock> {
        self.blocks.get(&addr)
    }

    #[inline(always)]
    pub fn peek_ptr(&self, addr: GuestAddr) -> Option<HostCodePtr> {
        self.code_ptrs.get(&addr).copied()
    }

    #[inline(always)]
    pub fn lookup_ptr(&mut self, addr: GuestAddr) -> Option<HostCodePtr> {
        self.code_ptrs.get(&addr).copied()
    }

    pub fn insert(&mut self, addr: GuestAddr, block: CompiledBlock) {
        self.prepare_insert(addr, &block, None);
        self.blocks.insert(addr, block);
        self.resolve_chaining_for(addr);
    }

    pub fn insert_committed(&mut self, addr: GuestAddr, block: CompiledBlock, ptr: HostCodePtr) {
        let key = Self::dispatch_key(addr, block.is_thumb);
        self.prepare_insert(addr, &block, Some(ptr));
        self.blocks.insert(addr, block);
        self.resolve_chaining_for(addr);
        jit_dispatch::publish(key, ptr.0 as u64 + PROLOGUE_BYTE_SIZE as u64);
    }

    fn prepare_insert(&mut self, addr: GuestAddr, block: &CompiledBlock, ptr: Option<HostCodePtr>) {
        // A promoted trace can span different pages and branch to different targets.
        // Keep its callers so they can be repatched to the replacement.
        if let Some(old) = self.blocks.remove(&addr) {
            self.epoch = DispatchEpoch::default();
            jit_dispatch::retract(Self::dispatch_key(addr, old.is_thumb));
            self.remove_source(addr, &old);
            self.unregister_pages_for(addr, old.guest_byte_size);
            self.superblocks.remove(&addr);
        }
        if let Some(ptr) = ptr {
            self.code_ptrs.insert(addr, ptr);
        } else {
            self.code_ptrs.remove(&addr);
        }
        self.register_pages_for(addr, block.guest_byte_size);
    }

    fn remove_source(&mut self, src: GuestAddr, block: &CompiledBlock) {
        self.outgoing_edges.remove(&src);
        for site in &block.patch_sites {
            let dst = Self::site_target_norm(&site.target);
            for index in [&mut self.incoming_edges, &mut self.pending_callers] {
                if let Some(callers) = index.get_mut(&dst) {
                    callers.remove(&src);
                    if callers.is_empty() {
                        index.remove(&dst);
                    }
                }
            }
        }
    }

    fn register_pages_for(&mut self, addr: GuestAddr, size: usize) {
        let start_page = addr.as_u32() >> 12;
        let end_addr = addr.as_u32().saturating_add(size.max(1) as u32 - 1);
        let end_page = end_addr >> 12;
        for pfn in start_page..=end_page {
            self.page_to_blocks.entry(pfn).or_default().insert(addr);
        }
    }

    fn unregister_pages_for(&mut self, addr: GuestAddr, size: usize) {
        let start_page = addr.as_u32() >> 12;
        let end_addr = addr.as_u32().saturating_add(size.max(1) as u32 - 1);
        let end_page = end_addr >> 12;
        for pfn in start_page..=end_page {
            if let Some(set) = self.page_to_blocks.get_mut(&pfn) {
                set.remove(&addr);
            }
            if self.page_to_blocks.get(&pfn).is_some_and(|s| s.is_empty()) {
                self.page_to_blocks.remove(&pfn);
            }
        }
    }

    #[inline]
    fn site_target_norm(target: &PatchTarget) -> GuestAddr {
        let raw = match target {
            PatchTarget::Direct(t) => *t,
            PatchTarget::BranchTaken { target, .. } => *target,
            PatchTarget::BranchFallthrough(t) => *t,
        };
        GuestAddr::new(raw.as_u32() & !1)
    }

    /// Resolve only the new source's branches and callers waiting for this address.
    pub fn resolve_chaining_for(&mut self, addr: GuestAddr) {
        let norm_addr = GuestAddr::new(addr.as_u32() & !1);
        let Some(block) = self.blocks.get(&norm_addr) else { return };
        for site in &block.patch_sites {
            let target = Self::site_target_norm(&site.target);
            if !self.blocks.contains_key(&target) {
                self.pending_callers.entry(target).or_default().insert(norm_addr);
            } else if self.incoming_edges.entry(target).or_default().insert(norm_addr) {
                self.outgoing_edges.entry(norm_addr).or_default().push(target);
                self.chained_jumps += 1;
            }
        }
        if let Some(waiting) = self.pending_callers.remove(&norm_addr) {
            let incoming = self.incoming_edges.entry(norm_addr).or_default();
            for src in waiting {
                if incoming.insert(src) {
                    self.outgoing_edges.entry(src).or_default().push(norm_addr);
                    self.chained_jumps += 1;
                }
            }
        }
    }

    fn unchain_incoming_inner(&mut self, target: GuestAddr, mut pool: Option<&mut JitPool>) {
        let norm_target = GuestAddr::new(target.as_u32() & !1);
        if let Some(callers) = self.incoming_edges.remove(&norm_target) {
            for src_addr in callers {
                if let (Some(src_block), Some(src_ptr)) = (self.blocks.get(&src_addr), self.code_ptrs.get(&src_addr)) {
                    for site in &src_block.patch_sites {
                        let site_target = Self::site_target_norm(&site.target);
                        if site_target == norm_target && site.byte_offset + 4 <= src_block.code_bytes.len() {
                            if let Some(ref mut jit_pool) = pool {
                                let ok = unsafe {
                                    jit_pool.patch_code(src_ptr.0, site.byte_offset, |slice| {
                                        slice.copy_from_slice(&src_block.code_bytes[site.byte_offset..site.byte_offset + 4]);
                                    })
                                };
                                if ok {
                                    self.unchained_jumps += 1;
                                }
                            } else {
                                self.unchained_jumps += 1;
                            }
                        }
                    }
                }
                if let Some(out) = self.outgoing_edges.get_mut(&src_addr) {
                    out.retain(|&dst| dst != norm_target);
                }
                self.pending_callers.entry(norm_target).or_default().insert(src_addr);
            }
        }
    }

    /// Unchains all caller blocks metadata that have direct branches jumping to `target`.
    /// Prefer `unchain_incoming_with_pool` when executable JIT pages must be W^X patched.
    pub fn unchain_incoming(&mut self, target: GuestAddr) {
        self.unchain_incoming_inner(target, None);
    }

    /// Unchains all caller blocks that have direct branches jumping to `target`,
    /// restoring the original fallback exit stub safely through `JitPool::patch_code`.
    pub fn unchain_incoming_with_pool(&mut self, target: GuestAddr, pool: &mut JitPool) {
        self.unchain_incoming_inner(target, Some(pool));
    }

    /// Invalidates a single basic block by address, unchaining any incoming jumps
    pub fn invalidate_block(&mut self, addr: GuestAddr) -> bool {
        self.invalidate_block_inner(addr, None)
    }

    /// Invalidates a block at `addr`, safely restoring W^X caller stubs via `JitPool`.
    pub fn invalidate_block_with_pool(&mut self, addr: GuestAddr, pool: &mut JitPool) -> bool {
        self.invalidate_block_inner(addr, Some(pool))
    }

    fn invalidate_block_inner(&mut self, addr: GuestAddr, mut pool: Option<&mut JitPool>) -> bool {
        let norm_addr = GuestAddr::new(addr.as_u32() & !1);
        self.unchain_incoming_inner(norm_addr, pool.as_deref_mut());

        self.superblocks.remove(&norm_addr);
        self.exec_counts.remove(&norm_addr);

        if let Some(block) = self.blocks.remove(&norm_addr) {
            self.epoch = DispatchEpoch::default();
            jit_dispatch::retract(Self::dispatch_key(norm_addr, block.is_thumb));
            self.remove_source(norm_addr, &block);
            self.unregister_pages_for(norm_addr, block.guest_byte_size);
            self.code_ptrs.remove(&norm_addr);
            self.smc_invalidations += 1;
            true
        } else {
            // Mode unknown without a block record: drop both possible keys.
            let base = norm_addr.as_u32() & !1;
            jit_dispatch::retract(base);
            jit_dispatch::retract(base | 1);
            self.code_ptrs.remove(&norm_addr);
            false
        }
    }

    /// Invalidates any compiled blocks overlapping the guest address range `[start, start + len)`
    pub fn invalidate_range(&mut self, start: GuestAddr, len: usize) -> usize {
        self.invalidate_range_inner(start, len, None)
    }

    /// Invalidates blocks in `[start, start + len)`, safely restoring W^X caller stubs via `JitPool`.
    pub fn invalidate_range_with_pool(&mut self, start: GuestAddr, len: usize, pool: &mut JitPool) -> usize {
        self.invalidate_range_inner(start, len, Some(pool))
    }

    fn invalidate_range_inner(&mut self, start: GuestAddr, len: usize, mut pool: Option<&mut JitPool>) -> usize {
        if len == 0 {
            return 0;
        }
        let end = start.as_u32().saturating_add(len as u32);
        let start_page = start.as_u32() >> 12;
        let end_page = (end.saturating_sub(1)) >> 12;

        let mut candidate_blocks = HashSet::new();
        for pfn in start_page..=end_page {
            if let Some(set) = self.page_to_blocks.get(&pfn) {
                candidate_blocks.extend(set.iter().copied());
            }
        }

        let mut count = 0;
        for entry in candidate_blocks {
            if let Some(block) = self.blocks.get(&entry) {
                let block_start = entry.as_u32();
                let block_end = block_start.saturating_add(block.guest_byte_size.max(1) as u32);
                if block_start < end && block_end > start.as_u32() && self.invalidate_block_inner(entry, pool.as_deref_mut()) {
                    count += 1;
                }
            }
        }
        count
    }

    /// Invalidates all blocks residing on a specific 4KB page
    pub fn invalidate_page(&mut self, pfn: u32) -> usize {
        self.invalidate_page_inner(pfn, None)
    }

    /// Invalidates all blocks on page `pfn`, safely restoring W^X caller stubs via `JitPool`.
    pub fn invalidate_page_with_pool(&mut self, pfn: u32, pool: &mut JitPool) -> usize {
        self.invalidate_page_inner(pfn, Some(pool))
    }

    fn invalidate_page_inner(&mut self, pfn: u32, mut pool: Option<&mut JitPool>) -> usize {
        let blocks = self.page_to_blocks.get(&pfn).cloned();
        let mut count = 0;
        if let Some(blocks) = blocks {
            for addr in blocks {
                if self.invalidate_block_inner(addr, pool.as_deref_mut()) {
                    count += 1;
                }
            }
        }
        count
    }

    /// Returns true if the given 4KB page contains compiled JIT blocks
    pub fn is_code_page(&self, pfn: u32) -> bool {
        self.page_to_blocks.contains_key(&pfn)
    }

    /// Legacy invalidate wrapper
    pub fn invalidate(&mut self, addr: GuestAddr) {
        self.invalidate_block(addr);
    }

    pub fn clear(&mut self) {
        self.clear_inner(None);
    }

    /// Clears the entire JIT cache and safely restores caller stubs in `JitPool`.
    pub fn clear_with_pool(&mut self, pool: &mut JitPool) {
        self.clear_inner(Some(pool));
    }

    fn clear_inner(&mut self, mut pool: Option<&mut JitPool>) {
        self.epoch = DispatchEpoch::default();
        let addrs: Vec<GuestAddr> = self.blocks.keys().copied().collect();
        for addr in addrs {
            self.unchain_incoming_inner(addr, pool.as_deref_mut());
        }
        self.blocks.clear();
        self.superblocks.clear();
        self.exec_counts.clear();
        self.code_ptrs.clear();
        self.outgoing_edges.clear();
        self.incoming_edges.clear();
        self.pending_callers.clear();
        self.page_to_blocks.clear();
        self.chained_jumps = 0;
        jit_dispatch::clear();
    }

    pub fn count(&self) -> usize {
        self.blocks.len()
    }
}

/// Thread-safe concurrent wrapper around JitCache for multi-threaded DBT execution
#[derive(Clone, Default)]
pub struct ConcurrentJitCache {
    inner: std::sync::Arc<std::sync::RwLock<JitCache>>,
}

impl ConcurrentJitCache {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::RwLock::new(JitCache::new())),
        }
    }

    pub fn lookup(&self, addr: GuestAddr) -> Option<CompiledBlock> {
        let mut cache = self.inner.write().unwrap();
        cache.lookup(addr).cloned()
    }

    pub fn lookup_ptr(&self, addr: GuestAddr) -> Option<HostCodePtr> {
        let mut cache = self.inner.write().unwrap();
        cache.lookup_ptr(addr)
    }

    pub fn insert(&self, addr: GuestAddr, block: CompiledBlock) {
        let mut cache = self.inner.write().unwrap();
        cache.insert(addr, block);
    }

    pub fn insert_committed(&self, addr: GuestAddr, block: CompiledBlock, ptr: HostCodePtr) {
        let mut cache = self.inner.write().unwrap();
        cache.insert_committed(addr, block, ptr);
    }

    pub fn invalidate_block(&self, addr: GuestAddr) -> bool {
        let mut cache = self.inner.write().unwrap();
        cache.invalidate_block(addr)
    }

    pub fn invalidate_range(&self, start: GuestAddr, len: usize) -> usize {
        let mut cache = self.inner.write().unwrap();
        cache.invalidate_range(start, len)
    }

    pub fn invalidate_page(&self, pfn: u32) -> usize {
        let mut cache = self.inner.write().unwrap();
        cache.invalidate_page(pfn)
    }

    pub fn is_code_page(&self, pfn: u32) -> bool {
        let cache = self.inner.read().unwrap();
        cache.is_code_page(pfn)
    }

    pub fn count(&self) -> usize {
        self.inner.read().unwrap().count()
    }

    pub fn clear(&self) {
        self.inner.write().unwrap().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use walzer32_emitter_a64::PatchSite;
    use walzer32_ir::BlockExit;

    fn branch(src: GuestAddr, dst: GuestAddr) -> CompiledBlock {
        CompiledBlock {
            guest_entry: src,
            is_thumb: true,
            code_bytes: vec![0; 4],
            inst_count: 1,
            guest_byte_size: 2,
            patch_sites: vec![PatchSite {
                byte_offset: 0,
                target: PatchTarget::Direct(GuestAddr::new(dst.as_u32() | 1)),
            }],
            exit: BlockExit::Direct(dst),
        }
    }

    #[test]
    fn hot_dispatch_checks_mode_collisions_replacement_and_cache_identity() {
        let mut cache = JitCache::new();
        let mut dispatch = ThreadDispatch::default();
        let a = GuestAddr::new(0x1000);
        let b = a.add(2 * ThreadDispatch::SLOTS as u32);
        let bytes = [0u8; 3];
        let p = HostCodePtr(&bytes[0]);
        let q = HostCodePtr(&bytes[1]);
        let r = HostCodePtr(&bytes[2]);
        cache.insert_committed(a, branch(a, b), p);
        cache.insert_committed(b, branch(b, a), q);
        for (addr, ptr, first) in [(a, p, true), (b, q, true), (a, p, false)] {
            for i in 1..=JitCache::HOT_THRESHOLD + 1 {
                let hit = dispatch.lookup(&cache, addr, true).unwrap();
                assert_eq!(hit.code, Some((ptr, 1)));
                assert_eq!(hit.became_hot, first && i == JitCache::HOT_THRESHOLD);
            }
            assert!(dispatch.lookup(&cache, addr, false).is_none());
        }
        let mut promoted = branch(a, b);
        promoted.inst_count = 8;
        cache.insert_superblock(a, promoted, r);
        for _ in 0..=JitCache::HOT_THRESHOLD {
            assert_eq!(dispatch.lookup(&cache, a, true).unwrap().code, Some((r, 8)));
        }
        assert!(dispatch.lookup(&JitCache::new(), a, true).is_none());
        assert_eq!(cache.invalidate_range(a, 2), 1);
        assert!(dispatch.lookup(&cache, a, true).is_none());
        cache.insert_committed(a, branch(a, b), p);
        for _ in 0..=JitCache::HOT_THRESHOLD {
            assert_eq!(dispatch.lookup(&cache, a, true).unwrap().code, Some((p, 1)));
        }
        cache.clear();
        assert!(dispatch.lookup(&cache, a, true).is_none());
    }

    #[test]
    fn pending_edges_follow_invalidation_and_recompilation() {
        let mut cache = JitCache::new();
        let a = GuestAddr::new(0x1000);
        let b = GuestAddr::new(0x2000);
        let c = GuestAddr::new(0x3000);
        cache.insert(a, branch(a, b));
        cache.insert(c, branch(c, b));
        assert!(cache.invalidate_block(c));
        cache.insert(b, branch(b, b));
        assert_eq!(cache.incoming_edges[&b], HashSet::from([a, b]));
        assert!(cache.pending_callers.is_empty());
        assert_eq!(cache.invalidate_page(2), 1);
        assert_eq!(cache.pending_callers[&b], HashSet::from([a]));
        cache.insert(b, branch(b, a));
        cache.resolve_chaining_for(b);
        assert_eq!(cache.outgoing_edges[&a], vec![b]);
        assert_eq!(cache.outgoing_edges[&b], vec![a]);
        assert!(cache.pending_callers.is_empty());
        cache.clear();
        assert!(cache.pending_callers.is_empty());
    }

    #[test]
    fn promotion_replaces_resolved_and_pending_edges() {
        let mut cache = JitCache::new();
        let a = GuestAddr::new(0x1000);
        let b = GuestAddr::new(0x2000);
        let c = GuestAddr::new(0x3000);
        let ptr = HostCodePtr(std::ptr::dangling());
        cache.insert(a, branch(a, b));
        cache.insert_superblock(a, branch(a, c), ptr);
        cache.insert(b, branch(b, a));
        assert!(!cache.incoming_edges.contains_key(&b));
        cache.insert(c, branch(c, b));
        assert_eq!(cache.outgoing_edges[&a], vec![c]);
        cache.insert_superblock(a, branch(a, b), ptr);
        assert!(!cache.incoming_edges.contains_key(&c));
        assert_eq!(cache.outgoing_edges[&a], vec![b]);
        assert_eq!(cache.incoming_edges[&a], HashSet::from([b]));
    }

    #[test]
    fn test_jit_cache_chaining() {
        let mut cache = JitCache::new();

        // Block A at 0x1000 jumps to Block B at 0x1020
        let block_a = CompiledBlock {
            guest_entry: GuestAddr::new(0x1000),
            is_thumb: false,
            code_bytes: vec![0; 16],
            inst_count: 3,
            guest_byte_size: 16,
            patch_sites: vec![PatchSite {
                byte_offset: 12,
                target: PatchTarget::Direct(GuestAddr::new(0x1020)),
            }],
            exit: BlockExit::Direct(GuestAddr::new(0x1020)),
        };

        // Insert Block A (Block B not yet in cache)
        cache.insert(GuestAddr::new(0x1000), block_a);
        assert_eq!(cache.chained_jumps, 0);

        // Block B at 0x1020
        let block_b = CompiledBlock {
            guest_entry: GuestAddr::new(0x1020),
            is_thumb: false,
            code_bytes: vec![0; 16],
            inst_count: 2,
            guest_byte_size: 16,
            patch_sites: vec![],
            exit: BlockExit::Direct(GuestAddr::new(0x1040)),
        };

        // Insert Block B -> should automatically resolve incoming edge from Block A!
        cache.insert(GuestAddr::new(0x1020), block_b);
        assert!(cache.chained_jumps >= 1);
        assert!(cache.outgoing_edges.get(&GuestAddr::new(0x1000)).unwrap().contains(&GuestAddr::new(0x1020)));
        assert!(cache.incoming_edges.get(&GuestAddr::new(0x1020)).unwrap().contains(&GuestAddr::new(0x1000)));
    }

    #[test]
    fn test_jit_cache_smc_range_and_unchaining() {
        let mut cache = JitCache::new();

        let block_a = CompiledBlock {
            guest_entry: GuestAddr::new(0x2000),
            is_thumb: false,
            code_bytes: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            inst_count: 4,
            guest_byte_size: 16,
            patch_sites: vec![PatchSite {
                byte_offset: 12,
                target: PatchTarget::Direct(GuestAddr::new(0x2030)),
            }],
            exit: BlockExit::Direct(GuestAddr::new(0x2030)),
        };

        let block_b = CompiledBlock {
            guest_entry: GuestAddr::new(0x2030),
            is_thumb: false,
            code_bytes: vec![20; 16],
            inst_count: 4,
            guest_byte_size: 16,
            patch_sites: vec![],
            exit: BlockExit::Direct(GuestAddr::new(0x2080)),
        };

        let mut fake_jit_mem = vec![0u8; 64];
        let ptr_a = HostCodePtr(fake_jit_mem.as_mut_ptr());

        cache.insert_committed(GuestAddr::new(0x2000), block_a, ptr_a);
        cache.insert(GuestAddr::new(0x2030), block_b);

        assert_eq!(cache.count(), 2);
        assert!(cache.is_code_page(0x2000 >> 12));
        assert!(cache.outgoing_edges.get(&GuestAddr::new(0x2000)).unwrap().contains(&GuestAddr::new(0x2030)));

        // Now guest modifies code at 0x2034 (inside Block B: 0x2030..0x2040)
        let invalidated = cache.invalidate_range(GuestAddr::new(0x2034), 4);
        assert_eq!(invalidated, 1);
        assert_eq!(cache.count(), 1);
        assert!(cache.lookup(GuestAddr::new(0x2030)).is_none());
        assert!(cache.lookup(GuestAddr::new(0x2000)).is_some());

        // Verify incoming edges to 0x2030 were cleared and outgoing edge from 0x2000 was removed
        assert!(cache.incoming_edges.get(&GuestAddr::new(0x2030)).is_none());
        assert!(cache.outgoing_edges.get(&GuestAddr::new(0x2000)).unwrap().is_empty());
    }

    #[test]
    fn test_jit_cache_unchain_with_pool_and_thumb_target() {
        let mut pool = JitPool::new();
        let mut cache = JitCache::new();

        let orig_bytes = vec![0x11u8, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD];
        let committed = pool.commit_block(&orig_bytes).unwrap();
        let block_a = CompiledBlock {
            guest_entry: GuestAddr::new(0x3000),
            is_thumb: false,
            code_bytes: orig_bytes.clone(),
            inst_count: 1,
            guest_byte_size: 4,
            patch_sites: vec![PatchSite {
                byte_offset: 4,
                // Thumb branch target has bit 0 set
                target: PatchTarget::Direct(GuestAddr::new(0x3021)),
            }],
            exit: BlockExit::Direct(GuestAddr::new(0x3021)),
        };
        let block_b = CompiledBlock {
            guest_entry: GuestAddr::new(0x3020),
            is_thumb: true,
            code_bytes: vec![0; 8],
            inst_count: 1,
            guest_byte_size: 4,
            patch_sites: vec![],
            exit: BlockExit::Direct(GuestAddr::new(0x3040)),
        };

        cache.insert_committed(GuestAddr::new(0x3000), block_a, committed.code_ptr);
        cache.insert(GuestAddr::new(0x3020), block_b);
        assert!(cache.incoming_edges.get(&GuestAddr::new(0x3020)).unwrap().contains(&GuestAddr::new(0x3000)));

        // Overwrite stub word at +4 as if chained, then unchain safely via pool
        unsafe {
            pool.patch_code(committed.code_ptr.0, 4, |slice| {
                slice.copy_from_slice(&[0x00, 0x00, 0x00, 0x14]);
            });
        }
        let n = cache.invalidate_range_with_pool(GuestAddr::new(0x3020), 4, &mut pool);
        assert_eq!(n, 1);
        assert_eq!(cache.unchained_jumps, 1);
        let restored = unsafe { std::slice::from_raw_parts(committed.code_ptr.0.add(4), 4) };
        assert_eq!(restored, &[0xAA, 0xBB, 0xCC, 0xDD]);
    }
}
