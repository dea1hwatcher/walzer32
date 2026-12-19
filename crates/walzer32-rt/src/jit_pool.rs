/// JitPool — manages a growable pool of executable JIT code inside contiguous regions.
///
/// Each compiled block is appended into the current 64 KB page; when the page is
/// full the next page of the same region is used. All pages of a region live
/// inside one contiguous executable mapping (`JitRegion`), so AArch64 direct
/// branches between any two blocks of the region stay within encoding range and
/// can be chained. When a region fills up a new region is allocated; blocks in
/// different regions simply do not chain directly.
///
/// Once committed, a block's code is immutable. If a block ever needs
/// re-compilation the old allocation is kept (pages are never partially freed)
/// and the new version gets a new slot — the JitCache entry is simply replaced.
///
/// On x86-64 dev-host (Windows) the region is a single PAGE_EXECUTE_READWRITE
/// allocation; the actual `flush_icache` is a no-op there.

use crate::jit_memory::{JitRegion, PAGE_SIZE};

/// Address of a compiled block in the host process address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCodePtr(pub *const u8);

unsafe impl Send for HostCodePtr {}
unsafe impl Sync for HostCodePtr {}

/// Descriptor returned after committing a compiled block into the pool.
#[derive(Debug, Clone)]
pub struct CommittedBlock {
    /// Pointer to the start of the AArch64 machine code for this block.
    pub code_ptr: HostCodePtr,
    /// Byte length of the code.
    pub code_len: usize,
}

impl CommittedBlock {
    /// Cast to a C function pointer suitable for direct dispatch.
    ///
    /// # Safety
    /// The code at `code_ptr` must be valid AArch64 with the expected ABI.
    pub unsafe fn as_fn<F: Copy>(&self) -> F {
        let addr = self.code_ptr.0 as usize;
        unsafe { std::mem::transmute_copy(&addr) }
    }
}

/// Page allocation unit size: 64 KB gives ample room for many blocks per page
/// while keeping page bookkeeping small.
const POOL_PAGE_SIZE: usize = PAGE_SIZE * 16; // 64 KB

/// Size of one reserved region. Must stay within the reach of an AArch64 `B`
/// instruction (+/-128 MB) so that every pair of blocks inside it can chain.
const REGION_SIZE: usize = 128 * 1024 * 1024;

fn align_up(n: usize, align: usize) -> usize {
    (n + align - 1) & !(align - 1)
}

pub struct JitPool {
    /// Contiguous executable regions, oldest first; the last one receives appends.
    regions: Vec<JitRegion>,
    /// Offset of the page currently receiving appends inside the last region.
    page_start: usize,
    /// Bytes used in the current page.
    page_cursor: usize,
    /// Set when the current page was committed to RX and cannot be appended to
    /// (single-mapped fallback only).
    page_closed: bool,
    /// Number of 64 KB pages handed out so far.
    pages: usize,
    /// Total bytes of code committed.
    pub total_bytes: usize,
}

impl JitPool {
    pub fn new() -> Self {
        Self {
            regions: Vec::new(),
            page_start: 0,
            page_cursor: 0,
            page_closed: false,
            pages: 0,
            total_bytes: 0,
        }
    }

    /// Number of 64 KB pages handed out by the pool.
    pub fn page_count(&self) -> usize {
        self.pages
    }

    /// Total bytes of compiled machine code currently allocated in the pool
    pub fn allocated_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Lowest and highest executable addresses currently mapped (diagnostics).
    pub fn rx_span(&self) -> Option<(usize, usize)> {
        let mut lo = usize::MAX;
        let mut hi = 0usize;
        for region in &self.regions {
            let base = region.rx_base() as usize;
            lo = lo.min(base);
            hi = hi.max(base + region.size());
        }
        (hi > 0).then_some((lo, hi))
    }

    fn open_new_page(&mut self) -> std::io::Result<()> {
        let region = self.regions.last().expect("region allocated");
        if !region.is_dual_mapped() && self.page_cursor > 0 && !self.page_closed {
            region.commit_range(self.page_start + self.page_cursor)?;
        }
        self.page_start = align_up(self.page_start + self.page_cursor, POOL_PAGE_SIZE);
        self.page_cursor = 0;
        self.page_closed = false;
        self.pages += 1;
        Ok(())
    }

    /// Commit `code_bytes` into an executable page and return a descriptor.
    pub fn commit_block(&mut self, code_bytes: &[u8]) -> std::io::Result<CommittedBlock> {
        let needed = code_bytes.len();

        loop {
            if self.regions.is_empty() {
                let size = REGION_SIZE.max(align_up(needed.max(PAGE_SIZE), PAGE_SIZE));
                self.regions.push(JitRegion::allocate(size)?);
                self.pages += 1;
            }

            // A full page, a closed (single-mapped, committed) page, or a block
            // that does not fit next to the current one starts a fresh page.
            if self.page_closed
                || (self.page_cursor > 0 && self.page_cursor + needed > POOL_PAGE_SIZE)
            {
                self.open_new_page()?;
            }

            let region = self.regions.last().unwrap();
            let offset = self.page_start + self.page_cursor;
            if offset.checked_add(needed).is_none_or(|end| end > region.size()) {
                // Region exhausted: finish the current page and start another region.
                if !region.is_dual_mapped() && self.page_cursor > 0 && !self.page_closed {
                    region.commit_range(self.page_start + self.page_cursor)?;
                }
                let size = REGION_SIZE.max(align_up(needed.max(PAGE_SIZE), PAGE_SIZE));
                self.regions.push(JitRegion::allocate(size)?);
                self.page_start = 0;
                self.page_cursor = 0;
                self.page_closed = false;
                self.pages += 1;
                continue;
            }

            let region = self.regions.last_mut().unwrap();
            if !region.write_at(offset, code_bytes) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "JIT region write failed",
                ));
            }
            let code_ptr = HostCodePtr(unsafe { region.rx_base().add(offset) });
            self.page_cursor += needed;
            self.total_bytes += needed;
            return Ok(CommittedBlock {
                code_ptr,
                code_len: needed,
            });
        }
    }

    /// Forcibly commit the current (partially filled) page to R+X if it cannot accept
    /// live appends while remaining executable. Call this before dispatching any block in the pool.
    pub fn flush_current(&mut self) -> std::io::Result<()> {
        if let Some(region) = self.regions.last() {
            if !region.is_dual_mapped() && self.page_cursor > 0 && !self.page_closed {
                region.commit_range(self.page_start + self.page_cursor)?;
                self.page_closed = true;
            }
        }
        Ok(())
    }

    /// Patches machine code at the given executable host address using dual mapping or W^X toggling
    /// # Safety
    /// host_rx_ptr must point to an executable JIT block allocated by this pool.
    pub unsafe fn patch_code(
        &mut self,
        host_rx_ptr: *const u8,
        byte_offset: usize,
        patch_fn: impl FnOnce(&mut [u8]),
    ) -> bool {
        for region in &self.regions {
            if region.contains(host_rx_ptr) {
                return unsafe { region.patch_bytes(host_rx_ptr, byte_offset, 4, patch_fn) };
            }
        }
        false
    }
}

impl Default for JitPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jit_pool_packs_blocks_across_flushes() {
        let mut pool = JitPool::new();
        let block = [0u8; 256];

        let first = pool.commit_block(&block).unwrap();
        pool.flush_current().unwrap();
        let second = pool.commit_block(&block).unwrap();
        pool.flush_current().unwrap();

        assert_eq!(pool.allocated_bytes(), 512);
        assert_eq!(pool.page_count(), 1);
        assert_eq!(
            (second.code_ptr.0 as usize) - (first.code_ptr.0 as usize),
            block.len()
        );
    }

    #[test]
    fn test_jit_pool_pages_and_patches_stay_contiguous() {
        let mut pool = JitPool::new();
        let block = [0xAAu8; 1024];
        let mut first_ptr = None;
        let mut last_ptr = None;
        // 64 blocks of 1 KB = 64 KB -> exactly one page; the next block opens page two.
        for _ in 0..65 {
            let committed = pool.commit_block(&block).unwrap();
            let ptr = committed.code_ptr.0 as usize;
            first_ptr.get_or_insert(ptr);
            last_ptr = Some(ptr);
        }
        assert_eq!(pool.page_count(), 2);
        let span = last_ptr.unwrap() - first_ptr.unwrap();
        assert_eq!(span, 64 * 1024);

        // Patching the first block reaches the same mapping.
        let first = HostCodePtr(first_ptr.unwrap() as *const u8);
        let ok = unsafe {
            pool.patch_code(first.0, 0, |slice| {
                slice.copy_from_slice(&0x1122_3344u32.to_le_bytes());
            })
        };
        assert!(ok);
        let read_back = unsafe { *(first.0 as *const u32) };
        assert_eq!(read_back, 0x1122_3344);
    }
}
