use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use thiserror::Error;
use walzer32_core::{CpuState, Cpsr, GuestAddr, Memory, MemoryError, Reg};
use walzer32_emitter_a64::{A64Compiler, PatchTarget};
use walzer32_interp::{InterpError, Interpreter, StepResult};
use walzer32_ir::{Lifter, SuperblockOptimizer, TraceBuilder};
use crate::cache::{DispatchHit, JitCache, ThreadDispatch};
use crate::futex::{FutexError, FutexManager};
use crate::jit_pool::JitPool;
use crate::syscall::{futex_op, nr, SyscallArgs};

/// Captured child thread parameters from ARM32 `SYS_clone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingClone {
    pub child_tid: u32,
    pub flags: u32,
    pub child_stack: u32,
    pub parent_tid_ptr: u32,
    pub tls_ptr: u32,
    pub child_tid_ptr: u32,
    pub child_pc: u32,
    pub child_cpsr: Cpsr,
}

/// Shared JIT translation cache and executable memory pool across guest threads.
pub struct SharedJit {
    pub cache: RwLock<JitCache>,
    pub pool: Mutex<JitPool>,
}

impl SharedJit {
    pub fn new(mut cache: JitCache, mut pool: JitPool) -> Self {
        // Once shared, readers may dispatch without locking the pool. Publish
        // only executable pages, including blocks compiled before promotion.
        if pool.flush_current().is_err() {
            cache.clear();
        }
        Self {
            cache: RwLock::new(cache),
            pool: Mutex::new(pool),
        }
    }
}

#[derive(Error, Debug)]
pub enum EngineError {
    #[error("Memory error: {0}")]
    Memory(#[from] MemoryError),
    #[error("Interpreter error: {0}")]
    Interp(#[from] InterpError),
    #[error("Execution trapped: {0}")]
    Trap(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineStepResult {
    Continue,
    Syscall(SyscallArgs),
    Halted { exit_code: u32 },
    Breakpoint { imm: u16 },
}

pub trait SyscallHandler: Send {
    fn handle_syscall(
        &mut self,
        args: SyscallArgs,
        cpu: &mut CpuState,
        mem: &mut dyn Memory,
    ) -> Result<Option<u32>, EngineError>;

    fn vfs(&self) -> Option<&crate::vfs::VirtualFileSystem> {
        None
    }

    fn vfs_mut(&mut self) -> Option<&mut crate::vfs::VirtualFileSystem> {
        None
    }

    fn set_mmap_base(&mut self, _base: GuestAddr) {}

    fn set_mmap_bounds(&mut self, base: GuestAddr, _limit: GuestAddr) {
        self.set_mmap_base(base);
    }

    fn mmap_limit(&self) -> GuestAddr {
        GuestAddr::new(0xFFFF_F000)
    }

    fn signal_state(&self) -> Option<&crate::signals::SignalState> {
        None
    }

    fn signal_state_mut(&mut self) -> Option<&mut crate::signals::SignalState> {
        None
    }

    fn futex_manager(&self) -> Option<FutexManager> {
        None
    }

    fn set_futex_manager(&mut self, _futex: FutexManager) {}

    fn next_tid_counter(&self) -> Option<Arc<AtomicU32>> {
        None
    }

    fn shared_mmap_cursor(&self) -> Option<Arc<AtomicU32>> {
        None
    }

    fn enable_shared_mmap(&mut self) -> Option<Arc<AtomicU32>> {
        None
    }

    fn take_pending_clone(&mut self) -> Option<PendingClone> {
        None
    }

    fn has_pending_clone(&self) -> bool {
        false
    }
}

#[derive(Debug, Default)]
pub struct SynthFdState {
    pub next_fd: u32,
    pub timerfds: std::collections::HashMap<u32, (u32, u32, u32, u32, u32)>,
    pub eventfds: std::collections::HashMap<u32, (u64, u32)>,
}

impl SynthFdState {
    /// Dedicated high FD band avoids colliding with `VirtualFileSystem` descriptors (`3..`).
    const SYNTH_FD_BASE: u32 = 0x4000_0000;

    fn alloc_fd(&mut self) -> u32 {
        if self.next_fd < Self::SYNTH_FD_BASE {
            self.next_fd = Self::SYNTH_FD_BASE;
        }
        let fd = self.next_fd;
        self.next_fd = self.next_fd.wrapping_add(1).max(Self::SYNTH_FD_BASE);
        fd
    }

    fn contains(&self, fd: u32) -> bool {
        self.timerfds.contains_key(&fd) || self.eventfds.contains_key(&fd)
    }

    fn close(&mut self, fd: u32) -> bool {
        self.timerfds.remove(&fd).is_some() || self.eventfds.remove(&fd).is_some()
    }
}

fn validate_arm_timespec(sec: u32, nsec: u32) -> bool {
    (sec as i32) >= 0 && nsec < 1_000_000_000
}

/// Linux ARM32 kernel user helper page (`arch/arm/kernel/entry-armv.S`).
pub const KUSER_PAGE_ADDR: u32 = 0xFFFF_0000;
pub const KUSER_MEMORY_BARRIER_ADDR: u32 = 0xFFFF_0FA0;
pub const KUSER_CMPXCHG_ADDR: u32 = 0xFFFF_0FC0;
pub const KUSER_GET_TLS_ADDR: u32 = 0xFFFF_0FE0;
pub const KUSER_HELPER_VERSION_ADDR: u32 = 0xFFFF_0FFC;
pub const KUSER_HELPER_VERSION: u32 = 3;

/// Maps and populates the Linux ARM32 `kuser_helpers` page (`0xFFFF_0000..0xFFFF_1000`)
/// as `PROT_READ | PROT_EXEC`. Call only when the guest memory arena covers `0xFFFF_0000`.
pub fn install_kuser_helpers(mem: &mut dyn Memory) -> Result<(), walzer32_core::MemoryError> {
    let page = GuestAddr::new(KUSER_PAGE_ADDR);
    mem.commit_range(page, 0x1000)?;
    mem.mprotect(page, 0x1000, 0x3)?; // PROT_READ | PROT_WRITE while populating

    let write_words = |m: &mut dyn Memory, addr: u32, words: &[u32]| -> Result<(), walzer32_core::MemoryError> {
        let base = GuestAddr::new(addr);
        for (i, &w) in words.iter().enumerate() {
            m.write_u32(base.add((i * 4) as u32), w)?;
        }
        Ok(())
    };

    // __kuser_memory_barrier: dmb ish; bx lr
    write_words(mem, KUSER_MEMORY_BARRIER_ADDR, &[0xF57F_F05B, 0xE12F_FF1E])?;
    // __kuser_cmpxchg(oldval=r0, newval=r1, ptr=r2) -> r0=0 on success, -1 on mismatch
    write_words(
        mem,
        KUSER_CMPXCHG_ADDR,
        &[
            0xE192_3F9F, // 1: ldrex r3, [r2]
            0xE053_3000, //    subs r3, r3, r0
            0x0182_3F91, //    strexeq r3, r1, [r2]
            0x0333_0001, //    teqeq r3, #1
            0x0AFF_FFFA, //    beq 1b
            0xE273_0000, //    rsbs r0, r3, #0
            0xE12F_FF1E, //    bx lr
        ],
    )?;
    // __kuser_get_tls: mrc p15, 0, r0, c13, c0, 3; bx lr
    write_words(mem, KUSER_GET_TLS_ADDR, &[0xEE1D_0F70, 0xE12F_FF1E])?;
    mem.write_u32(GuestAddr::new(KUSER_HELPER_VERSION_ADDR), KUSER_HELPER_VERSION)?;

    mem.mprotect(page, 0x1000, 0x5)?; // PROT_READ | PROT_EXEC
    Ok(())
}

fn current_host_tid() -> i32 {
    #[cfg(unix)]
    unsafe {
        libc::syscall(libc::SYS_gettid) as i32
    }
    #[cfg(not(unix))]
    {
        1
    }
}

struct BorrowerTidGuard<'a> {
    signal_state: &'a mut crate::signals::SignalState,
}

impl<'a> BorrowerTidGuard<'a> {
    fn enter(signal_state: &'a mut crate::signals::SignalState) -> Self {
        signal_state.set_active_borrower_tid(current_host_tid());
        Self { signal_state }
    }
}

impl Drop for BorrowerTidGuard<'_> {
    fn drop(&mut self) {
        self.signal_state.set_active_borrower_tid(0);
    }
}

pub struct DefaultSyscallHandler {
    pub stdout_capture: Vec<u8>,
    pub futex: FutexManager,
    pub tid: u32,
    pub next_tid: Arc<AtomicU32>,
    pub clear_child_tid: Option<GuestAddr>,
    pub pending_clone: Option<PendingClone>,
    pub shared_mmap: Option<Arc<AtomicU32>>,
    pub vfs: crate::vfs::VirtualFileSystem,
    pub brk: u32,
    pub mmap_current: GuestAddr,
    pub mmap_limit: GuestAddr,
    pub signal_state: crate::signals::SignalState,
    pub synth_fds: SynthFdState,
}

impl Default for DefaultSyscallHandler {
    fn default() -> Self {
        Self::new_inner(
            FutexManager::new(),
            1000,
            Arc::new(AtomicU32::new(1001)),
            None,
            None,
            crate::vfs::VirtualFileSystem::new(),
            0x7800_0000,
        )
    }
}

impl DefaultSyscallHandler {
    fn new_inner(
        futex: FutexManager,
        tid: u32,
        next_tid: Arc<AtomicU32>,
        shared_mmap: Option<Arc<AtomicU32>>,
        clear_child_tid: Option<GuestAddr>,
        vfs: crate::vfs::VirtualFileSystem,
        mmap_val: u32,
    ) -> Self {
        Self {
            stdout_capture: Vec::new(),
            futex,
            tid,
            next_tid,
            clear_child_tid,
            pending_clone: None,
            shared_mmap,
            vfs,
            brk: 0x4000_0000,
            mmap_current: GuestAddr::new(mmap_val),
            mmap_limit: GuestAddr::new(0xFFFF_F000),
            signal_state: crate::signals::SignalState::new(),
            synth_fds: SynthFdState::default(),
        }
    }

    pub fn with_futex(futex: FutexManager, tid: u32) -> Self {
        Self::new_inner(
            futex,
            tid,
            Arc::new(AtomicU32::new(tid.saturating_add(1).max(1001))),
            None,
            None,
            crate::vfs::VirtualFileSystem::new(),
            0x7800_0000,
        )
    }

    pub fn with_vfs(vfs: crate::vfs::VirtualFileSystem) -> Self {
        Self::new_inner(
            FutexManager::new(),
            1000,
            Arc::new(AtomicU32::new(1001)),
            None,
            None,
            vfs,
            0x7800_0000,
        )
    }

    pub fn for_child_thread(
        futex: FutexManager,
        tid: u32,
        next_tid: Arc<AtomicU32>,
        shared_mmap: Option<Arc<AtomicU32>>,
        clear_child_tid: Option<GuestAddr>,
    ) -> Self {
        Self::for_child_thread_with_vfs(
            futex,
            tid,
            next_tid,
            shared_mmap,
            clear_child_tid,
            crate::vfs::VirtualFileSystem::new(),
        )
    }

    pub fn for_child_thread_with_vfs(
        futex: FutexManager,
        tid: u32,
        next_tid: Arc<AtomicU32>,
        shared_mmap: Option<Arc<AtomicU32>>,
        clear_child_tid: Option<GuestAddr>,
        vfs: crate::vfs::VirtualFileSystem,
    ) -> Self {
        let mmap_val = shared_mmap
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0x7100_0000);
        Self::new_inner(futex, tid, next_tid, shared_mmap, clear_child_tid, vfs, mmap_val)
    }

    fn alloc_mmap_region(&mut self, aligned_len: usize) -> Option<GuestAddr> {
        let len_u32 = u32::try_from(aligned_len).ok()?;
        let limit = self.mmap_limit.as_u32();
        if let Some(cursor) = &self.shared_mmap {
            let mut allocated = None;
            let res = cursor.try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                let page = (cur + 0xFFF) & !0xFFF;
                let end = page.checked_add(len_u32)?;
                if end > limit {
                    return None;
                }
                allocated = Some(GuestAddr::new(page));
                Some(end)
            });
            if res.is_ok() {
                if let Some(addr) = allocated {
                    self.mmap_current = addr.add(len_u32);
                    return Some(addr);
                }
            }
            None
        } else {
            let page = (self.mmap_current.as_u32() + 0xFFF) & !0xFFF;
            let end = page.checked_add(len_u32)?;
            if end > limit {
                return None;
            }
            self.mmap_current = GuestAddr::new(end);
            Some(GuestAddr::new(page))
        }
    }
}

fn write_utsname(mem: &mut dyn Memory, addr: GuestAddr) -> Result<(), walzer32_core::MemoryError> {
    let mut bytes = [0u8; 390];
    let fill = |slice: &mut [u8], s: &str| {
        let b = s.as_bytes();
        let len = b.len().min(64);
        slice[..len].copy_from_slice(&b[..len]);
        slice[len] = 0;
    };
    fill(&mut bytes[0..65], "Linux");
    fill(&mut bytes[65..130], "localhost");
    fill(&mut bytes[130..195], "4.14.180-walzer32");
    fill(&mut bytes[195..260], "#1 SMP PREEMPT 2026");
    fill(&mut bytes[260..325], "armv7l");
    fill(&mut bytes[325..390], "localdomain");
    mem.write_bytes(addr, &bytes)
}

impl SyscallHandler for DefaultSyscallHandler {
    fn handle_syscall(
        &mut self,
        args: SyscallArgs,
        cpu: &mut CpuState,
        mem: &mut dyn Memory,
    ) -> Result<Option<u32>, EngineError> {
        match args.nr {
            nr::EXIT | nr::EXIT_GROUP => {
                if let Some(ctid) = self.clear_child_tid.take() {
                    let _ = mem.write_u32(ctid, 0);
                    self.futex.wake(ctid, 1);
                }
                // Exit with code in arg0
                Ok(Some(args.arg0))
            }
            nr::SET_TID_ADDRESS => {
                let ctid = GuestAddr::new(args.arg0);
                self.clear_child_tid = if ctid.as_u32() != 0 { Some(ctid) } else { None };
                cpu.set_reg(Reg::R0, self.tid);
                Ok(None)
            }
            nr::CLONE => {
                const CLONE_PARENT_SETTID: u32 = 0x0010_0000;
                const CLONE_CHILD_SETTID: u32 = 0x0100_0000;
                let flags = args.arg0;
                let child_stack = args.arg1;
                let parent_tid_ptr = args.arg2;
                let tls_ptr = args.arg3;
                let child_tid_ptr = args.arg4;
                let child_tid = self.next_tid.fetch_add(1, Ordering::Relaxed);
                if (flags & CLONE_PARENT_SETTID) != 0 && parent_tid_ptr != 0 {
                    let _ = mem.write_u32(GuestAddr::new(parent_tid_ptr), child_tid);
                }
                if (flags & CLONE_CHILD_SETTID) != 0 && child_tid_ptr != 0 {
                    let _ = mem.write_u32(GuestAddr::new(child_tid_ptr), child_tid);
                }
                self.pending_clone = Some(PendingClone {
                    child_tid,
                    flags,
                    child_stack,
                    parent_tid_ptr,
                    tls_ptr,
                    child_tid_ptr,
                    child_pc: cpu.pc().as_u32(),
                    child_cpsr: cpu.cpsr,
                });
                cpu.set_reg(Reg::R0, child_tid);
                Ok(None)
            }
            nr::WRITE => {
                // write(fd, buf, count)
                let fd = args.arg0;
                let buf_addr = GuestAddr::new(args.arg1);
                let count = args.arg2 as usize;

                if fd == 1 || fd == 2 {
                    // stdout / stderr
                    let mut data = vec![0u8; count];
                    if mem.read_bytes(buf_addr, &mut data).is_ok() {
                        self.stdout_capture.extend_from_slice(&data);
                    }
                }
                cpu.set_reg(Reg::R0, count as u32);
                Ok(None)
            }
            nr::GETPID => {
                cpu.set_reg(Reg::R0, 1000);
                Ok(None)
            }
            nr::GETTID => {
                cpu.set_reg(Reg::R0, self.tid);
                Ok(None)
            }
            nr::ARM_SET_TLS => {
                cpu.tls_ptr = args.arg0;
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::ARM_CACHE_FLUSH => {
                // ARM Linux cacheflush syscall: arg0 = start, arg1 = end, arg2 = flags
                // Success returns 0
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::OPEN => {
                let path_addr = GuestAddr::new(args.arg0);
                let flags = args.arg1;
                match crate::vfs::read_cstring_from_mem(mem, path_addr, 4096) {
                    Ok(path) => match self.vfs.open(&path, flags) {
                        Ok(fd) => cpu.set_reg(Reg::R0, fd),
                        Err(err) => cpu.set_reg(Reg::R0, err as u32),
                    },
                    Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32), // -EFAULT
                }
                Ok(None)
            }
            nr::OPENAT => {
                let dirfd = args.arg0 as i32;
                let path_addr = GuestAddr::new(args.arg1);
                let flags = args.arg2;
                match crate::vfs::read_cstring_from_mem(mem, path_addr, 4096) {
                    Ok(path) => match self.vfs.openat(dirfd, &path, flags) {
                        Ok(fd) => cpu.set_reg(Reg::R0, fd),
                        Err(err) => cpu.set_reg(Reg::R0, err as u32),
                    },
                    Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32), // -EFAULT
                }
                Ok(None)
            }
            nr::CLOSE => {
                let fd = args.arg0;
                if self.synth_fds.close(fd) {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    match self.vfs.close(fd) {
                        Ok(()) => cpu.set_reg(Reg::R0, 0),
                        Err(err) => cpu.set_reg(Reg::R0, err as u32),
                    }
                }
                Ok(None)
            }
            nr::READ => {
                let fd = args.arg0;
                let buf_addr = GuestAddr::new(args.arg1);
                let count = args.arg2 as usize;
                if self.synth_fds.contains(fd) {
                    if count < 8 {
                        cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                        return Ok(None);
                    }
                    if let Some((counter, flags)) = self.synth_fds.eventfds.get_mut(&fd) {
                        const EFD_SEMAPHORE: u32 = 1;
                        const EFD_NONBLOCK: u32 = 0x0000_0800;
                        if *counter == 0 {
                            let err = if (*flags & EFD_NONBLOCK) != 0 { -11i32 } else { 0 };
                            cpu.set_reg(Reg::R0, err as u32);
                        } else {
                            let val = if (*flags & EFD_SEMAPHORE) != 0 {
                                *counter -= 1;
                                1u64
                            } else {
                                let v = *counter;
                                *counter = 0;
                                v
                            };
                            if mem.write_bytes(buf_addr, &val.to_le_bytes()).is_ok() {
                                cpu.set_reg(Reg::R0, 8);
                            } else {
                                cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                            }
                        }
                    } else if self.synth_fds.timerfds.contains_key(&fd) {
                        if mem.write_bytes(buf_addr, &1u64.to_le_bytes()).is_ok() {
                            cpu.set_reg(Reg::R0, 8);
                        } else {
                            cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                        }
                    }
                    return Ok(None);
                }
                if fd >= 3 {
                    const CHUNK_SIZE: usize = 64 * 1024;
                    let mut temp = vec![0u8; count.min(CHUNK_SIZE)];
                    let mut total_read = 0usize;
                    let mut err_ret = None;
                    let _borrower = BorrowerTidGuard::enter(&mut self.signal_state);
                    while total_read < count {
                        let to_read = (count - total_read).min(CHUNK_SIZE);
                        match self.vfs.read(fd, &mut temp[..to_read]) {
                            Ok(0) => break,
                            Ok(n) => {
                                if mem.write_bytes(buf_addr.add(total_read as u32), &temp[..n]).is_err() {
                                    err_ret = Some((-14i32) as u32); // -EFAULT
                                    break;
                                }
                                total_read += n;
                                if n < to_read {
                                    break;
                                }
                            }
                            Err(err) => {
                                if total_read == 0 {
                                    err_ret = Some(err as u32);
                                }
                                break;
                            }
                        }
                    }
                    drop(_borrower);
                    cpu.set_reg(Reg::R0, err_ret.unwrap_or(total_read as u32));
                } else {
                    cpu.set_reg(Reg::R0, 0); // Stdin EOF
                }
                Ok(None)
            }
            nr::LSEEK => {
                let fd = args.arg0;
                let offset = (args.arg1 as i32) as i64;
                let whence = args.arg2 as i32;
                match self.vfs.seek(fd, offset, whence) {
                    Ok(pos) => cpu.set_reg(Reg::R0, pos as u32),
                    Err(err) => cpu.set_reg(Reg::R0, err as u32),
                }
                Ok(None)
            }
            nr::_LLSEEK => {
                let fd = args.arg0;
                let offset_high = args.arg1 as u64;
                let offset_low = args.arg2 as u64;
                let offset = ((offset_high << 32) | offset_low) as i64;
                let result_ptr = GuestAddr::new(args.arg3);
                let whence = args.arg4 as i32;
                match self.vfs.seek(fd, offset, whence) {
                    Ok(pos) => {
                        let bytes = pos.to_le_bytes();
                        if mem.write_bytes(result_ptr, &bytes).is_ok() {
                            cpu.set_reg(Reg::R0, 0);
                        } else {
                            cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                        }
                    }
                    Err(err) => cpu.set_reg(Reg::R0, err as u32),
                }
                Ok(None)
            }
            nr::FSTAT64 => {
                let fd = args.arg0;
                let statbuf_addr = GuestAddr::new(args.arg1);
                match self.vfs.fstat64(fd) {
                    Ok(st) => match st.write_to_memory(mem, statbuf_addr) {
                        Ok(()) => cpu.set_reg(Reg::R0, 0),
                        Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32), // -EFAULT
                    },
                    Err(err) => cpu.set_reg(Reg::R0, err as u32),
                }
                Ok(None)
            }
            nr::STAT64 | nr::LSTAT64 => {
                let path_addr = GuestAddr::new(args.arg0);
                let statbuf_addr = GuestAddr::new(args.arg1);
                match crate::vfs::read_cstring_from_mem(mem, path_addr, 4096) {
                    Ok(path) => match self.vfs.stat64(&path) {
                        Ok(st) => match st.write_to_memory(mem, statbuf_addr) {
                            Ok(()) => cpu.set_reg(Reg::R0, 0),
                            Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32), // -EFAULT
                        },
                        Err(err) => cpu.set_reg(Reg::R0, err as u32),
                    },
                    Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32), // -EFAULT
                }
                Ok(None)
            }
            nr::FSTATAT64 => {
                let path_addr = GuestAddr::new(args.arg1);
                let statbuf_addr = GuestAddr::new(args.arg2);
                match crate::vfs::read_cstring_from_mem(mem, path_addr, 4096) {
                    Ok(path) => match self.vfs.stat64(&path) {
                        Ok(st) => match st.write_to_memory(mem, statbuf_addr) {
                            Ok(()) => cpu.set_reg(Reg::R0, 0),
                            Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32), // -EFAULT
                        },
                        Err(err) => cpu.set_reg(Reg::R0, err as u32),
                    },
                    Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32), // -EFAULT
                }
                Ok(None)
            }
            nr::ACCESS => {
                let path_addr = GuestAddr::new(args.arg0);
                match crate::vfs::read_cstring_from_mem(mem, path_addr, 4096) {
                    Ok(path) => match self.vfs.stat64(&path) {
                        Ok(_) => cpu.set_reg(Reg::R0, 0),
                        Err(err) => cpu.set_reg(Reg::R0, err as u32),
                    },
                    Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32),
                }
                Ok(None)
            }
            nr::FACCESSAT => {
                let path_addr = GuestAddr::new(args.arg1);
                match crate::vfs::read_cstring_from_mem(mem, path_addr, 4096) {
                    Ok(path) => match self.vfs.stat64(&path) {
                        Ok(_) => cpu.set_reg(Reg::R0, 0),
                        Err(err) => cpu.set_reg(Reg::R0, err as u32),
                    },
                    Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32),
                }
                Ok(None)
            }
            nr::BRK => {
                let req_brk = args.arg0;
                if req_brk == 0 || req_brk < self.brk {
                    cpu.set_reg(Reg::R0, self.brk);
                } else {
                    if req_brk > self.brk {
                        let _ = mem.commit_range(GuestAddr::new(self.brk), (req_brk - self.brk) as usize);
                    }
                    self.brk = req_brk;
                    cpu.set_reg(Reg::R0, self.brk);
                }
                Ok(None)
            }
            nr::UNAME => {
                let addr = GuestAddr::new(args.arg0);
                match write_utsname(mem, addr) {
                    Ok(()) => cpu.set_reg(Reg::R0, 0),
                    Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32), // -EFAULT
                }
                Ok(None)
            }
            nr::FUTEX => {
                let uaddr = GuestAddr::new(args.arg0);
                let raw_op = args.arg1;
                let op = raw_op & !(futex_op::PRIVATE_FLAG | futex_op::CLOCK_REALTIME_FLAG);
                let val = args.arg2;
                match op {
                    futex_op::WAIT | futex_op::WAIT_BITSET => {
                        let timeout = if args.arg3 != 0 {
                            let ts_addr = GuestAddr::new(args.arg3);
                            let tv_sec = mem.read_u32(ts_addr).ok().map(|v| v as i32);
                            let tv_nsec = mem.read_u32(ts_addr.add(4)).ok().map(|v| v as i32);
                            match (tv_sec, tv_nsec) {
                                (Some(s), Some(ns)) if s >= 0 && (0..1_000_000_000).contains(&ns) => {
                                    let dur = std::time::Duration::new(s as u64, ns as u32);
                                    if op == futex_op::WAIT_BITSET && (raw_op & futex_op::CLOCK_REALTIME_FLAG) != 0 {
                                        let now = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .unwrap_or_default();
                                        Some(dur.saturating_sub(now))
                                    } else {
                                        Some(dur)
                                    }
                                }
                                (Some(_), Some(_)) => {
                                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                                    return Ok(None);
                                }
                                _ => {
                                    cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                                    return Ok(None);
                                }
                            }
                        } else {
                            None
                        };
                        let futex_res = {
                            let _borrower = BorrowerTidGuard::enter(&mut self.signal_state);
                            self.futex.wait(mem, uaddr, val, timeout)
                        };
                        match futex_res {
                            Ok(()) => cpu.set_reg(Reg::R0, 0),
                            Err(FutexError::WouldBlock) => cpu.set_reg(Reg::R0, (-11i32) as u32),
                            Err(FutexError::TimedOut) => cpu.set_reg(Reg::R0, (-110i32) as u32),
                            Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32),
                        }
                    }
                    futex_op::WAKE | futex_op::WAKE_BITSET => {
                        let woken = self.futex.wake(uaddr, val);
                        cpu.set_reg(Reg::R0, woken);
                    }
                    futex_op::REQUEUE | futex_op::CMP_REQUEUE => {
                        let uaddr2 = GuestAddr::new(args.arg4);
                        let requeue_count = args.arg3;
                        let woken = self.futex.requeue(uaddr, val, requeue_count, uaddr2);
                        cpu.set_reg(Reg::R0, woken);
                    }
                    _ => {
                        cpu.set_reg(Reg::R0, (-38i32) as u32);
                    }
                }
                Ok(None)
            }
            nr::MPROTECT => {
                let addr = GuestAddr::new(args.arg0);
                let len = args.arg1 as usize;
                let prot = args.arg2;
                let page_addr = GuestAddr::new(addr.as_u32() & !0xFFF);
                let page_offset = (addr.as_u32() & 0xFFF) as usize;
                let aligned_len = (len + page_offset + 0xFFF) & !0xFFF;
                match mem.mprotect(page_addr, aligned_len, prot) {
                    Ok(()) => cpu.set_reg(Reg::R0, 0),
                    Err(_) => cpu.set_reg(Reg::R0, (-12i32) as u32), // -ENOMEM
                }
                Ok(None)
            }
            nr::IOCTL => {
                let fd = args.arg0;
                let cmd = args.arg1;
                let arg = args.arg2;
                match self.vfs.ioctl(fd, cmd, arg, mem) {
                    Ok(val) => cpu.set_reg(Reg::R0, val),
                    Err(err) => cpu.set_reg(Reg::R0, (-err) as u32),
                }
                Ok(None)
            }
            nr::MEMFD_CREATE => {
                let name_addr = GuestAddr::new(args.arg0);
                let flags = args.arg1;
                let name = crate::vfs::read_cstring_from_mem(mem, name_addr, 256)
                    .unwrap_or_else(|_| "memfd".to_string());
                match self.vfs.create_memfd(&name, flags) {
                    Ok(fd) => cpu.set_reg(Reg::R0, fd),
                    Err(err) => cpu.set_reg(Reg::R0, (-err) as u32),
                }
                Ok(None)
            }
            nr::MMAP2 => {
                let req_addr = args.arg0;
                let len = args.arg1 as usize;
                let prot = args.arg2;
                let _flags = args.arg3;
                let fd = args.arg4;
                let _pgoff = args.arg5;

                let Some(aligned_len) = len.checked_add(0xFFF).map(|v| v & !0xFFF) else {
                    cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                    return Ok(None);
                };
                if aligned_len == 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                    return Ok(None);
                }
                let map_addr = if req_addr != 0 {
                    GuestAddr::new(req_addr)
                } else {
                    match self.alloc_mmap_region(aligned_len) {
                        Some(addr) => addr,
                        None => {
                            cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                            return Ok(None);
                        }
                    }
                };

                // Commit physical pages in ArenaMemory before copying ashmem or applying mprotect
                if aligned_len > 0 {
                    let _ = mem.commit_range(map_addr, aligned_len);
                }

                // If fd corresponds to an ashmem region, copy its initial data into guest memory
                if let Some(ashmem) = self.vfs.ashmem_regions.get(&fd) {
                    if let Ok(lock) = ashmem.data.lock() {
                        let copy_len = aligned_len.min(lock.len());
                        if copy_len > 0 {
                            let _ = mem.write_bytes(map_addr, &lock[..copy_len]);
                        }
                    }
                }

                let _ = mem.mprotect(map_addr, aligned_len, prot);
                cpu.set_reg(Reg::R0, map_addr.as_u32());
                Ok(None)
            }
            nr::MREMAP => {
                let old_addr = args.arg0;
                let old_size = args.arg1 as usize;
                let new_size = args.arg2 as usize;
                let flags = args.arg3;
                let fixed_addr = args.arg4;
                let allowed_flags = crate::syscall::mremap_flags::MREMAP_MAYMOVE
                    | crate::syscall::mremap_flags::MREMAP_FIXED;
                if (old_addr & 0xFFF) != 0 || old_size == 0 || new_size == 0 || (flags & !allowed_flags) != 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                    return Ok(None);
                }
                let (Some(old_aligned), Some(new_aligned)) = (
                    old_size.checked_add(0xFFF).map(|v| v & !0xFFF),
                    new_size.checked_add(0xFFF).map(|v| v & !0xFFF),
                ) else {
                    cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                    return Ok(None);
                };
                let want_fixed = (flags & crate::syscall::mremap_flags::MREMAP_FIXED) != 0;
                let may_move = (flags & crate::syscall::mremap_flags::MREMAP_MAYMOVE) != 0;
                if want_fixed && (!may_move || fixed_addr == 0 || (fixed_addr & 0xFFF) != 0) {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                    return Ok(None);
                }
                if !want_fixed && new_aligned <= old_aligned {
                    cpu.set_reg(Reg::R0, old_addr);
                    return Ok(None);
                }
                if !may_move {
                    cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                    return Ok(None);
                }
                let new_addr = if want_fixed {
                    GuestAddr::new(fixed_addr)
                } else {
                    match self.alloc_mmap_region(new_aligned) {
                        Some(addr) => addr,
                        None => {
                            cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                            return Ok(None);
                        }
                    }
                };
                if mem.commit_range(new_addr, new_aligned).is_err() {
                    cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                    return Ok(None);
                }
                const COPY_CHUNK: usize = 64 * 1024;
                let copy_len = old_aligned.min(new_aligned);
                let new_u32 = new_addr.as_u32();
                let overlap_forward = new_u32 > old_addr && (new_u32 - old_addr) < copy_len as u32;
                let mut buf = vec![0u8; copy_len.min(COPY_CHUNK)];
                if overlap_forward {
                    let mut remaining = copy_len;
                    while remaining > 0 {
                        let chunk = remaining.min(COPY_CHUNK);
                        let off = remaining - chunk;
                        if mem.read_bytes(GuestAddr::new(old_addr.wrapping_add(off as u32)), &mut buf[..chunk]).is_err()
                            || mem.write_bytes(new_addr.add(off as u32), &buf[..chunk]).is_err()
                        {
                            cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                            return Ok(None);
                        }
                        remaining = off;
                    }
                } else {
                    let mut copied = 0usize;
                    while copied < copy_len {
                        let chunk = (copy_len - copied).min(COPY_CHUNK);
                        if mem.read_bytes(GuestAddr::new(old_addr.wrapping_add(copied as u32)), &mut buf[..chunk]).is_err()
                            || mem.write_bytes(new_addr.add(copied as u32), &buf[..chunk]).is_err()
                        {
                            cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                            return Ok(None);
                        }
                        copied += chunk;
                    }
                }
                let old_end = old_addr.saturating_add(old_aligned as u32);
                let new_end = new_u32.saturating_add(new_aligned as u32);
                if new_u32 != old_addr && (new_end <= old_addr || new_u32 >= old_end) {
                    let _ = mem.decommit_range(GuestAddr::new(old_addr), old_aligned);
                }
                cpu.set_reg(Reg::R0, new_u32);
                Ok(None)
            }
            nr::MUNMAP => {
                let addr = GuestAddr::new(args.arg0);
                let len = args.arg1 as usize;
                if len == 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                    return Ok(None);
                }
                let page_addr = GuestAddr::new(addr.as_u32() & !0xFFF);
                let page_offset = (addr.as_u32() & 0xFFF) as usize;
                let aligned_len = len
                    .saturating_add(page_offset)
                    .saturating_add(0xFFF)
                    & !0xFFF;
                let _ = mem.decommit_range(page_addr, aligned_len);
                cpu.set_reg(Reg::R0, 0); // Success
                Ok(None)
            }
            nr::RT_SIGACTION => {
                let sig = args.arg0;
                let act_ptr = GuestAddr::new(args.arg1);
                let oldact_ptr = GuestAddr::new(args.arg2);
                let sigsetsize = args.arg3 as usize;

                let new_act = if act_ptr.as_u32() != 0 {
                    match crate::signals::GuestSigaction::read_from_mem(mem, act_ptr, sigsetsize) {
                        Ok(a) => Some(a),
                        Err(_) => {
                            cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                            return Ok(None);
                        }
                    }
                } else {
                    None
                };

                match self.signal_state.set_action(sig, new_act) {
                    Ok(old_act) => {
                        if oldact_ptr.as_u32() != 0 {
                            if old_act.write_to_mem(mem, oldact_ptr, sigsetsize).is_err() {
                                cpu.set_reg(Reg::R0, (-14i32) as u32);
                                return Ok(None);
                            }
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    Err(err) => {
                        cpu.set_reg(Reg::R0, err as u32);
                    }
                }
                Ok(None)
            }
            nr::RT_SIGPROCMASK => {
                let how = args.arg0;
                let set_ptr = GuestAddr::new(args.arg1);
                let oldset_ptr = GuestAddr::new(args.arg2);
                let sigsetsize = args.arg3 as usize;

                let set = if set_ptr.as_u32() != 0 {
                    let val = if sigsetsize >= 8 {
                        let low = match mem.read_u32(set_ptr) {
                            Ok(v) => v as u64,
                            Err(_) => {
                                cpu.set_reg(Reg::R0, (-14i32) as u32);
                                return Ok(None);
                            }
                        };
                        let high = match mem.read_u32(set_ptr.add(4)) {
                            Ok(v) => v as u64,
                            Err(_) => {
                                cpu.set_reg(Reg::R0, (-14i32) as u32);
                                return Ok(None);
                            }
                        };
                        (high << 32) | low
                    } else if sigsetsize >= 4 {
                        match mem.read_u32(set_ptr) {
                            Ok(v) => v as u64,
                            Err(_) => {
                                cpu.set_reg(Reg::R0, (-14i32) as u32);
                                return Ok(None);
                            }
                        }
                    } else {
                        0
                    };
                    Some(val)
                } else {
                    None
                };

                match self.signal_state.sigprocmask(how, set) {
                    Ok(old_mask) => {
                        if oldset_ptr.as_u32() != 0 {
                            if sigsetsize >= 8 {
                                if mem.write_u32(oldset_ptr, old_mask as u32).is_err()
                                    || mem.write_u32(oldset_ptr.add(4), (old_mask >> 32) as u32).is_err()
                                {
                                    cpu.set_reg(Reg::R0, (-14i32) as u32);
                                    return Ok(None);
                                }
                            } else if sigsetsize >= 4 {
                                if mem.write_u32(oldset_ptr, old_mask as u32).is_err() {
                                    cpu.set_reg(Reg::R0, (-14i32) as u32);
                                    return Ok(None);
                                }
                            }
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    Err(err) => {
                        cpu.set_reg(Reg::R0, err as u32);
                    }
                }
                Ok(None)
            }
            nr::SIGALTSTACK => {
                let ss_ptr = GuestAddr::new(args.arg0);
                let oss_ptr = GuestAddr::new(args.arg1);

                let new_ss = if ss_ptr.as_u32() != 0 {
                    match crate::signals::GuestStackT::read_from_mem(mem, ss_ptr) {
                        Ok(ss) => Some(ss),
                        Err(_) => {
                            cpu.set_reg(Reg::R0, (-14i32) as u32);
                            return Ok(None);
                        }
                    }
                } else {
                    None
                };

                match self.signal_state.sigaltstack(new_ss, cpu.sp()) {
                    Ok(old_ss) => {
                        if oss_ptr.as_u32() != 0 {
                            if old_ss.write_to_mem(mem, oss_ptr).is_err() {
                                cpu.set_reg(Reg::R0, (-14i32) as u32);
                                return Ok(None);
                            }
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    Err(err) => {
                        cpu.set_reg(Reg::R0, err as u32);
                    }
                }
                Ok(None)
            }
            nr::RT_SIGRETURN | nr::SIGRETURN => {
                match self.signal_state.restore_sigreturn(cpu, mem) {
                    Ok(()) => {}
                    Err(_) => {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                    }
                }
                Ok(None)
            }
            nr::KILL | nr::TKILL | nr::TGKILL => {
                let sig = if args.nr == nr::TGKILL { args.arg2 } else { args.arg1 };
                let borrower = self.signal_state.active_borrower_tid();
                if borrower > 0 && borrower != current_host_tid() {
                    let _ = self.signal_state.interrupt_borrower(sig as i32);
                }
                match self.signal_state.deliver_signal(sig, None, cpu, mem, None, None) {
                    Ok(_) => cpu.set_reg(Reg::R0, 0),
                    Err(_) => cpu.set_reg(Reg::R0, (-14i32) as u32),
                }
                Ok(None)
            }
            nr::GETTIMEOFDAY => {
                let tv_ptr = GuestAddr::new(args.arg0);
                if tv_ptr.as_u32() != 0 {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let sec = now.as_secs() as u32;
                    let usec = now.subsec_micros() as u32;
                    if mem.write_u32(tv_ptr, sec).is_err() || mem.write_u32(tv_ptr.add(4), usec).is_err() {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::CLOCK_GETTIME => {
                let tp_ptr = GuestAddr::new(args.arg1);
                if tp_ptr.as_u32() != 0 {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let sec = now.as_secs() as u32;
                    let nsec = now.subsec_nanos();
                    if mem.write_u32(tp_ptr, sec).is_err() || mem.write_u32(tp_ptr.add(4), nsec).is_err() {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::CLOCK_GETTIME64 => {
                let tp_ptr = GuestAddr::new(args.arg1);
                if tp_ptr.as_u32() != 0 {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let sec = now.as_secs();
                    let nsec = now.subsec_nanos() as u64;
                    if mem.write_u32(tp_ptr, sec as u32).is_err()
                        || mem.write_u32(tp_ptr.add(4), (sec >> 32) as u32).is_err()
                        || mem.write_u32(tp_ptr.add(8), nsec as u32).is_err()
                        || mem.write_u32(tp_ptr.add(12), (nsec >> 32) as u32).is_err()
                    {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::NANOSLEEP => {
                let req_ptr = GuestAddr::new(args.arg0);
                if req_ptr.as_u32() != 0 {
                    let Ok(sec) = mem.read_u32(req_ptr) else {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    };
                    let Ok(nsec) = mem.read_u32(req_ptr.add(4)) else {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    };
                    if !validate_arm_timespec(sec, nsec) {
                        cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                        return Ok(None);
                    }
                    let dur = std::time::Duration::new(sec as u64, nsec);
                    let _borrower = BorrowerTidGuard::enter(&mut self.signal_state);
                    std::thread::sleep(dur);
                }
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::SCHED_YIELD => {
                std::thread::yield_now();
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::PRCTL => {
                let opt = args.arg0;
                match opt {
                    15 => { // PR_SET_NAME
                        cpu.set_reg(Reg::R0, 0);
                    }
                    16 => { // PR_GET_NAME
                        let name_ptr = GuestAddr::new(args.arg1);
                        if name_ptr.as_u32() != 0 {
                            let _ = mem.write_bytes(name_ptr, b"walzer32-app\0");
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    _ => {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
                Ok(None)
            }
            nr::MADVISE => {
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::SCHED_GETAFFINITY | nr::SCHED_SETAFFINITY => {
                let mask_ptr = GuestAddr::new(args.arg2);
                if args.nr == nr::SCHED_GETAFFINITY && mask_ptr.as_u32() != 0 {
                    let _ = mem.write_u32(mask_ptr, 0xFF); // 8 cores
                }
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::GETRANDOM => {
                let buf_ptr = GuestAddr::new(args.arg0);
                let len = args.arg1 as usize;
                let mut bytes = vec![0u8; len];
                let mut seed = (std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64)
                    ^ (buf_ptr.as_u32() as u64);
                for b in &mut bytes {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    *b = (seed >> 33) as u8;
                }
                if buf_ptr.as_u32() != 0 && len > 0 {
                    let _ = mem.write_bytes(buf_ptr, &bytes);
                }
                cpu.set_reg(Reg::R0, len as u32);
                Ok(None)
            }
            nr::STATX => {
                let buf_addr = GuestAddr::new(args.arg4);
                if buf_addr.as_u32() != 0 {
                    let mut zeroes = [0u8; 256];
                    let mode = 0o100644u16;
                    zeroes[0x1C..0x1E].copy_from_slice(&mode.to_le_bytes());
                    let sz = 4096u64;
                    zeroes[0x38..0x40].copy_from_slice(&sz.to_le_bytes());
                    let _ = mem.write_bytes(buf_addr, &zeroes);
                }
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::PIPE2 => {
                let fds_ptr = GuestAddr::new(args.arg0);
                if fds_ptr.as_u32() != 0 {
                    let _ = mem.write_u32(fds_ptr, 3);
                    let _ = mem.write_u32(fds_ptr.add(4), 4);
                }
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::EPOLL_CREATE1 => {
                cpu.set_reg(Reg::R0, 10);
                Ok(None)
            }
            nr::EPOLL_CTL | nr::EPOLL_WAIT | nr::EPOLL_PWAIT => {
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::TIMERFD_CREATE => {
                const TFD_CLOEXEC: u32 = 0x0008_0000;
                const TFD_NONBLOCK: u32 = 0x0000_0800;
                let clockid = args.arg0;
                let flags = args.arg1;
                if !matches!(clockid, 0 | 1 | 7) || (flags & !(TFD_CLOEXEC | TFD_NONBLOCK)) != 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                } else {
                    let fd = self.synth_fds.alloc_fd();
                    self.synth_fds.timerfds.insert(fd, (clockid, 0, 0, 0, 0));
                    cpu.set_reg(Reg::R0, fd);
                }
                Ok(None)
            }
            nr::TIMERFD_SETTIME => {
                let fd = args.arg0;
                let new_ptr = GuestAddr::new(args.arg2);
                let old_ptr = GuestAddr::new(args.arg3);
                let Some(entry) = self.synth_fds.timerfds.get_mut(&fd) else {
                    cpu.set_reg(Reg::R0, (-9i32) as u32); // -EBADF
                    return Ok(None);
                };
                let (mut isec, mut insec, mut vsec, mut vnsec) = (entry.1, entry.2, entry.3, entry.4);
                if new_ptr.as_u32() != 0 {
                    let Ok(ni_sec) = mem.read_u32(new_ptr) else {
                        cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                        return Ok(None);
                    };
                    let Ok(ni_nsec) = mem.read_u32(new_ptr.add(4)) else {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    };
                    let Ok(nv_sec) = mem.read_u32(new_ptr.add(8)) else {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    };
                    let Ok(nv_nsec) = mem.read_u32(new_ptr.add(12)) else {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    };
                    if !validate_arm_timespec(ni_sec, ni_nsec) || !validate_arm_timespec(nv_sec, nv_nsec) {
                        cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                        return Ok(None);
                    }
                    isec = ni_sec;
                    insec = ni_nsec;
                    vsec = nv_sec;
                    vnsec = nv_nsec;
                }
                if old_ptr.as_u32() != 0 {
                    if mem.write_u32(old_ptr, entry.1).is_err()
                        || mem.write_u32(old_ptr.add(4), entry.2).is_err()
                        || mem.write_u32(old_ptr.add(8), entry.3).is_err()
                        || mem.write_u32(old_ptr.add(12), entry.4).is_err()
                    {
                        cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                        return Ok(None);
                    }
                }
                entry.1 = isec;
                entry.2 = insec;
                entry.3 = vsec;
                entry.4 = vnsec;
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::TIMERFD_GETTIME => {
                let fd = args.arg0;
                let curr_ptr = GuestAddr::new(args.arg1);
                let Some(&(_clk, isec, insec, vsec, vnsec)) = self.synth_fds.timerfds.get(&fd) else {
                    cpu.set_reg(Reg::R0, (-9i32) as u32); // -EBADF
                    return Ok(None);
                };
                if curr_ptr.as_u32() != 0 {
                    if mem.write_u32(curr_ptr, isec).is_err()
                        || mem.write_u32(curr_ptr.add(4), insec).is_err()
                        || mem.write_u32(curr_ptr.add(8), vsec).is_err()
                        || mem.write_u32(curr_ptr.add(12), vnsec).is_err()
                    {
                        cpu.set_reg(Reg::R0, (-14i32) as u32); // -EFAULT
                        return Ok(None);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            nr::EVENTFD2 => {
                const EFD_SEMAPHORE: u32 = 1;
                const EFD_CLOEXEC: u32 = 0x0008_0000;
                const EFD_NONBLOCK: u32 = 0x0000_0800;
                let initval = args.arg0 as u64;
                let flags = args.arg1;
                if (flags & !(EFD_SEMAPHORE | EFD_CLOEXEC | EFD_NONBLOCK)) != 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                } else {
                    let fd = self.synth_fds.alloc_fd();
                    self.synth_fds.eventfds.insert(fd, (initval, flags));
                    cpu.set_reg(Reg::R0, fd);
                }
                Ok(None)
            }
            nr::PSELECT6 => {
                let nfds = args.arg0 as i32;
                let timeout_ptr = GuestAddr::new(args.arg4);
                if !(0..=1024).contains(&nfds) {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                    return Ok(None);
                }
                if timeout_ptr.as_u32() != 0 {
                    let Ok(tv_sec) = mem.read_u32(timeout_ptr) else {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    };
                    let Ok(tv_nsec) = mem.read_u32(timeout_ptr.add(4)) else {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                        return Ok(None);
                    };
                    if !validate_arm_timespec(tv_sec, tv_nsec) {
                        cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                        return Ok(None);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
                Ok(None)
            }
            _ => {
                // Return -ENOSYS (-38) for unhandled syscalls
                cpu.set_reg(Reg::R0, (-38i32) as u32);
                Ok(None)
            }
        }
    }

    fn vfs(&self) -> Option<&crate::vfs::VirtualFileSystem> {
        Some(&self.vfs)
    }

    fn vfs_mut(&mut self) -> Option<&mut crate::vfs::VirtualFileSystem> {
        Some(&mut self.vfs)
    }

    fn set_mmap_base(&mut self, base: GuestAddr) {
        self.mmap_current = base;
        if let Some(cursor) = &self.shared_mmap {
            cursor.store(base.as_u32(), Ordering::SeqCst);
        }
    }

    fn set_mmap_bounds(&mut self, base: GuestAddr, limit: GuestAddr) {
        self.mmap_limit = limit;
        self.set_mmap_base(base);
    }

    fn mmap_limit(&self) -> GuestAddr {
        self.mmap_limit
    }

    fn signal_state(&self) -> Option<&crate::signals::SignalState> {
        Some(&self.signal_state)
    }

    fn signal_state_mut(&mut self) -> Option<&mut crate::signals::SignalState> {
        Some(&mut self.signal_state)
    }

    fn futex_manager(&self) -> Option<FutexManager> {
        Some(self.futex.clone())
    }

    fn set_futex_manager(&mut self, futex: FutexManager) {
        self.futex = futex;
    }

    fn next_tid_counter(&self) -> Option<Arc<AtomicU32>> {
        Some(Arc::clone(&self.next_tid))
    }

    fn shared_mmap_cursor(&self) -> Option<Arc<AtomicU32>> {
        self.shared_mmap.clone()
    }

    fn enable_shared_mmap(&mut self) -> Option<Arc<AtomicU32>> {
        if let Some(cursor) = &self.shared_mmap {
            return Some(Arc::clone(cursor));
        }
        let cursor = Arc::new(AtomicU32::new(self.mmap_current.as_u32()));
        self.shared_mmap = Some(Arc::clone(&cursor));
        Some(cursor)
    }

    fn take_pending_clone(&mut self) -> Option<PendingClone> {
        self.pending_clone.take()
    }

    fn has_pending_clone(&self) -> bool {
        self.pending_clone.is_some()
    }
}

pub struct DbtEngine<M: Memory> {
    pub cpu: CpuState,
    pub mem: M,
    pub cache: JitCache,
    pub pool: JitPool,
    pub shared_jit: Option<Arc<SharedJit>>,
    dispatch: ThreadDispatch,
    pub syscall_handler: Box<dyn SyscallHandler>,
    pub total_insts_executed: u64,
    pub telemetry: crate::telemetry::TelemetryManager,
    pub async_jit: Option<crate::async_jit::AsyncJit>,
    pub smc_guard_pages: bool,
    pub last_direct_exit: Option<(GuestAddr, GuestAddr)>,
    pub last_svc_imm: Option<u32>,
    pub recent_blocks: [GuestAddr; 64],
    pub recent_blocks_idx: usize,
    /// Execution statistics: how blocks leave the JIT and how often the host loop runs.
    pub stat_steps: u64,
    pub stat_direct_exits: u64,
    pub stat_indirect_exits: u64,
    pub stat_svc_exits: u64,
    pub stat_invalid_exits: u64,
    pub stat_superblock_entries: u64,
}

impl<M: Memory> DbtEngine<M> {
    pub fn new(mem: M) -> Self {
        Self {
            cpu: CpuState::new(),
            mem,
            cache: JitCache::new(),
            pool: JitPool::new(),
            shared_jit: None,
            dispatch: ThreadDispatch::default(),
            syscall_handler: Box::new(DefaultSyscallHandler::default()),
            total_insts_executed: 0,
            telemetry: crate::telemetry::TelemetryManager::new(),
            async_jit: None,
            smc_guard_pages: false,
            last_direct_exit: None,
            last_svc_imm: None,
            recent_blocks: [GuestAddr::new(0); 64],
            recent_blocks_idx: 0,
            stat_steps: 0,
            stat_direct_exits: 0,
            stat_indirect_exits: 0,
            stat_svc_exits: 0,
            stat_invalid_exits: 0,
            stat_superblock_entries: 0,
        }
    }

    /// Promotes the engine's private JIT cache and code pool into a thread-safe shared instance.
    pub fn enable_shared_jit(&mut self) -> Arc<SharedJit> {
        if let Some(sj) = &self.shared_jit {
            return Arc::clone(sj);
        }
        let cache = std::mem::take(&mut self.cache);
        let pool = std::mem::take(&mut self.pool);
        let sj = Arc::new(SharedJit::new(cache, pool));
        self.shared_jit = Some(Arc::clone(&sj));
        sj
    }

    /// Attaches an existing `SharedJit` instance to this engine (for worker threads).
    pub fn set_shared_jit(&mut self, jit: Arc<SharedJit>) {
        self.dispatch = ThreadDispatch::default();
        self.shared_jit = Some(jit);
    }

    /// Returns the number of cached basic blocks (private or shared).
    pub fn cache_count(&self) -> usize {
        if let Some(sj) = &self.shared_jit {
            sj.cache.read().unwrap().count()
        } else {
            self.cache.count()
        }
    }

    /// One-line summary of how blocks leave the JIT (for diagnostics).
    pub fn stats_summary(&self) -> String {
        let sb_blocks = self.with_cache_read(|c| c.superblocks.len());
        let (pool_bytes, pool_pages, span_kb) = match &self.shared_jit {
            Some(sj) => {
                let pool = sj.pool.lock().unwrap();
                let span = pool.rx_span().map(|(a, b)| (b - a) / 1024).unwrap_or(0);
                (pool.allocated_bytes(), pool.page_count(), span)
            }
            None => {
                let span = self.pool.rx_span().map(|(a, b)| (b - a) / 1024).unwrap_or(0);
                (self.pool.allocated_bytes(), self.pool.page_count(), span)
            }
        };
        format!(
            "steps={} direct={} indirect={} svc={} invalid={} sb_entries={} sb_blocks={} pool={}KB/{}p span={}KB",
            self.stat_steps, self.stat_direct_exits, self.stat_indirect_exits,
            self.stat_svc_exits, self.stat_invalid_exits, self.stat_superblock_entries,
            sb_blocks, pool_bytes / 1024, pool_pages, span_kb,
        )
    }

    pub fn futex_manager(&self) -> Option<FutexManager> {
        self.syscall_handler.futex_manager()
    }

    pub fn set_futex_manager(&mut self, futex: FutexManager) {
        self.syscall_handler.set_futex_manager(futex);
    }

    pub fn take_pending_clone(&mut self) -> Option<PendingClone> {
        self.syscall_handler.take_pending_clone()
    }

    pub fn has_pending_clone(&self) -> bool {
        self.syscall_handler.has_pending_clone()
    }

    fn with_cache_read<R>(&self, f: impl FnOnce(&JitCache) -> R) -> R {
        if let Some(sj) = &self.shared_jit {
            let cache = sj.cache.read().unwrap();
            f(&cache)
        } else {
            f(&self.cache)
        }
    }

    fn with_cache_and_pool_mut<R>(&mut self, f: impl FnOnce(&mut JitCache, &mut JitPool) -> R) -> R {
        if let Some(sj) = self.shared_jit.clone() {
            let mut cache = sj.cache.write().unwrap();
            let mut pool = sj.pool.lock().unwrap();
            f(&mut cache, &mut pool)
        } else {
            f(&mut self.cache, &mut self.pool)
        }
    }

    /// Patch both sides when a shared block becomes executable. A DIRECT exit
    /// can originate at the end of a chain, so its entry PC need not be the
    /// source of the branch. Retrying that pair at every exit wastes a write lock.
    fn link_shared_block(
        cache: &mut JitCache,
        pool: &mut JitPool,
        telemetry: &mut crate::telemetry::TelemetryManager,
        pc: GuestAddr,
    ) {
        if let Some(callers) = cache.incoming_edges.get(&pc).cloned() {
            for src in callers {
                Self::chain_blocks_unlocked(cache, pool, telemetry, src, pc);
            }
        }
        if let Some(targets) = cache.outgoing_edges.get(&pc).cloned() {
            for dst in targets {
                if dst != pc {
                    Self::chain_blocks_unlocked(cache, pool, telemetry, pc, dst);
                }
            }
        }
    }

    fn chain_blocks_unlocked(
        cache: &mut JitCache,
        pool: &mut JitPool,
        telemetry: &mut crate::telemetry::TelemetryManager,
        src_addr: GuestAddr,
        dst_addr: GuestAddr,
    ) -> bool {
        if let (Some(src_ptr), Some(dst_ptr)) = (cache.peek_ptr(src_addr), cache.peek_ptr(dst_addr)) {
            if let (Some(src_block), Some(dst_block)) = (cache.peek(src_addr), cache.peek(dst_addr)) {
                let mut patched = false;
                let mut saw_site = false;
                let mut mode_mismatch = false;
                for site in &src_block.patch_sites {
                    let target = match site.target {
                        PatchTarget::Direct(t) => t,
                        PatchTarget::BranchTaken { target, .. } => target,
                        PatchTarget::BranchFallthrough(t) => t,
                    };
                    if (target.as_u32() & !1) == (dst_addr.as_u32() & !1) {
                        // The branch's own low bit picks ARM or Thumb for the
                        // destination, so a Thumb BLX into an ARM block chains fine.
                        let target_thumb = (target.as_u32() & 1) != 0;
                        if target_thumb != dst_block.is_thumb {
                            mode_mismatch = true;
                            continue;
                        }
                        saw_site = true;
                        let src_code = src_ptr.0 as usize + site.byte_offset;
                        let dst_code = dst_ptr.0 as usize + walzer32_emitter_a64::PROLOGUE_BYTE_SIZE;
                        match Self::branch_offset_words_in_range(&site.target, src_code, dst_code) {
                            Some(offset_words) => {
                                let success = unsafe {
                                    pool.patch_code(src_ptr.0, site.byte_offset, |slice| {
                                        match site.target {
                                            PatchTarget::Direct(_) | PatchTarget::BranchFallthrough(_) => {
                                                A64Compiler::patch_direct_branch(slice, 0, offset_words);
                                            }
                                            PatchTarget::BranchTaken { cond, .. } => {
                                                A64Compiler::patch_cond_branch(slice, 0, cond, offset_words);
                                            }
                                        }
                                    })
                                };
                                if success {
                                    telemetry.record_chained_jump();
                                    patched = true;
                                }
                            }
                            None => {}
                        }
                    }
                }
                let _ = (saw_site, mode_mismatch);
                if patched {
                    cache.incoming_edges.entry(dst_addr).or_default().insert(src_addr);
                    let out = cache.outgoing_edges.entry(src_addr).or_default();
                    if !out.contains(&dst_addr) {
                        out.push(dst_addr);
                    }
                    return true;
                }
            }
        }
        false
    }

    fn handle_svc_exit(&mut self, imm: u32) -> Result<EngineStepResult, EngineError> {
        self.last_svc_imm = Some(imm);
        let args = SyscallArgs::from_cpu(&self.cpu);
        if imm != 0 {
            return Ok(EngineStepResult::Syscall(args));
        }
        if args.nr == nr::ARM_CACHE_FLUSH {
            let start = GuestAddr::new(args.arg0);
            let len = (args.arg1.saturating_sub(args.arg0)) as usize;
            self.with_cache_and_pool_mut(|cache, pool| {
                cache.invalidate_range_with_pool(start, len, pool)
            });
        } else if args.nr == nr::MUNMAP && args.arg1 > 0 {
            let start = GuestAddr::new(args.arg0);
            let len = args.arg1 as usize;
            self.with_cache_and_pool_mut(|cache, pool| {
                cache.invalidate_range_with_pool(start, len, pool)
            });
        }
        if let Some(exit_code) = self
            .syscall_handler
            .handle_syscall(args, &mut self.cpu, &mut self.mem)?
        {
            Ok(EngineStepResult::Halted { exit_code })
        } else {
            Ok(EngineStepResult::Syscall(args))
        }
    }

    pub fn last_svc_imm(&self) -> Option<u32> {
        self.last_svc_imm
    }

    /// Delivers a guest signal or exception (SIGSEGV, SIGBUS, SIGILL, etc.)
    /// to a registered guest signal handler if available.
    /// Returns Ok(true) if the signal was delivered to a guest handler,
    /// or Ok(false) if unhandled (default crash / terminate).
    /// Delivers an asynchronous or synchronous guest signal, automatically rewinding
    /// restartable syscalls if the handler has SA_RESTART configured.
    /// Synchronizes the engine's signal state from an external signal state (e.g. Bionic)
    pub fn signal_state(&self) -> Option<&crate::signals::SignalState> {
        self.syscall_handler.signal_state()
    }

    pub fn signal_state_mut(&mut self) -> Option<&mut crate::signals::SignalState> {
        self.syscall_handler.signal_state_mut()
    }

    /// Synchronizes the engine's signal state from an external signal state (e.g. Bionic)
    pub fn sync_signal_state(&mut self, state: &crate::signals::SignalState) {
        if let Some(s) = self.syscall_handler.signal_state_mut() {
            *s = state.clone();
        }
    }

    pub fn deliver_guest_signal(
        &mut self,
        sig: u32,
        fault_addr: Option<u32>,
        interrupted_syscall: Option<crate::syscall::SyscallArgs>,
    ) -> Result<bool, EngineError> {
        if let Some(signal_state) = self.syscall_handler.signal_state_mut() {
            let handled = signal_state
                .deliver_signal(sig, fault_addr, &mut self.cpu, &mut self.mem, None, interrupted_syscall)
                .map_err(EngineError::Memory)?;
            Ok(handled)
        } else {
            Ok(false)
        }
    }

    pub fn handle_guest_fault(
        &mut self,
        sig: u32,
        fault_addr: Option<u32>,
    ) -> Result<bool, EngineError> {
        if let Some(signal_state) = self.syscall_handler.signal_state_mut() {
            let handled = signal_state
                .deliver_signal(sig, fault_addr, &mut self.cpu, &mut self.mem, None, None)
                .map_err(EngineError::Memory)?;
            Ok(handled)
        } else {
            Ok(false)
        }
    }

    /// Enables or disables hardware/memory SMC guard page write-protection
    pub fn enable_smc_guard_pages(&mut self, enable: bool) {
        self.smc_guard_pages = enable;
    }

    /// Protects the code pages containing the basic block from write access
    pub fn protect_code_pages_for(&mut self, addr: GuestAddr, size: usize) {
        if self.smc_guard_pages {
            let start_page = addr.as_u32() >> 12;
            let end_addr = addr.as_u32().saturating_add(size.max(1) as u32 - 1);
            let end_page = end_addr >> 12;
            for pfn in start_page..=end_page {
                let page_addr = GuestAddr::new(pfn << 12);
                let _ = self.mem.mprotect(page_addr, 4096, walzer32_core::PROT_READ | walzer32_core::PROT_EXEC);
            }
        }
    }

    /// Handles an SMC write trap when a store attempts to write to a write-protected code page.
    /// Invalidates all JIT blocks residing on that page, restores write permissions, and flushes icache.
    /// Returns true if the fault was an SMC trap successfully handled; false otherwise.
    pub fn handle_write_fault(&mut self, fault_addr: GuestAddr) -> bool {
        let pfn = fault_addr.as_u32() >> 12;
        let invalidated = self.with_cache_and_pool_mut(|cache, pool| {
            if cache.is_code_page(pfn) {
                Some(cache.invalidate_page_with_pool(pfn, pool))
            } else {
                None
            }
        });
        if let Some(count) = invalidated {
            let page_start = GuestAddr::new(pfn << 12);
            let _ = self.mem.mprotect(
                page_start,
                4096,
                walzer32_core::PROT_READ | walzer32_core::PROT_WRITE | walzer32_core::PROT_EXEC,
            );
            self.telemetry.record_smc_trap();
            return count > 0;
        }
        false
    }

    /// Initializes a new DBT engine with asynchronous background JIT compilation enabled
    pub fn with_async_jit(mem: M, config: crate::async_jit::AsyncJitConfig) -> Self {
        let mut engine = Self::new(mem);
        engine.enable_async_jit(config);
        engine
    }

    /// Enables multi-core background asynchronous JIT compilation
    pub fn enable_async_jit(&mut self, config: crate::async_jit::AsyncJitConfig) {
        self.async_jit = Some(crate::async_jit::AsyncJit::new(config));
    }

    /// Disables background asynchronous JIT compilation and cleanly joins worker threads
    pub fn disable_async_jit(&mut self) {
        if let Some(mut jit) = self.async_jit.take() {
            jit.shutdown();
        }
    }

    /// Polls and promotes any completed background JIT superblocks into executable pool and cache.
    /// Returns the number of superblocks promoted.
    pub fn poll_background_jit(&mut self) -> usize {
        let results = match &mut self.async_jit {
            Some(jit) => jit.drain_results(),
            None => return 0,
        };
        if results.is_empty() {
            return 0;
        }
        let telemetry = &mut self.telemetry;
        if let Some(sj) = self.shared_jit.clone() {
            let mut cache = sj.cache.write().unwrap();
            let mut pool = sj.pool.lock().unwrap();
            let mut count = 0;
            for res in results {
                if cache.peek(res.entry).is_some() && !cache.has_superblock(res.entry) {
                    if let Ok(committed) = pool.commit_block(&res.compiled.code_bytes) {
                        if pool.flush_current().is_err() {
                            continue;
                        }
                        cache.insert_superblock(res.entry, res.compiled, committed.code_ptr);
                        Self::link_shared_block(&mut cache, &mut pool, telemetry, res.entry);
                        telemetry.record_tier2_compilation();
                        count += 1;
                    }
                }
            }
            count
        } else {
            let mut count = 0;
            for res in results {
                if self.cache.lookup(res.entry).is_some() && !self.cache.has_superblock(res.entry) {
                    if let Ok(committed) = self.pool.commit_block(&res.compiled.code_bytes) {
                        self.cache.insert_superblock(res.entry, res.compiled, committed.code_ptr);
                        telemetry.record_tier2_compilation();
                        count += 1;
                    }
                }
            }
            count
        }
    }

    /// Waits for all currently queued background JIT compilations to complete and promotes them.
    pub fn flush_async_jit(&mut self, timeout: std::time::Duration) -> usize {
        if let Some(jit) = &self.async_jit {
            let _ = jit.wait_for_idle(timeout);
        }
        self.poll_background_jit()
    }

    /// Returns telemetry and statistics for the background JIT compilation pool if enabled.
    pub fn async_jit_stats(&self) -> Option<crate::async_jit::AsyncJitStats> {
        self.async_jit.as_ref().map(|j| j.stats())
    }

    /// Access the Virtual File System (VFS) of the engine
    pub fn vfs(&self) -> Option<&crate::vfs::VirtualFileSystem> {
        self.syscall_handler.vfs()
    }

    /// Access the Virtual File System (VFS) of the engine mutably
    pub fn vfs_mut(&mut self) -> Option<&mut crate::vfs::VirtualFileSystem> {
        self.syscall_handler.vfs_mut()
    }

    /// Sets the dynamic virtual base address for anonymous mmap allocations
    pub fn set_mmap_base(&mut self, base: GuestAddr) {
        self.syscall_handler.set_mmap_base(base);
    }

    /// Sets the dynamic virtual [base, limit) bounds for anonymous mmap allocations
    pub fn set_mmap_bounds(&mut self, base: GuestAddr, limit: GuestAddr) {
        self.syscall_handler.set_mmap_bounds(base, limit);
    }

    /// Enables and returns the atomic shared mmap cursor for synchronized heap/mmap allocations
    pub fn enable_shared_mmap(&mut self) -> Option<Arc<AtomicU32>> {
        self.syscall_handler.enable_shared_mmap()
    }

    /// Captures a structured Android Tombstone crash dump from current CPU and memory state
    pub fn capture_tombstone(
        &self,
        signal: crate::tombstone::TombstoneSignal,
        libraries: &[crate::tombstone::LibraryInfo],
        thread_name: &str,
        pid: u32,
        tid: u32,
        abort_msg: Option<&str>,
    ) -> crate::tombstone::TombstoneReport {
        crate::tombstone::TombstoneReport::capture(
            &self.cpu,
            &self.mem,
            signal,
            libraries,
            thread_name,
            pid,
            tid,
            abort_msg,
        )
    }

    /// Renders an on-screen ASCII performance telemetry HUD overlay
    pub fn render_telemetry_hud(&self) -> String {
        self.telemetry.render_hud_overlay()
    }

    /// Imports pre-compiled AOT blocks and superblocks from disk cache into executable JIT pool
    pub fn import_aot_cache(&mut self, aot: &crate::aot_cache::AotDiskCache) -> Result<usize, crate::aot_cache::AotCacheError> {
        aot.apply_to_engine(self)
    }

    /// Exports all compiled blocks and superblocks into an AotDiskCache
    pub fn export_aot_cache(&self, binary_hash: [u8; 32], build_id: [u8; 20]) -> crate::aot_cache::AotDiskCache {
        crate::aot_cache::AotDiskCache::extract_from_engine(self, binary_hash, build_id)
    }

    /// Loads an AOT cache file from disk, verifying expected hash if provided
    pub fn load_aot_cache_file(
        &mut self,
        path: impl AsRef<std::path::Path>,
        expected_hash: Option<&[u8; 32]>,
    ) -> Result<usize, crate::aot_cache::AotCacheError> {
        let aot = crate::aot_cache::AotDiskCache::load_from_file(path)?;
        if let Some(expected) = expected_hash {
            if &aot.header.binary_hash != expected {
                let exp_str = expected.iter().map(|b| format!("{b:02x}")).collect();
                let act_str = aot.header.binary_hash.iter().map(|b| format!("{b:02x}")).collect();
                return Err(crate::aot_cache::AotCacheError::HashMismatch {
                    expected: exp_str,
                    actual: act_str,
                });
            }
        }
        self.import_aot_cache(&aot)
    }

    /// Saves the current engine compiled blocks to an AOT cache file on disk
    pub fn save_aot_cache_file(
        &self,
        path: impl AsRef<std::path::Path>,
        binary_hash: [u8; 32],
        build_id: [u8; 20],
    ) -> Result<(), crate::aot_cache::AotCacheError> {
        let aot = self.export_aot_cache(binary_hash, build_id);
        aot.save_to_file(path)
    }

    /// Performs Ahead-Of-Time (AOT) pre-compilation from known entry points
    pub fn precompile_aot(&mut self, entry_points: &[GuestAddr], max_blocks: usize) -> usize {
        crate::aot_cache::AotScanner::compile_reachable(self, entry_points, max_blocks)
    }

    /// Single step execution through DBT pipeline.
    /// On AArch64 devices, dispatches natively to compiled machine code.
    /// On dev-host x86_64, uses the verified interpreter execution engine.
    pub fn step(&mut self) -> Result<EngineStepResult, EngineError> {
        self.last_svc_imm = None;
        self.stat_steps += 1;
        let pc = self.cpu.pc();
        let is_thumb = self.cpu.is_thumb();
        self.recent_blocks[self.recent_blocks_idx % 64] = pc;
        self.recent_blocks_idx += 1;

        // 0. Poll background JIT results and promote completed superblocks
        if self.async_jit.is_some() {
            self.poll_background_jit();
        }

        // 1. JIT Compilation Check (lift, compile, and commit basic block)
        #[cfg(target_arch = "aarch64")]
        let mut host_dispatch = None;
        let hit = if let Some(sj) = &self.shared_jit {
            let cache = sj.cache.read().unwrap();
            self.dispatch.lookup(&cache, pc, is_thumb)
        } else if self.cache.lookup(pc).is_some_and(|b| b.is_thumb == is_thumb) {
            Some(DispatchHit { code: None, became_hot: self.cache.record_exec(pc), is_superblock: false })
        } else {
            None
        };

        if let Some(hit) = hit {
            self.telemetry.record_cache_hit();
            if hit.is_superblock {
                self.stat_superblock_entries += 1;
            }
            #[cfg(target_arch = "aarch64")]
            {
                host_dispatch = hit.code;
            }
            if hit.became_hot && !self.with_cache_read(|cache| cache.has_superblock(pc)) {
                self.try_promote_block(pc, is_thumb);
                #[cfg(target_arch = "aarch64")]
                {
                    // Re-read the pointer in case the tier-1 block was replaced.
                    host_dispatch = None;
                }
            }
        } else {
            self.compile_missing_block(pc, is_thumb);
        }

        // 2. Direct AArch64 execution dispatch if running on ARM64 silicon
        #[cfg(target_arch = "aarch64")]
        {
            let host_dispatch = host_dispatch.or_else(|| self.with_cache_read(|cache| {
                cache
                    .peek(pc)
                    .filter(|b| b.is_thumb == is_thumb)
                    .and_then(|b| cache.peek_ptr(pc).map(|ptr| (ptr, b.inst_count as u64)))
            }));
            if let Some((host_ptr, inst_count)) = host_dispatch {
                // Hardware FPCR sync (FZ: Flush-to-Zero, DN: Default NaN, RMode: Rounding Mode)
                unsafe {
                    let mut fpcr: u64;
                    std::arch::asm!("mrs {0}, fpcr", out(reg) fpcr, options(nostack, preserves_flags));
                    let desired = (fpcr & !0x03C0_0000) | ((self.cpu.fpscr as u64) & 0x03C0_0000);
                    if desired != fpcr {
                        std::arch::asm!("msr fpcr, {0}", in(reg) desired, options(nostack, preserves_flags));
                    }
                }
                if self.shared_jit.is_none() {
                    self.pool.flush_current().map_err(|e| EngineError::Trap(format!("JIT commit: {e}")))?;
                }
                type JitFn = unsafe extern "C" fn(cpu: *mut CpuState, mem_base: *mut u8) -> u64;
                let jit_fn: JitFn = unsafe { std::mem::transmute(host_ptr.0) };
                let mem_base = self.mem.as_mut_ptr();
                let res = match unsafe {
                    crate::signals::invoke_jit_guarded(jit_fn, &mut self.cpu as *mut _, mem_base)
                } {
                    Ok(v) => v,
                    Err((sig, guest_fault_addr, host_pc)) => {
                        self.last_direct_exit = None;
                        let guest_addr = GuestAddr::new(guest_fault_addr as u32);
                        if self.handle_write_fault(guest_addr) {
                            return Ok(EngineStepResult::Continue);
                        }
                        if let Ok(true) = self.handle_guest_fault(sig, Some(guest_fault_addr as u32)) {
                            return Ok(EngineStepResult::Continue);
                        }
                        let block_offset = host_pc.saturating_sub(host_ptr.0 as u64);
                        return Err(EngineError::Trap(format!(
                            "Unhandled guest JIT signal {} at guest 0x{:08x} (block_pc=0x{:08x}, host_pc=0x{:08x} [block+{:#x}], sp=0x{:08x}, lr=0x{:08x}, r0=0x{:08x}, r1=0x{:08x}, r2=0x{:08x}, r3=0x{:08x}, r4=0x{:08x}, r5=0x{:08x}, r6=0x{:08x})",
                            sig, guest_fault_addr, self.cpu.pc().as_u32(), host_pc, block_offset, self.cpu.sp(), self.cpu.lr(),
                            self.cpu.reg(Reg::R0), self.cpu.reg(Reg::R1), self.cpu.reg(Reg::R2), self.cpu.reg(Reg::R3),
                            self.cpu.reg(Reg::R4), self.cpu.reg(Reg::R5), self.cpu.reg(Reg::R6)
                        )));
                    }
                };

                let exit_reason = (res >> 32) as u64;
                let exit_payload = res as u32;

                match exit_reason {
                    walzer32_emitter_a64::EXIT_REASON_DIRECT => {
                        self.stat_direct_exits += 1;
                        let is_thumb = (exit_payload & 1) != 0;
                        self.cpu.set_thumb(is_thumb);
                        let next_pc = GuestAddr::new(exit_payload & !1);
                        self.cpu.set_pc(next_pc);
                        self.total_insts_executed += inst_count;
                        if self.shared_jit.is_none() && !self.chain_blocks(pc, next_pc) {
                            self.last_direct_exit = Some((pc, next_pc));
                        } else {
                            self.last_direct_exit = None;
                        }
                        return Ok(EngineStepResult::Continue);
                    }
                    walzer32_emitter_a64::EXIT_REASON_INDIRECT => {
                        self.stat_indirect_exits += 1;
                        self.last_direct_exit = None;
                        let is_thumb = (exit_payload & 1) != 0;
                        self.cpu.set_thumb(is_thumb);
                        let next_pc = GuestAddr::new(exit_payload & !1);
                        self.cpu.set_pc(next_pc);
                        self.total_insts_executed += inst_count;
                        return Ok(EngineStepResult::Continue);
                    }
                    walzer32_emitter_a64::EXIT_REASON_SVC => {
                        self.stat_svc_exits += 1;
                        self.last_direct_exit = None;
                        self.total_insts_executed += inst_count;
                        // The exit stub stores the guest `next_pc` (Thumb bit set for Thumb
                        // blocks) into CpuState.pc. Generated code never updates CPSR.T, so
                        // re-derive the mode here before the host dispatches the next step.
                        let next_raw = self.cpu.pc().as_u32();
                        self.cpu.set_thumb((next_raw & 1) != 0);
                        self.cpu.set_pc(GuestAddr::new(next_raw & !1));
                        return self.handle_svc_exit(exit_payload);
                    }
                    walzer32_emitter_a64::EXIT_REASON_BKPT => {
                        self.last_direct_exit = None;
                        self.total_insts_executed += inst_count;
                        let next_raw = self.cpu.pc().as_u32();
                        self.cpu.set_thumb((next_raw & 1) != 0);
                        self.cpu.set_pc(GuestAddr::new(next_raw & !1));
                        return Ok(EngineStepResult::Breakpoint { imm: exit_payload as u16 });
                    }
                    walzer32_emitter_a64::EXIT_REASON_INVALID => {
                        self.stat_invalid_exits += 1;
                        self.last_direct_exit = None;
                        let is_thumb = (exit_payload & 1) != 0;
                        self.cpu.set_thumb(is_thumb);
                        self.cpu.set_pc(GuestAddr::new(exit_payload & !1));
                    }
                    _ => {}
                }
            }
        }

        // 3. Fallback: Step execution using the verified interpreter engine
        let cur_pc = self.cpu.pc();
        let is_thumb = self.cpu.is_thumb();
        let step_res = match Interpreter::step(&mut self.cpu, &mut self.mem) {
            Err(InterpError::Memory(MemoryError::PermissionDenied { addr, write: true })) => {
                if self.handle_write_fault(addr) {
                    Interpreter::step(&mut self.cpu, &mut self.mem)?
                } else {
                    return Err(EngineError::Trap(format!(
                        "Interpreter memory permission denied at pc=0x{:08x} (thumb={}) addr=0x{:08x}",
                        cur_pc.as_u32(), is_thumb, addr.as_u32()
                    )));
                }
            }
            Err(e) => {
                return Err(EngineError::Trap(format!(
                    "Interpreter error at pc=0x{:08x} (thumb={}) [r0=0x{:08x}, r1=0x{:08x}, r2=0x{:08x}, r3=0x{:08x}, r4=0x{:08x}, sp=0x{:08x}, lr=0x{:08x}]: {:?}",
                    cur_pc.as_u32(), is_thumb,
                    self.cpu.reg(Reg::R0), self.cpu.reg(Reg::R1), self.cpu.reg(Reg::R2), self.cpu.reg(Reg::R3),
                    self.cpu.reg(Reg::R4), self.cpu.sp(), self.cpu.lr(), e
                )));
            }
            Ok(res) => res,
        };
        self.total_insts_executed += 1;
        self.telemetry.record_instructions(1);

        match step_res {
            StepResult::Continue | StepResult::Branch { .. } => Ok(EngineStepResult::Continue),
            StepResult::Bkpt { imm } => Ok(EngineStepResult::Breakpoint { imm }),
            StepResult::Svc { imm } => self.handle_svc_exit(imm),
        }
    }

    #[cold]
    fn compile_missing_block(&mut self, pc: GuestAddr, is_thumb: bool) {
        self.telemetry.record_cache_miss();
        if let Ok(block) = Lifter::lift_block(&self.mem, pc, is_thumb) {
            if !block.insts.is_empty() || !matches!(block.exit, walzer32_ir::BlockExit::Invalid(_)) {
                let compiled = A64Compiler::compile(&block);
                self.telemetry.record_compilation(1);
                let guest_size = compiled.guest_byte_size;
                let last_exit = self.last_direct_exit.take();
                let telemetry = &mut self.telemetry;
                let shared_mode = self.shared_jit.is_some();
                let new_last_exit = if let Some(sj) = self.shared_jit.clone() {
                    let mut cache = sj.cache.write().unwrap();
                    let mut pool = sj.pool.lock().unwrap();
                    Self::commit_and_chain_block(
                        &mut cache,
                        &mut pool,
                        telemetry,
                        pc,
                        compiled,
                        shared_mode,
                        last_exit,
                    )
                } else {
                    Self::commit_and_chain_block(
                        &mut self.cache,
                        &mut self.pool,
                        telemetry,
                        pc,
                        compiled,
                        shared_mode,
                        last_exit,
                    )
                };
                self.last_direct_exit = new_last_exit;
                self.protect_code_pages_for(pc, guest_size);
            }
        }
    }

    #[cold]
    fn try_promote_block(&mut self, pc: GuestAddr, is_thumb: bool) {
        if let Some(jit) = &self.async_jit {
            if let Some(code) = crate::async_jit::CodeSnapshot::capture(&self.mem, pc, jit.config().code_window_size) {
                jit.enqueue(pc, is_thumb, code);
            }
            return;
        }

        let Ok(mut sb) = TraceBuilder::build_trace(&self.mem, pc, is_thumb) else {
            return;
        };
        if (sb.block_count <= 1 && !sb.is_loop) || sb.insts.is_empty()
            || matches!(sb.exit, walzer32_ir::BlockExit::Invalid(_))
        {
            return;
        }
        SuperblockOptimizer::optimize(&mut sb);
        if sb.insts.is_empty() {
            return;
        }

        let compiled = A64Compiler::compile_superblock(&sb);
        let shared = self.shared_jit.is_some();
        let telemetry = &mut self.telemetry;
        telemetry.record_tier2_compilation();
        let publish = |cache: &mut JitCache, pool: &mut JitPool| {
            if cache.has_superblock(pc) || !cache.peek(pc).is_some_and(|b| b.is_thumb == is_thumb) {
                return;
            }
            let Ok(committed) = pool.commit_block(&compiled.code_bytes) else {
                return;
            };
            if shared && pool.flush_current().is_err() {
                return;
            }
            cache.insert_superblock(pc, compiled, committed.code_ptr);
            if shared {
                Self::link_shared_block(cache, pool, telemetry, pc);
            } else if let Some(callers) = cache.incoming_edges.get(&pc).cloned() {
                for src in callers {
                    Self::chain_blocks_unlocked(cache, pool, telemetry, src, pc);
                }
            }
        };
        if let Some(sj) = &self.shared_jit {
            let mut cache = sj.cache.write().unwrap();
            let mut pool = sj.pool.lock().unwrap();
            publish(&mut cache, &mut pool);
        } else {
            publish(&mut self.cache, &mut self.pool);
        }
    }

    fn commit_and_chain_block(
        cache: &mut JitCache,
        pool: &mut JitPool,
        telemetry: &mut crate::telemetry::TelemetryManager,
        pc: GuestAddr,
        compiled: walzer32_emitter_a64::CompiledBlock,
        shared_mode: bool,
        mut last_direct_exit: Option<(GuestAddr, GuestAddr)>,
    ) -> Option<(GuestAddr, GuestAddr)> {
        if cache.peek(pc).is_some() {
            return last_direct_exit;
        }
        if let Ok(committed) = pool.commit_block(&compiled.code_bytes) {
            if shared_mode && pool.flush_current().is_err() {
                return last_direct_exit;
            }
            cache.insert_committed(pc, compiled, committed.code_ptr);
            if shared_mode {
                Self::link_shared_block(cache, pool, telemetry, pc);
                return None;
            }

            let mut prev_chained = false;
            if let Some(callers) = cache.incoming_edges.get(&pc).cloned() {
                for src in callers {
                    if Self::chain_blocks_unlocked(cache, pool, telemetry, src, pc)
                        && last_direct_exit == Some((src, pc))
                    {
                        prev_chained = true;
                    }
                }
            }
            if let Some((src, dst)) = last_direct_exit.take() {
                if dst == pc {
                    if !prev_chained {
                        Self::chain_blocks_unlocked(cache, pool, telemetry, src, dst);
                    }
                } else {
                    last_direct_exit = Some((src, dst));
                }
            }
            if let Some(targets) = cache.outgoing_edges.get(&pc).cloned() {
                for dst in targets {
                    Self::chain_blocks_unlocked(cache, pool, telemetry, pc, dst);
                }
            }
        } else {
            cache.insert(pc, compiled);
        }
        last_direct_exit
    }

    /// Invalidates all JIT compiled blocks overlapping the given guest virtual address range
    pub fn invalidate_range(&mut self, start: GuestAddr, len: usize) -> usize {
        self.last_direct_exit = None;
        self.with_cache_and_pool_mut(|cache, pool| cache.invalidate_range_with_pool(start, len, pool))
    }

    /// Flushes and resets the entire JIT code cache
    pub fn invalidate_all(&mut self) {
        self.last_direct_exit = None;
        if let Some(jit) = &self.async_jit {
            jit.clear();
        }
        self.with_cache_and_pool_mut(|cache, pool| cache.clear_with_pool(pool));
    }

    /// Writes u32 to guest memory with automatic Self-Modifying Code (SMC) cache invalidation
    pub fn write_guest_u32(&mut self, addr: GuestAddr, val: u32) -> Result<(), walzer32_core::MemoryError> {
        match self.mem.write_u32(addr, val) {
            Ok(()) => {
                self.invalidate_range(addr, 4);
                Ok(())
            }
            Err(MemoryError::PermissionDenied { addr: fault_addr, write: true }) => {
                if self.handle_write_fault(fault_addr) {
                    self.mem.write_u32(addr, val)?;
                    self.invalidate_range(addr, 4);
                    Ok(())
                } else {
                    Err(MemoryError::PermissionDenied { addr: fault_addr, write: true })
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Writes a slice of bytes to guest memory with automatic Self-Modifying Code (SMC) cache invalidation
    pub fn write_guest_bytes(&mut self, addr: GuestAddr, buf: &[u8]) -> Result<(), walzer32_core::MemoryError> {
        match self.mem.write_bytes(addr, buf) {
            Ok(()) => {
                self.invalidate_range(addr, buf.len());
                Ok(())
            }
            Err(MemoryError::PermissionDenied { addr: fault_addr, write: true }) => {
                if self.handle_write_fault(fault_addr) {
                    self.mem.write_bytes(addr, buf)?;
                    self.invalidate_range(addr, buf.len());
                    Ok(())
                } else {
                    Err(MemoryError::PermissionDenied { addr: fault_addr, write: true })
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Computes the signed word offset from `src_code` to `dst_code` if it fits in the
    /// AArch64 immediate encoding required by `target` (`+/-128 MB` for `B`, `+/-1 MB` for `B.cond`).
    fn branch_offset_words_in_range(target: &PatchTarget, src_code: usize, dst_code: usize) -> Option<i32> {
        let offset_bytes = (dst_code as i128) - (src_code as i128);
        if offset_bytes % 4 != 0 {
            return None;
        }
        let offset_words = i32::try_from(offset_bytes / 4).ok()?;
        let in_range = match target {
            PatchTarget::Direct(_) | PatchTarget::BranchFallthrough(_) => {
                (-0x0200_0000..=0x01FF_FFFF).contains(&offset_words)
            }
            PatchTarget::BranchTaken { .. } => (-0x0004_0000..=0x0003_FFFF).contains(&offset_words),
        };
        in_range.then_some(offset_words)
    }

    /// Links and chains direct branches between two compiled blocks in executable memory
    pub fn chain_blocks(&mut self, src_addr: GuestAddr, dst_addr: GuestAddr) -> bool {
        let telemetry = &mut self.telemetry;
        if let Some(sj) = self.shared_jit.clone() {
            let mut cache = sj.cache.write().unwrap();
            let mut pool = sj.pool.lock().unwrap();
            Self::chain_blocks_unlocked(&mut cache, &mut pool, telemetry, src_addr, dst_addr)
        } else {
            Self::chain_blocks_unlocked(&mut self.cache, &mut self.pool, telemetry, src_addr, dst_addr)
        }
    }

    /// Runs until the guest application exits or max_steps is reached
    pub fn run(&mut self, max_steps: u64) -> Result<u32, EngineError> {
        crate::signals::ensure_thread_alt_stack();
        let mut steps = 0;
        while steps < max_steps {
            match self.step()? {
                EngineStepResult::Continue | EngineStepResult::Syscall(_) => {
                    steps += 1;
                }
                EngineStepResult::Halted { exit_code } => {
                    self.poll_background_jit();
                    return Ok(exit_code);
                }
                EngineStepResult::Breakpoint { imm } => {
                    return Err(EngineError::Trap(format!("Breakpoint #{imm} hit")));
                }
            }
        }

        self.poll_background_jit();
        Err(EngineError::Trap("Max execution steps reached".into()))
    }
}

impl<M: Memory + Clone> DbtEngine<M> {
    /// Forks a worker `DbtEngine` for a guest thread spawned via `SYS_clone`.
    /// Shares guest memory (`M`), JIT cache/pool (`SharedJit`), futex wait queues,
    /// TID allocator, and mmap cursor with the parent thread.
    pub fn fork_for_thread(&mut self, clone: &PendingClone) -> Self {
        const CLONE_SETTLS: u32 = 0x0008_0000;
        const CLONE_CHILD_CLEARTID: u32 = 0x0020_0000;
        let shared_jit = self.enable_shared_jit();
        let futex = self
            .syscall_handler
            .futex_manager()
            .unwrap_or_else(FutexManager::new);
        let next_tid = self
            .syscall_handler
            .next_tid_counter()
            .unwrap_or_else(|| Arc::new(AtomicU32::new(clone.child_tid.saturating_add(1))));
        let shared_mmap = self.syscall_handler.enable_shared_mmap();
        let clear_child_tid = if (clone.flags & CLONE_CHILD_CLEARTID) != 0 && clone.child_tid_ptr != 0 {
            Some(GuestAddr::new(clone.child_tid_ptr))
        } else {
            None
        };

        let parent_vfs = self.syscall_handler.vfs().cloned().unwrap_or_default();
        let parent_mmap_limit = self.syscall_handler.mmap_limit();

        let mut handler = DefaultSyscallHandler::for_child_thread_with_vfs(
            futex,
            clone.child_tid,
            next_tid,
            shared_mmap,
            clear_child_tid,
            parent_vfs,
        );
        handler.mmap_limit = parent_mmap_limit;

        let mut child = Self {
            cpu: self.cpu.clone(),
            mem: self.mem.clone(),
            cache: JitCache::new(),
            pool: JitPool::new(),
            shared_jit: Some(shared_jit),
            dispatch: ThreadDispatch::default(),
            syscall_handler: Box::new(handler),
            total_insts_executed: 0,
            telemetry: crate::telemetry::TelemetryManager::new(),
            async_jit: None,
            smc_guard_pages: self.smc_guard_pages,
            last_direct_exit: None,
            last_svc_imm: None,
            recent_blocks: [GuestAddr::new(0); 64],
            recent_blocks_idx: 0,
            stat_steps: 0,
            stat_direct_exits: 0,
            stat_indirect_exits: 0,
            stat_svc_exits: 0,
            stat_invalid_exits: 0,
            stat_superblock_entries: 0,
        };
        child.cpu.set_reg(Reg::R0, 0);
        if clone.child_stack != 0 {
            child.cpu.set_reg(Reg::SP, clone.child_stack);
        }
        child.cpu.cpsr = clone.child_cpsr;
        child.cpu.set_pc(GuestAddr::new(clone.child_pc));
        if (clone.flags & CLONE_SETTLS) != 0 {
            child.cpu.tls_ptr = clone.tls_ptr;
        }
        child
    }

    /// Forks a worker `DbtEngine` starting at an explicit ARM/Thumb entry point (used by `pthread_create`).
    pub fn fork_thread_at(
        &mut self,
        tid: u32,
        entry_pc: u32,
        stack_ptr: u32,
        arg0: u32,
        return_lr: u32,
        tls_ptr: u32,
    ) -> Self {
        let shared_jit = self.enable_shared_jit();
        let futex = self
            .syscall_handler
            .futex_manager()
            .unwrap_or_else(FutexManager::new);
        let next_tid = self
            .syscall_handler
            .next_tid_counter()
            .unwrap_or_else(|| Arc::new(AtomicU32::new(tid.saturating_add(1))));
        let shared_mmap = self.syscall_handler.enable_shared_mmap();
        let parent_vfs = self.syscall_handler.vfs().cloned().unwrap_or_default();
        let parent_mmap_limit = self.syscall_handler.mmap_limit();

        let mut cpu = CpuState::new();
        cpu.fpscr = self.cpu.fpscr;
        cpu.tls_ptr = tls_ptr;
        cpu.set_reg(Reg::R0, arg0);
        cpu.set_reg(Reg::SP, stack_ptr);
        cpu.set_reg(Reg::LR, return_lr);
        cpu.set_thumb((entry_pc & 1) != 0);
        cpu.set_pc(GuestAddr::new(entry_pc & !1));

        let mut handler = DefaultSyscallHandler::for_child_thread_with_vfs(
            futex,
            tid,
            next_tid,
            shared_mmap,
            None,
            parent_vfs,
        );
        handler.mmap_limit = parent_mmap_limit;

        Self {
            cpu,
            mem: self.mem.clone(),
            cache: JitCache::new(),
            pool: JitPool::new(),
            shared_jit: Some(shared_jit),
            dispatch: ThreadDispatch::default(),
            syscall_handler: Box::new(handler),
            total_insts_executed: 0,
            telemetry: crate::telemetry::TelemetryManager::new(),
            async_jit: None,
            smc_guard_pages: self.smc_guard_pages,
            last_direct_exit: None,
            last_svc_imm: None,
            recent_blocks: [GuestAddr::new(0); 64],
            recent_blocks_idx: 0,
            stat_steps: 0,
            stat_direct_exits: 0,
            stat_indirect_exits: 0,
            stat_svc_exits: 0,
            stat_invalid_exits: 0,
            stat_superblock_entries: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use walzer32_core::FlatMemory;

    #[test]
    fn test_dbt_engine_run_program() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000), 0x2000);

        // A small ARM32 program:
        // 0x1000: MOV r0, #42     (0xE3A0002A) -> Exit code 42
        // 0x1004: MOV r7, #1      (0xE3A07001) -> Syscall __NR_exit (1)
        // 0x1008: SVC 0           (0xEF000000)
        mem.write_u32(GuestAddr::new(0x1000), 0xE3A0_002A).unwrap();
        mem.write_u32(GuestAddr::new(0x1004), 0xE3A0_7001).unwrap();
        mem.write_u32(GuestAddr::new(0x1008), 0xEF00_0000).unwrap();

        let mut engine = DbtEngine::new(mem);
        engine.cpu.set_pc(GuestAddr::new(0x1000));

        let exit_code = engine.run(100).unwrap();
        assert_eq!(exit_code, 42);
        assert_eq!(engine.total_insts_executed, 3);
        // Verify that JIT cache was populated
        assert!(engine.cache.count() > 0);
    }

    #[test]
    fn test_dbt_engine_write_syscall() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000), 0x2000);

        // String "Hello" at 0x1500
        mem.write_bytes(GuestAddr::new(0x1500), b"Hello").unwrap();

        // 0x1000: MOV r0, #1       (0xE3A00001) -> fd = 1 (stdout)
        // 0x1004: MOV r1, #0x1500  (0xE3A01C15) -> buf = 0x1500 (imm 0x15 rot 24 = 0x1500)
        // 0x1008: MOV r2, #5       (0xE3A02005) -> count = 5
        // 0x100C: MOV r7, #4       (0xE3A07004) -> sys_write (4)
        // 0x1010: SVC 0            (0xEF000000)
        // 0x1014: MOV r0, #0       (0xE3A00000) -> exit(0)
        // 0x1018: MOV r7, #1       (0xE3A07001) -> sys_exit
        // 0x101C: SVC 0            (0xEF000000)
        mem.write_u32(GuestAddr::new(0x1000), 0xE3A0_0001).unwrap();
        mem.write_u32(GuestAddr::new(0x1004), 0xE3A0_1C15).unwrap();
        mem.write_u32(GuestAddr::new(0x1008), 0xE3A0_2005).unwrap();
        mem.write_u32(GuestAddr::new(0x100C), 0xE3A0_7004).unwrap();
        mem.write_u32(GuestAddr::new(0x1010), 0xEF00_0000).unwrap();
        mem.write_u32(GuestAddr::new(0x1014), 0xE3A0_0000).unwrap();
        mem.write_u32(GuestAddr::new(0x1018), 0xE3A0_7001).unwrap();
        mem.write_u32(GuestAddr::new(0x101C), 0xEF00_0000).unwrap();

        let mut engine = DbtEngine::new(mem);
        engine.cpu.set_pc(GuestAddr::new(0x1000));

        let exit_code = engine.run(100).unwrap();
        assert_eq!(exit_code, 0);
    }

    #[test]
    fn test_dbt_engine_jit_pool_and_chaining() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000), 0x2000);

        // Block 1 at 0x1000:
        // 0x1000: MOV r0, #10     (0xE3A0000A)
        // 0x1004: B +8 (to 0x1014) (0xEA000002) -> offset = +2 words (target 0x1004 + 8 + 8 = 0x1014)
        mem.write_u32(GuestAddr::new(0x1000), 0xE3A0_000A).unwrap();
        mem.write_u32(GuestAddr::new(0x1004), 0xEA00_0002).unwrap();

        // Block 2 at 0x1014:
        // 0x1014: MOV r0, #42     (0xE3A0002A)
        // 0x1018: MOV r7, #1      (0xE3A07001) -> sys_exit
        // 0x101C: SVC 0           (0xEF000000)
        mem.write_u32(GuestAddr::new(0x1014), 0xE3A0_002A).unwrap();
        mem.write_u32(GuestAddr::new(0x1018), 0xE3A0_7001).unwrap();
        mem.write_u32(GuestAddr::new(0x101C), 0xEF00_0000).unwrap();

        let mut engine = DbtEngine::new(mem);
        engine.cpu.set_pc(GuestAddr::new(0x1000));

        let exit_code = engine.run(100).unwrap();
        assert_eq!(exit_code, 42);

        // Verify that code was committed to JIT pool and packed into one backing page
        assert!(engine.pool.total_bytes > 0);
        assert_eq!(engine.pool.page_count(), 1);
        assert!(engine.cache.lookup_ptr(GuestAddr::new(0x1000)).is_some());
        assert!(engine.cache.lookup_ptr(GuestAddr::new(0x1014)).is_some());

        // Verify that auto-chaining linked block 0x1000 to 0x1014 automatically during execution
        assert!(engine.telemetry.jit_chained_jumps >= 1);
        assert!(engine.cache.incoming_edges.get(&GuestAddr::new(0x1014)).unwrap().contains(&GuestAddr::new(0x1000)));

        // Test idempotency of dynamic block chaining
        let chained = engine.chain_blocks(GuestAddr::new(0x1000), GuestAddr::new(0x1014));
        assert!(chained);
    }

    #[test]
    fn test_branch_offset_words_in_range_enforces_cond_1mb_limit_and_no_wrap() {
        use walzer32_core::{Cond, FlatMemory};
        let dst_guest = GuestAddr::new(0x147c);
        let cond_target = PatchTarget::BranchTaken {
            cond: Cond::NE,
            target: dst_guest,
        };
        let direct_target = PatchTarget::Direct(dst_guest);
        let fallthrough_target = PatchTarget::BranchFallthrough(dst_guest);

        // Exact B.cond imm19 bounds (+/- 1 MB: -0x40000..=0x3FFFF words)
        let base: usize = 0x1000_0000;
        assert_eq!(
            DbtEngine::<FlatMemory>::branch_offset_words_in_range(&cond_target, base, base + 0x0003_FFFF * 4),
            Some(0x0003_FFFF)
        );
        assert_eq!(
            DbtEngine::<FlatMemory>::branch_offset_words_in_range(&cond_target, base + 0x0004_0000 * 4, base),
            Some(-0x0004_0000)
        );
        assert_eq!(
            DbtEngine::<FlatMemory>::branch_offset_words_in_range(&cond_target, base, base + 0x0004_0000 * 4),
            None
        );
        assert_eq!(
            DbtEngine::<FlatMemory>::branch_offset_words_in_range(&cond_target, base + 0x0004_0001 * 4, base),
            None
        );

        // Real-world failure case (~ -12.3 MB between JIT pages): allowed for B, rejected for B.cond
        assert_eq!(
            DbtEngine::<FlatMemory>::branch_offset_words_in_range(&cond_target, base + 0x00C0_0000, base),
            None
        );
        assert_eq!(
            DbtEngine::<FlatMemory>::branch_offset_words_in_range(&direct_target, base + 0x00C0_0000, base),
            Some(-0x0030_0000)
        );
        assert_eq!(
            DbtEngine::<FlatMemory>::branch_offset_words_in_range(&fallthrough_target, base + 0x00C0_0000, base),
            Some(-0x0030_0000)
        );

        // Unaligned branch target rejected
        assert_eq!(
            DbtEngine::<FlatMemory>::branch_offset_words_in_range(&direct_target, base, base + 2),
            None
        );

        // > 8 GB pointer separation must NOT wrap modulo 2^32 when narrowing to i32
        #[cfg(target_pointer_width = "64")]
        {
            let high = 0x75_0000_0000usize;
            let low = 0x71_0000_0000usize; // 16 GB diff -> (diff/4) as i32 would have been 0!
            assert_eq!(
                DbtEngine::<FlatMemory>::branch_offset_words_in_range(&direct_target, low, high),
                None
            );
            assert_eq!(
                DbtEngine::<FlatMemory>::branch_offset_words_in_range(&cond_target, low, high),
                None
            );
        }
    }

    #[test]
    fn test_clone_fork_and_futex_timeout_shared_jit() {
        use walzer32_core::SharedMemory;

        let mem = SharedMemory::new(GuestAddr::new(0x1000), 0x4000);
        // Parent executes SYS_clone (120) then exits; child loops briefly and exits.
        // 0x1000: MOV r7, #120 (0xE3A07078)
        // 0x1004: SVC 0        (0xEF000000)
        // 0x1008: CMP r0, #0   (0xE3500000)
        // 0x100C: BNE 0x1018   (0x1A000001)
        // Child path (r0 == 0):
        // 0x1010: MOV r0, #77  (0xE3A0004D)
        // 0x1014: MOV r7, #1   (0xE3A07001)
        // 0x1018: SVC 0        (0xEF000000) -> parent lands here with r0 = child_tid!
        // Wait: give child and parent distinct exits:
        // 0x100C: BNE 0x1020   (0x1A000003)
        // 0x1010: MOV r0, #77  (0xE3A0004D)
        // 0x1014: MOV r7, #1   (0xE3A07001)
        // 0x1018: SVC 0        (0xEF000000)
        // 0x101C: NOP          (0xE1A00000)
        // 0x1020: MOV r0, #11  (0xE3A0000B)
        // 0x1024: MOV r7, #1   (0xE3A07001)
        // 0x1028: SVC 0        (0xEF000000)
        mem.clone().write_u32(GuestAddr::new(0x1000), 0xE3A0_7078).unwrap();
        mem.clone().write_u32(GuestAddr::new(0x1004), 0xEF00_0000).unwrap();
        mem.clone().write_u32(GuestAddr::new(0x1008), 0xE350_0000).unwrap();
        mem.clone().write_u32(GuestAddr::new(0x100C), 0x1A00_0003).unwrap();
        mem.clone().write_u32(GuestAddr::new(0x1010), 0xE3A0_004D).unwrap();
        mem.clone().write_u32(GuestAddr::new(0x1014), 0xE3A0_7001).unwrap();
        mem.clone().write_u32(GuestAddr::new(0x1018), 0xEF00_0000).unwrap();
        mem.clone().write_u32(GuestAddr::new(0x1020), 0xE3A0_000B).unwrap();
        mem.clone().write_u32(GuestAddr::new(0x1024), 0xE3A0_7001).unwrap();
        mem.clone().write_u32(GuestAddr::new(0x1028), 0xEF00_0000).unwrap();

        let mut parent = DbtEngine::new(mem);
        parent.cpu.set_reg(Reg::R0, 0x0008_0000); // CLONE_SETTLS
        parent.cpu.set_reg(Reg::R1, 0x3000);      // child_stack
        parent.cpu.set_reg(Reg::R3, 0x3800);      // tls_ptr
        parent.cpu.set_pc(GuestAddr::new(0x1000));

        // Step until CLONE syscall produces PendingClone
        let mut child_handle = None;
        for _ in 0..10 {
            if let EngineStepResult::Halted { exit_code } = parent.step().unwrap() {
                assert_eq!(exit_code, 11);
                break;
            }
            if let Some(pending) = parent.take_pending_clone() {
                let mut child = parent.fork_for_thread(&pending);
                assert_eq!(child.cpu.tls_ptr, 0x3800);
                assert_eq!(child.cpu.reg(Reg::SP), 0x3000);
                child_handle = Some(std::thread::spawn(move || child.run(100).unwrap()));
            }
        }
        assert_eq!(child_handle.expect("child must spawn").join().unwrap(), 77);
        assert!(parent.shared_jit.is_some());
        assert!(parent.cache_count() > 0);
    }

    #[test]
    fn test_borrower_tid_guard_resets_and_nanosleep_validates() {
        let mut handler = DefaultSyscallHandler::default();
        assert_eq!(handler.signal_state.active_borrower_tid(), 0);
        {
            let guard = BorrowerTidGuard::enter(&mut handler.signal_state);
            assert_ne!(guard.signal_state.active_borrower_tid(), 0);
        }
        assert_eq!(handler.signal_state.active_borrower_tid(), 0);

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = BorrowerTidGuard::enter(&mut handler.signal_state);
            assert_ne!(_guard.signal_state.active_borrower_tid(), 0);
            panic!("simulated unwind");
        }));
        assert!(panicked.is_err());
        assert_eq!(handler.signal_state.active_borrower_tid(), 0);

        let mut mem = FlatMemory::new(GuestAddr::new(0x1000), 0x1000);
        mem.write_u32(GuestAddr::new(0x1000), 0).unwrap();
        mem.write_u32(GuestAddr::new(0x1004), 1_000_000_000).unwrap(); // invalid nsec
        let mut cpu = CpuState::new();
        let args = SyscallArgs {
            nr: nr::NANOSLEEP,
            arg0: 0x1000,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        handler.handle_syscall(args, &mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.reg(Reg::R0) as i32, -22); // -EINVAL
        assert_eq!(handler.signal_state.active_borrower_tid(), 0);
    }

    #[test]
    fn test_mremap_shrink_grow_and_errors() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000_0000), 0x10000);
        let mut handler = DefaultSyscallHandler::default();
        handler.set_mmap_bounds(GuestAddr::new(0x1000_0000), GuestAddr::new(0x1001_0000));
        let mut cpu = CpuState::new();

        // Initial mmap of 1 page
        let mmap_args = SyscallArgs {
            nr: nr::MMAP2,
            arg0: 0,
            arg1: 0x1000,
            arg2: 0x3,
            arg3: 0x22,
            arg4: u32::MAX,
            arg5: 0,
        };
        handler.handle_syscall(mmap_args, &mut cpu, &mut mem).unwrap();
        let old_addr = cpu.reg(Reg::R0);
        assert_eq!(old_addr, 0x1000_0000);
        mem.write_u32(GuestAddr::new(old_addr), 0xDEAD_BEEF).unwrap();

        // Invalid: unaligned old_addr -> -EINVAL
        handler.handle_syscall(
            SyscallArgs { nr: nr::MREMAP, arg0: old_addr + 4, arg1: 0x1000, arg2: 0x2000, arg3: 1, arg4: 0, arg5: 0 },
            &mut cpu,
            &mut mem,
        ).unwrap();
        assert_eq!(cpu.reg(Reg::R0) as i32, -22);

        // Shrink stays in place
        handler.handle_syscall(
            SyscallArgs { nr: nr::MREMAP, arg0: old_addr, arg1: 0x1000, arg2: 0x800, arg3: 0, arg4: 0, arg5: 0 },
            &mut cpu,
            &mut mem,
        ).unwrap();
        assert_eq!(cpu.reg(Reg::R0), old_addr);

        // Grow without MREMAP_MAYMOVE -> -ENOMEM
        handler.handle_syscall(
            SyscallArgs { nr: nr::MREMAP, arg0: old_addr, arg1: 0x1000, arg2: 0x2000, arg3: 0, arg4: 0, arg5: 0 },
            &mut cpu,
            &mut mem,
        ).unwrap();
        assert_eq!(cpu.reg(Reg::R0) as i32, -12);

        // Grow with MREMAP_MAYMOVE allocates new region and copies payload
        handler.handle_syscall(
            SyscallArgs { nr: nr::MREMAP, arg0: old_addr, arg1: 0x1000, arg2: 0x2000, arg3: crate::syscall::mremap_flags::MREMAP_MAYMOVE, arg4: 0, arg5: 0 },
            &mut cpu,
            &mut mem,
        ).unwrap();
        let new_addr = cpu.reg(Reg::R0);
        assert_eq!(new_addr, 0x1000_1000);
        assert_eq!(mem.read_u32(GuestAddr::new(new_addr)).unwrap(), 0xDEAD_BEEF);
    }

    #[test]
    fn test_synth_fd_namespace_read_and_close() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000), 0x1000);
        let mut handler = DefaultSyscallHandler::default();
        let mut cpu = CpuState::new();

        // eventfd2(initval=2, flags=EFD_SEMAPHORE | EFD_NONBLOCK)
        handler.handle_syscall(
            SyscallArgs { nr: nr::EVENTFD2, arg0: 2, arg1: 1 | 0x800, arg2: 0, arg3: 0, arg4: 0, arg5: 0 },
            &mut cpu,
            &mut mem,
        ).unwrap();
        let efd = cpu.reg(Reg::R0);
        assert!(efd >= 0x4000_0000);

        // Read 1 (semaphore decrements 2 -> 1)
        handler.handle_syscall(
            SyscallArgs { nr: nr::READ, arg0: efd, arg1: 0x1000, arg2: 8, arg3: 0, arg4: 0, arg5: 0 },
            &mut cpu,
            &mut mem,
        ).unwrap();
        assert_eq!(cpu.reg(Reg::R0), 8);
        assert_eq!(mem.read_u64(GuestAddr::new(0x1000)).unwrap(), 1);

        // Close removes from synth_fds; second read fails with -EBADF
        handler.handle_syscall(
            SyscallArgs { nr: nr::CLOSE, arg0: efd, arg1: 0, arg2: 0, arg3: 0, arg4: 0, arg5: 0 },
            &mut cpu,
            &mut mem,
        ).unwrap();
        assert_eq!(cpu.reg(Reg::R0), 0);
        assert!(!handler.synth_fds.contains(efd));
    }

    #[test]
    fn test_kuser_helpers_interp_execution() {
        let mut mem = FlatMemory::new(GuestAddr::new(KUSER_PAGE_ADDR), 0x2000);
        install_kuser_helpers(&mut mem).unwrap();
        assert_eq!(mem.read_u32(GuestAddr::new(KUSER_HELPER_VERSION_ADDR)).unwrap(), KUSER_HELPER_VERSION);

        let mut engine = DbtEngine::new(mem);
        let ret_addr = 0xFFFF_1000u32;
        let data_addr = 0xFFFF_1100u32;
        engine.mem.write_u32(GuestAddr::new(ret_addr), 0xE3A0_7001).unwrap(); // mov r7, #1
        engine.mem.write_u32(GuestAddr::new(ret_addr + 4), 0xEF00_0000).unwrap(); // svc #0
        engine.mem.write_u32(GuestAddr::new(data_addr), 10).unwrap();

        // __kuser_get_tls
        engine.cpu.tls_ptr = 0x1234_5678;
        engine.cpu.set_reg(Reg::R0, 0);
        engine.cpu.set_reg(Reg::LR, ret_addr);
        engine.cpu.set_pc(GuestAddr::new(KUSER_GET_TLS_ADDR));
        engine.run(16).unwrap();
        assert_eq!(engine.cpu.reg(Reg::R0), 0x1234_5678);

        // __kuser_memory_barrier
        engine.cpu.set_reg(Reg::R0, 99);
        engine.cpu.set_reg(Reg::LR, ret_addr);
        engine.cpu.set_pc(GuestAddr::new(KUSER_MEMORY_BARRIER_ADDR));
        engine.run(16).unwrap();
        assert_eq!(engine.cpu.reg(Reg::R0), 99);

        // __kuser_cmpxchg success
        engine.cpu.set_reg(Reg::R0, 10);
        engine.cpu.set_reg(Reg::R1, 42);
        engine.cpu.set_reg(Reg::R2, data_addr);
        engine.cpu.set_reg(Reg::LR, ret_addr);
        engine.cpu.set_pc(GuestAddr::new(KUSER_CMPXCHG_ADDR));
        engine.run(32).unwrap();
        assert_eq!(engine.cpu.reg(Reg::R0), 0);
        assert_eq!(engine.mem.read_u32(GuestAddr::new(data_addr)).unwrap(), 42);

        // __kuser_cmpxchg mismatch
        engine.cpu.set_reg(Reg::R0, 10);
        engine.cpu.set_reg(Reg::R1, 99);
        engine.cpu.set_reg(Reg::R2, data_addr);
        engine.cpu.set_reg(Reg::LR, ret_addr);
        engine.cpu.set_pc(GuestAddr::new(KUSER_CMPXCHG_ADDR));
        engine.run(32).unwrap();
        assert_ne!(engine.cpu.reg(Reg::R0), 0);
        assert_eq!(engine.mem.read_u32(GuestAddr::new(data_addr)).unwrap(), 42);
    }
}
