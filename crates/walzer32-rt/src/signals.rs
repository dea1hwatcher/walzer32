/// POSIX Signal Handling, Page Fault Translation, and Fault Isolation for Walzer32 DBT.
///
/// Under 64-bit Android ART runtime, a crash inside a legacy 32-bit library (such as a
/// NULL-pointer dereference or out-of-bounds access) would normally trigger a host SIGSEGV
/// and terminate the entire application.
///
/// Walzer32 intercepts SIGSEGV, SIGBUS, and SIGILL via `sigaction(..., SA_SIGINFO | SA_ONSTACK)`.
/// If the faulting address `si_addr` falls within the guest virtual memory arena or guard pages,
/// Walzer32 synthesizes a guest exception / Data Abort trap rather than crashing the host process.

use byteorder::{ByteOrder, LittleEndian};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::atomic::{AtomicU32, AtomicU64};
use walzer32_core::{CpuState, GuestAddr, Memory, MemoryError, Reg};

// ── Global arena bounds & chained host handlers (async-signal-safe) ───────────
static ARENA_HOST_BASE: AtomicUsize = AtomicUsize::new(0);
static ARENA_HOST_SIZE: AtomicUsize = AtomicUsize::new(0);
#[cfg(unix)]
static PREV_HANDLERS_READY: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static mut PREV_SIGSEGV: Option<libc::sigaction> = None;
#[cfg(unix)]
static mut PREV_SIGBUS: Option<libc::sigaction> = None;
#[cfg(unix)]
static mut PREV_SIGILL: Option<libc::sigaction> = None;

// ── Fastmem fault relay atomics (async-signal-safe) ──────────────────────────
// Written in host_signal_handler, read in the execution loop via take_fastmem_fault().

#[cfg(unix)]
static FASTMEM_FAULT_PENDING: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static FASTMEM_FAULT_ADDR: AtomicU64 = AtomicU64::new(0);
#[cfg(unix)]
static FASTMEM_FAULT_SIG: AtomicU32 = AtomicU32::new(0);

/// Drains a pending hardware fault notification set by the POSIX signal handler.
///
/// Returns `Some((signal_number, fault_address))` exactly once per fault, or `None`.
/// This is async-signal-safe on the write side and lock-free on the read side.
pub fn take_fastmem_fault() -> Option<(u32, u64)> {
    #[cfg(unix)]
    if FASTMEM_FAULT_PENDING.swap(false, Ordering::AcqRel) {
        let sig = FASTMEM_FAULT_SIG.load(Ordering::Acquire);
        let addr = FASTMEM_FAULT_ADDR.load(Ordering::Acquire);
        return Some((sig, addr));
    }
    None
}

// ── Thread-local sigsetjmp/siglongjmp guard for zero-loop AArch64 JIT faults ──
#[cfg(all(target_arch = "aarch64", target_os = "android"))]
mod jit_guard {
    use std::cell::{Cell, UnsafeCell};
    use walzer32_core::CpuState;

    // Bionic aarch64 <setjmp.h>: #define _JBLEN 32; typedef long sigjmp_buf[_JBLEN + 1];
    pub const SIGJMP_LEN: usize = 33;

    unsafe extern "C" {
        pub fn sigsetjmp(env: *mut libc::c_long, savemask: libc::c_int) -> libc::c_int;
        pub fn siglongjmp(env: *mut libc::c_long, val: libc::c_int) -> !;
    }

    pub struct ThreadFaultGuard {
        pub active: Cell<bool>,
        pub jmp_buf: UnsafeCell<[libc::c_long; SIGJMP_LEN]>,
        pub fault_sig: Cell<u32>,
        pub fault_guest_addr: Cell<u64>,
        pub fault_host_pc: Cell<u64>,
        pub fault_regs: Cell<[u32; 8]>,
    }

    impl ThreadFaultGuard {
        const fn new() -> Self {
            Self {
                active: Cell::new(false),
                jmp_buf: UnsafeCell::new([0; SIGJMP_LEN]),
                fault_sig: Cell::new(0),
                fault_guest_addr: Cell::new(0),
                fault_host_pc: Cell::new(0),
                fault_regs: Cell::new([0; 8]),
            }
        }
    }

    thread_local! {
        pub static GUARD: ThreadFaultGuard = const { ThreadFaultGuard::new() };
    }

    #[inline(never)]
    pub unsafe fn invoke_jit_guarded(
        jit_fn: unsafe extern "C" fn(*mut CpuState, *mut u8) -> u64,
        cpu: *mut CpuState,
        mem_base: *mut u8,
    ) -> Result<u64, (u32, u64, u64)> {
        GUARD.with(|g| {
            g.active.set(true);
            let buf_ptr = g.jmp_buf.get() as *mut libc::c_long;
            // savemask = 0 avoids a sigprocmask syscall on every JIT block entry;
            // host_signal_handler explicitly unblocks the caught signal before siglongjmp.
            if unsafe { sigsetjmp(buf_ptr, 0) } == 0 {
                let res = unsafe { super::invoke_a64_jit_with_nzcv(jit_fn, cpu, mem_base) };
                g.active.set(false);
                Ok(res)
            } else {
                g.active.set(false);
                let pinned = g.fault_regs.get();
                for i in 0..8 {
                    unsafe {
                        (*cpu).regs[i] = pinned[i];
                    }
                }
                Err((g.fault_sig.get(), g.fault_guest_addr.get(), g.fault_host_pc.get()))
            }
        })
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn invoke_a64_jit_with_nzcv(
    jit_fn: unsafe extern "C" fn(*mut CpuState, *mut u8) -> u64,
    cpu: *mut CpuState,
    mem_base: *mut u8,
) -> u64 {
    let cpsr_nzcv = if !cpu.is_null() {
        unsafe { ((*cpu).cpsr.bits() as u64) & 0xF000_0000 }
    } else {
        0
    };
    let res: u64;
    unsafe {
        std::arch::asm!(
            "msr nzcv, x10",
            "blr x9",
            in("x9") jit_fn as usize,
            in("x10") cpsr_nzcv,
            in("x0") cpu,
            in("x1") mem_base,
            lateout("x0") res,
            clobber_abi("C"),
        );
    }
    res
}

/// Executes compiled AArch64 JIT code under a hardware fault guard.
///
/// On Android AArch64, traps occurring inside the guest arena during JIT execution
/// unwind cleanly via `siglongjmp` returning `Err((signal_nr, guest_fault_addr, host_pc))`.
#[inline]
pub unsafe fn invoke_jit_guarded(
    jit_fn: unsafe extern "C" fn(*mut CpuState, *mut u8) -> u64,
    cpu: *mut CpuState,
    mem_base: *mut u8,
) -> Result<u64, (u32, u64, u64)> {
    #[cfg(all(target_arch = "aarch64", target_os = "android"))]
    {
        unsafe { jit_guard::invoke_jit_guarded(jit_fn, cpu, mem_base) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_os = "android")))]
    {
        Ok(unsafe { invoke_a64_jit_with_nzcv(jit_fn, cpu, mem_base) })
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        Ok(unsafe { jit_fn(cpu, mem_base) })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultOrigin {
    /// Attempt to access NULL or first page (0x0..0x1000)
    GuestNullPointer { fault_addr: usize },
    /// Write trap to a write-protected guest code page (Self-Modifying Code)
    GuestCodeWriteTrap { fault_addr: usize, guest_addr: GuestAddr },
    /// Out-of-bounds or invalid access within guest memory arena
    GuestArenaViolation { fault_addr: usize, guest_addr: GuestAddr },
    /// Fault occurred outside guest arena (real host crash)
    HostInternal { fault_addr: usize },
}

/// Manages guest virtual memory bounds and fault classification
#[derive(Debug, Clone)]
pub struct SignalManager {
    arena_base: usize,
    arena_size: usize,
    guard_size: usize,
    handlers_installed: bool,
}

static SIGNAL_HANDLERS_ACTIVE: AtomicBool = AtomicBool::new(false);

thread_local! {
    pub static LAST_GUEST_FAULT: std::cell::RefCell<Option<FaultOrigin>> = const { std::cell::RefCell::new(None) };
}

impl SignalManager {
    pub fn new(arena_base: usize, arena_size: usize) -> Self {
        Self {
            arena_base,
            arena_size,
            guard_size: 4096,
            handlers_installed: false,
        }
    }

    pub fn with_guard(arena_base: usize, arena_size: usize, guard_size: usize) -> Self {
        Self {
            arena_base,
            arena_size,
            guard_size,
            handlers_installed: false,
        }
    }

    /// Classifies a host fault address into guest vs host origin
    pub fn classify_fault(&self, fault_addr: usize) -> FaultOrigin {
        // Null pointer check (first 4KB page)
        if fault_addr < 0x1000 {
            return FaultOrigin::GuestNullPointer { fault_addr };
        }

        // Inside guest arena
        if fault_addr >= self.arena_base && fault_addr < (self.arena_base + self.arena_size) {
            let offset = fault_addr - self.arena_base;
            return FaultOrigin::GuestArenaViolation {
                fault_addr,
                guest_addr: GuestAddr::new(offset as u32),
            };
        }

        // Inside guard page immediately following arena
        if fault_addr >= (self.arena_base + self.arena_size)
            && fault_addr < (self.arena_base + self.arena_size + self.guard_size)
        {
            let offset = fault_addr - self.arena_base;
            return FaultOrigin::GuestArenaViolation {
                fault_addr,
                guest_addr: GuestAddr::new(offset as u32),
            };
        }

        FaultOrigin::HostInternal { fault_addr }
    }

    /// Classifies a fault address with write and code-page awareness for SMC write trapping
    pub fn classify_fault_with_access(
        &self,
        fault_addr: usize,
        is_write: bool,
        is_code_page: bool,
    ) -> FaultOrigin {
        let base_origin = self.classify_fault(fault_addr);
        match base_origin {
            FaultOrigin::GuestArenaViolation { fault_addr, guest_addr } if is_write && is_code_page => {
                FaultOrigin::GuestCodeWriteTrap { fault_addr, guest_addr }
            }
            other => other,
        }
    }

    /// Evaluates whether a host fault represents an SMC write trap and returns the guest address
    pub fn is_smc_write_trap(&self, fault_addr: usize, is_write: bool, is_code_page: bool) -> Option<GuestAddr> {
        match self.classify_fault_with_access(fault_addr, is_write, is_code_page) {
            FaultOrigin::GuestCodeWriteTrap { guest_addr, .. } => Some(guest_addr),
            _ => None,
        }
    }

    /// Installs POSIX signal handlers on Unix/Android targets
    pub fn install_handlers(&mut self) -> Result<(), String> {
        if self.arena_size > 0 {
            ARENA_HOST_BASE.store(self.arena_base, Ordering::Release);
            ARENA_HOST_SIZE.store(self.arena_size, Ordering::Release);
        }

        if SIGNAL_HANDLERS_ACTIVE.swap(true, Ordering::SeqCst) {
            self.handlers_installed = true;
            return Ok(());
        }

        #[cfg(unix)]
        {
            use libc::{sigaction, sigaltstack, stack_t, c_void, SIGBUS, SIGILL, SIGSEGV, SA_ONSTACK, SA_SIGINFO, SIGSTKSZ};
            use std::mem;

            // 1. Allocate alternate signal stack (leak only after sigaltstack succeeds).
            let mut alt_stack: stack_t = unsafe { mem::zeroed() };
            let mut stack_storage = vec![0u8; SIGSTKSZ * 2].into_boxed_slice();
            alt_stack.ss_sp = stack_storage.as_mut_ptr() as *mut c_void;
            alt_stack.ss_size = stack_storage.len();
            alt_stack.ss_flags = 0;

            if unsafe { sigaltstack(&alt_stack, std::ptr::null_mut()) } != 0 {
                SIGNAL_HANDLERS_ACTIVE.store(false, Ordering::SeqCst);
                return Err("Failed to setup sigaltstack".into());
            }
            let _leaked_stack = Box::leak(stack_storage);

            // 2. Configure sigaction handler and preserve previous handlers (for ART chaining).
            // Roll back any installed handlers if a subsequent sigaction fails.
            let mut sa: sigaction = unsafe { mem::zeroed() };
            sa.sa_sigaction = host_signal_handler as *const () as usize;
            sa.sa_flags = SA_SIGINFO | SA_ONSTACK;

            unsafe {
                let mut prev_segv: sigaction = mem::zeroed();
                if sigaction(SIGSEGV, &sa, &mut prev_segv) != 0 {
                    SIGNAL_HANDLERS_ACTIVE.store(false, Ordering::SeqCst);
                    return Err("Failed to install SIGSEGV handler".into());
                }
                PREV_SIGSEGV = Some(prev_segv);

                let mut prev_bus: sigaction = mem::zeroed();
                if sigaction(SIGBUS, &sa, &mut prev_bus) != 0 {
                    let _ = sigaction(SIGSEGV, &prev_segv, std::ptr::null_mut());
                    PREV_SIGSEGV = None;
                    SIGNAL_HANDLERS_ACTIVE.store(false, Ordering::SeqCst);
                    return Err("Failed to install SIGBUS handler".into());
                }
                PREV_SIGBUS = Some(prev_bus);

                let mut prev_ill: sigaction = mem::zeroed();
                if sigaction(SIGILL, &sa, &mut prev_ill) != 0 {
                    let _ = sigaction(SIGBUS, &prev_bus, std::ptr::null_mut());
                    let _ = sigaction(SIGSEGV, &prev_segv, std::ptr::null_mut());
                    PREV_SIGBUS = None;
                    PREV_SIGSEGV = None;
                    SIGNAL_HANDLERS_ACTIVE.store(false, Ordering::SeqCst);
                    return Err("Failed to install SIGILL handler".into());
                }
                PREV_SIGILL = Some(prev_ill);

                PREV_HANDLERS_READY.store(true, Ordering::Release);
            }
        }

        self.handlers_installed = true;
        Ok(())
    }

    pub fn is_installed(&self) -> bool {
        self.handlers_installed
    }
}

/// Ensures the calling thread has an alternate POSIX signal stack registered
/// when host signal handling is active.
pub fn ensure_thread_alt_stack() {
    #[cfg(unix)]
    if SIGNAL_HANDLERS_ACTIVE.load(Ordering::Acquire) {
        use libc::{sigaltstack, stack_t, c_void, SIGSTKSZ, SS_DISABLE};
        unsafe {
            let mut cur: stack_t = std::mem::zeroed();
            if sigaltstack(std::ptr::null(), &mut cur) == 0 && (cur.ss_flags & SS_DISABLE) != 0 {
                let mut alt_stack: stack_t = std::mem::zeroed();
                let stack_storage = Box::leak(vec![0u8; SIGSTKSZ * 2].into_boxed_slice());
                alt_stack.ss_sp = stack_storage.as_mut_ptr() as *mut c_void;
                alt_stack.ss_size = stack_storage.len();
                alt_stack.ss_flags = 0;
                let _ = sigaltstack(&alt_stack, std::ptr::null_mut());
            }
        }
    }
}

// ── Linux / Android ARM32 Signal Definitions ─────────────────────────────────

pub mod signal_nr {
    pub const SIGHUP: u32 = 1;
    pub const SIGINT: u32 = 2;
    pub const SIGQUIT: u32 = 3;
    pub const SIGILL: u32 = 4;
    pub const SIGTRAP: u32 = 5;
    pub const SIGABRT: u32 = 6;
    pub const SIGBUS: u32 = 7;
    pub const SIGFPE: u32 = 8;
    pub const SIGKILL: u32 = 9;
    pub const SIGUSR1: u32 = 10;
    pub const SIGSEGV: u32 = 11;
    pub const SIGUSR2: u32 = 12;
    pub const SIGPIPE: u32 = 13;
    pub const SIGALRM: u32 = 14;
    pub const SIGTERM: u32 = 15;
    pub const SIGCHLD: u32 = 17;
    pub const SIGCONT: u32 = 18;
    pub const SIGSTOP: u32 = 19;
    pub const SIGSYS: u32 = 31;
    pub const NSIG: u32 = 64;
}

pub mod sig_actions {
    pub const SIG_DFL: u32 = 0;
    pub const SIG_IGN: u32 = 1;
}

pub mod sa_flags {
    pub const SA_NOCLDSTOP: u32 = 0x0000_0001;
    pub const SA_NOCLDWAIT: u32 = 0x0000_0002;
    pub const SA_SIGINFO: u32 = 0x0000_0004;
    pub const SA_RESTORER: u32 = 0x0400_0000;
    pub const SA_ONSTACK: u32 = 0x0800_0000;
    pub const SA_RESTART: u32 = 0x1000_0000;
    pub const SA_NODEFER: u32 = 0x4000_0000;
    pub const SA_RESETHAND: u32 = 0x8000_0000;
}

pub mod sig_stack {
    pub const SS_ONSTACK: i32 = 1;
    pub const SS_DISABLE: i32 = 2;
    pub const MINSIGSTKSZ: u32 = 2048;
    pub const SIGSTKSZ: u32 = 8192;
}

pub mod sigprocmask_how {
    pub const SIG_BLOCK: u32 = 0;
    pub const SIG_UNBLOCK: u32 = 1;
    pub const SIG_SETMASK: u32 = 2;
}

/// Linux ARM32 `struct sigaction` (20 bytes for rt_sigaction with 64-bit mask)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestSigaction {
    pub sa_handler: u32,
    pub sa_flags: u32,
    pub sa_restorer: u32,
    pub sa_mask: u64,
}

impl Default for GuestSigaction {
    fn default() -> Self {
        Self {
            sa_handler: sig_actions::SIG_DFL,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        }
    }
}

impl GuestSigaction {
    pub fn read_from_mem(mem: &(impl Memory + ?Sized), addr: GuestAddr, sigsetsize: usize) -> Result<Self, MemoryError> {
        let sa_handler = mem.read_u32(addr)?;
        let sa_flags = mem.read_u32(addr.add(4))?;
        let sa_restorer = mem.read_u32(addr.add(8))?;
        let sa_mask = if sigsetsize >= 8 {
            let low = mem.read_u32(addr.add(12))? as u64;
            let high = mem.read_u32(addr.add(16))? as u64;
            (high << 32) | low
        } else if sigsetsize >= 4 {
            mem.read_u32(addr.add(12))? as u64
        } else {
            0
        };
        Ok(Self {
            sa_handler,
            sa_flags,
            sa_restorer,
            sa_mask,
        })
    }

    pub fn write_to_mem(&self, mem: &mut (impl Memory + ?Sized), addr: GuestAddr, sigsetsize: usize) -> Result<(), MemoryError> {
        mem.write_u32(addr, self.sa_handler)?;
        mem.write_u32(addr.add(4), self.sa_flags)?;
        mem.write_u32(addr.add(8), self.sa_restorer)?;
        if sigsetsize >= 8 {
            mem.write_u32(addr.add(12), self.sa_mask as u32)?;
            mem.write_u32(addr.add(16), (self.sa_mask >> 32) as u32)?;
        } else if sigsetsize >= 4 {
            mem.write_u32(addr.add(12), self.sa_mask as u32)?;
        }
        Ok(())
    }
}

/// Linux ARM32 `stack_t` (12 bytes)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestStackT {
    pub ss_sp: u32,
    pub ss_flags: i32,
    pub ss_size: u32,
}

impl Default for GuestStackT {
    fn default() -> Self {
        Self {
            ss_sp: 0,
            ss_flags: sig_stack::SS_DISABLE,
            ss_size: 0,
        }
    }
}

impl GuestStackT {
    pub fn is_enabled(&self) -> bool {
        (self.ss_flags & sig_stack::SS_DISABLE) == 0 && self.ss_size > 0
    }

    pub fn read_from_mem(mem: &(impl Memory + ?Sized), addr: GuestAddr) -> Result<Self, MemoryError> {
        let ss_sp = mem.read_u32(addr)?;
        let ss_flags = mem.read_u32(addr.add(4))? as i32;
        let ss_size = mem.read_u32(addr.add(8))?;
        Ok(Self {
            ss_sp,
            ss_flags,
            ss_size,
        })
    }

    pub fn write_to_mem(&self, mem: &mut (impl Memory + ?Sized), addr: GuestAddr) -> Result<(), MemoryError> {
        mem.write_u32(addr, self.ss_sp)?;
        mem.write_u32(addr.add(4), self.ss_flags as u32)?;
        mem.write_u32(addr.add(8), self.ss_size)?;
        Ok(())
    }
}

/// Linux ARM32 `siginfo_t` (128 bytes)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestSigInfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub si_addr: u32,
    pub si_value: i32,
}

impl GuestSigInfo {
    pub fn write_to_mem(&self, mem: &mut (impl Memory + ?Sized), addr: GuestAddr) -> Result<(), MemoryError> {
        let mut buf = [0u8; 128];
        LittleEndian::write_i32(&mut buf[0..4], self.si_signo);
        LittleEndian::write_i32(&mut buf[4..8], self.si_errno);
        LittleEndian::write_i32(&mut buf[8..12], self.si_code);
        LittleEndian::write_u32(&mut buf[12..16], self.si_addr);
        if self.si_value != 0 {
            LittleEndian::write_i32(&mut buf[20..24], self.si_value);
        }
        mem.write_bytes(addr, &buf)
    }
}

/// Returns `true` when the POSIX default disposition for `sig` terminates the process.
pub fn is_default_fatal(sig: u32) -> bool {
    matches!(
        sig,
        1..=16 | 24..=27 | 29..=31
    )
}

pub const MAX_RT_QUEUE_LEN: usize = 256;

/// Linux ARM32 `sigcontext` (84 bytes, 21 words)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GuestSigContext {
    pub trap_no: u32,
    pub error_code: u32,
    pub oldmask: u32,
    pub arm_r0: u32,
    pub arm_r1: u32,
    pub arm_r2: u32,
    pub arm_r3: u32,
    pub arm_r4: u32,
    pub arm_r5: u32,
    pub arm_r6: u32,
    pub arm_r7: u32,
    pub arm_r8: u32,
    pub arm_r9: u32,
    pub arm_r10: u32,
    pub arm_fp: u32,
    pub arm_ip: u32,
    pub arm_sp: u32,
    pub arm_lr: u32,
    pub arm_pc: u32,
    pub arm_cpsr: u32,
    pub fault_address: u32,
}

impl GuestSigContext {
    pub fn write_to_mem(&self, mem: &mut (impl Memory + ?Sized), addr: GuestAddr) -> Result<(), MemoryError> {
        let mut buf = [0u8; 84];
        LittleEndian::write_u32(&mut buf[0..4], self.trap_no);
        LittleEndian::write_u32(&mut buf[4..8], self.error_code);
        LittleEndian::write_u32(&mut buf[8..12], self.oldmask);
        LittleEndian::write_u32(&mut buf[12..16], self.arm_r0);
        LittleEndian::write_u32(&mut buf[16..20], self.arm_r1);
        LittleEndian::write_u32(&mut buf[20..24], self.arm_r2);
        LittleEndian::write_u32(&mut buf[24..28], self.arm_r3);
        LittleEndian::write_u32(&mut buf[28..32], self.arm_r4);
        LittleEndian::write_u32(&mut buf[32..36], self.arm_r5);
        LittleEndian::write_u32(&mut buf[36..40], self.arm_r6);
        LittleEndian::write_u32(&mut buf[40..44], self.arm_r7);
        LittleEndian::write_u32(&mut buf[44..48], self.arm_r8);
        LittleEndian::write_u32(&mut buf[48..52], self.arm_r9);
        LittleEndian::write_u32(&mut buf[52..56], self.arm_r10);
        LittleEndian::write_u32(&mut buf[56..60], self.arm_fp);
        LittleEndian::write_u32(&mut buf[60..64], self.arm_ip);
        LittleEndian::write_u32(&mut buf[64..68], self.arm_sp);
        LittleEndian::write_u32(&mut buf[68..72], self.arm_lr);
        LittleEndian::write_u32(&mut buf[72..76], self.arm_pc);
        LittleEndian::write_u32(&mut buf[76..80], self.arm_cpsr);
        LittleEndian::write_u32(&mut buf[80..84], self.fault_address);
        mem.write_bytes(addr, &buf)
    }

    pub fn read_from_mem(mem: &(impl Memory + ?Sized), addr: GuestAddr) -> Result<Self, MemoryError> {
        let mut buf = [0u8; 84];
        mem.read_bytes(addr, &mut buf)?;
        Ok(Self {
            trap_no: LittleEndian::read_u32(&buf[0..4]),
            error_code: LittleEndian::read_u32(&buf[4..8]),
            oldmask: LittleEndian::read_u32(&buf[8..12]),
            arm_r0: LittleEndian::read_u32(&buf[12..16]),
            arm_r1: LittleEndian::read_u32(&buf[16..20]),
            arm_r2: LittleEndian::read_u32(&buf[20..24]),
            arm_r3: LittleEndian::read_u32(&buf[24..28]),
            arm_r4: LittleEndian::read_u32(&buf[28..32]),
            arm_r5: LittleEndian::read_u32(&buf[32..36]),
            arm_r6: LittleEndian::read_u32(&buf[36..40]),
            arm_r7: LittleEndian::read_u32(&buf[40..44]),
            arm_r8: LittleEndian::read_u32(&buf[44..48]),
            arm_r9: LittleEndian::read_u32(&buf[48..52]),
            arm_r10: LittleEndian::read_u32(&buf[52..56]),
            arm_fp: LittleEndian::read_u32(&buf[56..60]),
            arm_ip: LittleEndian::read_u32(&buf[60..64]),
            arm_sp: LittleEndian::read_u32(&buf[64..68]),
            arm_lr: LittleEndian::read_u32(&buf[68..72]),
            arm_pc: LittleEndian::read_u32(&buf[72..76]),
            arm_cpsr: LittleEndian::read_u32(&buf[76..80]),
            fault_address: LittleEndian::read_u32(&buf[80..84]),
        })
    }
}

/// Linux ARM32 `ucontext_t` (112 bytes)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GuestUContext {
    pub uc_flags: u32,
    pub uc_link: u32,
    pub uc_stack: GuestStackT,
    pub uc_mcontext: GuestSigContext,
    pub uc_sigmask: u64,
}

impl GuestUContext {
    pub fn write_to_mem(&self, mem: &mut (impl Memory + ?Sized), addr: GuestAddr) -> Result<(), MemoryError> {
        mem.write_u32(addr, self.uc_flags)?;
        mem.write_u32(addr.add(4), self.uc_link)?;
        self.uc_stack.write_to_mem(mem, addr.add(8))?;
        self.uc_mcontext.write_to_mem(mem, addr.add(20))?;
        mem.write_u32(addr.add(104), self.uc_sigmask as u32)?;
        mem.write_u32(addr.add(108), (self.uc_sigmask >> 32) as u32)?;
        Ok(())
    }

    pub fn read_from_mem(mem: &(impl Memory + ?Sized), addr: GuestAddr) -> Result<Self, MemoryError> {
        let uc_flags = mem.read_u32(addr)?;
        let uc_link = mem.read_u32(addr.add(4))?;
        let uc_stack = GuestStackT::read_from_mem(mem, addr.add(8))?;
        let uc_mcontext = GuestSigContext::read_from_mem(mem, addr.add(20))?;
        let low = mem.read_u32(addr.add(104))? as u64;
        let high = mem.read_u32(addr.add(108))? as u64;
        let uc_sigmask = (high << 32) | low;
        Ok(Self {
            uc_flags,
            uc_link,
            uc_stack,
            uc_mcontext,
            uc_sigmask,
        })
    }
}

/// Default Linux ARM32 `siginfo_t.si_code` for a delivered signal.
fn default_si_code(sig: u32, fault_addr: Option<u32>) -> i32 {
    match sig {
        signal_nr::SIGSEGV => if fault_addr.is_some() { 1 } else { 0 }, // SEGV_MAPERR
        signal_nr::SIGBUS => if fault_addr.is_some() { 2 } else { 0 },  // BUS_ADRERR
        signal_nr::SIGILL => 1,                                         // ILL_ILLOPC
        signal_nr::SIGFPE => 1,                                         // FPE_INTDIV
        signal_nr::SIGTRAP => 1,                                        // TRAP_BRKPT
        _ => 0,                                                         // SI_USER
    }
}

#[inline]
fn is_sync_fault_signal(sig: u32) -> bool {
    matches!(sig, signal_nr::SIGSEGV | signal_nr::SIGBUS | signal_nr::SIGILL | signal_nr::SIGFPE)
}

/// Process-wide signal registration, masks, and signal frame delivery state
#[derive(Debug, Clone)]
pub struct SignalState {
    pub actions: [GuestSigaction; 65],
    pub blocked_mask: u64,
    pub pending_mask: u64,
    pub alt_stack: GuestStackT,
    pub last_syscall: Option<crate::syscall::SyscallArgs>,
    /// True while executing inside a delivered guest signal handler frame.
    pub in_signal_handler: bool,
    /// `(sig, pc, fault_addr)` of the most recent synchronous fault delivered.
    pub last_fault: Option<(u32, u32, u32)>,
    /// Host OS TID of the thread currently borrowing guest execution for blocking waits.
    pub active_borrower_tid: i32,
    /// Bounded FIFO queue for real-time signals (`32..=64`) preserving `si_value`.
    pub rt_queue: std::collections::VecDeque<(u32, i32)>,
}

impl Default for SignalState {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalState {
    pub fn new() -> Self {
        Self {
            actions: [GuestSigaction::default(); 65],
            blocked_mask: 0,
            pending_mask: 0,
            alt_stack: GuestStackT::default(),
            last_syscall: None,
            in_signal_handler: false,
            last_fault: None,
            active_borrower_tid: 0,
            rt_queue: std::collections::VecDeque::new(),
        }
    }

    /// Queues a signal. Standard signals (`1..32`) coalesce in `pending_mask`;
    /// real-time signals (`32..=64`) preserve FIFO order and `si_value` up to `MAX_RT_QUEUE_LEN`.
    pub fn enqueue_signal(&mut self, sig: u32, si_value: i32) -> bool {
        if sig == 0 || sig > 64 {
            return false;
        }
        self.pending_mask |= 1u64 << (sig - 1);
        if sig >= 32 {
            if self.rt_queue.len() >= MAX_RT_QUEUE_LEN {
                return false;
            }
            self.rt_queue.push_back((sig, si_value));
        }
        true
    }

    /// Dequeues the next pending signal allowed by `unblocked_mask`, preserving
    /// FIFO `si_value` order for real-time signals (`32..=64`).
    pub fn dequeue_pending_signal(&mut self, unblocked_mask: u64) -> Option<(u32, i32)> {
        if let Some(pos) = self.rt_queue.iter().position(|(s, _)| (unblocked_mask & (1u64 << (*s - 1))) != 0) {
            let (sig, val) = self.rt_queue.remove(pos)?;
            if !self.rt_queue.iter().any(|(s, _)| *s == sig) {
                self.pending_mask &= !(1u64 << (sig - 1));
            }
            return Some((sig, val));
        }
        let ready = self.pending_mask & unblocked_mask;
        if ready == 0 {
            return None;
        }
        let bit = ready.trailing_zeros();
        let sig = bit + 1;
        self.pending_mask &= !(1u64 << bit);
        Some((sig, 0))
    }

    fn take_rt_value(&mut self, sig: u32) -> i32 {
        if sig < 32 {
            return 0;
        }
        if let Some(pos) = self.rt_queue.iter().position(|(s, _)| *s == sig) {
            let (_, val) = self.rt_queue.remove(pos).unwrap_or((sig, 0));
            if !self.rt_queue.iter().any(|(s, _)| *s == sig) {
                self.pending_mask &= !(1u64 << (sig - 1));
            }
            val
        } else {
            0
        }
    }

    pub fn set_active_borrower_tid(&mut self, host_tid: i32) {
        self.active_borrower_tid = host_tid;
    }

    pub fn active_borrower_tid(&self) -> i32 {
        self.active_borrower_tid
    }

    /// Sends `host_sig` to the active borrower's real host OS TID so blocking
    /// syscalls (`futex`, `nanosleep`, `read`) wake with `EINTR` instead of
    /// signaling a parked carrier thread.
    pub fn interrupt_borrower(&self, host_sig: i32) -> bool {
        if self.active_borrower_tid <= 0 {
            return false;
        }
        #[cfg(unix)]
        unsafe {
            let pid = libc::getpid();
            libc::syscall(libc::SYS_tgkill, pid, self.active_borrower_tid, host_sig) == 0
        }
        #[cfg(not(unix))]
        {
            let _ = host_sig;
            false
        }
    }

    /// Returns true if `(sig, pc, fault_addr)` matches the previously delivered
    /// synchronous fault (indicating a handler returned without fixing it).
    pub fn is_repeated_fault(&self, sig: u32, pc: u32, fault_addr: u32) -> bool {
        self.last_fault == Some((sig, pc, fault_addr))
    }

    pub fn clear_last_fault(&mut self) {
        self.last_fault = None;
    }

    /// Sets or queries a signal action. Returns old action or -EINVAL (-22).
    pub fn set_action(&mut self, sig: u32, act: Option<GuestSigaction>) -> Result<GuestSigaction, i32> {
        if sig == 0 || sig > signal_nr::NSIG || sig == signal_nr::SIGKILL || sig == signal_nr::SIGSTOP {
            return Err(-22); // -EINVAL
        }
        let old = self.actions[sig as usize];
        if let Some(new_act) = act {
            self.actions[sig as usize] = new_act;
        }
        Ok(old)
    }

    pub fn get_action(&self, sig: u32) -> Option<GuestSigaction> {
        if sig > 0 && sig <= signal_nr::NSIG {
            Some(self.actions[sig as usize])
        } else {
            None
        }
    }

    /// Modifies the signal mask (SIG_BLOCK = 0, SIG_UNBLOCK = 1, SIG_SETMASK = 2).
    /// Returns previous mask.
    pub fn sigprocmask(&mut self, how: u32, set: Option<u64>) -> Result<u64, i32> {
        let old_mask = self.blocked_mask;
        if let Some(s) = set {
            match how {
                sigprocmask_how::SIG_BLOCK => {
                    self.blocked_mask |= s;
                }
                sigprocmask_how::SIG_UNBLOCK => {
                    self.blocked_mask &= !s;
                }
                sigprocmask_how::SIG_SETMASK => {
                    self.blocked_mask = s;
                }
                _ => return Err(-22), // -EINVAL
            }
            // SIGKILL and SIGSTOP cannot be blocked
            let unblockable = (1u64 << (signal_nr::SIGKILL - 1)) | (1u64 << (signal_nr::SIGSTOP - 1));
            self.blocked_mask &= !unblockable;
        }
        Ok(old_mask)
    }

    /// Configures or queries an alternate signal stack.
    /// Returns previous stack configuration.
    pub fn sigaltstack(&mut self, new_ss: Option<GuestStackT>, current_sp: u32) -> Result<GuestStackT, i32> {
        let old_ss = self.alt_stack;
        if let Some(ss) = new_ss {
            // Check if currently executing on alternate stack
            if old_ss.is_enabled()
                && current_sp >= old_ss.ss_sp
                && current_sp < (old_ss.ss_sp.wrapping_add(old_ss.ss_size))
            {
                return Err(-1); // -EPERM
            }

            if (ss.ss_flags & sig_stack::SS_DISABLE) == 0 && ss.ss_size < sig_stack::MINSIGSTKSZ {
                return Err(-12); // -ENOMEM
            }

            self.alt_stack = ss;
        }
        Ok(old_ss)
    }

    /// Delivers a signal into the guest by constructing an ARM Linux rt_sigframe
    /// on the appropriate stack, setting up registers, and pointing PC to handler.
    /// Returns `true` if delivered, `false` if ignored or default action.
    pub fn deliver_signal(
        &mut self,
        sig: u32,
        fault_addr: Option<u32>,
        cpu: &mut CpuState,
        mem: &mut (impl Memory + ?Sized),
        restorer_override: Option<GuestAddr>,
        interrupted_syscall: Option<crate::syscall::SyscallArgs>,
    ) -> Result<bool, MemoryError> {
        if sig == 0 || sig > signal_nr::NSIG {
            return Ok(false);
        }

        let act = self.actions[sig as usize];
        if act.sa_handler == sig_actions::SIG_IGN {
            return Ok(false);
        }
        if act.sa_handler == sig_actions::SIG_DFL {
            return Ok(false);
        }
        // Stop retrying a synchronous fault raised from inside an active signal handler.
        if self.in_signal_handler && is_sync_fault_signal(sig) {
            return Ok(false);
        }

        // Determine destination stack
        let target_sp = if (act.sa_flags & sa_flags::SA_ONSTACK) != 0 && self.alt_stack.is_enabled() {
            self.alt_stack.ss_sp.wrapping_add(self.alt_stack.ss_size)
        } else {
            cpu.sp()
        };

        // Align frame to 8 bytes and allocate 256-byte frame
        // [sp..sp+128]: GuestSigInfo (128 bytes)
        // [sp+128..sp+240]: GuestUContext (112 bytes)
        // [sp+240..sp+248]: rt_sigreturn trampoline (8 bytes)
        let frame_sp = GuestAddr::new((target_sp.wrapping_sub(256)) & !7);

        // 1. Write siginfo_t
        let si_value = self.take_rt_value(sig);
        let siginfo = GuestSigInfo {
            si_signo: sig as i32,
            si_errno: 0,
            si_code: default_si_code(sig, fault_addr),
            si_addr: fault_addr.unwrap_or(0),
            si_value,
        };
        siginfo.write_to_mem(mem, frame_sp)?;

        // If delivering a signal over an interrupted restartable syscall with SA_RESTART:
        let syscall_opt = interrupted_syscall.or(self.last_syscall);
        let (saved_pc, saved_r0) = if let Some(args) = syscall_opt {
            if (act.sa_flags & sa_flags::SA_RESTART) != 0 && crate::syscall::is_restartable_syscall(args.nr, args.arg3) {
                // Rewind PC to the SVC instruction and restore orig_r0
                let svc_size = if cpu.is_thumb() { 2 } else { 4 };
                let rewound_pc = cpu.pc().as_u32().wrapping_sub(svc_size);
                (rewound_pc, args.arg0)
            } else {
                (cpu.pc().as_u32(), cpu.reg(Reg::R0))
            }
        } else {
            (cpu.pc().as_u32(), cpu.reg(Reg::R0))
        };

        // 2. Write ucontext_t
        let sigcontext = GuestSigContext {
            trap_no: 0,
            error_code: 0,
            oldmask: self.blocked_mask as u32,
            arm_r0: saved_r0,
            arm_r1: cpu.reg(Reg::R1),
            arm_r2: cpu.reg(Reg::R2),
            arm_r3: cpu.reg(Reg::R3),
            arm_r4: cpu.reg(Reg::R4),
            arm_r5: cpu.reg(Reg::R5),
            arm_r6: cpu.reg(Reg::R6),
            arm_r7: cpu.reg(Reg::R7),
            arm_r8: cpu.reg(Reg::R8),
            arm_r9: cpu.reg(Reg::R9),
            arm_r10: cpu.reg(Reg::R10),
            arm_fp: cpu.reg(Reg::R11),
            arm_ip: cpu.reg(Reg::R12),
            arm_sp: cpu.sp(),
            arm_lr: cpu.lr(),
            arm_pc: saved_pc,
            arm_cpsr: cpu.cpsr.bits(),
            fault_address: fault_addr.unwrap_or(0),
        };

        let ucontext = GuestUContext {
            uc_flags: 0,
            uc_link: 0,
            uc_stack: self.alt_stack,
            uc_mcontext: sigcontext,
            uc_sigmask: self.blocked_mask,
        };
        ucontext.write_to_mem(mem, frame_sp.add(128))?;

        // 3. Write on-stack rt_sigreturn trampoline:
        // MOV r7, #173 (0xE3A0_70AD)
        // SVC #0       (0xEF00_0000)
        mem.write_u32(frame_sp.add(240), 0xE3A0_70AD)?;
        mem.write_u32(frame_sp.add(244), 0xEF00_0000)?;

        let restorer = if let Some(ov) = restorer_override {
            ov
        } else if (act.sa_flags & sa_flags::SA_RESTORER) != 0 && act.sa_restorer != 0 {
            GuestAddr::new(act.sa_restorer)
        } else {
            frame_sp.add(240)
        };

        // 4. Update CPU registers to enter signal handler (honoring Thumb bit on LSB)
        cpu.set_reg(Reg::R0, sig);
        if (act.sa_flags & sa_flags::SA_SIGINFO) != 0 {
            cpu.set_reg(Reg::R1, frame_sp.as_u32());
            cpu.set_reg(Reg::R2, frame_sp.add(128).as_u32());
        }
        cpu.set_lr(restorer.as_u32());
        cpu.set_sp(frame_sp.as_u32());
        let is_thumb_handler = (act.sa_handler & 1) != 0;
        cpu.set_pc(GuestAddr::new(act.sa_handler & !1));
        let cpsr_bits = if is_thumb_handler {
            cpu.cpsr.bits() | (1 << 5)
        } else {
            cpu.cpsr.bits() & !(1 << 5)
        };
        cpu.cpsr = walzer32_core::Cpsr::from_bits_retain(cpsr_bits);

        self.in_signal_handler = true;
        if is_sync_fault_signal(sig) {
            self.last_fault = Some((sig, saved_pc, fault_addr.unwrap_or(0)));
        }

        // 5. Update blocked signal mask
        self.blocked_mask |= act.sa_mask;
        if (act.sa_flags & sa_flags::SA_NODEFER) == 0 {
            self.blocked_mask |= 1u64 << (sig - 1);
        }

        if (act.sa_flags & sa_flags::SA_RESETHAND) != 0 {
            self.actions[sig as usize].sa_handler = sig_actions::SIG_DFL;
        }

        Ok(true)
    }

    /// Restores guest CPU state and signal mask from `ucontext_t` on the stack during rt_sigreturn.
    pub fn restore_sigreturn(&mut self, cpu: &mut CpuState, mem: &(impl Memory + ?Sized)) -> Result<(), MemoryError> {
        let sp = GuestAddr::new(cpu.sp());
        // Find ucontext: if sp points to frame base, ucontext is at sp + 128
        let ucontext_addr = if mem.read_u32(sp.add(240)).unwrap_or(0) == 0xE3A0_70AD {
            sp.add(128)
        } else if mem.read_u32(sp.add(112)).unwrap_or(0) == 0xE3A0_70AD {
            sp
        } else {
            sp.add(128)
        };

        let ucontext = GuestUContext::read_from_mem(mem, ucontext_addr)?;
        cpu.set_reg(Reg::R0, ucontext.uc_mcontext.arm_r0);
        cpu.set_reg(Reg::R1, ucontext.uc_mcontext.arm_r1);
        cpu.set_reg(Reg::R2, ucontext.uc_mcontext.arm_r2);
        cpu.set_reg(Reg::R3, ucontext.uc_mcontext.arm_r3);
        cpu.set_reg(Reg::R4, ucontext.uc_mcontext.arm_r4);
        cpu.set_reg(Reg::R5, ucontext.uc_mcontext.arm_r5);
        cpu.set_reg(Reg::R6, ucontext.uc_mcontext.arm_r6);
        cpu.set_reg(Reg::R7, ucontext.uc_mcontext.arm_r7);
        cpu.set_reg(Reg::R8, ucontext.uc_mcontext.arm_r8);
        cpu.set_reg(Reg::R9, ucontext.uc_mcontext.arm_r9);
        cpu.set_reg(Reg::R10, ucontext.uc_mcontext.arm_r10);
        cpu.set_reg(Reg::R11, ucontext.uc_mcontext.arm_fp);
        cpu.set_reg(Reg::R12, ucontext.uc_mcontext.arm_ip);
        cpu.set_sp(ucontext.uc_mcontext.arm_sp);
        cpu.set_lr(ucontext.uc_mcontext.arm_lr);
        cpu.set_pc(GuestAddr::new(ucontext.uc_mcontext.arm_pc));
        cpu.cpsr = walzer32_core::Cpsr::from_bits_retain(ucontext.uc_mcontext.arm_cpsr);
        self.blocked_mask = ucontext.uc_sigmask;
        self.in_signal_handler = false;

        Ok(())
    }
}

#[cfg(unix)]
extern "C" fn host_signal_handler(sig: libc::c_int, info: *mut libc::siginfo_t, ucontext: *mut libc::c_void) {
    // Async-signal-safe: only atomics, TLS Cells, pthread_sigmask, siglongjmp, and handler chaining.
    let fault_addr: usize = if !info.is_null() {
        unsafe { (*info).si_addr() as usize }
    } else {
        0
    };

    let arena_base = ARENA_HOST_BASE.load(Ordering::Acquire);
    let arena_size = ARENA_HOST_SIZE.load(Ordering::Acquire);
    let in_arena = arena_size > 0
        && fault_addr >= arena_base
        && fault_addr < arena_base.saturating_add(arena_size);

    #[cfg(all(target_arch = "aarch64", target_os = "android"))]
    if in_arena || sig == libc::SIGILL {
        let should_unwind = jit_guard::GUARD.with(|g| g.active.get());
        if should_unwind {
            let guest_offset = if in_arena {
                (fault_addr - arena_base) as u64
            } else {
                0
            };
            let guest_sig = match sig {
                libc::SIGSEGV => signal_nr::SIGSEGV,
                libc::SIGBUS => signal_nr::SIGBUS,
                libc::SIGILL => signal_nr::SIGILL,
                _ => signal_nr::SIGSEGV,
            };

            let origin = if guest_offset < 0x1000 {
                FaultOrigin::GuestNullPointer { fault_addr }
            } else {
                FaultOrigin::GuestArenaViolation {
                    fault_addr,
                    guest_addr: GuestAddr::new(guest_offset as u32),
                }
            };
            LAST_GUEST_FAULT.with(|cell| {
                let _ = cell.replace(Some(origin));
            });

            let (host_pc, pinned_regs) = if !ucontext.is_null() {
                let uctx = ucontext as *const libc::ucontext_t;
                let pc = unsafe { (*uctx).uc_mcontext.pc };
                let mut regs = [0u32; 8];
                for i in 0..8 {
                    // On AArch64 Linux/Android, pinned guest registers R0..R7 are hosted in X19..X26
                    regs[i] = unsafe { (*uctx).uc_mcontext.regs[19 + i] as u32 };
                }
                (pc, regs)
            } else {
                (0, [0u32; 8])
            };

            jit_guard::GUARD.with(|g| {
                g.active.set(false);
                g.fault_sig.set(guest_sig);
                g.fault_guest_addr.set(guest_offset);
                g.fault_host_pc.set(host_pc);
                g.fault_regs.set(pinned_regs);

                // Unblock the signal before siglongjmp (since sigsetjmp used savemask = 0)
                unsafe {
                    let mut set: libc::sigset_t = std::mem::zeroed();
                    libc::sigemptyset(&mut set);
                    libc::sigaddset(&mut set, sig);
                    libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
                    jit_guard::siglongjmp(g.jmp_buf.get() as *mut libc::c_long, 1);
                }
            });
        }
    }

    // Outside active JIT execution or outside guest arena: record fault and chain to previous (e.g. ART) handler
    if in_arena {
        let guest_offset = (fault_addr - arena_base) as u32;
        LAST_GUEST_FAULT.with(|cell| {
            let _ = cell.replace(Some(FaultOrigin::GuestArenaViolation {
                fault_addr,
                guest_addr: GuestAddr::new(guest_offset),
            }));
        });
        FASTMEM_FAULT_ADDR.store(guest_offset as u64, Ordering::Release);
        FASTMEM_FAULT_SIG.store(sig as u32, Ordering::Release);
        FASTMEM_FAULT_PENDING.store(true, Ordering::Release);
    }

    if PREV_HANDLERS_READY.load(Ordering::Acquire) {
        let prev_opt = unsafe {
            match sig {
                libc::SIGSEGV => PREV_SIGSEGV,
                libc::SIGBUS => PREV_SIGBUS,
                libc::SIGILL => PREV_SIGILL,
                _ => None,
            }
        };
        if let Some(prev) = prev_opt {
            let handler = prev.sa_sigaction;
            if handler != 0 && handler != libc::SIG_DFL && handler != libc::SIG_IGN {
                if (prev.sa_flags & libc::SA_SIGINFO) != 0 {
                    let f: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) =
                        unsafe { std::mem::transmute(handler) };
                    f(sig, info, ucontext);
                } else {
                    let f: extern "C" fn(libc::c_int) = unsafe { std::mem::transmute(handler) };
                    f(sig);
                }
                return;
            }
            if handler == libc::SIG_IGN {
                return;
            }
            unsafe {
                libc::sigaction(sig, &prev, std::ptr::null_mut());
            }
            return;
        }
    }

    let _ = ucontext;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_null_pointer() {
        let mgr = SignalManager::new(0x7000_0000, 0x1000_0000);
        assert_eq!(
            mgr.classify_fault(0x0),
            FaultOrigin::GuestNullPointer { fault_addr: 0x0 }
        );
        assert_eq!(
            mgr.classify_fault(0x400),
            FaultOrigin::GuestNullPointer { fault_addr: 0x400 }
        );
    }

    #[test]
    fn test_classify_guest_arena_access() {
        let base = 0x7000_0000;
        let size = 0x1000_0000; // 256MB
        let mgr = SignalManager::new(base, size);

        let fault = base + 0x0040_0000; // +4MB into arena
        assert_eq!(
            mgr.classify_fault(fault),
            FaultOrigin::GuestArenaViolation {
                fault_addr: fault,
                guest_addr: GuestAddr::new(0x0040_0000),
            }
        );
    }

    #[test]
    fn test_classify_host_internal() {
        let base = 0x7000_0000;
        let size = 0x1000_0000;
        let mgr = SignalManager::new(base, size);

        // Outside arena and guard page
        let fault = 0x9000_0000;
        assert_eq!(
            mgr.classify_fault(fault),
            FaultOrigin::HostInternal { fault_addr: fault }
        );
    }

    #[test]
    fn test_classify_guest_code_write_trap() {
        let base = 0x7000_0000;
        let size = 0x1000_0000;
        let mgr = SignalManager::new(base, size);

        let fault = base + 0x0010_2000;
        let origin = mgr.classify_fault_with_access(fault, true, true);
        assert_eq!(
            origin,
            FaultOrigin::GuestCodeWriteTrap {
                fault_addr: fault,
                guest_addr: GuestAddr::new(0x0010_2000),
            }
        );
    }

    #[test]
    fn test_install_handlers_idempotent() {
        let mut mgr = SignalManager::new(0x7000_0000, 0x1000_0000);
        assert!(mgr.install_handlers().is_ok());
        assert!(mgr.is_installed());
    }

    #[test]
    fn test_guest_sigaction_serialization() {
        use walzer32_core::FlatMemory;
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000), 0x1000);
        let act = GuestSigaction {
            sa_handler: 0x4000_1234,
            sa_flags: sa_flags::SA_SIGINFO | sa_flags::SA_ONSTACK,
            sa_restorer: 0x4000_5678,
            sa_mask: 0x0123_4567_89AB_CDEF,
        };

        let addr = GuestAddr::new(0x1050);
        act.write_to_mem(&mut mem, addr, 8).unwrap();
        let loaded = GuestSigaction::read_from_mem(&mem, addr, 8).unwrap();
        assert_eq!(act, loaded);
    }

    #[test]
    fn test_signal_state_masks_and_registration() {
        let mut state = SignalState::new();

        // Register action for SIGSEGV
        let act = GuestSigaction {
            sa_handler: 0x2000_1000,
            sa_flags: sa_flags::SA_SIGINFO,
            sa_restorer: 0,
            sa_mask: 1 << (signal_nr::SIGBUS - 1),
        };
        let old = state.set_action(signal_nr::SIGSEGV, Some(act)).unwrap();
        assert_eq!(old.sa_handler, sig_actions::SIG_DFL);
        assert_eq!(state.get_action(signal_nr::SIGSEGV).unwrap(), act);

        // SIGKILL / SIGSTOP cannot be modified
        assert_eq!(state.set_action(signal_nr::SIGKILL, Some(act)), Err(-22));
        assert_eq!(state.set_action(signal_nr::SIGSTOP, Some(act)), Err(-22));

        // Test sigprocmask (BLOCK, UNBLOCK, SETMASK)
        let mask1 = 1u64 << (signal_nr::SIGINT - 1);
        let prev = state.sigprocmask(sigprocmask_how::SIG_BLOCK, Some(mask1)).unwrap();
        assert_eq!(prev, 0);
        assert_eq!(state.blocked_mask, mask1);

        let mask2 = 1u64 << (signal_nr::SIGQUIT - 1);
        state.sigprocmask(sigprocmask_how::SIG_BLOCK, Some(mask2)).unwrap();
        assert_eq!(state.blocked_mask, mask1 | mask2);

        state.sigprocmask(sigprocmask_how::SIG_UNBLOCK, Some(mask1)).unwrap();
        assert_eq!(state.blocked_mask, mask2);

        // SIGKILL / SIGSTOP cannot be blocked
        let unblockable = 1u64 << (signal_nr::SIGKILL - 1);
        state.sigprocmask(sigprocmask_how::SIG_SETMASK, Some(unblockable)).unwrap();
        assert_eq!(state.blocked_mask, 0);
    }

    #[test]
    fn test_alternate_signal_stack() {
        let mut state = SignalState::new();
        assert!(!state.alt_stack.is_enabled());

        // Attempting size < MINSIGSTKSZ (2048) returns -ENOMEM (-12)
        let too_small = GuestStackT {
            ss_sp: 0x3000_0000,
            ss_flags: 0,
            ss_size: 1024,
        };
        assert_eq!(state.sigaltstack(Some(too_small), 0x2000_0000), Err(-12));

        // Valid altstack
        let valid_ss = GuestStackT {
            ss_sp: 0x3000_0000,
            ss_flags: 0,
            ss_size: 8192,
        };
        let prev = state.sigaltstack(Some(valid_ss), 0x2000_0000).unwrap();
        assert_eq!(prev.ss_flags, sig_stack::SS_DISABLE);
        assert!(state.alt_stack.is_enabled());

        // Modifying stack while executing on it returns -EPERM (-1)
        assert_eq!(state.sigaltstack(Some(valid_ss), 0x3000_1000), Err(-1));
    }

    #[test]
    fn test_signal_frame_delivery_and_restore_roundtrip() {
        use walzer32_core::FlatMemory;
        let mut mem = FlatMemory::new(GuestAddr::new(0x2000_0000), 0x40_000);
        let mut cpu = CpuState::new();

        // Initial CPU state before signal
        cpu.set_reg(Reg::R0, 111);
        cpu.set_reg(Reg::R1, 222);
        cpu.set_reg(Reg::R7, 777);
        cpu.set_sp(0x2002_0000);
        cpu.set_lr(0x2000_8888);
        cpu.set_pc(GuestAddr::new(0x2000_0100));

        let mut state = SignalState::new();
        let handler_addr = 0x2000_0500;
        let act = GuestSigaction {
            sa_handler: handler_addr,
            sa_flags: sa_flags::SA_SIGINFO,
            sa_restorer: 0,
            sa_mask: 1 << (signal_nr::SIGUSR1 - 1),
        };
        state.set_action(signal_nr::SIGSEGV, Some(act)).unwrap();

        // Deliver SIGSEGV (fault address = 0xDEAD_BEEF)
        let delivered = state
            .deliver_signal(signal_nr::SIGSEGV, Some(0xDEAD_BEEF), &mut cpu, &mut mem, None, None)
            .unwrap();
        assert!(delivered);

        // Verification of handler entry state
        assert_eq!(cpu.pc(), GuestAddr::new(handler_addr));
        assert_eq!(cpu.reg(Reg::R0), signal_nr::SIGSEGV);
        let siginfo_addr = GuestAddr::new(cpu.reg(Reg::R1));
        let ucontext_addr = GuestAddr::new(cpu.reg(Reg::R2));
        assert_eq!(ucontext_addr, siginfo_addr.add(128));
        assert_eq!(cpu.lr(), siginfo_addr.add(240).as_u32()); // points to trampoline

        // Verify siginfo contents in guest memory
        assert_eq!(mem.read_u32(siginfo_addr).unwrap(), signal_nr::SIGSEGV);
        assert_eq!(mem.read_u32(siginfo_addr.add(12)).unwrap(), 0xDEAD_BEEF);

        // Verify trampoline instructions at lr
        assert_eq!(mem.read_u32(GuestAddr::new(cpu.lr())).unwrap(), 0xE3A0_70AD); // MOV r7, #173
        assert_eq!(mem.read_u32(GuestAddr::new(cpu.lr()).add(4)).unwrap(), 0xEF00_0000); // SVC #0

        // Mask should now block SIGSEGV and SIGUSR1
        assert_ne!(state.blocked_mask & (1 << (signal_nr::SIGSEGV - 1)), 0);
        assert_ne!(state.blocked_mask & (1 << (signal_nr::SIGUSR1 - 1)), 0);

        // Simulate handler returning: invoke restore_sigreturn
        state.restore_sigreturn(&mut cpu, &mem).unwrap();

        // All pre-signal registers restored!
        assert_eq!(cpu.reg(Reg::R0), 111);
        assert_eq!(cpu.reg(Reg::R1), 222);
        assert_eq!(cpu.reg(Reg::R7), 777);
        assert_eq!(cpu.sp(), 0x2002_0000);
        assert_eq!(cpu.lr(), 0x2000_8888);
        assert_eq!(cpu.pc(), GuestAddr::new(0x2000_0100));
        assert_eq!(state.blocked_mask, 0); // Original mask restored!
        assert!(!state.in_signal_handler);
    }

    #[test]
    fn test_signal_thumb_handler_nested_guard_and_si_code() {
        use walzer32_core::FlatMemory;
        let mut mem = FlatMemory::new(GuestAddr::new(0x2000_0000), 0x40_000);
        let mut cpu = CpuState::new();
        cpu.set_sp(0x2002_0000);
        cpu.set_pc(GuestAddr::new(0x2000_0200));

        let mut state = SignalState::new();
        state.set_active_borrower_tid(4242);
        assert_eq!(state.active_borrower_tid(), 4242);

        // Async signal writes SI_USER (0) and sets Thumb bit for odd handler address
        state
            .set_action(
                signal_nr::SIGUSR1,
                Some(GuestSigaction {
                    sa_handler: 0x2000_0601, // Thumb
                    sa_flags: sa_flags::SA_SIGINFO,
                    sa_restorer: 0,
                    sa_mask: 0,
                }),
            )
            .unwrap();
        assert!(state.deliver_signal(signal_nr::SIGUSR1, None, &mut cpu, &mut mem, None, None).unwrap());
        assert_eq!(cpu.pc(), GuestAddr::new(0x2000_0600));
        assert_ne!(cpu.cpsr.bits() & (1 << 5), 0);
        assert_eq!(mem.read_u32(GuestAddr::new(cpu.reg(Reg::R1) + 8)).unwrap(), 0); // SI_USER
        assert!(state.in_signal_handler);

        // Nested synchronous fault inside active handler must NOT recurse
        state
            .set_action(
                signal_nr::SIGSEGV,
                Some(GuestSigaction {
                    sa_handler: 0x2000_0700,
                    sa_flags: sa_flags::SA_SIGINFO,
                    sa_restorer: 0,
                    sa_mask: 0,
                }),
            )
            .unwrap();
        assert!(!state.deliver_signal(signal_nr::SIGSEGV, Some(0x10), &mut cpu, &mut mem, None, None).unwrap());

        // After sigreturn, synchronous fault delivers and records last_fault
        state.restore_sigreturn(&mut cpu, &mem).unwrap();
        assert!(!state.in_signal_handler);
        assert!(state.deliver_signal(signal_nr::SIGSEGV, Some(0xDEAD), &mut cpu, &mut mem, None, None).unwrap());
        assert!(state.is_repeated_fault(signal_nr::SIGSEGV, 0x2000_0200, 0xDEAD));
        state.clear_last_fault();
        assert!(!state.is_repeated_fault(signal_nr::SIGSEGV, 0x2000_0200, 0xDEAD));
    }

    #[test]
    fn test_idle_signal_coordinator_between_calls_and_reentry_wait() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let coord = Arc::new(IdleSignalCoordinator::new());
        let tid = 42u32;

        // Enter & exit call -> thread transitions to BetweenCalls.
        {
            let _g = CallPhaseGuard::enter(&coord, tid);
            assert_eq!(coord.phase(tid), ThreadExecPhase::InCall);
            assert_eq!(coord.queue_or_claim_signal(tid, 30), SignalClaim::Queued);
        }
        assert_eq!(coord.phase(tid), ThreadExecPhase::BetweenCalls);
        // Queued signal from InCall is retained for delivery while BetweenCalls.
        assert_eq!(coord.take_pending(tid, !0u64), 1u64 << 29);

        // Sending signal while BetweenCalls claims exclusive DeliveringSignal borrow.
        match coord.queue_or_claim_signal(tid, 31) {
            SignalClaim::DeliverNow { sig_mask } => assert_eq!(sig_mask, 1u64 << 30),
            other => panic!("expected DeliverNow, got {other:?}"),
        }
        assert_eq!(coord.phase(tid), ThreadExecPhase::DeliveringSignal);

        // Re-entry must wait until finish_signal_delivery releases the borrow.
        let coord_reenter = Arc::clone(&coord);
        let t = std::thread::spawn(move || {
            let start = Instant::now();
            coord_reenter.mark_in_call(tid);
            start.elapsed()
        });
        std::thread::sleep(Duration::from_millis(30));
        coord.finish_signal_delivery(tid);
        let waited = t.join().unwrap();
        assert!(waited >= Duration::from_millis(15));
        assert_eq!(coord.phase(tid), ThreadExecPhase::InCall);
        coord.mark_between_calls(tid);
        assert_eq!(coord.phase(tid), ThreadExecPhase::BetweenCalls);
        coord.mark_exited(tid);
        assert_eq!(coord.phase(tid), ThreadExecPhase::Exited);

        // wait_for_unblocked_signal wakes immediately when signal arrives.
        let coord_w = Arc::clone(&coord);
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            coord_w.queue_or_claim_signal(tid, 10);
        });
        let got = coord.wait_for_unblocked_signal(tid, !0u64, Duration::from_millis(200));
        sender.join().unwrap();
        assert_eq!(got, 1u64 << 9);
    }

    #[test]
    fn test_rt_signal_queue_preserves_fifo_values_and_caps_growth() {
        let mut state = SignalState::new();
        assert!(state.enqueue_signal(34, 101));
        assert!(state.enqueue_signal(34, 202));
        assert!(state.enqueue_signal(34, 303));
        // Standard signals < 32 coalesce
        assert!(state.enqueue_signal(signal_nr::SIGUSR1, 1));
        assert!(state.enqueue_signal(signal_nr::SIGUSR1, 2));

        assert_eq!(state.dequeue_pending_signal(!0u64), Some((34, 101)));
        assert_ne!(state.pending_mask & (1u64 << 33), 0);
        assert_eq!(state.dequeue_pending_signal(!0u64), Some((34, 202)));
        assert_eq!(state.dequeue_pending_signal(!0u64), Some((34, 303)));
        assert_eq!(state.pending_mask & (1u64 << 33), 0);
        assert_eq!(state.dequeue_pending_signal(!0u64), Some((signal_nr::SIGUSR1, 0)));
        assert_eq!(state.dequeue_pending_signal(!0u64), None);

        // Enforce MAX_RT_QUEUE_LEN bound
        for i in 0..MAX_RT_QUEUE_LEN {
            assert!(state.enqueue_signal(35, i as i32));
        }
        assert!(!state.enqueue_signal(35, 9999));

        assert!(is_default_fatal(signal_nr::SIGSEGV));
        assert!(!is_default_fatal(17)); // SIGCHLD default is ignore
    }
}

// ── Idle-thread (`BETWEEN_CALLS`) signal delivery coordinator ────────────────

/// Execution phase for a guest thread relative to host -> guest `call_native`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadExecPhase {
    InCall,
    BetweenCalls,
    DeliveringSignal,
    Exited,
}

/// Outcome of `IdleSignalCoordinator::queue_or_claim_signal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalClaim {
    /// Target thread is actively inside guest code or already delivering a signal;
    /// the bit has been recorded in `pending` for consumption on exit / `sigsuspend`.
    Queued,
    /// Target thread is idle (`BetweenCalls`); caller exclusively owns
    /// `DeliveringSignal` and must call `finish_signal_delivery(tid)` when done.
    DeliverNow { sig_mask: u64 },
}

#[derive(Debug, Clone, Copy)]
struct ThreadSignalSlot {
    phase: ThreadExecPhase,
    pending: u64,
}

impl Default for ThreadSignalSlot {
    fn default() -> Self {
        Self {
            phase: ThreadExecPhase::BetweenCalls,
            pending: 0,
        }
    }
}

/// Coordinates safe signal delivery to guest threads idling in `BETWEEN_CALLS`
/// (e.g. Unity/Mono GC threads awaiting `SIGPWR`/`SIGXCPU`) while preventing
/// concurrent re-entry into `call_native` or thread teardown during delivery.
pub struct IdleSignalCoordinator {
    state: std::sync::Mutex<std::collections::HashMap<u32, ThreadSignalSlot>>,
    cv: std::sync::Condvar,
}

impl Default for IdleSignalCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl IdleSignalCoordinator {
    pub fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(std::collections::HashMap::new()),
            cv: std::sync::Condvar::new(),
        }
    }

    pub fn phase(&self, tid: u32) -> ThreadExecPhase {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&tid)
            .map(|s| s.phase)
            .unwrap_or(ThreadExecPhase::BetweenCalls)
    }

    /// Waits for any active signal-handler borrow on `tid` to finish.
    pub fn wait_for_borrow_end(&self, tid: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.get(&tid).is_some_and(|s| s.phase == ThreadExecPhase::DeliveringSignal) {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Marks `tid` as entering guest execution (`InCall`), waiting for any
    /// in-flight idle signal delivery to complete first.
    pub fn mark_in_call(&self, tid: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.get(&tid).is_some_and(|s| s.phase == ThreadExecPhase::DeliveringSignal) {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        guard.entry(tid).or_default().phase = ThreadExecPhase::InCall;
    }

    /// Transitions `tid` back to `BetweenCalls` and returns any pending signal bits.
    pub fn mark_between_calls(&self, tid: u32) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard.entry(tid).or_default();
        if slot.phase != ThreadExecPhase::Exited {
            slot.phase = ThreadExecPhase::BetweenCalls;
        }
        let pending = slot.pending;
        self.cv.notify_all();
        pending
    }

    /// Waits for any in-flight signal delivery to finish and marks `tid` as exited.
    pub fn mark_exited(&self, tid: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.get(&tid).is_some_and(|s| s.phase == ThreadExecPhase::DeliveringSignal) {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        guard.entry(tid).or_default().phase = ThreadExecPhase::Exited;
        self.cv.notify_all();
    }

    /// Records `sig` (`1..=64`) as pending for `tid`. If `tid` is currently
    /// `BetweenCalls`, atomically transitions it to `DeliveringSignal`.
    pub fn queue_or_claim_signal(&self, tid: u32, sig: u32) -> SignalClaim {
        if sig == 0 || sig > 64 {
            return SignalClaim::Queued;
        }
        let bit = 1u64 << (sig - 1);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard.entry(tid).or_default();
        slot.pending |= bit;
        self.cv.notify_all();
        if slot.phase == ThreadExecPhase::BetweenCalls {
            slot.phase = ThreadExecPhase::DeliveringSignal;
            let sig_mask = slot.pending;
            slot.pending = 0;
            SignalClaim::DeliverNow { sig_mask }
        } else {
            SignalClaim::Queued
        }
    }

    /// Releases a `DeliveringSignal` borrow acquired via `queue_or_claim_signal`.
    pub fn finish_signal_delivery(&self, tid: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = guard.get_mut(&tid)
            && slot.phase == ThreadExecPhase::DeliveringSignal
        {
            slot.phase = ThreadExecPhase::BetweenCalls;
        }
        self.cv.notify_all();
    }

    /// Re-attaches signal bits that were claimed but deferred to the caller's execution loop.
    pub fn requeue_pending(&self, tid: u32, sig_mask: u64) {
        if sig_mask == 0 {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.entry(tid).or_default().pending |= sig_mask;
        self.cv.notify_all();
    }

    /// Atomically extracts and clears pending signals allowed by `unblocked_mask`.
    pub fn take_pending(&self, tid: u32, unblocked_mask: u64) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = guard.get_mut(&tid) {
            let ready = slot.pending & unblocked_mask;
            slot.pending &= !ready;
            ready
        } else {
            0
        }
    }

    /// Waits up to `timeout` for at least one signal allowed by `unblocked_mask`.
    pub fn wait_for_unblocked_signal(
        &self,
        tid: u32,
        unblocked_mask: u64,
        timeout: std::time::Duration,
    ) -> u64 {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(slot) = guard.get_mut(&tid) {
                let ready = slot.pending & unblocked_mask;
                if ready != 0 {
                    slot.pending &= !ready;
                    return ready;
                }
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return 0;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }
}

/// RAII guard marking a guest thread as `InCall` and restoring `BetweenCalls` on drop.
pub struct CallPhaseGuard<'a> {
    coord: &'a IdleSignalCoordinator,
    tid: u32,
}

impl<'a> CallPhaseGuard<'a> {
    pub fn enter(coord: &'a IdleSignalCoordinator, tid: u32) -> Self {
        coord.mark_in_call(tid);
        Self { coord, tid }
    }
}

impl Drop for CallPhaseGuard<'_> {
    fn drop(&mut self) {
        let _ = self.coord.mark_between_calls(self.tid);
    }
}
