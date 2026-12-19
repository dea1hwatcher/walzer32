#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __android_log_print(prio: std::os::raw::c_int, tag: *const std::os::raw::c_char, fmt: *const std::os::raw::c_char, ...) -> std::os::raw::c_int;
}
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use walzer32_core::{GuestAddr, Memory, MemoryError, Reg};
use walzer32_elf::{DsoRegistry, SymbolResolver};
use walzer32_rt::FutexManager;
use crate::bionic_net::*;
use crate::bionic_regex::{count_capture_groups, fnmatch_internal, regex_match_internal, CompiledRegex};
pub use walzer32_elf::{RTLD_DEFAULT, RTLD_NEXT};

/// Deferred dynamic library load request queued by `dlopen` when full session
/// linking (bridges + DT_INIT + JNI_OnLoad) is handled by `Walzer32Session`.
#[derive(Debug, Clone)]
pub struct PendingDlopen {
    pub filename: String,
    pub elf_bytes: Vec<u8>,
}

/// Spawn request recorded by `pthread_create` when multi-threaded runtime execution is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingThreadSpawn {
    pub tid: u32,
    pub start_routine: GuestAddr,
    pub arg: u32,
    pub stack_top: GuestAddr,
    pub tls_ptr: GuestAddr,
}

/// Blocking Bionic synchronization operation executed AFTER dropping bridge mutexes.
#[derive(Debug, Clone)]
pub enum BlockingBionicOp {
    MutexLock {
        mutex_ptr: GuestAddr,
    },
    CondWait {
        cond_ptr: GuestAddr,
        mutex_ptr: GuestAddr,
        expected_seq: u32,
        timeout: Option<std::time::Duration>,
        is_timedwait: bool,
    },
    ThreadJoin {
        tid: u32,
        retval_ptr: GuestAddr,
    },
    ExitThread {
        retval: u32,
    },
}

#[derive(Clone, Copy, Default, Debug)]
pub struct ThreadRecord {
    pub retval: Option<u32>,
    pub host_tid: u64,
    pub is_blocking: bool,
}

/// Thread-safe join/exit coordinator shared across all guest worker threads.
#[derive(Clone, Default)]
pub struct ThreadExitCoordinator {
    state: Arc<(Mutex<HashMap<u32, ThreadRecord>>, Condvar)>,
}

impl ThreadExitCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, tid: u32) {
        let (lock, _) = &*self.state;
        let mut map = lock.lock().unwrap();
        map.entry(tid).or_default();
    }

    pub fn is_tracked(&self, tid: u32) -> bool {
        let (lock, _) = &*self.state;
        lock.lock().unwrap().contains_key(&tid)
    }

    pub fn try_get_finished(&self, tid: u32) -> Option<u32> {
        let (lock, _) = &*self.state;
        lock.lock().unwrap().get(&tid).and_then(|rec| rec.retval)
    }

    pub fn mark_finished(&self, tid: u32, retval: u32) {
        let (lock, cvar) = &*self.state;
        let mut map = lock.lock().unwrap();
        let entry = map.entry(tid).or_default();
        entry.retval = Some(retval);
        entry.is_blocking = false;
        cvar.notify_all();
    }

    pub fn begin_blocking(&self, tid: u32, host_tid: u64) {
        let (lock, _) = &*self.state;
        let mut map = lock.lock().unwrap();
        let entry = map.entry(tid).or_default();
        entry.host_tid = host_tid;
        entry.is_blocking = true;
    }

    pub fn end_blocking(&self, tid: u32) {
        let (lock, _) = &*self.state;
        let mut map = lock.lock().unwrap();
        if let Some(entry) = map.get_mut(&tid) {
            entry.is_blocking = false;
        }
    }

    pub fn get_blocking_host_tid(&self, tid: u32) -> Option<u64> {
        let (lock, _) = &*self.state;
        let map = lock.lock().unwrap();
        map.get(&tid).and_then(|entry| {
            if entry.is_blocking && entry.host_tid != 0 {
                Some(entry.host_tid)
            } else {
                None
            }
        })
    }

    pub fn interrupt(&self, _tid: u32) {
        #[cfg(target_os = "android")]
        if let Some(host_tid) = self.get_blocking_host_tid(_tid) {
            unsafe {
                libc::syscall(libc::SYS_tgkill, libc::getpid(), host_tid as i32, libc::SIGURG);
            }
        }
        let (_, cvar) = &*self.state;
        cvar.notify_all();
    }

    pub fn wait_for(&self, tid: u32) -> Option<u32> {
        let (lock, cvar) = &*self.state;
        let mut map = lock.lock().unwrap();
        loop {
            match map.get(&tid) {
                None => return None,
                Some(rec) => {
                    if let Some(retval) = rec.retval {
                        return Some(retval);
                    }
                    map = cvar.wait(map).unwrap();
                }
            }
        }
    }
}

/// Performs an atomic 32-bit read-modify-write via compare-and-swap on guest memory.
pub fn atomic_rmw_u32(
    mem: &mut dyn Memory,
    addr: GuestAddr,
    mut op: impl FnMut(u32) -> u32,
) -> Result<u32, MemoryError> {
    loop {
        let old = mem.read_u32(addr)?;
        let next = op(old);
        if mem.atomic_cmpxchg_u32(addr, old, next)? == old {
            return Ok(old);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutexLockState {
    Acquired,
    Contended,
    Deadlock,
}

/// Attempts an uncontended or recursive lock on a Bionic 32-bit `pthread_mutex_t`.
///
/// Bionic 32-bit mutex layout:
/// - Bits 31..16: Owner thread ID (tid)
/// - Bits 15..14: Mutex type (0x0000=Normal, 0x4000=Recursive, 0x8000=Errorcheck)
/// - Bit 13: Process-shared flag (0x2000)
/// - Bits 12..2: Recursion counter (incremented by 1 << 2)
/// - Bits 1..0: State (0=unlocked, 1=locked uncontended, 2=locked contended/waiters)
pub fn try_lock_bionic_mutex(
    mem: &mut dyn Memory,
    mutex_ptr: GuestAddr,
    tid: u32,
) -> Result<MutexLockState, MemoryError> {
    let tid_u16 = (tid & 0xFFFF) as u16;
    let tid_shifted = (tid_u16 as u32) << 16;
    let val = mem.read_u32(mutex_ptr)?;
    let mtype = val & 0xC000;

    match mtype {
        0x4000 => {
            // MUTEX_TYPE_RECURSIVE
            if (val & 3) == 0 {
                let target = mtype | 1 | tid_shifted | (1 << 2);
                if mem.atomic_cmpxchg_u32(mutex_ptr, val, target)? == val {
                    return Ok(MutexLockState::Acquired);
                }
                let cur = mem.read_u32(mutex_ptr)?;
                if (cur >> 16) as u16 == tid_u16 && (cur & 3) != 0 {
                    let next = cur.wrapping_add(1 << 2);
                    let _ = mem.atomic_cmpxchg_u32(mutex_ptr, cur, next)?;
                    return Ok(MutexLockState::Acquired);
                }
                Ok(MutexLockState::Contended)
            } else if (val >> 16) as u16 == tid_u16 {
                let target = val.wrapping_add(1 << 2);
                let _ = mem.atomic_cmpxchg_u32(mutex_ptr, val, target)?;
                Ok(MutexLockState::Acquired)
            } else {
                Ok(MutexLockState::Contended)
            }
        }
        0x8000 => {
            // MUTEX_TYPE_ERRORCHECK
            if (val & 3) == 0 {
                let target = mtype | 1 | tid_shifted;
                if mem.atomic_cmpxchg_u32(mutex_ptr, val, target)? == val {
                    return Ok(MutexLockState::Acquired);
                }
                Ok(MutexLockState::Contended)
            } else if (val >> 16) as u16 == tid_u16 {
                Ok(MutexLockState::Deadlock)
            } else {
                Ok(MutexLockState::Contended)
            }
        }
        _ => {
            // MUTEX_TYPE_NORMAL (0x0000) or other
            if val == 0 {
                if mem.atomic_cmpxchg_u32(mutex_ptr, 0, 1)? == 0 {
                    return Ok(MutexLockState::Acquired);
                }
                Ok(MutexLockState::Contended)
            } else {
                Ok(MutexLockState::Contended)
            }
        }
    }
}

/// Fallback lock for single-threaded runtime where waiting would deadlock permanently.
pub fn force_lock_bionic_mutex(
    mem: &mut dyn Memory,
    mutex_ptr: GuestAddr,
    tid: u32,
) -> Result<(), MemoryError> {
    let tid_shifted = ((tid & 0xFFFF) as u32) << 16;
    let val = mem.read_u32(mutex_ptr)?;
    let mtype = val & 0xC000;
    match mtype {
        0x4000 => {
            let next = if (val & 3) == 0 {
                mtype | 1 | tid_shifted | (1 << 2)
            } else {
                val.wrapping_add(1 << 2)
            };
            mem.write_u32(mutex_ptr, next)?;
        }
        0x8000 => {
            mem.write_u32(mutex_ptr, mtype | 1 | tid_shifted)?;
        }
        _ => {
            mem.write_u32(mutex_ptr, 1)?;
        }
    }
    Ok(())
}

/// Acquires a Bionic futex mutex, respecting recursive & errorcheck types.
pub fn futex_mutex_lock(
    mem: &mut dyn Memory,
    futex: &FutexManager,
    mutex_ptr: GuestAddr,
    tid: u32,
) -> Result<(), MemoryError> {
    let tid_u16 = (tid & 0xFFFF) as u16;
    let tid_shifted = (tid_u16 as u32) << 16;

    let val = mem.read_u32(mutex_ptr)?;
    let mtype = val & 0xC000;

    if mtype == 0x4000 {
        // Recursive mutex
        if (val & 3) == 0 {
            let target = 0x4000 | 1 | tid_shifted | (1 << 2);
            if mem.atomic_cmpxchg_u32(mutex_ptr, val, target)? == val {
                return Ok(());
            }
        } else if ((val >> 16) as u16) == tid_u16 {
            let next = val.wrapping_add(1 << 2);
            let _ = mem.atomic_cmpxchg_u32(mutex_ptr, val, next)?;
            return Ok(());
        }

        loop {
            let cur = mem.read_u32(mutex_ptr)?;
            if (cur & 3) == 0 {
                let target = 0x4000 | 1 | tid_shifted | (1 << 2);
                if mem.atomic_cmpxchg_u32(mutex_ptr, cur, target)? == cur {
                    return Ok(());
                }
                continue;
            } else if ((cur >> 16) as u16) == tid_u16 {
                let next = cur.wrapping_add(1 << 2);
                let _ = mem.atomic_cmpxchg_u32(mutex_ptr, cur, next)?;
                return Ok(());
            }

            let _ = futex.wait(mem, mutex_ptr, cur, None);
        }
    } else if mtype == 0x8000 {
        // Errorcheck mutex
        if (val & 3) == 0 {
            let target = 0x8000 | 1 | tid_shifted;
            if mem.atomic_cmpxchg_u32(mutex_ptr, val, target)? == val {
                return Ok(());
            }
        } else if ((val >> 16) as u16) == tid_u16 {
            return Ok(()); // Avoid deadlock
        }

        loop {
            let cur = mem.read_u32(mutex_ptr)?;
            if (cur & 3) == 0 {
                let target = 0x8000 | 1 | tid_shifted;
                if mem.atomic_cmpxchg_u32(mutex_ptr, cur, target)? == cur {
                    return Ok(());
                }
                continue;
            } else if ((cur >> 16) as u16) == tid_u16 {
                return Ok(());
            }

            let _ = futex.wait(mem, mutex_ptr, cur, None);
        }
    } else {
        // Normal mutex
        if mem.atomic_cmpxchg_u32(mutex_ptr, 0, 1)? == 0 {
            return Ok(());
        }
        loop {
            let cur = mem.read_u32(mutex_ptr)?;
            if cur == 0 {
                if mem.atomic_cmpxchg_u32(mutex_ptr, 0, 1)? == 0 {
                    return Ok(());
                }
                continue;
            }
            let _ = futex.wait(mem, mutex_ptr, cur, None);
        }
    }
}

/// Releases a Bionic futex mutex and wakes one waiter if contended.
pub fn futex_mutex_unlock(
    mem: &mut dyn Memory,
    futex: &FutexManager,
    mutex_ptr: GuestAddr,
    tid: u32,
) -> Result<u32, MemoryError> {
    let tid_u16 = (tid & 0xFFFF) as u16;
    let val = mem.read_u32(mutex_ptr)?;
    let mtype = val & 0xC000;

    match mtype {
        0x4000 => {
            // MUTEX_TYPE_RECURSIVE
            let owner = (val >> 16) as u16;
            if (val & 3) == 0 {
                return Ok(0);
            }
            if owner != 0 && owner != tid_u16 {
                return Ok(1); // EPERM
            }
            let count = (val & 0x1FFC) >> 2;
            if count > 1 {
                let next = val.wrapping_sub(1 << 2);
                mem.write_u32(mutex_ptr, next)?;
                return Ok(0);
            }
            mem.write_u32(mutex_ptr, 0x4000)?;
            futex.wake(mutex_ptr, 1);
            Ok(0)
        }
        0x8000 => {
            // MUTEX_TYPE_ERRORCHECK
            let owner = (val >> 16) as u16;
            if (val & 3) == 0 {
                return Ok(0);
            }
            if owner != 0 && owner != tid_u16 {
                return Ok(1); // EPERM
            }
            mem.write_u32(mutex_ptr, 0x8000)?;
            futex.wake(mutex_ptr, 1);
            Ok(0)
        }
        _ => {
            // Normal mutex
            mem.write_u32(mutex_ptr, 0)?;
            futex.wake(mutex_ptr, 1);
            Ok(0)
        }
    }
}

/// Advances condition variable sequence counter atomically and wakes `count` waiting threads.
pub fn futex_cond_signal(
    mem: &mut dyn Memory,
    futex: &FutexManager,
    cond_ptr: GuestAddr,
    count: u32,
) -> Result<(), MemoryError> {
    let _ = atomic_rmw_u32(mem, cond_ptr, |seq| seq.wrapping_add(1))?;
    futex.wake(cond_ptr, count);
    Ok(())
}

pub const BIONIC_SVC_MAGIC: u32 = 0xB10000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BionicFuncId {
    AndroidLogPrint = 1,
    AndroidLogWrite = 2,
    Malloc = 3,
    Free = 4,
    Calloc = 5,
    Realloc = 6,
    Memcpy = 7,
    Memset = 8,
    Memcmp = 9,
    Strlen = 10,
    Strcmp = 11,
    Strcpy = 12,
    Abort = 13,
    Memmove = 14,
    Strncmp = 15,
    Strncpy = 16,
    Strcat = 17,
    Strncat = 18,
    Strchr = 19,

    Strrchr = 100,
    Strstr = 101,
    Strtol = 102,
    Strtoul = 103,
    Atoi = 104,
    Snprintf = 105,
    Sprintf = 106,

    ClockGettime = 110,
    Gettimeofday = 111,

    CxaAtexit = 120,
    CxaFinalize = 121,

    StackChkFail = 130,

    // Thread-Local Storage Keys (pthread_key_t)
    PthreadKeyCreate = 140,
    PthreadKeyDelete = 141,
    PthreadSetspecific = 142,
    PthreadGetspecific = 143,

    // Condition Variables (pthread_cond_t)
    PthreadCondInit = 150,
    PthreadCondWait = 151,
    PthreadCondTimedwait = 152,
    PthreadCondSignal = 153,
    PthreadCondBroadcast = 154,
    PthreadCondDestroy = 155,

    // Read-Write Locks (pthread_rwlock_t)
    PthreadRwlockInit = 160,
    PthreadRwlockRdlock = 161,
    PthreadRwlockWrlock = 162,
    PthreadRwlockUnlock = 163,
    PthreadRwlockDestroy = 164,

    // Process & Thread Identity
    Getpid = 170,
    Gettid = 171,
    Getuid = 172,
    Geteuid = 173,
    Getgid = 174,
    Getegid = 175,

    // Environment & Scheduling
    Getenv = 180,
    Setenv = 181,
    SchedYield = 182,
    Nanosleep = 183,
    Usleep = 184,

    // POSIX Semaphores (semaphore.h)
    SemInit = 190,
    SemWait = 191,
    SemTrywait = 192,
    SemPost = 193,
    SemGetvalue = 194,
    SemDestroy = 195,

    // Thread & Mutex Attributes & Detach (pthread.h)
    PthreadAttrInit = 200,
    PthreadAttrDestroy = 201,
    PthreadAttrSetstacksize = 202,
    PthreadAttrGetstacksize = 203,
    PthreadAttrSetdetachstate = 204,
    PthreadDetach = 205,
    PthreadMutexattrInit = 206,
    PthreadMutexattrDestroy = 207,
    PthreadMutexattrSettype = 208,

    // Exception Unwinding & Error Strings
    GnuUnwindFindExidx = 210,
    Strerror = 211,
    StrerrorR = 212,

    // Dynamic Linker Iteration
    DlIteratePhdr = 220,

    // Atomic Builtins (__atomic_* / __sync_*)
    AtomicFetchAdd4 = 230,
    AtomicFetchSub4 = 231,
    AtomicFetchAnd4 = 232,
    AtomicFetchOr4 = 233,
    AtomicFetchXor4 = 234,
    AtomicLoad4 = 235,
    AtomicStore4 = 236,
    AtomicCompareExchange4 = 237,
    AtomicExchange4 = 238,

    // Sync builtins (__sync_*)
    SyncValCompareAndSwap4 = 240,
    SyncBoolCompareAndSwap4 = 241,
    SyncFetchAndAdd4 = 242,
    SyncFetchAndSub4 = 243,

    // POSIX Sockets (sys/socket.h)
    Socket = 250,
    SocketConnect = 251,
    SocketBind = 252,
    SocketListen = 253,
    SocketAccept = 254,
    SocketSend = 255,
    SocketRecv = 256,
    SocketSendto = 257,
    SocketRecvfrom = 258,
    SocketShutdown = 259,
    SocketClose = 260,
    SocketGetSockname = 261,
    SocketGetPeername = 262,
    SocketSetsockopt = 263,
    SocketGetsockopt = 264,
    Htons = 265,
    Htonl = 266,
    Ntohs = 267,
    Ntohl = 268,
    InetAton = 269,
    InetNtoa = 270,

    // Pipe & raw I/O
    Pipe = 280,
    Read = 281,
    Write = 282,

    // Extended allocator
    MallocUsableSize = 285,
    Memalign = 286,
    PosixMemalign = 287,

    // pthread barriers
    PthreadBarrierInit = 290,
    PthreadBarrierWait = 291,
    PthreadBarrierDestroy = 292,

    // High-resolution timed sleep
    ClockNanosleep = 300,

    // FD duplication
    Dup = 310,
    Dup2 = 311,

    // File-descriptor control
    Fcntl = 320,

    // I/O multiplexing
    Select = 330,
    Poll = 331,

    // Name/address resolution
    Getaddrinfo = 340,
    Freeaddrinfo = 341,
    Getnameinfo = 342,
    Gethostbyname = 343,
    GethostbynameR = 344,

    // Network interface enumeration
    Getifaddrs = 350,
    Freeifaddrs = 351,

    // Process group / session
    Setsid = 360,
    Getpgrp = 361,
    Setpgid = 362,

    // File System & Directory Operations
    Open = 370,
    Openat = 371,
    Lseek = 372,
    Lseek64 = 373,
    Stat = 374,
    Stat64 = 375,
    Fstat = 376,
    Fstat64 = 377,
    Lstat = 378,
    Lstat64 = 379,
    Fstatat = 380,
    Access = 381,
    Faccessat = 382,
    Mkdir = 383,
    Mkdirat = 384,
    Unlink = 385,
    Unlinkat = 386,
    Getcwd = 387,
    Chdir = 388,
    Readlink = 389,
    Readlinkat = 390,
    Rename = 391,
    Renameat = 392,
    Ftruncate = 393,
    Ftruncate64 = 394,

    // Extended libm (Single-precision f32)
    Atanf = 400,
    Asinf = 401,
    Acosf = 402,
    Sinhf = 403,
    Coshf = 404,
    Tanhf = 405,
    Log10f = 406,
    Log2f = 407,
    Exp2f = 408,
    Fmodf = 409,
    Roundf = 410,
    Truncf = 411,
    Hypotf = 412,
    Copysignf = 413,
    Cbrtf = 414,
    Ldexpf = 415,

    // Extended libm (Double-precision f64)
    Atan = 420,
    Asin = 421,
    Acos = 422,
    Sinh = 423,
    Cosh = 424,
    Tanh = 425,
    Log10 = 426,
    Log2 = 427,
    Exp2 = 428,
    Fmod = 429,
    Round = 430,
    Trunc = 431,
    Hypot = 432,
    Copysign = 433,
    Cbrt = 434,
    Ldexp = 435,

    // Directory enumeration
    Opendir  = 440,
    Closedir = 441,
    Readdir  = 442,
    Readdir64 = 443,
    Fdopendir = 444,
    Dirfd    = 445,
    Rewinddir = 446,
    Telldir  = 447,
    Seekdir  = 448,

    // String & Printf family (Stage 64)
    Printf    = 450,
    Fprintf   = 451,
    Sscanf    = 452,
    Vprintf   = 453,
    Vfprintf  = 454,
    Vsprintf  = 455,
    Vsnprintf = 456,
    Asprintf  = 457,
    Vasprintf = 458,
    Strtof    = 459,
    Strtod    = 460,
    Strtold   = 461,
    Strdup    = 462,
    Strndup   = 463,
    Strtok    = 464,
    StrtokR   = 465,
    Strpbrk   = 466,
    Strcspn   = 467,
    Strspn    = 468,
    Memmem    = 469,

    // Character classification & Locale / Wide-Char (Stage 65)
    Isalnum   = 470,
    Isalpha   = 471,
    Isblank   = 472,
    Iscntrl   = 473,
    Isdigit   = 474,
    Isgraph   = 475,
    Islower   = 476,
    Isprint   = 477,
    Ispunct   = 478,
    Isspace   = 479,
    Isupper   = 480,
    Isxdigit  = 481,
    Tolower   = 482,
    Toupper   = 483,
    Isascii   = 484,
    Toascii   = 485,
    Setlocale = 486,
    Localeconv = 487,
    Mbstowcs  = 488,
    Wcstombs  = 489,
    Mbtowc    = 490,
    Wctomb    = 491,
    Wcslen    = 492,
    Wcscpy    = 493,
    Wcscmp    = 494,
    Atol      = 495,
    Atoll     = 496,
    Strtoll   = 497,
    Fscanf    = 498,
    Vsscanf   = 499,

    // Time & Date (Stage 66)
    Time        = 500,
    Difftime    = 501,
    Clock       = 502,
    Times       = 503,
    Gmtime      = 504,
    GmtimeR     = 505,
    Localtime   = 506,
    LocaltimeR  = 507,
    Mktime      = 508,
    Asctime     = 509,
    AsctimeR    = 510,
    Ctime       = 511,
    CtimeR      = 512,
    Strftime    = 513,
    Strptime    = 514,

    // Memory-Mapped I/O (Stage 67)
    Mmap        = 520,
    Mmap64      = 521,
    Munmap      = 522,
    Madvise     = 523,
    Msync       = 524,
    Mremap      = 525,
    Mlock       = 526,
    Munlock     = 527,
    Mlockall    = 528,
    Munlockall  = 529,
    Mincore     = 530,

    // Dynamic Linker & Android Log Extensions (Stage 68)
    AndroidDlopenExt     = 540,
    Dladdr               = 541,
    Dladdr1              = 542,
    AndroidLogAssert     = 543,
    AndroidLogBufPrint   = 544,
    AndroidLogBufWrite   = 545,
    AndroidLogVprint     = 546,
    AndroidLogIsLoggable = 547,
    Assert               = 548,
    Assert2              = 549,

    // Bionic System Properties & Runtime Extensions (Stage 69)
    SystemPropertySet        = 550,
    SystemPropertyAreaInit   = 551,
    SystemPropertyAdd        = 552,
    SystemPropertyUpdate     = 553,
    SystemPropertyWait       = 554,
    SystemPropertyWaitAny    = 555,
    SystemPropertySerial     = 556,
    SystemPropertyForeach    = 557,
    AndroidSetAbortMessage   = 558,
    AndroidGetAbortMessage   = 559,

    // Exception Handling & Unwinding (Stage 70)
    UnwindRaiseException   = 560,
    UnwindForcedUnwind     = 561,
    UnwindDeleteException  = 562,
    UnwindResume           = 563,
    UnwindGetGR            = 564,
    UnwindSetGR            = 565,
    UnwindGetIP            = 566,
    UnwindSetIP            = 567,
    AeabiUnwindCppPr0      = 568,
    AeabiUnwindCppPr1      = 569,
    AeabiUnwindCppPr2      = 570,
    CxaBeginCleanup        = 571,
    CxaEndCleanup          = 572,
    UnwindBacktrace        = 573,
    UnwindComplete         = 574,

    // POSIX Network & Socket Extensions (Stage 71)
    InetNtop               = 580,
    InetPton               = 581,
    GaiStrerror            = 582,
    Getservbyname          = 583,
    Getservbyport          = 584,
    Getprotobyname         = 585,
    Getprotobynumber       = 586,
    Socketpair             = 587,
    EpollCreate            = 588,
    EpollCreate1           = 589,
    EpollCtl               = 590,
    EpollWait              = 591,
    EpollPwait             = 592,
    Pselect                = 593,
    Ppoll                  = 594,

    // High-Resolution Timers & POSIX Signals Extensions (Stage 72)
    TimerCreate          = 600,
    TimerSettime         = 601,
    TimerGettime         = 602,
    TimerGetoverrun      = 603,
    TimerDelete          = 604,
    Sigpending           = 605,
    Sigsuspend           = 606,
    Sigwait              = 607,
    Sigtimedwait         = 608,
    Sigwaitinfo          = 609,

    // Process Resource Limits & System Info (Stage 73)
    Getrlimit            = 620,
    Getrlimit64          = 621,
    Setrlimit            = 622,
    Setrlimit64          = 623,
    Prlimit              = 624,
    Prlimit64            = 625,
    Sysinfo              = 626,
    Getpagesize          = 627,
    GetNprocs            = 628,
    GetNprocsConf        = 629,
    Sysconf              = 630,

    // Extended Filesystem & Path APIs (Stage 74)
    Symlink              = 640,
    Symlinkat            = 641,
    Link                 = 642,
    Linkat               = 643,
    Chmod                = 644,
    Fchmod               = 645,
    Fchmodat             = 646,
    Chown                = 647,
    Fchown               = 648,
    Lchown               = 649,
    Fchownat             = 650,
    Mknod                = 651,
    Mknodat              = 652,
    Sync                 = 653,
    Fsync                = 654,
    Fdatasync            = 655,
    Pipe2                = 656,
    Dup3                 = 657,
    Statfs               = 658,
    Statfs64             = 659,
    Fstatfs              = 660,
    Fstatfs64            = 661,
    Statvfs              = 662,
    Fstatvfs             = 663,

    // Terminal / TTY & IOCTL APIs (Stage 75)
    Isatty               = 670,
    Ttyname              = 671,
    TtynameR             = 672,
    Tcgetattr            = 673,
    Tcsetattr            = 674,
    Tcflush              = 675,
    Tcsendbreak          = 676,
    Tcdrain              = 677,
    Tcflow               = 678,
    Cfgetispeed          = 679,
    Cfgetospeed          = 680,
    Cfsetispeed          = 681,
    Cfsetospeed          = 682,
    Cfmakeraw            = 683,
    Ioctl                = 684,

    // System Event Tracing & Android Trace (Stage 76)
    AtraceBeginBody         = 690,
    AtraceEndBody           = 691,
    AtraceAsyncBeginBody    = 692,
    AtraceAsyncEndBody      = 693,
    AtraceSetTracingEnabled = 694,
    AtraceInit              = 695,
    AtraceIntBody           = 696,
    AtraceInt64Body         = 697,
    AtraceGetEnabledTags    = 698,

    // EventFD & POSIX Asynchronous I/O APIs (Stage 77)
    Eventfd              = 710,
    EventfdRead          = 711,
    EventfdWrite         = 712,
    AioRead              = 713,
    AioWrite             = 714,
    AioError             = 715,
    AioReturn            = 716,
    AioSuspend           = 717,
    AioCancel            = 718,

    // POSIX Extended Capabilities & Credentials (Stage 78)
    Capget               = 730,
    Capset               = 731,
    Getgroups            = 732,
    Setgroups            = 733,
    Getresuid            = 734,
    Getresgid            = 735,
    Setresuid            = 736,
    Setresgid            = 737,
    Setreuid             = 738,
    Setregid             = 739,

    // CPU Affinity & Multi-core Thread Scheduling APIs (Stage 79)
    SchedSetaffinity    = 750,
    SchedGetaffinity    = 751,
    SchedGetcpu         = 752,
    SchedSetscheduler   = 753,
    SchedGetscheduler   = 754,
    SchedSetparam       = 755,
    SchedGetparam       = 756,
    SchedGetPriorityMin = 757,
    SchedGetPriorityMax = 758,
    SchedRrGetInterval  = 759,

    // POSIX Shared Memory, Anonymous Files & Android Ashmem (Stage 80)
    ShmOpen             = 770,
    ShmUnlink           = 771,
    MemfdCreate         = 772,
    AshmemCreateRegion  = 773,
    AshmemSetProtRegion = 774,
    AshmemGetProtRegion = 775,
    AshmemGetSizeRegion = 776,
    AshmemPinRegion     = 777,
    AshmemUnpinRegion   = 778,

    // Advanced Signal Masking & Extended Pthread APIs (Stage 81)
    PthreadSigmask      = 790,
    Sigqueue            = 791,
    PthreadKill         = 792,
    PthreadSetnameNp    = 793,
    PthreadGetnameNp    = 794,
    PthreadEqual        = 795,
    PthreadGetattrNp    = 796,

    // Android Memory Management & Security Log Extensions (Stage 82)
    AndroidMallopt             = 810,
    MallocInfo                 = 811,
    Mallinfo                   = 812,
    AndroidLogBwrite           = 813,
    AndroidLogSecurityBwrite   = 814,
    AndroidLogBtwrite          = 815,

    // POSIX Message Queues (Stage 83)
    MqOpen         = 830,
    MqClose        = 831,
    MqUnlink       = 832,
    MqSend         = 833,
    MqReceive      = 834,
    MqTimedsend    = 835,
    MqTimedreceive = 836,
    MqGetattr      = 837,
    MqSetattr      = 838,

    // Extended Network Interface Discovery (Stage 84)
    IfNametoindex   = 850,
    IfIndextoname   = 851,
    IfNameindex     = 852,
    IfFreenameindex = 853,

    // Android Native Window (ANativeWindow) NDK APIs (Stage 85)
    ANativeWindowAcquire            = 870,
    ANativeWindowRelease            = 871,
    ANativeWindowGetWidth           = 872,
    ANativeWindowGetHeight          = 873,
    ANativeWindowGetFormat          = 874,
    ANativeWindowSetBuffersGeometry = 875,
    ANativeWindowLock               = 876,
    ANativeWindowUnlockAndPost      = 877,

    // Android Asset Manager & Configuration NDK APIs (Stage 86)
    AAssetManagerFromJava           = 890,
    AAssetManagerOpen               = 891,
    AAssetManagerOpenDir            = 892,
    AAssetRead                      = 893,
    AAssetSeek                      = 894,
    AAssetSeek64                    = 895,
    AAssetClose                     = 896,
    AAssetGetLength                 = 897,
    AAssetGetLength64               = 898,
    AAssetGetRemainingLength        = 899,
    AAssetGetRemainingLength64      = 900,
    AAssetGetBuffer                 = 901,
    AAssetIsAllocated               = 902,
    AAssetDirGetNextFileName        = 903,
    AAssetDirRewind                 = 904,
    AAssetDirClose                  = 905,
    AConfigurationNew               = 906,
    AConfigurationDelete            = 907,
    AConfigurationFromAssetManager  = 908,
    AConfigurationCopy              = 909,
    AConfigurationGetOrientation    = 910,
    AConfigurationSetOrientation    = 911,
    AConfigurationGetDensity        = 912,
    AConfigurationSetDensity        = 913,
    AConfigurationGetSdkVersion     = 914,
    AConfigurationSetSdkVersion     = 915,
    AConfigurationGetScreenSize     = 916,
    AConfigurationSetScreenSize     = 917,
    AConfigurationGetScreenLong     = 918,
    AConfigurationSetScreenLong     = 919,
    AConfigurationGetUiModeType     = 920,
    AConfigurationSetUiModeType     = 921,
    AConfigurationGetLanguage       = 922,
    AConfigurationGetCountry        = 923,
    AConfigurationSetLanguage       = 924,
    AConfigurationSetCountry        = 925,

    // POSIX Regular Expressions & Pattern Matching APIs (Stage 87)
    Regcomp                         = 940,
    Regexec                         = 941,
    Regerror                        = 942,
    Regfree                         = 943,
    Fnmatch                         = 944,
    Glob                            = 945,
    Globfree                        = 946,
    Wordexp                         = 947,
    Wordfree                        = 948,

    // POSIX File Tree Walk, Directory Scanning & Standard Sorting APIs (Stage 88)
    Scandir                         = 960,
    Scandir64                       = 961,
    Scandirat                       = 962,
    Alphasort                       = 963,
    Alphasort64                     = 964,
    Versionsort                     = 965,
    Versionsort64                   = 966,
    Ftw                             = 967,
    Ftw64                           = 968,
    Nftw                            = 969,
    Nftw64                          = 970,
    Qsort                           = 971,
    Bsearch                         = 972,

    // System User & Group Database Emulation (Stage 89)
    Getpwnam                        = 980,
    Getpwuid                        = 981,
    GetpwnamR                       = 982,
    GetpwuidR                       = 983,
    Getgrnam                        = 984,
    Getgrgid                        = 985,
    GetgrnamR                       = 986,
    GetgrgidR                       = 987,
    Setpwent                        = 988,
    Endpwent                        = 989,
    Getpwent                        = 990,
    Setgrent                        = 991,
    Endgrent                        = 992,
    Getgrent                        = 993,

    // POSIX Interval Timers, Timer File Descriptors & Alarms (Stage 90)
    Getitimer                       = 1000,
    Setitimer                       = 1001,
    Alarm                           = 1002,
    Ualarm                          = 1003,
    TimerfdCreate                   = 1004,
    TimerfdSettime                  = 1005,
    TimerfdGettime                  = 1006,
    Profil                          = 1007,

    // Extended Math & Floating Point Functions (Stage 91)
    Fmaf                            = 1020,
    Fma                             = 1021,
    Remquof                         = 1022,
    Remquo                          = 1023,
    Nextafterf                      = 1024,
    Nextafter                       = 1025,
    Nanf                            = 1026,
    Nan                             = 1027,
    Fdimf                           = 1028,
    Fdim                            = 1029,
    Ilogbf                          = 1030,
    Ilogb                           = 1031,
    Logbf                           = 1032,
    Logb                            = 1033,
    Scalbnf                         = 1034,
    Scalbn                          = 1035,
    Scalblnf                        = 1036,
    Scalbln                         = 1037,

    // Extended Multibyte & Wide Character POSIX APIs (Stage 92)
    Mbrtowc                         = 1050,
    Wcrtomb                         = 1051,
    Mbsrtowcs                       = 1052,
    Wcsrtombs                       = 1053,
    Wcsncmp                         = 1054,
    Wcsncpy                         = 1055,
    Wmemcpy                         = 1056,
    Wmemset                         = 1057,
    Wmemmove                        = 1058,
    Wmemchr                         = 1059,
    Wcscat                          = 1060,
    Wcsncat                         = 1061,
    Wcschr                          = 1062,
    Wcsrchr                         = 1063,

    // Android Thermal & Performance Management NDK APIs (Stage 93)
    AThermalAcquireManager                      = 1080,
    AThermalReleaseManager                      = 1081,
    AThermalGetCurrentThermalStatus             = 1082,
    AThermalRegisterThermalStatusListener       = 1083,
    AThermalUnregisterThermalStatusListener     = 1084,
    AThermalGetThermalHeadroom                  = 1085,
    APerformanceHintGetManager                  = 1086,
    APerformanceHintCreateSession               = 1087,
    APerformanceHintUpdateTargetWorkDuration    = 1088,
    APerformanceHintReportActualWorkDuration    = 1089,
    APerformanceHintCloseSession                = 1090,

    // Android Looper & Choreographer NDK APIs (Stage 94)
    ALooperForThread                            = 1100,
    ALooperPrepare                              = 1101,
    ALooperAcquire                              = 1102,
    ALooperRelease                              = 1103,
    ALooperPollOnce                             = 1104,
    ALooperPollAll                              = 1105,
    ALooperWake                                 = 1106,
    ALooperAddFd                                = 1107,
    ALooperRemoveFd                             = 1108,
    AChoreographerGetInstance                   = 1110,
    AChoreographerPostFrameCallback             = 1111,
    AChoreographerPostFrameCallbackDelayed      = 1112,
    AChoreographerPostFrameCallback64           = 1113,
    AChoreographerPostFrameCallbackDelayed64    = 1114,
    AChoreographerRegisterRefreshRateCallback   = 1115,
    AChoreographerUnregisterRefreshRateCallback = 1116,

    // POSIX Vector & Positional File I/O (Stage 95)
    Readv                           = 1130,
    Writev                          = 1131,
    Pread                           = 1132,
    Pwrite                          = 1133,
    Pread64                         = 1134,
    Pwrite64                        = 1135,
    Preadv                          = 1136,
    Pwritev                         = 1137,
    PosixFallocate                  = 1138,
    PosixFallocate64                = 1139,
    Fallocate                       = 1140,

    // Linux Inotify & Signal FD Subsystem (Stage 96)
    InotifyInit                     = 1150,
    InotifyInit1                    = 1151,
    InotifyAddWatch                 = 1152,
    InotifyRmWatch                  = 1153,
    Signalfd                        = 1154,
    Signalfd4                       = 1155,
    Eventfd2                        = 1156,

    // Android Sensors NDK APIs (Stage 97)
    ASensorManagerGetInstance               = 1170,
    ASensorManagerGetInstanceForPackage     = 1171,
    ASensorManagerGetSensorList             = 1172,
    ASensorManagerGetDefaultSensor          = 1173,
    ASensorManagerGetDefaultSensorEx        = 1174,
    ASensorManagerCreateEventQueue          = 1175,
    ASensorManagerDestroyEventQueue         = 1176,
    ASensorEventQueueEnableSensor           = 1177,
    ASensorEventQueueDisableSensor          = 1178,
    ASensorEventQueueSetEventRate           = 1179,
    ASensorEventQueueHasEvents              = 1180,
    ASensorEventQueueGetEvents              = 1181,
    ASensorGetName                          = 1182,
    ASensorGetVendor                        = 1183,
    ASensorGetType                          = 1184,
    ASensorGetResolution                    = 1185,
    ASensorGetMinDelay                      = 1186,

    // Linux Extended Attributes Subsystem (Stage 98)
    Getxattr                                = 1200,
    Lgetxattr                               = 1201,
    Fgetxattr                               = 1202,
    Setxattr                                = 1203,
    Lsetxattr                               = 1204,
    Fsetxattr                               = 1205,
    Listxattr                               = 1206,
    Llistxattr                              = 1207,
    Flistxattr                              = 1208,
    Removexattr                             = 1209,
    Lremovexattr                            = 1210,
    Fremovexattr                            = 1211,

    // Android Native Hardware Buffer NDK APIs (Stage 99)
    AHardwareBufferAllocate                 = 1220,
    AHardwareBufferAcquire                  = 1221,
    AHardwareBufferRelease                  = 1222,
    AHardwareBufferDescribe                 = 1223,
    AHardwareBufferLock                     = 1224,
    AHardwareBufferUnlock                   = 1225,
    AHardwareBufferIsSupported              = 1226,
    AHardwareBufferLockPlanes               = 1227,

    // Android Media NDK Subsystem - libmediandk (Stage 100)
    AMediaFormatNew                         = 1240,
    AMediaFormatDelete                      = 1241,
    AMediaFormatSetString                   = 1242,
    AMediaFormatGetString                   = 1243,
    AMediaFormatSetInt32                    = 1244,
    AMediaFormatGetInt32                    = 1245,
    AMediaFormatSetInt64                    = 1246,
    AMediaFormatGetInt64                    = 1247,
    AMediaFormatSetFloat                    = 1248,
    AMediaFormatGetFloat                    = 1249,
    AMediaFormatToString                    = 1250,
    AMediaCodecCreateDecoderByType          = 1251,
    AMediaCodecCreateEncoderByType          = 1252,
    AMediaCodecCreateCodecByName            = 1253,
    AMediaCodecDelete                       = 1254,
    AMediaCodecConfigure                    = 1255,
    AMediaCodecStart                        = 1256,
    AMediaCodecStop                         = 1257,
    AMediaCodecFlush                        = 1258,
    AMediaCodecDequeueInputBuffer           = 1259,
    AMediaCodecGetInputBuffer               = 1260,
    AMediaCodecQueueInputBuffer             = 1261,
    AMediaCodecDequeueOutputBuffer          = 1262,
    AMediaCodecGetOutputBuffer              = 1263,
    AMediaCodecReleaseOutputBuffer          = 1264,
    AMediaCodecGetOutputFormat              = 1265,

    // Android InputQueue & NativeActivity NDK APIs (Stage 101)
    AInputQueueAttachLooper                 = 1270,
    AInputQueueDetachLooper                 = 1271,
    AInputQueueHasEvents                    = 1272,
    AInputQueueGetEvent                     = 1273,
    AInputQueuePreDispatchEvent             = 1274,
    AInputQueueFinishEvent                  = 1275,
    ANativeActivityFinish                   = 1280,
    ANativeActivitySetWindowFormat          = 1281,
    ANativeActivitySetWindowFlags           = 1282,
    ANativeActivityShowSoftInput            = 1283,
    ANativeActivityHideSoftInput            = 1284,

    // Stage 102: Non-local jumps, random generation, process control, modern 64-bit time & statx
    Setjmp                  = 1290,
    Longjmp                 = 1291,
    SetjmpUnderscore        = 1292,
    LongjmpUnderscore       = 1293,
    Sigsetjmp               = 1294,
    Siglongjmp              = 1295,
    Getrandom               = 1296,
    Prctl                   = 1297,
    Statx                   = 1298,
    ClockGettime64          = 1299,

    // ARM EABI Memory & Arithmetic Helpers
    AeabiMemset             = 1300,
    AeabiMemclr             = 1301,
    AeabiIdiv               = 1302,
    AeabiUidiv              = 1303,
    AeabiIdivmod            = 1304,
    AeabiUidivmod           = 1305,
    AeabiModsi3             = 1306,
    AeabiUmodsi3            = 1307,
    AeabiF2lz               = 1308,
    CxaPureVirtual          = 1309,

    // Stage 103: Standard C I/O, File System, Memory, Math & Runtime Stubs
    Errno                       = 1310,
    Fwrite                      = 1311,
    Fopen                       = 1312,
    Fclose                      = 1313,
    Fread                       = 1314,
    Fseek                       = 1315,
    Ftell                       = 1316,
    Fflush                      = 1317,
    Fgetc                       = 1318,
    Fgets                       = 1319,
    Fputc                       = 1320,
    Fputs                       = 1321,
    Puts                        = 1322,
    Clearerr                    = 1323,
    Valloc                      = 1324,
    Memchr                      = 1325,
    Mkstemp                     = 1326,
    Sleep                       = 1327,
    Arc4random                  = 1328,
    Lrand48                     = 1329,
    Srand48                     = 1330,
    Strcasecmp                  = 1331,
    Strncasecmp                 = 1332,
    Strtoull                    = 1333,
    Bcopy                       = 1334,
    ObjcInitCxxException        = 1335,
    CxaAllocateException        = 1336,
    GxxPersonalityV0            = 1337,
    CxaCallUnexpected           = 1338,
    ExitStub                    = 1341,
    Rmdir                       = 1342,
    Utime                       = 1343,
    WideCharStub                = 1345,
    BsdSignal                   = 1346,
    PthreadSetschedparam        = 1347,
    Fdopen                      = 1348,
    Gethostname                 = 1350,
    Gethostbyaddr               = 1351,
    // zlib & gzip (backed by bionic_zlib)
    Crc32                       = 1352,
    Adler32                     = 1353,
    Uncompress                  = 1354,
    Compress                    = 1355,
    Compress2                   = 1356,
    CompressBound               = 1357,
    InflateInit                 = 1358,
    InflateInit2                = 1359,
    Inflate                     = 1360,
    InflateReset                = 1361,
    InflateEnd                  = 1362,
    DeflateInit                 = 1363,
    DeflateInit2                = 1364,
    Deflate                     = 1365,
    DeflateReset                = 1366,
    DeflateEnd                  = 1367,
    Gzopen                      = 1368,
    Gzread                      = 1369,
    Gzgets                      = 1370,
    Gzeof                       = 1371,
    Gzseek                      = 1372,
    Gztell                      = 1373,
    Gzclose                     = 1374,
    // IEEE 754 classification, rounding & decomposition
    Fpclassifyd                 = 1375,
    Fpclassifyf                 = 1376,
    Isinf                       = 1377,
    Isinff                      = 1378,
    Isnan                       = 1379,
    Isnanf                      = 1380,
    Rint                        = 1381,
    Rintf                       = 1382,
    Fmaxf                       = 1383,
    Fmax                        = 1384,
    Frexp                       = 1385,
    Modf                        = 1386,

    // Threading & Mutexes
    PthreadCreate = 20,
    PthreadJoin = 21,
    PthreadSelf = 22,
    PthreadMutexInit = 23,
    PthreadMutexLock = 24,
    PthreadMutexUnlock = 25,
    PthreadMutexDestroy = 26,
    PthreadOnce = 27,
    AeabiReadTp = 28,
    PthreadExit = 29,

    // Memory protection
    Mprotect = 30,
    PthreadMutexTrylock = 31,

    // libm math intrinsics (Single-precision f32)
    Sinf = 40,
    Cosf = 41,
    Tanf = 42,
    Atan2f = 43,
    Sqrtf = 44,
    Powf = 45,
    Expf = 46,
    Logf = 47,
    Floorf = 48,
    Ceilf = 49,
    Fabsf = 50,

    // libm math intrinsics (Double-precision f64)
    Sin = 51,
    Cos = 52,
    Tan = 53,
    Atan2 = 54,
    Sqrt = 55,
    Pow = 56,
    Exp = 57,
    Log = 58,
    Floor = 59,
    Ceil = 60,
    Fabs = 61,

    // Dynamic Linking (libdl)
    Dlopen = 70,
    Dlsym = 71,
    Dlclose = 72,
    Dlerror = 73,

    // Signal Handling (POSIX / Bionic)
    Sigaction = 80,
    Sigprocmask = 81,
    Sigaltstack = 82,
    Raise = 83,
    RtSigreturn = 84,

    // System Properties
    SystemPropertyGet = 90,
    SystemPropertyFind = 91,
    SystemPropertyRead = 92,
}

impl BionicFuncId {
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(Self::AndroidLogPrint),
            2 => Some(Self::AndroidLogWrite),
            3 => Some(Self::Malloc),
            4 => Some(Self::Free),
            5 => Some(Self::Calloc),
            6 => Some(Self::Realloc),
            7 => Some(Self::Memcpy),
            8 => Some(Self::Memset),
            9 => Some(Self::Memcmp),
            10 => Some(Self::Strlen),
            11 => Some(Self::Strcmp),
            12 => Some(Self::Strcpy),
            13 => Some(Self::Abort),
            14 => Some(Self::Memmove),
            15 => Some(Self::Strncmp),
            16 => Some(Self::Strncpy),
            17 => Some(Self::Strcat),
            18 => Some(Self::Strncat),
            19 => Some(Self::Strchr),
            20 => Some(Self::PthreadCreate),
            21 => Some(Self::PthreadJoin),
            22 => Some(Self::PthreadSelf),
            23 => Some(Self::PthreadMutexInit),
            24 => Some(Self::PthreadMutexLock),
            25 => Some(Self::PthreadMutexUnlock),
            26 => Some(Self::PthreadMutexDestroy),
            27 => Some(Self::PthreadOnce),
            28 => Some(Self::AeabiReadTp),
            29 => Some(Self::PthreadExit),
            30 => Some(Self::Mprotect),
            31 => Some(Self::PthreadMutexTrylock),
            40 => Some(Self::Sinf),
            41 => Some(Self::Cosf),
            42 => Some(Self::Tanf),
            43 => Some(Self::Atan2f),
            44 => Some(Self::Sqrtf),
            45 => Some(Self::Powf),
            46 => Some(Self::Expf),
            47 => Some(Self::Logf),
            48 => Some(Self::Floorf),
            49 => Some(Self::Ceilf),
            50 => Some(Self::Fabsf),
            51 => Some(Self::Sin),
            52 => Some(Self::Cos),
            53 => Some(Self::Tan),
            54 => Some(Self::Atan2),
            55 => Some(Self::Sqrt),
            56 => Some(Self::Pow),
            57 => Some(Self::Exp),
            58 => Some(Self::Log),
            59 => Some(Self::Floor),
            60 => Some(Self::Ceil),
            61 => Some(Self::Fabs),
            70 => Some(Self::Dlopen),
            71 => Some(Self::Dlsym),
            72 => Some(Self::Dlclose),
            73 => Some(Self::Dlerror),
            80 => Some(Self::Sigaction),
            81 => Some(Self::Sigprocmask),
            82 => Some(Self::Sigaltstack),
            83 => Some(Self::Raise),
            84 => Some(Self::RtSigreturn),
            90 => Some(Self::SystemPropertyGet),
            91 => Some(Self::SystemPropertyFind),
            92 => Some(Self::SystemPropertyRead),
            100 => Some(Self::Strrchr),
            101 => Some(Self::Strstr),
            102 => Some(Self::Strtol),
            103 => Some(Self::Strtoul),
            104 => Some(Self::Atoi),
            105 => Some(Self::Snprintf),
            106 => Some(Self::Sprintf),
            110 => Some(Self::ClockGettime),
            111 => Some(Self::Gettimeofday),
            120 => Some(Self::CxaAtexit),
            121 => Some(Self::CxaFinalize),
            130 => Some(Self::StackChkFail),
            140 => Some(Self::PthreadKeyCreate),
            141 => Some(Self::PthreadKeyDelete),
            142 => Some(Self::PthreadSetspecific),
            143 => Some(Self::PthreadGetspecific),
            150 => Some(Self::PthreadCondInit),
            151 => Some(Self::PthreadCondWait),
            152 => Some(Self::PthreadCondTimedwait),
            153 => Some(Self::PthreadCondSignal),
            154 => Some(Self::PthreadCondBroadcast),
            155 => Some(Self::PthreadCondDestroy),
            160 => Some(Self::PthreadRwlockInit),
            161 => Some(Self::PthreadRwlockRdlock),
            162 => Some(Self::PthreadRwlockWrlock),
            163 => Some(Self::PthreadRwlockUnlock),
            164 => Some(Self::PthreadRwlockDestroy),
            170 => Some(Self::Getpid),
            171 => Some(Self::Gettid),
            172 => Some(Self::Getuid),
            173 => Some(Self::Geteuid),
            174 => Some(Self::Getgid),
            175 => Some(Self::Getegid),
            180 => Some(Self::Getenv),
            181 => Some(Self::Setenv),
            182 => Some(Self::SchedYield),
            183 => Some(Self::Nanosleep),
            184 => Some(Self::Usleep),
            190 => Some(Self::SemInit),
            191 => Some(Self::SemWait),
            192 => Some(Self::SemTrywait),
            193 => Some(Self::SemPost),
            194 => Some(Self::SemGetvalue),
            195 => Some(Self::SemDestroy),
            200 => Some(Self::PthreadAttrInit),
            201 => Some(Self::PthreadAttrDestroy),
            202 => Some(Self::PthreadAttrSetstacksize),
            203 => Some(Self::PthreadAttrGetstacksize),
            204 => Some(Self::PthreadAttrSetdetachstate),
            205 => Some(Self::PthreadDetach),
            206 => Some(Self::PthreadMutexattrInit),
            207 => Some(Self::PthreadMutexattrDestroy),
            208 => Some(Self::PthreadMutexattrSettype),
            210 => Some(Self::GnuUnwindFindExidx),
            211 => Some(Self::Strerror),
            212 => Some(Self::StrerrorR),
            220 => Some(Self::DlIteratePhdr),
            230 => Some(Self::AtomicFetchAdd4),
            231 => Some(Self::AtomicFetchSub4),
            232 => Some(Self::AtomicFetchAnd4),
            233 => Some(Self::AtomicFetchOr4),
            234 => Some(Self::AtomicFetchXor4),
            235 => Some(Self::AtomicLoad4),
            236 => Some(Self::AtomicStore4),
            237 => Some(Self::AtomicCompareExchange4),
            238 => Some(Self::AtomicExchange4),
            240 => Some(Self::SyncValCompareAndSwap4),
            241 => Some(Self::SyncBoolCompareAndSwap4),
            242 => Some(Self::SyncFetchAndAdd4),
            243 => Some(Self::SyncFetchAndSub4),
            250 => Some(Self::Socket),
            251 => Some(Self::SocketConnect),
            252 => Some(Self::SocketBind),
            253 => Some(Self::SocketListen),
            254 => Some(Self::SocketAccept),
            255 => Some(Self::SocketSend),
            256 => Some(Self::SocketRecv),
            257 => Some(Self::SocketSendto),
            258 => Some(Self::SocketRecvfrom),
            259 => Some(Self::SocketShutdown),
            260 => Some(Self::SocketClose),
            261 => Some(Self::SocketGetSockname),
            262 => Some(Self::SocketGetPeername),
            263 => Some(Self::SocketSetsockopt),
            264 => Some(Self::SocketGetsockopt),
            265 => Some(Self::Htons),
            266 => Some(Self::Htonl),
            267 => Some(Self::Ntohs),
            268 => Some(Self::Ntohl),
            269 => Some(Self::InetAton),
            270 => Some(Self::InetNtoa),
            280 => Some(Self::Pipe),
            281 => Some(Self::Read),
            282 => Some(Self::Write),
            285 => Some(Self::MallocUsableSize),
            286 => Some(Self::Memalign),
            287 => Some(Self::PosixMemalign),
            290 => Some(Self::PthreadBarrierInit),
            291 => Some(Self::PthreadBarrierWait),
            292 => Some(Self::PthreadBarrierDestroy),
            300 => Some(Self::ClockNanosleep),
            310 => Some(Self::Dup),
            311 => Some(Self::Dup2),
            320 => Some(Self::Fcntl),
            330 => Some(Self::Select),
            331 => Some(Self::Poll),
            340 => Some(Self::Getaddrinfo),
            341 => Some(Self::Freeaddrinfo),
            342 => Some(Self::Getnameinfo),
            343 => Some(Self::Gethostbyname),
            344 => Some(Self::GethostbynameR),
            350 => Some(Self::Getifaddrs),
            351 => Some(Self::Freeifaddrs),
            360 => Some(Self::Setsid),
            361 => Some(Self::Getpgrp),
            362 => Some(Self::Setpgid),
            370 => Some(Self::Open),
            371 => Some(Self::Openat),
            372 => Some(Self::Lseek),
            373 => Some(Self::Lseek64),
            374 => Some(Self::Stat),
            375 => Some(Self::Stat64),
            376 => Some(Self::Fstat),
            377 => Some(Self::Fstat64),
            378 => Some(Self::Lstat),
            379 => Some(Self::Lstat64),
            380 => Some(Self::Fstatat),
            381 => Some(Self::Access),
            382 => Some(Self::Faccessat),
            383 => Some(Self::Mkdir),
            384 => Some(Self::Mkdirat),
            385 => Some(Self::Unlink),
            386 => Some(Self::Unlinkat),
            387 => Some(Self::Getcwd),
            388 => Some(Self::Chdir),
            389 => Some(Self::Readlink),
            390 => Some(Self::Readlinkat),
            391 => Some(Self::Rename),
            392 => Some(Self::Renameat),
            393 => Some(Self::Ftruncate),
            394 => Some(Self::Ftruncate64),
            400 => Some(Self::Atanf),
            401 => Some(Self::Asinf),
            402 => Some(Self::Acosf),
            403 => Some(Self::Sinhf),
            404 => Some(Self::Coshf),
            405 => Some(Self::Tanhf),
            406 => Some(Self::Log10f),
            407 => Some(Self::Log2f),
            408 => Some(Self::Exp2f),
            409 => Some(Self::Fmodf),
            410 => Some(Self::Roundf),
            411 => Some(Self::Truncf),
            412 => Some(Self::Hypotf),
            413 => Some(Self::Copysignf),
            414 => Some(Self::Cbrtf),
            415 => Some(Self::Ldexpf),
            420 => Some(Self::Atan),
            421 => Some(Self::Asin),
            422 => Some(Self::Acos),
            423 => Some(Self::Sinh),
            424 => Some(Self::Cosh),
            425 => Some(Self::Tanh),
            426 => Some(Self::Log10),
            427 => Some(Self::Log2),
            428 => Some(Self::Exp2),
            429 => Some(Self::Fmod),
            430 => Some(Self::Round),
            431 => Some(Self::Trunc),
            432 => Some(Self::Hypot),
            433 => Some(Self::Copysign),
            434 => Some(Self::Cbrt),
            435 => Some(Self::Ldexp),
            440 => Some(Self::Opendir),
            441 => Some(Self::Closedir),
            442 => Some(Self::Readdir),
            443 => Some(Self::Readdir64),
            444 => Some(Self::Fdopendir),
            445 => Some(Self::Dirfd),
            446 => Some(Self::Rewinddir),
            447 => Some(Self::Telldir),
            448 => Some(Self::Seekdir),
            450 => Some(Self::Printf),
            451 => Some(Self::Fprintf),
            452 => Some(Self::Sscanf),
            453 => Some(Self::Vprintf),
            454 => Some(Self::Vfprintf),
            455 => Some(Self::Vsprintf),
            456 => Some(Self::Vsnprintf),
            457 => Some(Self::Asprintf),
            458 => Some(Self::Vasprintf),
            459 => Some(Self::Strtof),
            460 => Some(Self::Strtod),
            461 => Some(Self::Strtold),
            462 => Some(Self::Strdup),
            463 => Some(Self::Strndup),
            464 => Some(Self::Strtok),
            465 => Some(Self::StrtokR),
            466 => Some(Self::Strpbrk),
            467 => Some(Self::Strcspn),
            468 => Some(Self::Strspn),
            469 => Some(Self::Memmem),
            470 => Some(Self::Isalnum),
            471 => Some(Self::Isalpha),
            472 => Some(Self::Isblank),
            473 => Some(Self::Iscntrl),
            474 => Some(Self::Isdigit),
            475 => Some(Self::Isgraph),
            476 => Some(Self::Islower),
            477 => Some(Self::Isprint),
            478 => Some(Self::Ispunct),
            479 => Some(Self::Isspace),
            480 => Some(Self::Isupper),
            481 => Some(Self::Isxdigit),
            482 => Some(Self::Tolower),
            483 => Some(Self::Toupper),
            484 => Some(Self::Isascii),
            485 => Some(Self::Toascii),
            486 => Some(Self::Setlocale),
            487 => Some(Self::Localeconv),
            488 => Some(Self::Mbstowcs),
            489 => Some(Self::Wcstombs),
            490 => Some(Self::Mbtowc),
            491 => Some(Self::Wctomb),
            492 => Some(Self::Wcslen),
            493 => Some(Self::Wcscpy),
            494 => Some(Self::Wcscmp),
            495 => Some(Self::Atol),
            496 => Some(Self::Atoll),
            497 => Some(Self::Strtoll),
            498 => Some(Self::Fscanf),
            499 => Some(Self::Vsscanf),
            500 => Some(Self::Time),
            501 => Some(Self::Difftime),
            502 => Some(Self::Clock),
            503 => Some(Self::Times),
            504 => Some(Self::Gmtime),
            505 => Some(Self::GmtimeR),
            506 => Some(Self::Localtime),
            507 => Some(Self::LocaltimeR),
            508 => Some(Self::Mktime),
            509 => Some(Self::Asctime),
            510 => Some(Self::AsctimeR),
            511 => Some(Self::Ctime),
            512 => Some(Self::CtimeR),
            513 => Some(Self::Strftime),
            514 => Some(Self::Strptime),
            520 => Some(Self::Mmap),
            521 => Some(Self::Mmap64),
            522 => Some(Self::Munmap),
            523 => Some(Self::Madvise),
            524 => Some(Self::Msync),
            525 => Some(Self::Mremap),
            526 => Some(Self::Mlock),
            527 => Some(Self::Munlock),
            528 => Some(Self::Mlockall),
            529 => Some(Self::Munlockall),
            530 => Some(Self::Mincore),
            540 => Some(Self::AndroidDlopenExt),
            541 => Some(Self::Dladdr),
            542 => Some(Self::Dladdr1),
            543 => Some(Self::AndroidLogAssert),
            544 => Some(Self::AndroidLogBufPrint),
            545 => Some(Self::AndroidLogBufWrite),
            546 => Some(Self::AndroidLogVprint),
            547 => Some(Self::AndroidLogIsLoggable),
            548 => Some(Self::Assert),
            549 => Some(Self::Assert2),
            550 => Some(Self::SystemPropertySet),
            551 => Some(Self::SystemPropertyAreaInit),
            552 => Some(Self::SystemPropertyAdd),
            553 => Some(Self::SystemPropertyUpdate),
            554 => Some(Self::SystemPropertyWait),
            555 => Some(Self::SystemPropertyWaitAny),
            556 => Some(Self::SystemPropertySerial),
            557 => Some(Self::SystemPropertyForeach),
            558 => Some(Self::AndroidSetAbortMessage),
            559 => Some(Self::AndroidGetAbortMessage),
            560 => Some(Self::UnwindRaiseException),
            561 => Some(Self::UnwindForcedUnwind),
            562 => Some(Self::UnwindDeleteException),
            563 => Some(Self::UnwindResume),
            564 => Some(Self::UnwindGetGR),
            565 => Some(Self::UnwindSetGR),
            566 => Some(Self::UnwindGetIP),
            567 => Some(Self::UnwindSetIP),
            568 => Some(Self::AeabiUnwindCppPr0),
            569 => Some(Self::AeabiUnwindCppPr1),
            570 => Some(Self::AeabiUnwindCppPr2),
            571 => Some(Self::CxaBeginCleanup),
            572 => Some(Self::CxaEndCleanup),
            573 => Some(Self::UnwindBacktrace),
            574 => Some(Self::UnwindComplete),
            580 => Some(Self::InetNtop),
            581 => Some(Self::InetPton),
            582 => Some(Self::GaiStrerror),
            583 => Some(Self::Getservbyname),
            584 => Some(Self::Getservbyport),
            585 => Some(Self::Getprotobyname),
            586 => Some(Self::Getprotobynumber),
            587 => Some(Self::Socketpair),
            588 => Some(Self::EpollCreate),
            589 => Some(Self::EpollCreate1),
            590 => Some(Self::EpollCtl),
            591 => Some(Self::EpollWait),
            592 => Some(Self::EpollPwait),
            593 => Some(Self::Pselect),
            594 => Some(Self::Ppoll),
            600 => Some(Self::TimerCreate),
            601 => Some(Self::TimerSettime),
            602 => Some(Self::TimerGettime),
            603 => Some(Self::TimerGetoverrun),
            604 => Some(Self::TimerDelete),
            605 => Some(Self::Sigpending),
            606 => Some(Self::Sigsuspend),
            607 => Some(Self::Sigwait),
            608 => Some(Self::Sigtimedwait),
            609 => Some(Self::Sigwaitinfo),
            620 => Some(Self::Getrlimit),
            621 => Some(Self::Getrlimit64),
            622 => Some(Self::Setrlimit),
            623 => Some(Self::Setrlimit64),
            624 => Some(Self::Prlimit),
            625 => Some(Self::Prlimit64),
            626 => Some(Self::Sysinfo),
            627 => Some(Self::Getpagesize),
            628 => Some(Self::GetNprocs),
            629 => Some(Self::GetNprocsConf),
            630 => Some(Self::Sysconf),
            640 => Some(Self::Symlink),
            641 => Some(Self::Symlinkat),
            642 => Some(Self::Link),
            643 => Some(Self::Linkat),
            644 => Some(Self::Chmod),
            645 => Some(Self::Fchmod),
            646 => Some(Self::Fchmodat),
            647 => Some(Self::Chown),
            648 => Some(Self::Fchown),
            649 => Some(Self::Lchown),
            650 => Some(Self::Fchownat),
            651 => Some(Self::Mknod),
            652 => Some(Self::Mknodat),
            653 => Some(Self::Sync),
            654 => Some(Self::Fsync),
            655 => Some(Self::Fdatasync),
            656 => Some(Self::Pipe2),
            657 => Some(Self::Dup3),
            658 => Some(Self::Statfs),
            659 => Some(Self::Statfs64),
            660 => Some(Self::Fstatfs),
            661 => Some(Self::Fstatfs64),
            662 => Some(Self::Statvfs),
            663 => Some(Self::Fstatvfs),
            670 => Some(Self::Isatty),
            671 => Some(Self::Ttyname),
            672 => Some(Self::TtynameR),
            673 => Some(Self::Tcgetattr),
            674 => Some(Self::Tcsetattr),
            675 => Some(Self::Tcflush),
            676 => Some(Self::Tcsendbreak),
            677 => Some(Self::Tcdrain),
            678 => Some(Self::Tcflow),
            679 => Some(Self::Cfgetispeed),
            680 => Some(Self::Cfgetospeed),
            681 => Some(Self::Cfsetispeed),
            682 => Some(Self::Cfsetospeed),
            683 => Some(Self::Cfmakeraw),
            684 => Some(Self::Ioctl),
            690 => Some(Self::AtraceBeginBody),
            691 => Some(Self::AtraceEndBody),
            692 => Some(Self::AtraceAsyncBeginBody),
            693 => Some(Self::AtraceAsyncEndBody),
            694 => Some(Self::AtraceSetTracingEnabled),
            695 => Some(Self::AtraceInit),
            696 => Some(Self::AtraceIntBody),
            697 => Some(Self::AtraceInt64Body),
            698 => Some(Self::AtraceGetEnabledTags),
            710 => Some(Self::Eventfd),
            711 => Some(Self::EventfdRead),
            712 => Some(Self::EventfdWrite),
            713 => Some(Self::AioRead),
            714 => Some(Self::AioWrite),
            715 => Some(Self::AioError),
            716 => Some(Self::AioReturn),
            717 => Some(Self::AioSuspend),
            718 => Some(Self::AioCancel),
            730 => Some(Self::Capget),
            731 => Some(Self::Capset),
            732 => Some(Self::Getgroups),
            733 => Some(Self::Setgroups),
            734 => Some(Self::Getresuid),
            735 => Some(Self::Getresgid),
            736 => Some(Self::Setresuid),
            737 => Some(Self::Setresgid),
            738 => Some(Self::Setreuid),
            739 => Some(Self::Setregid),
            750 => Some(Self::SchedSetaffinity),
            751 => Some(Self::SchedGetaffinity),
            752 => Some(Self::SchedGetcpu),
            753 => Some(Self::SchedSetscheduler),
            754 => Some(Self::SchedGetscheduler),
            755 => Some(Self::SchedSetparam),
            756 => Some(Self::SchedGetparam),
            757 => Some(Self::SchedGetPriorityMin),
            758 => Some(Self::SchedGetPriorityMax),
            759 => Some(Self::SchedRrGetInterval),
            770 => Some(Self::ShmOpen),
            771 => Some(Self::ShmUnlink),
            772 => Some(Self::MemfdCreate),
            773 => Some(Self::AshmemCreateRegion),
            774 => Some(Self::AshmemSetProtRegion),
            775 => Some(Self::AshmemGetProtRegion),
            776 => Some(Self::AshmemGetSizeRegion),
            777 => Some(Self::AshmemPinRegion),
            778 => Some(Self::AshmemUnpinRegion),
            790 => Some(Self::PthreadSigmask),
            791 => Some(Self::Sigqueue),
            792 => Some(Self::PthreadKill),
            793 => Some(Self::PthreadSetnameNp),
            794 => Some(Self::PthreadGetnameNp),
            795 => Some(Self::PthreadEqual),
            796 => Some(Self::PthreadGetattrNp),
            810 => Some(Self::AndroidMallopt),
            811 => Some(Self::MallocInfo),
            812 => Some(Self::Mallinfo),
            813 => Some(Self::AndroidLogBwrite),
            814 => Some(Self::AndroidLogSecurityBwrite),
            815 => Some(Self::AndroidLogBtwrite),
            830 => Some(Self::MqOpen),
            831 => Some(Self::MqClose),
            832 => Some(Self::MqUnlink),
            833 => Some(Self::MqSend),
            834 => Some(Self::MqReceive),
            835 => Some(Self::MqTimedsend),
            836 => Some(Self::MqTimedreceive),
            837 => Some(Self::MqGetattr),
            838 => Some(Self::MqSetattr),
            850 => Some(Self::IfNametoindex),
            851 => Some(Self::IfIndextoname),
            852 => Some(Self::IfNameindex),
            853 => Some(Self::IfFreenameindex),
            870 => Some(Self::ANativeWindowAcquire),
            871 => Some(Self::ANativeWindowRelease),
            872 => Some(Self::ANativeWindowGetWidth),
            873 => Some(Self::ANativeWindowGetHeight),
            874 => Some(Self::ANativeWindowGetFormat),
            875 => Some(Self::ANativeWindowSetBuffersGeometry),
            876 => Some(Self::ANativeWindowLock),
            877 => Some(Self::ANativeWindowUnlockAndPost),
            890 => Some(Self::AAssetManagerFromJava),
            891 => Some(Self::AAssetManagerOpen),
            892 => Some(Self::AAssetManagerOpenDir),
            893 => Some(Self::AAssetRead),
            894 => Some(Self::AAssetSeek),
            895 => Some(Self::AAssetSeek64),
            896 => Some(Self::AAssetClose),
            897 => Some(Self::AAssetGetLength),
            898 => Some(Self::AAssetGetLength64),
            899 => Some(Self::AAssetGetRemainingLength),
            900 => Some(Self::AAssetGetRemainingLength64),
            901 => Some(Self::AAssetGetBuffer),
            902 => Some(Self::AAssetIsAllocated),
            903 => Some(Self::AAssetDirGetNextFileName),
            904 => Some(Self::AAssetDirRewind),
            905 => Some(Self::AAssetDirClose),
            906 => Some(Self::AConfigurationNew),
            907 => Some(Self::AConfigurationDelete),
            908 => Some(Self::AConfigurationFromAssetManager),
            909 => Some(Self::AConfigurationCopy),
            910 => Some(Self::AConfigurationGetOrientation),
            911 => Some(Self::AConfigurationSetOrientation),
            912 => Some(Self::AConfigurationGetDensity),
            913 => Some(Self::AConfigurationSetDensity),
            914 => Some(Self::AConfigurationGetSdkVersion),
            915 => Some(Self::AConfigurationSetSdkVersion),
            916 => Some(Self::AConfigurationGetScreenSize),
            917 => Some(Self::AConfigurationSetScreenSize),
            918 => Some(Self::AConfigurationGetScreenLong),
            919 => Some(Self::AConfigurationSetScreenLong),
            920 => Some(Self::AConfigurationGetUiModeType),
            921 => Some(Self::AConfigurationSetUiModeType),
            922 => Some(Self::AConfigurationGetLanguage),
            923 => Some(Self::AConfigurationGetCountry),
            924 => Some(Self::AConfigurationSetLanguage),
            925 => Some(Self::AConfigurationSetCountry),
            940 => Some(Self::Regcomp),
            941 => Some(Self::Regexec),
            942 => Some(Self::Regerror),
            943 => Some(Self::Regfree),
            944 => Some(Self::Fnmatch),
            945 => Some(Self::Glob),
            946 => Some(Self::Globfree),
            947 => Some(Self::Wordexp),
            948 => Some(Self::Wordfree),
            960 => Some(Self::Scandir),
            961 => Some(Self::Scandir64),
            962 => Some(Self::Scandirat),
            963 => Some(Self::Alphasort),
            964 => Some(Self::Alphasort64),
            965 => Some(Self::Versionsort),
            966 => Some(Self::Versionsort64),
            967 => Some(Self::Ftw),
            968 => Some(Self::Ftw64),
            969 => Some(Self::Nftw),
            970 => Some(Self::Nftw64),
            971 => Some(Self::Qsort),
            972 => Some(Self::Bsearch),
            980 => Some(Self::Getpwnam),
            981 => Some(Self::Getpwuid),
            982 => Some(Self::GetpwnamR),
            983 => Some(Self::GetpwuidR),
            984 => Some(Self::Getgrnam),
            985 => Some(Self::Getgrgid),
            986 => Some(Self::GetgrnamR),
            987 => Some(Self::GetgrgidR),
            988 => Some(Self::Setpwent),
            989 => Some(Self::Endpwent),
            990 => Some(Self::Getpwent),
            991 => Some(Self::Setgrent),
            992 => Some(Self::Endgrent),
            993 => Some(Self::Getgrent),
            1000 => Some(Self::Getitimer),
            1001 => Some(Self::Setitimer),
            1002 => Some(Self::Alarm),
            1003 => Some(Self::Ualarm),
            1004 => Some(Self::TimerfdCreate),
            1005 => Some(Self::TimerfdSettime),
            1006 => Some(Self::TimerfdGettime),
            1007 => Some(Self::Profil),
            1020 => Some(Self::Fmaf),
            1021 => Some(Self::Fma),
            1022 => Some(Self::Remquof),
            1023 => Some(Self::Remquo),
            1024 => Some(Self::Nextafterf),
            1025 => Some(Self::Nextafter),
            1026 => Some(Self::Nanf),
            1027 => Some(Self::Nan),
            1028 => Some(Self::Fdimf),
            1029 => Some(Self::Fdim),
            1030 => Some(Self::Ilogbf),
            1031 => Some(Self::Ilogb),
            1032 => Some(Self::Logbf),
            1033 => Some(Self::Logb),
            1034 => Some(Self::Scalbnf),
            1035 => Some(Self::Scalbn),
            1036 => Some(Self::Scalblnf),
            1037 => Some(Self::Scalbln),
            1050 => Some(Self::Mbrtowc),
            1051 => Some(Self::Wcrtomb),
            1052 => Some(Self::Mbsrtowcs),
            1053 => Some(Self::Wcsrtombs),
            1054 => Some(Self::Wcsncmp),
            1055 => Some(Self::Wcsncpy),
            1056 => Some(Self::Wmemcpy),
            1057 => Some(Self::Wmemset),
            1058 => Some(Self::Wmemmove),
            1059 => Some(Self::Wmemchr),
            1060 => Some(Self::Wcscat),
            1061 => Some(Self::Wcsncat),
            1062 => Some(Self::Wcschr),
            1063 => Some(Self::Wcsrchr),
            1080 => Some(Self::AThermalAcquireManager),
            1081 => Some(Self::AThermalReleaseManager),
            1082 => Some(Self::AThermalGetCurrentThermalStatus),
            1083 => Some(Self::AThermalRegisterThermalStatusListener),
            1084 => Some(Self::AThermalUnregisterThermalStatusListener),
            1085 => Some(Self::AThermalGetThermalHeadroom),
            1086 => Some(Self::APerformanceHintGetManager),
            1087 => Some(Self::APerformanceHintCreateSession),
            1088 => Some(Self::APerformanceHintUpdateTargetWorkDuration),
            1089 => Some(Self::APerformanceHintReportActualWorkDuration),
            1090 => Some(Self::APerformanceHintCloseSession),
            1100 => Some(Self::ALooperForThread),
            1101 => Some(Self::ALooperPrepare),
            1102 => Some(Self::ALooperAcquire),
            1103 => Some(Self::ALooperRelease),
            1104 => Some(Self::ALooperPollOnce),
            1105 => Some(Self::ALooperPollAll),
            1106 => Some(Self::ALooperWake),
            1107 => Some(Self::ALooperAddFd),
            1108 => Some(Self::ALooperRemoveFd),
            1110 => Some(Self::AChoreographerGetInstance),
            1111 => Some(Self::AChoreographerPostFrameCallback),
            1112 => Some(Self::AChoreographerPostFrameCallbackDelayed),
            1113 => Some(Self::AChoreographerPostFrameCallback64),
            1114 => Some(Self::AChoreographerPostFrameCallbackDelayed64),
            1115 => Some(Self::AChoreographerRegisterRefreshRateCallback),
            1116 => Some(Self::AChoreographerUnregisterRefreshRateCallback),
            1130 => Some(Self::Readv),
            1131 => Some(Self::Writev),
            1132 => Some(Self::Pread),
            1133 => Some(Self::Pwrite),
            1134 => Some(Self::Pread64),
            1135 => Some(Self::Pwrite64),
            1136 => Some(Self::Preadv),
            1137 => Some(Self::Pwritev),
            1138 => Some(Self::PosixFallocate),
            1139 => Some(Self::PosixFallocate64),
            1140 => Some(Self::Fallocate),
            1150 => Some(Self::InotifyInit),
            1151 => Some(Self::InotifyInit1),
            1152 => Some(Self::InotifyAddWatch),
            1153 => Some(Self::InotifyRmWatch),
            1154 => Some(Self::Signalfd),
            1155 => Some(Self::Signalfd4),
            1156 => Some(Self::Eventfd2),
            1170 => Some(Self::ASensorManagerGetInstance),
            1171 => Some(Self::ASensorManagerGetInstanceForPackage),
            1172 => Some(Self::ASensorManagerGetSensorList),
            1173 => Some(Self::ASensorManagerGetDefaultSensor),
            1174 => Some(Self::ASensorManagerGetDefaultSensorEx),
            1175 => Some(Self::ASensorManagerCreateEventQueue),
            1176 => Some(Self::ASensorManagerDestroyEventQueue),
            1177 => Some(Self::ASensorEventQueueEnableSensor),
            1178 => Some(Self::ASensorEventQueueDisableSensor),
            1179 => Some(Self::ASensorEventQueueSetEventRate),
            1180 => Some(Self::ASensorEventQueueHasEvents),
            1181 => Some(Self::ASensorEventQueueGetEvents),
            1182 => Some(Self::ASensorGetName),
            1183 => Some(Self::ASensorGetVendor),
            1184 => Some(Self::ASensorGetType),
            1185 => Some(Self::ASensorGetResolution),
            1186 => Some(Self::ASensorGetMinDelay),
            1200 => Some(Self::Getxattr),
            1201 => Some(Self::Lgetxattr),
            1202 => Some(Self::Fgetxattr),
            1203 => Some(Self::Setxattr),
            1204 => Some(Self::Lsetxattr),
            1205 => Some(Self::Fsetxattr),
            1206 => Some(Self::Listxattr),
            1207 => Some(Self::Llistxattr),
            1208 => Some(Self::Flistxattr),
            1209 => Some(Self::Removexattr),
            1210 => Some(Self::Lremovexattr),
            1211 => Some(Self::Fremovexattr),
            1220 => Some(Self::AHardwareBufferAllocate),
            1221 => Some(Self::AHardwareBufferAcquire),
            1222 => Some(Self::AHardwareBufferRelease),
            1223 => Some(Self::AHardwareBufferDescribe),
            1224 => Some(Self::AHardwareBufferLock),
            1225 => Some(Self::AHardwareBufferUnlock),
            1226 => Some(Self::AHardwareBufferIsSupported),
            1227 => Some(Self::AHardwareBufferLockPlanes),
            1240 => Some(Self::AMediaFormatNew),
            1241 => Some(Self::AMediaFormatDelete),
            1242 => Some(Self::AMediaFormatSetString),
            1243 => Some(Self::AMediaFormatGetString),
            1244 => Some(Self::AMediaFormatSetInt32),
            1245 => Some(Self::AMediaFormatGetInt32),
            1246 => Some(Self::AMediaFormatSetInt64),
            1247 => Some(Self::AMediaFormatGetInt64),
            1248 => Some(Self::AMediaFormatSetFloat),
            1249 => Some(Self::AMediaFormatGetFloat),
            1250 => Some(Self::AMediaFormatToString),
            1251 => Some(Self::AMediaCodecCreateDecoderByType),
            1252 => Some(Self::AMediaCodecCreateEncoderByType),
            1253 => Some(Self::AMediaCodecCreateCodecByName),
            1254 => Some(Self::AMediaCodecDelete),
            1255 => Some(Self::AMediaCodecConfigure),
            1256 => Some(Self::AMediaCodecStart),
            1257 => Some(Self::AMediaCodecStop),
            1258 => Some(Self::AMediaCodecFlush),
            1259 => Some(Self::AMediaCodecDequeueInputBuffer),
            1260 => Some(Self::AMediaCodecGetInputBuffer),
            1261 => Some(Self::AMediaCodecQueueInputBuffer),
            1262 => Some(Self::AMediaCodecDequeueOutputBuffer),
            1263 => Some(Self::AMediaCodecGetOutputBuffer),
            1264 => Some(Self::AMediaCodecReleaseOutputBuffer),
            1265 => Some(Self::AMediaCodecGetOutputFormat),
            1270 => Some(Self::AInputQueueAttachLooper),
            1271 => Some(Self::AInputQueueDetachLooper),
            1272 => Some(Self::AInputQueueHasEvents),
            1273 => Some(Self::AInputQueueGetEvent),
            1274 => Some(Self::AInputQueuePreDispatchEvent),
            1275 => Some(Self::AInputQueueFinishEvent),
            1280 => Some(Self::ANativeActivityFinish),
            1281 => Some(Self::ANativeActivitySetWindowFormat),
            1282 => Some(Self::ANativeActivitySetWindowFlags),
            1283 => Some(Self::ANativeActivityShowSoftInput),
            1284 => Some(Self::ANativeActivityHideSoftInput),
            1290 => Some(Self::Setjmp),
            1291 => Some(Self::Longjmp),
            1292 => Some(Self::SetjmpUnderscore),
            1293 => Some(Self::LongjmpUnderscore),
            1294 => Some(Self::Sigsetjmp),
            1295 => Some(Self::Siglongjmp),
            1296 => Some(Self::Getrandom),
            1297 => Some(Self::Prctl),
            1298 => Some(Self::Statx),
            1299 => Some(Self::ClockGettime64),
            1300 => Some(Self::AeabiMemset),
            1301 => Some(Self::AeabiMemclr),
            1302 => Some(Self::AeabiIdiv),
            1303 => Some(Self::AeabiUidiv),
            1304 => Some(Self::AeabiIdivmod),
            1305 => Some(Self::AeabiUidivmod),
            1306 => Some(Self::AeabiModsi3),
            1307 => Some(Self::AeabiUmodsi3),
            1308 => Some(Self::AeabiF2lz),
            1309 => Some(Self::CxaPureVirtual),
            1310 => Some(Self::Errno),
            1311 => Some(Self::Fwrite),
            1312 => Some(Self::Fopen),
            1313 => Some(Self::Fclose),
            1314 => Some(Self::Fread),
            1315 => Some(Self::Fseek),
            1316 => Some(Self::Ftell),
            1317 => Some(Self::Fflush),
            1318 => Some(Self::Fgetc),
            1319 => Some(Self::Fgets),
            1320 => Some(Self::Fputc),
            1321 => Some(Self::Fputs),
            1322 => Some(Self::Puts),
            1323 => Some(Self::Clearerr),
            1324 => Some(Self::Valloc),
            1325 => Some(Self::Memchr),
            1326 => Some(Self::Mkstemp),
            1327 => Some(Self::Sleep),
            1328 => Some(Self::Arc4random),
            1329 => Some(Self::Lrand48),
            1330 => Some(Self::Srand48),
            1331 => Some(Self::Strcasecmp),
            1332 => Some(Self::Strncasecmp),
            1333 => Some(Self::Strtoull),
            1334 => Some(Self::Bcopy),
            1335 => Some(Self::ObjcInitCxxException),
            1336 => Some(Self::CxaAllocateException),
            1337 => Some(Self::GxxPersonalityV0),
            1338 => Some(Self::CxaCallUnexpected),
            1341 => Some(Self::ExitStub),
            1342 => Some(Self::Rmdir),
            1343 => Some(Self::Utime),
            1345 => Some(Self::WideCharStub),
            1346 => Some(Self::BsdSignal),
            1347 => Some(Self::PthreadSetschedparam),
            1348 => Some(Self::Fdopen),
            1350 => Some(Self::Gethostname),
            1351 => Some(Self::Gethostbyaddr),
            1352 => Some(Self::Crc32),
            1353 => Some(Self::Adler32),
            1354 => Some(Self::Uncompress),
            1355 => Some(Self::Compress),
            1356 => Some(Self::Compress2),
            1357 => Some(Self::CompressBound),
            1358 => Some(Self::InflateInit),
            1359 => Some(Self::InflateInit2),
            1360 => Some(Self::Inflate),
            1361 => Some(Self::InflateReset),
            1362 => Some(Self::InflateEnd),
            1363 => Some(Self::DeflateInit),
            1364 => Some(Self::DeflateInit2),
            1365 => Some(Self::Deflate),
            1366 => Some(Self::DeflateReset),
            1367 => Some(Self::DeflateEnd),
            1368 => Some(Self::Gzopen),
            1369 => Some(Self::Gzread),
            1370 => Some(Self::Gzgets),
            1371 => Some(Self::Gzeof),
            1372 => Some(Self::Gzseek),
            1373 => Some(Self::Gztell),
            1374 => Some(Self::Gzclose),
            1375 => Some(Self::Fpclassifyd),
            1376 => Some(Self::Fpclassifyf),
            1377 => Some(Self::Isinf),
            1378 => Some(Self::Isinff),
            1379 => Some(Self::Isnan),
            1380 => Some(Self::Isnanf),
            1381 => Some(Self::Rint),
            1382 => Some(Self::Rintf),
            1383 => Some(Self::Fmaxf),
            1384 => Some(Self::Fmax),
            1385 => Some(Self::Frexp),
            1386 => Some(Self::Modf),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MediaFormatData {
    pub strings: HashMap<String, (String, GuestAddr)>,
    pub int32s: HashMap<String, i32>,
    pub int64s: HashMap<String, i64>,
    pub floats: HashMap<String, f32>,
    pub debug_str_addr: GuestAddr,
}

#[derive(Debug, Clone)]
pub struct MediaCodecData {
    pub handle: u32,
    pub name: String,
    pub mime_type: String,
    pub is_encoder: bool,
    pub is_started: bool,
    pub format_id: u32,
    pub surface_handle: u32,
    pub input_buffers: Vec<(GuestAddr, usize)>,
    pub output_buffers: Vec<(GuestAddr, usize)>,
    pub input_queue: VecDeque<usize>,
    pub output_queue: VecDeque<(usize, usize, i64, u32)>,
}

#[derive(Debug, Clone)]
pub struct HardwareBufferData {
    pub handle: u32,
    pub refcount: u32,
    pub width: u32,
    pub height: u32,
    pub layers: u32,
    pub format: u32,
    pub usage: u64,
    pub stride: u32,
    pub data_addr: GuestAddr,
    pub byte_size: usize,
    pub is_locked: bool,
}

#[derive(Debug, Clone)]
pub struct AndroidSensorDescriptor {
    pub sensor_id: i32,
    pub sensor_type: i32,
    pub name: String,
    pub vendor: String,
    pub resolution: f32,
    pub min_delay_us: i32,
    pub name_addr: GuestAddr,
    pub vendor_addr: GuestAddr,
}

#[derive(Debug, Clone)]
pub struct RawSensorEvent {
    pub sensor_type: i32,
    pub timestamp_ns: i64,
    pub values: [f32; 3],
}

#[derive(Debug, Clone)]
pub struct SensorEventQueue {
    pub queue_id: u32,
    pub looper_handle: u32,
    pub ident: i32,
    pub callback: u32,
    pub data: u32,
    pub enabled_sensors: HashSet<i32>,
    pub event_rates_us: HashMap<i32, i32>,
    pub events: VecDeque<RawSensorEvent>,
}

#[derive(Debug, Clone)]
pub struct InotifyWatch {
    pub wd: i32,
    pub path: String,
    pub mask: u32,
}

#[derive(Debug, Clone)]
pub struct InotifyEvent {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct InotifyInstance {
    pub flags: i32,
    pub watches: HashMap<i32, InotifyWatch>,
    pub next_wd: i32,
    pub events: VecDeque<InotifyEvent>,
}

#[derive(Debug, Clone)]
pub struct LooperFdRegistration {
    pub fd: i32,
    pub ident: i32,
    pub events: i32,
    pub callback: u32,
    pub data: u32,
}

#[derive(Debug, Clone)]
pub struct AndroidLooper {
    pub handle: u32,
    pub refcount: u32,
    pub allow_non_callbacks: bool,
    pub woken: bool,
    pub fds: HashMap<i32, LooperFdRegistration>,
}

#[derive(Debug, Clone)]
pub struct ChoreographerFrameCallback {
    pub callback: u32,
    pub data: u32,
    pub delay_ms: u32,
    pub is_64: bool,
}

#[derive(Debug, Clone)]
pub struct PerfHintSession {
    pub thread_ids: Vec<i32>,
    pub target_duration_ns: i64,
    pub actual_duration_ns: i64,
}

#[derive(Debug, Clone)]
pub struct AndroidConfiguration {
    pub orientation: i32,
    pub density: i32,
    pub sdk_version: i32,
    pub screen_size: i32,
    pub screen_long: i32,
    pub ui_mode_type: i32,
    pub language: [u8; 4],
    pub country: [u8; 4],
}

impl Default for AndroidConfiguration {
    fn default() -> Self {
        Self {
            orientation: 1,
            density: 320,
            sdk_version: 28,
            screen_size: 2,
            screen_long: 1,
            ui_mode_type: 1,
            language: *b"en\0\0",
            country: *b"US\0\0",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ThreadDescriptor {
    pub id: u32,
    pub start_routine: GuestAddr,
    pub arg: u32,
    pub stack_top: GuestAddr,
    pub tls_ptr: GuestAddr,
    pub retval: Option<u32>,
    pub joined: bool,
}

#[derive(Debug, Clone)]
pub struct PosixTimer {
    pub clockid: u32,
    pub sigev_signo: u32,
    pub interval_sec: u32,
    pub interval_nsec: u32,
    pub value_sec: u32,
    pub value_nsec: u32,
    pub overrun_count: u32,
}

#[derive(Debug, Clone)]
pub struct EpollRegistration {
    pub fd: u32,
    pub events: u32,
    pub data: u64,
}

#[derive(Debug, Clone)]
pub struct LogMessage {
    pub priority: u32,
    pub tag: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtraceEvent {
    Begin(String),
    End,
    AsyncBegin(String, i32),
    AsyncEnd(String, i32),
    Counter(String, i64),
}

/// Provides Bionic C standard library stubs and forwarding for 32-bit guest code
#[derive(Debug, Clone, Default)]
pub struct InputQueueState {
    pub handle: u32,
    pub attached_looper: u32,
    pub ident: i32,
    pub data: u32,
    pub callback: u32,
    pub pending_events: Vec<u32>,
    pub active_events: Vec<u32>,
}

pub struct BionicBridge {
    pub stub_base: GuestAddr,
    pub heap_current: GuestAddr,
    pub heap_limit: GuestAddr,
    pub symbol_table: HashMap<String, GuestAddr>,
    pub logs: Vec<LogMessage>,

    pub rng_seed: u32,
    pub next_thread_id: u32,
    pub current_thread_id: u32,
    pub threads: HashMap<u32, ThreadDescriptor>,
    pub thread_names: HashMap<u32, String>,
    // POSIX Message Queues table: mqdes -> (name, queue of (message_bytes, priority))
    pub mqueue_table: HashMap<u32, (String, VecDeque<(Vec<u8>, u32)>)>,
    pub next_mqdes: u32,
    pub surface_width: u32,
    pub surface_height: u32,
    pub surface_format: u32,
    // Android Asset Manager & Configuration (Stage 86)
    pub asset_handles: HashMap<u32, (Vec<u8>, usize, GuestAddr)>,
    pub next_asset_handle: u32,
    pub asset_dirs: HashMap<u32, (Vec<String>, usize, GuestAddr)>,
    pub next_asset_dir: u32,
    pub asset_store: HashMap<String, Vec<u8>>,
    pub configurations: HashMap<u32, AndroidConfiguration>,
    pub next_config_id: u32,
    // POSIX Regular Expressions (Stage 87)
    pub regex_table: HashMap<u32, CompiledRegex>,
    pub next_regex_handle: u32,
    // User and Group database enumeration state (Stage 89)
    pub pwent_index: usize,
    pub grent_index: usize,
    // Interval timers & TimerFD (Stage 90)
    pub itimers: HashMap<u32, (u32, u32, u32, u32)>,
    pub timerfd_table: HashMap<u32, (u32, u32, u32, u32, u32, u64)>,
    pub next_timerfd: u32,
    pub alarm_remaining: u32,
    // Android Thermal & Performance NDK APIs (Stage 93)
    pub thermal_manager_refcount: u32,
    pub thermal_status: i32,
    pub thermal_headroom: f32,
    pub thermal_listeners: Vec<(u32, u32)>,
    pub perf_sessions: HashMap<u32, PerfHintSession>,
    pub next_perf_session_id: u32,
    // Android Looper & Choreographer NDK APIs (Stage 94)
    pub loopers: HashMap<u32, AndroidLooper>,
    pub choreo_callbacks: Vec<ChoreographerFrameCallback>,
    pub choreo_refresh_callbacks: Vec<(u32, u32)>,
    pub vsync_period_ns: i64,
    // Linux Inotify & Signal FD Subsystem (Stage 96)
    pub inotify_instances: HashMap<u32, InotifyInstance>,
    pub next_inotify_fd: u32,
    pub signalfd_table: HashMap<u32, u64>,
    pub next_signalfd: u32,
    // Android Sensors NDK Subsystem (Stage 97)
    pub sensors: Vec<AndroidSensorDescriptor>,
    pub sensor_queues: HashMap<u32, SensorEventQueue>,
    pub next_sensor_queue_id: u32,
    // Linux Extended Attributes Subsystem (Stage 98)
    pub xattrs: HashMap<String, HashMap<String, Vec<u8>>>,
    // Android Hardware Buffer Subsystem (Stage 99)
    pub hw_buffers: HashMap<u32, HardwareBufferData>,
    pub next_hwbuffer_id: u32,
    // Android InputQueue Subsystem
    pub input_queues: HashMap<u32, InputQueueState>,
    pub next_input_queue_id: u32,
    // Android Media NDK Subsystem (Stage 100)
    pub media_formats: HashMap<u32, MediaFormatData>,
    pub next_media_format_id: u32,
    pub media_codecs: HashMap<u32, MediaCodecData>,
    pub next_media_codec_id: u32,

    pub dso_registry: DsoRegistry,
    pub last_dlerror: Option<String>,
    pub dlerror_addr: GuestAddr,
    pub strerror_addr: GuestAddr,
    pub abort_message: Option<String>,
    pub signal_state: walzer32_rt::signals::SignalState,
    pub properties: crate::property::PropertyStore,
    pub stack_chk_guard_addr: GuestAddr,
    pub stack_chk_failed: bool,
    pub atexit_handlers: Vec<(GuestAddr, u32, GuestAddr)>,
    pub pthread_keys: HashMap<u32, Option<GuestAddr>>,
    pub pthread_specific: HashMap<(u32, u32), u32>,
    pub next_key_id: u32,
    pub env_vars: HashMap<String, String>,
    pub env_addrs: HashMap<String, GuestAddr>,
    pub pid: u32,
    // Socket descriptor table: guest_fd -> (host_family, host_type, is_connected)
    pub socket_fds: HashMap<u32, (i32, i32, bool)>,
    pub host_sockets: HashMap<u32, GuestSocketState>,
    pub fd_aliases: HashMap<u32, u32>,
    pub epoll_fds: HashMap<u32, Vec<EpollRegistration>>,
    pub timers: HashMap<u32, PosixTimer>,
    pub next_timer_id: u32,
    pub rlimits: HashMap<u32, (u64, u64)>,
    pub next_guest_fd: u32,
    pub next_socket_fd: u32,
    // Inlined net buffer for inet_ntoa result
    pub inet_ntoa_addr: GuestAddr,
    pub ttyname_addr: GuestAddr,
    pub atrace_enabled: bool,
    pub atrace_events: Vec<AtraceEvent>,
    // Eventfd descriptor table: guest_fd -> (counter, flags)
    pub eventfd_table: HashMap<u32, (u64, u32)>,
    pub next_eventfd: u32,
    // Pipe descriptor table: guest_read_fd -> guest_write_fd, plus a small in-process buffer
    pub pipe_fds: HashMap<u32, (u32, Vec<u8>)>, // read_fd -> (write_fd, buffer)
    pub next_pipe_fd: u32,
    // Directory handle table: guest_dir_handle -> (vfs_path, entry_index)
    pub dir_handles: std::collections::HashMap<u32, (String, usize)>,
    pub next_dir_handle: u32,
    // Host file streams for stdio (fopen, fread, fwrite, fseek, ftell, fclose)
    pub host_file_streams: std::collections::HashMap<u32, std::fs::File>,
    pub vfs_file_streams: std::collections::HashMap<u32, (std::sync::Arc<Vec<u8>>, usize)>,
    // zlib/gzip streams (keyed by guest z_streamp or gzFile handle)
    pub zlib_inflate_streams: HashMap<u32, crate::bionic_zlib::ZlibInflateStream>,
    pub zlib_deflate_streams: HashMap<u32, crate::bionic_zlib::ZlibDeflateStream>,
    pub gz_streams: HashMap<u32, crate::bionic_zlib::GzStream>,
    pub next_gz_handle: u32,
    pub dso_refcounts: std::collections::HashMap<u32, u32>,
    // strtok internal saved pointer (R0=0 means "continue from saved")
    pub strtok_saved: Option<GuestAddr>,
    pub mmap_current: GuestAddr,
    pub mmap_limit: GuestAddr,
    pub shared_mmap: Option<Arc<AtomicU32>>,
    pub mmap_regions: std::collections::HashMap<u32, usize>,
    pub heap_allocations: HashMap<u32, u32>,
    pub heap_block_sizes: HashMap<u32, u32>,
    pub free_buckets: std::collections::BTreeMap<u32, Vec<u32>>,
    pub vfs: walzer32_rt::vfs::VirtualFileSystem,
    pub cwd: String,
    pub futex: FutexManager,
    pub runtime_mt_enabled: bool,
    pub pending_spawns: Vec<PendingThreadSpawn>,
    pub pending_blocking_op: Option<BlockingBionicOp>,
    pub thread_coordinator: ThreadExitCoordinator,
    pub deferred_dlopen: bool,
    pub pending_dlopen: Option<PendingDlopen>,
    pub stack_addr: GuestAddr,
    pub stack_size: u32,
}

impl BionicBridge {
    pub fn new(stub_base: GuestAddr, heap_start: GuestAddr, heap_size: u32) -> Self {
        let mut bridge = Self {
            stub_base,
            heap_current: heap_start,
            heap_limit: heap_start.add(heap_size),
            symbol_table: HashMap::new(),
            logs: Vec::new(),
            rng_seed: 0x1234_5678,
            next_thread_id: 2,
            current_thread_id: 1,
            threads: HashMap::new(),
            thread_names: HashMap::new(),
            mqueue_table: HashMap::new(),
            next_mqdes: 400,
            surface_width: 1920,
            surface_height: 1080,
            surface_format: 1,
            asset_handles: HashMap::new(),
            next_asset_handle: 500,
            asset_dirs: HashMap::new(),
            next_asset_dir: 600,
            asset_store: HashMap::new(),
            configurations: HashMap::new(),
            next_config_id: 700,
            regex_table: HashMap::new(),
            next_regex_handle: 800,
            pwent_index: 0,
            grent_index: 0,
            itimers: HashMap::new(),
            timerfd_table: HashMap::new(),
            next_timerfd: 350,
            alarm_remaining: 0,
            thermal_manager_refcount: 0,
            thermal_status: 0,
            thermal_headroom: 0.0,
            thermal_listeners: Vec::new(),
            perf_sessions: HashMap::new(),
            next_perf_session_id: 950,
            loopers: HashMap::new(),
            choreo_callbacks: Vec::new(),
            choreo_refresh_callbacks: Vec::new(),
            vsync_period_ns: 16_666_667,
            inotify_instances: HashMap::new(),
            next_inotify_fd: 450,
            signalfd_table: HashMap::new(),
            next_signalfd: 460,
            sensors: vec![
                AndroidSensorDescriptor {
                    sensor_id: 1,
                    sensor_type: 1, // ASENSOR_TYPE_ACCELEROMETER
                    name: "Virtual Accelerometer".to_string(),
                    vendor: "walzer32".to_string(),
                    resolution: 0.001,
                    min_delay_us: 10000,
                    name_addr: stub_base.add(0x9000),
                    vendor_addr: stub_base.add(0x9040),
                },
                AndroidSensorDescriptor {
                    sensor_id: 2,
                    sensor_type: 2, // ASENSOR_TYPE_MAGNETIC_FIELD
                    name: "Virtual Magnetometer".to_string(),
                    vendor: "walzer32".to_string(),
                    resolution: 0.001,
                    min_delay_us: 20000,
                    name_addr: stub_base.add(0x9080),
                    vendor_addr: stub_base.add(0x90C0),
                },
                AndroidSensorDescriptor {
                    sensor_id: 3,
                    sensor_type: 4, // ASENSOR_TYPE_GYROSCOPE
                    name: "Virtual Gyroscope".to_string(),
                    vendor: "walzer32".to_string(),
                    resolution: 0.001,
                    min_delay_us: 10000,
                    name_addr: stub_base.add(0x9100),
                    vendor_addr: stub_base.add(0x9140),
                },
                AndroidSensorDescriptor {
                    sensor_id: 4,
                    sensor_type: 9, // ASENSOR_TYPE_GRAVITY
                    name: "Virtual Gravity".to_string(),
                    vendor: "walzer32".to_string(),
                    resolution: 0.001,
                    min_delay_us: 10000,
                    name_addr: stub_base.add(0x9180),
                    vendor_addr: stub_base.add(0x91C0),
                },
                AndroidSensorDescriptor {
                    sensor_id: 5,
                    sensor_type: 11, // ASENSOR_TYPE_ROTATION_VECTOR
                    name: "Virtual Rotation Vector".to_string(),
                    vendor: "walzer32".to_string(),
                    resolution: 0.001,
                    min_delay_us: 10000,
                    name_addr: stub_base.add(0x9200),
                    vendor_addr: stub_base.add(0x9240),
                },
            ],
            sensor_queues: HashMap::new(),
            next_sensor_queue_id: 750,
            xattrs: HashMap::new(),
            hw_buffers: HashMap::new(),
            next_hwbuffer_id: 850,
            input_queues: HashMap::new(),
            next_input_queue_id: 1,
            media_formats: HashMap::new(),
            next_media_format_id: 650,
            media_codecs: HashMap::new(),
            next_media_codec_id: 880,
            dso_registry: DsoRegistry::new(),
            last_dlerror: None,
            dlerror_addr: stub_base.add(0x3900),
            strerror_addr: stub_base.add(0x3A00),
            abort_message: None,
            signal_state: walzer32_rt::signals::SignalState::new(),
            properties: crate::property::PropertyStore::new(stub_base.add(0x5000), 0x4000),
            stack_chk_guard_addr: stub_base.add(0x3800),
            stack_chk_failed: false,
            atexit_handlers: Vec::new(),
            pthread_keys: HashMap::new(),
            pthread_specific: HashMap::new(),
            next_key_id: 1,
            env_vars: {
                let mut env = HashMap::new();
                env.insert("ANDROID_DATA".to_string(), "/data".to_string());
                env.insert("ANDROID_ROOT".to_string(), "/system".to_string());
                env.insert("PATH".to_string(), "/sbin:/system/sbin:/system/bin:/system/xbin".to_string());
                env.insert("TMPDIR".to_string(), "/data/local/tmp".to_string());
                env.insert("LD_LIBRARY_PATH".to_string(), "/system/lib:/vendor/lib".to_string());
                env
            },
            env_addrs: HashMap::new(),
            pid: 1000,
            socket_fds: HashMap::new(),
            host_sockets: HashMap::new(),
            fd_aliases: HashMap::new(),
            epoll_fds: HashMap::new(),
            timers: HashMap::new(),
            next_timer_id: 1,
            rlimits: {
                let mut m = HashMap::new();
                m.insert(0, (u64::MAX, u64::MAX)); // RLIMIT_CPU
                m.insert(1, (u64::MAX, u64::MAX)); // RLIMIT_FSIZE
                m.insert(2, (u64::MAX, u64::MAX)); // RLIMIT_DATA
                m.insert(3, (8 * 1024 * 1024, 8 * 1024 * 1024)); // RLIMIT_STACK (8 MB)
                m.insert(4, (0, u64::MAX)); // RLIMIT_CORE
                m.insert(5, (u64::MAX, u64::MAX)); // RLIMIT_RSS
                m.insert(6, (1024, 1024)); // RLIMIT_NPROC
                m.insert(7, (1024, 4096)); // RLIMIT_NOFILE
                m.insert(8, (65536, 65536)); // RLIMIT_MEMLOCK
                m.insert(9, (u64::MAX, u64::MAX)); // RLIMIT_AS
                m
            },
            next_guest_fd: 500,
            next_socket_fd: 10, // Guest FDs start at 10 to avoid clash with 0/1/2
            inet_ntoa_addr: stub_base.add(0x3B00),
            ttyname_addr: stub_base.add(0x3C00),
            atrace_enabled: false,
            atrace_events: Vec::new(),
            eventfd_table: HashMap::new(),
            next_eventfd: 300,
            pipe_fds: HashMap::new(),
            next_pipe_fd: 100, // Guest pipe FDs start at 100
            dir_handles: std::collections::HashMap::new(),
            next_dir_handle: 200, // Guest DIR* handles start at 200
            host_file_streams: std::collections::HashMap::new(),
            vfs_file_streams: std::collections::HashMap::new(),
            zlib_inflate_streams: HashMap::new(),
            zlib_deflate_streams: HashMap::new(),
            gz_streams: HashMap::new(),
            next_gz_handle: 0x7A00_0000,
            dso_refcounts: std::collections::HashMap::new(),
            strtok_saved: None,
            mmap_current: GuestAddr::new(0x7800_0000),
            mmap_limit: GuestAddr::new(0xFFFF_F000),
            shared_mmap: None,
            mmap_regions: std::collections::HashMap::new(),
            heap_allocations: HashMap::new(),
            heap_block_sizes: HashMap::new(),
            free_buckets: std::collections::BTreeMap::new(),
            vfs: walzer32_rt::vfs::VirtualFileSystem::new(),
            cwd: "/data/data/com.walzer32.app".to_string(),
            futex: FutexManager::new(),
            runtime_mt_enabled: false,
            pending_spawns: Vec::new(),
            pending_blocking_op: None,
            thread_coordinator: ThreadExitCoordinator::new(),
            deferred_dlopen: false,
            pending_dlopen: None,
            stack_addr: stub_base.add(0xA00_000),
            stack_size: 0x0020_0000,
        };

        bridge.register_known_symbols();
        bridge
    }

    pub fn set_stack(&mut self, addr: GuestAddr, size: u32) {
        self.stack_addr = addr;
        self.stack_size = size;
    }

    pub fn enable_deferred_dlopen(&mut self) {
        self.deferred_dlopen = true;
    }

    pub fn take_pending_dlopen(&mut self) -> Option<PendingDlopen> {
        self.pending_dlopen.take()
    }

    pub fn enable_multithreading(&mut self, futex: FutexManager) {
        self.futex = futex;
        self.runtime_mt_enabled = true;
    }

    pub fn drain_pending_spawns(&mut self) -> Vec<PendingThreadSpawn> {
        std::mem::take(&mut self.pending_spawns)
    }

    pub fn take_blocking_op(&mut self) -> Option<BlockingBionicOp> {
        self.pending_blocking_op.take()
    }

    /// Allocates an aligned buffer from segregated free lists or guest heap/mmap arena
    pub fn alloc_guest_memory(&mut self, size: u32, align: u32, mem: &mut (impl Memory + ?Sized)) -> GuestAddr {
        let align_val = if align.is_power_of_two() && align >= 8 { align } else { 8 };
        let actual_size = size.max(16);
        let bucket_sz = if actual_size <= 65536 {
            actual_size.next_power_of_two()
        } else {
            let Some(rounded) = actual_size.checked_add(0xFFF) else {
                return GuestAddr::new(0);
            };
            rounded & !0xFFF
        };

        // Reuse freed chunk if available
        if let Some(list) = self.free_buckets.get_mut(&bucket_sz) {
            if let Some(pos) = list.iter().rposition(|&p| (p & (align_val - 1)) == 0) {
                let p = list.swap_remove(pos);
                self.heap_allocations.insert(p, size);
                self.heap_block_sizes.insert(p, bucket_sz);
                return GuestAddr::new(p);
            }
        }

        // Allocate from heap if space remains
        let cur = self.heap_current.as_u32();
        let Some(aligned) = cur.checked_add(align_val - 1).map(|p| p & !(align_val - 1)) else {
            return GuestAddr::new(0);
        };
        let ptr = GuestAddr::new(aligned);
        let res_ptr = if aligned.checked_add(bucket_sz).is_some_and(|end| end <= self.heap_limit.as_u32()) {
            self.heap_current = ptr.add(bucket_sz);
            ptr
        } else {
            // mmap reserves whole guest pages. Share the unused slots with the
            // same size class instead of consuming 4 KiB per small allocation.
            let span = bucket_sz.max(4096);
            let Some(p) = self.alloc_mmap_bytes(span, align_val.max(4096), true) else {
                return GuestAddr::new(0);
            };
            if mem.commit_range(p, span as usize).is_err() {
                return GuestAddr::new(0);
            }
            if bucket_sz < span {
                self.free_buckets.entry(bucket_sz).or_default().extend(
                    (1..span / bucket_sz).rev().map(|i| p.as_u32() + i * bucket_sz),
                );
            }
            p
        };

        self.heap_allocations.insert(res_ptr.as_u32(), size);
        self.heap_block_sizes.insert(res_ptr.as_u32(), bucket_sz);
        res_ptr
    }

    /// Releases a previously allocated guest heap buffer back into the segregated free list
    pub fn free_guest_memory(&mut self, ptr: u32) {
        if ptr == 0 {
            return;
        }
        self.heap_allocations.remove(&ptr);
        if let Some(bucket_sz) = self.heap_block_sizes.remove(&ptr) {
            self.free_buckets.entry(bucket_sz).or_default().push(ptr);
        }
    }

    // ARM32 Bionic clients can inline ferror/feof and directly read FILE._flags
    // at byte 12. The stream map key must therefore be a guest pointer.
    fn alloc_stdio_stream(&mut self, mem: &mut impl Memory, mode: &str) -> Result<u32, MemoryError> {
        let ptr = self.alloc_guest_memory(128, 8, mem);
        if ptr.as_u32() == 0 {
            return Ok(0);
        }
        let flags = if mode.contains('+') { 0x10 } else if mode.starts_with('r') { 4 } else { 8 };
        mem.write_bytes(ptr, &[0; 128])?;
        mem.write_u16(ptr.add(12), flags)?;
        mem.write_u16(ptr.add(14), u16::MAX)?; // no raw guest fd
        Ok(ptr.as_u32())
    }

    fn write_errno(&self, mem: &mut (impl Memory + ?Sized), err: u32) {
        let _ = mem.write_u32(self.stub_base.add(0x3820), err);
    }

    fn is_fd_in_use(&self, fd: u32) -> bool {
        fd <= 2
            || self.socket_fds.contains_key(&fd)
            || self.host_sockets.contains_key(&fd)
            || self.epoll_fds.contains_key(&fd)
            || self.pipe_fds.contains_key(&fd)
            || self.pipe_fds.values().any(|(w, _)| *w == fd)
            || self.eventfd_table.contains_key(&fd)
            || self.timerfd_table.contains_key(&fd)
            || self.inotify_instances.contains_key(&fd)
            || self.signalfd_table.contains_key(&fd)
            || self.fd_aliases.contains_key(&fd)
            || self.vfs.open_fds.contains_key(&fd)
            || self.vfs.ashmem_regions.contains_key(&fd)
    }

    /// Allocates a unified guest file descriptor that never collides across
    /// sockets, pipes, epoll, eventfd, timerfd, inotify, signalfd, VFS, or dup aliases.
    pub fn alloc_guest_fd(&mut self) -> u32 {
        let mut candidate = self.next_guest_fd.max(500);
        while self.is_fd_in_use(candidate) {
            candidate = candidate.wrapping_add(1).max(500);
        }
        self.next_guest_fd = candidate.wrapping_add(1).max(500);
        candidate
    }

    #[inline]
    pub fn resolve_fd(&self, mut fd: u32) -> u32 {
        for _ in 0..16 {
            if let Some(&target) = self.fd_aliases.get(&fd) {
                fd = target;
            } else {
                break;
            }
        }
        fd
    }

    fn close_guest_fd(&mut self, fd: u32) -> bool {
        if self.fd_aliases.remove(&fd).is_some() {
            return true;
        }
        let sock_removed = self.socket_fds.remove(&fd).is_some();
        let host_sock_removed = self.host_sockets.remove(&fd).is_some();
        if sock_removed || host_sock_removed {
            return true;
        }
        self.epoll_fds.remove(&fd).is_some()
            || self.pipe_fds.remove(&fd).is_some()
            || self.eventfd_table.remove(&fd).is_some()
            || self.timerfd_table.remove(&fd).is_some()
            || self.inotify_instances.remove(&fd).is_some()
            || self.signalfd_table.remove(&fd).is_some()
            || self.vfs.close(fd).is_ok()
    }

    fn duplicate_guest_fd(&mut self, old_fd: u32, requested_new_fd: Option<u32>) -> u32 {
        let canon = self.resolve_fd(old_fd);
        if let Some(new_fd) = requested_new_fd {
            if old_fd == new_fd || canon == new_fd {
                return new_fd;
            }
            let _ = self.close_guest_fd(new_fd);
        }
        let new_fd = requested_new_fd.unwrap_or_else(|| self.alloc_guest_fd());

        if let Some(sock_state) = self.host_sockets.get(&canon) {
            let cloned = sock_state.try_clone_handle();
            self.socket_fds
                .insert(new_fd, (cloned.domain, cloned.sock_type, cloned.connected));
            self.host_sockets.insert(new_fd, cloned);
        } else if let Some(&info) = self.socket_fds.get(&canon) {
            self.socket_fds.insert(new_fd, info);
        } else {
            self.fd_aliases.insert(new_fd, canon);
        }
        new_fd
    }

    fn check_fd_readiness(&mut self, fd: u32, requested: u32) -> u32 {
        let canon = self.resolve_fd(fd);
        if let Some(sock) = self.host_sockets.get_mut(&canon) {
            return probe_host_socket_readiness(sock, requested);
        }
        if self.socket_fds.contains_key(&canon) {
            return requested & POLLOUT;
        }
        if let Some((_, buf)) = self.pipe_fds.get(&canon) {
            let mut ready = 0u32;
            if !buf.is_empty() && (requested & POLLIN) != 0 {
                ready |= POLLIN;
            }
            return ready;
        }
        if self.pipe_fds.values().any(|(w, _)| *w == canon) {
            return requested & POLLOUT;
        }
        if let Some((counter, _)) = self.eventfd_table.get(&canon) {
            let mut ready = requested & POLLOUT;
            if *counter > 0 && (requested & POLLIN) != 0 {
                ready |= POLLIN;
            }
            return ready;
        }
        if let Some((_, _, _, _, _, exp)) = self.timerfd_table.get(&canon) {
            return if *exp > 0 { requested & POLLIN } else { 0 };
        }
        if let Some(inst) = self.inotify_instances.get(&canon) {
            return if !inst.events.is_empty() {
                requested & POLLIN
            } else {
                0
            };
        }
        if self.signalfd_table.contains_key(&canon) {
            return 0;
        }
        if self.vfs.open_fds.contains_key(&canon) || self.vfs.ashmem_regions.contains_key(&canon) {
            return requested & (POLLIN | POLLOUT);
        }
        if canon == 0 {
            return requested & POLLIN;
        }
        if canon == 1 || canon == 2 {
            return requested & POLLOUT;
        }
        // Synthetic dummy descriptor registered only via epoll_ctl/poll in tests
        requested
    }

    fn write_guest_hostent(
        &mut self,
        mem: &mut (impl Memory + ?Sized),
        host: &str,
        ip: [u8; 4],
    ) -> Result<u32, MemoryError> {
        let name_bytes = host.as_bytes();
        let total = 36 + name_bytes.len() as u32 + 1;
        let base = self.alloc_guest_memory(total, 4, mem);
        if base.as_u32() == 0 {
            return Ok(0);
        }
        // Layout: [0..20]=hostent, [20..28]=addr_list[2], [28..32]=aliases[1], [32..36]=in_addr, [36..]=name
        let list_ptr = base.add(20);
        let aliases_ptr = base.add(28);
        let ip_ptr = base.add(32);
        let name_ptr = base.add(36);

        mem.write_u32(base, name_ptr.as_u32())?;
        mem.write_u32(base.add(4), aliases_ptr.as_u32())?;
        mem.write_u32(base.add(8), AF_INET as u32)?;
        mem.write_u32(base.add(12), 4)?;
        mem.write_u32(base.add(16), list_ptr.as_u32())?;
        mem.write_u32(list_ptr, ip_ptr.as_u32())?;
        mem.write_u32(list_ptr.add(4), 0)?;
        mem.write_u32(aliases_ptr, 0)?;
        mem.write_bytes(ip_ptr, &ip)?;
        mem.write_bytes(name_ptr, name_bytes)?;
        mem.write_u8(name_ptr.add(name_bytes.len() as u32), 0)?;
        Ok(base.as_u32())
    }

    fn step_zstream_guest<F>(
        strm_ptr: u32,
        mem: &mut (impl Memory + ?Sized),
        step_fn: F,
    ) -> Result<i32, MemoryError>
    where
        F: FnOnce(&[u8], &mut [u8]) -> (i32, usize, usize, u32),
    {
        if strm_ptr == 0 {
            return Ok(crate::bionic_zlib::Z_STREAM_ERROR);
        }
        let strm_addr = GuestAddr::new(strm_ptr);
        let (next_in, avail_in, total_in, next_out, avail_out, total_out) =
            crate::bionic_zlib::read_zstream_cursors(mem, strm_addr)?;
        if (avail_in > 0 && next_in == 0) || (avail_out > 0 && next_out == 0) {
            return Ok(crate::bionic_zlib::Z_STREAM_ERROR);
        }

        let in_len = (avail_in as usize).min(16 * 1024 * 1024);
        let out_len = (avail_out as usize).min(16 * 1024 * 1024);
        let mut in_buf = vec![0u8; in_len];
        if in_len > 0 {
            mem.read_bytes(GuestAddr::new(next_in), &mut in_buf)?;
        }
        let mut out_buf = vec![0u8; out_len];

        let (status, consumed, written, adler) = step_fn(&in_buf, &mut out_buf);
        if written > 0 {
            mem.write_bytes(GuestAddr::new(next_out), &out_buf[..written])?;
        }
        crate::bionic_zlib::write_zstream_cursors(
            mem,
            strm_addr,
            next_in.wrapping_add(consumed as u32),
            avail_in.saturating_sub(consumed as u32),
            total_in.wrapping_add(consumed as u32),
            next_out.wrapping_add(written as u32),
            avail_out.saturating_sub(written as u32),
            total_out.wrapping_add(written as u32),
            adler,
        )?;
        Ok(status)
    }

fn log_guest_stdio(is_err: bool, text: &str) {
    let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return;
    }
    #[cfg(target_os = "android")]
    unsafe {
        let prio = if is_err { 5 } else { 4 };
        let tag = b"Walzer32Guest\0".as_ptr() as *const std::os::raw::c_char;
        let msg = std::ffi::CString::new(trimmed.replace('\0', " ")).unwrap_or_default();
        __android_log_print(
            prio,
            tag,
            b"%s\0".as_ptr() as *const std::os::raw::c_char,
            msg.as_ptr(),
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        if is_err {
            eprintln!("[Guest stderr] {}", trimmed);
        } else {
            println!("[Guest stdout] {}", trimmed);
        }
    }
}

    fn read_vfs_or_host_file(&self, path: &str) -> Option<Vec<u8>> {
        let clean = path.trim_start_matches('/');
        self.asset_store
            .get(path)
            .or_else(|| self.asset_store.get(clean))
            .cloned()
            .or_else(|| self.vfs.get_file(path).map(|a| (*a).clone()))
            .or_else(|| self.vfs.get_file(clean).map(|a| (*a).clone()))
            .or_else(|| {
                self.vfs
                    .get_file(&format!("/assets/{}", clean))
                    .map(|a| (*a).clone())
            })
            .or_else(|| {
                self.vfs
                    .get_file(&format!("/android_asset/{}", clean))
                    .map(|a| (*a).clone())
            })
            .or_else(|| std::fs::read(path).ok())
    }

    fn run_poll_fds(
        &mut self,
        fds_ptr: GuestAddr,
        nfds: u32,
        timeout_ms: i32,
        mem: &mut (impl Memory + ?Sized),
    ) -> Result<u32, MemoryError> {
        if fds_ptr.as_u32() == 0 || nfds == 0 || nfds > 4096 {
            return Ok(0);
        }
        let mut entries: Vec<(u32, u16)> = Vec::with_capacity(nfds as usize);
        for i in 0..nfds {
            let slot = fds_ptr.add(i * 8);
            let fd = mem.read_u32(slot)?;
            let events = mem.read_u16(slot.add(4))?;
            entries.push((fd, events));
        }
        let wait_cap = if timeout_ms < 0 {
            Duration::from_millis(200)
        } else {
            Duration::from_millis((timeout_ms as u64).min(5000))
        };
        let deadline = Instant::now() + wait_cap;
        let mut ready_cnt;
        let mut revents_vec = vec![0u16; entries.len()];
        loop {
            ready_cnt = 0;
            for (idx, &(fd, events)) in entries.iter().enumerate() {
                if (fd as i32) < 0 {
                    revents_vec[idx] = 0;
                    continue;
                }
                let mask = self.check_fd_readiness(fd, events as u32) as u16;
                revents_vec[idx] = mask;
                if mask != 0 {
                    ready_cnt += 1;
                }
            }
            if ready_cnt > 0 || timeout_ms == 0 || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        for (idx, &rev) in revents_vec.iter().enumerate() {
            let slot = fds_ptr.add((idx as u32) * 8);
            mem.write_u16(slot.add(6), rev)?;
        }
        Ok(ready_cnt)
    }

    fn run_select_poll(
        &mut self,
        nfds: u32,
        readfds: GuestAddr,
        writefds: GuestAddr,
        exceptfds: GuestAddr,
        timeout_ms: i32,
        mem: &mut (impl Memory + ?Sized),
    ) -> Result<u32, MemoryError> {
        if nfds == 0 || (readfds.as_u32() == 0 && writefds.as_u32() == 0 && exceptfds.as_u32() == 0) {
            return Ok(0);
        }
        let max_fd = nfds.min(1024);
        let words = ((max_fd + 31) / 32) as usize;
        let mut r_in = vec![0u32; words];
        let mut w_in = vec![0u32; words];
        let mut e_in = vec![0u32; words];
        for w in 0..words {
            if readfds.as_u32() != 0 {
                r_in[w] = mem.read_u32(readfds.add((w * 4) as u32))?;
            }
            if writefds.as_u32() != 0 {
                w_in[w] = mem.read_u32(writefds.add((w * 4) as u32))?;
            }
            if exceptfds.as_u32() != 0 {
                e_in[w] = mem.read_u32(exceptfds.add((w * 4) as u32))?;
            }
        }
        let wait_cap = if timeout_ms < 0 {
            Duration::from_millis(200)
        } else {
            Duration::from_millis((timeout_ms as u64).min(5000))
        };
        let deadline = Instant::now() + wait_cap;
        let mut r_out = vec![0u32; words];
        let mut w_out = vec![0u32; words];
        let mut e_out = vec![0u32; words];
        let mut ready_bits;
        loop {
            r_out.fill(0);
            w_out.fill(0);
            e_out.fill(0);
            ready_bits = 0;
            for fd in 0..max_fd {
                let w = (fd / 32) as usize;
                let bit = 1u32 << (fd % 32);
                let mut req = 0u32;
                if (r_in[w] & bit) != 0 { req |= POLLIN; }
                if (w_in[w] & bit) != 0 { req |= POLLOUT; }
                if (e_in[w] & bit) != 0 { req |= POLLERR | POLLHUP; }
                if req == 0 {
                    continue;
                }
                let got = self.check_fd_readiness(fd, req);
                if (r_in[w] & bit) != 0 && (got & POLLIN) != 0 {
                    r_out[w] |= bit;
                    ready_bits += 1;
                }
                if (w_in[w] & bit) != 0 && (got & POLLOUT) != 0 {
                    w_out[w] |= bit;
                    ready_bits += 1;
                }
                if (e_in[w] & bit) != 0 && (got & (POLLERR | POLLHUP)) != 0 {
                    e_out[w] |= bit;
                    ready_bits += 1;
                }
            }
            if ready_bits > 0 || timeout_ms == 0 || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        for w in 0..words {
            if readfds.as_u32() != 0 {
                mem.write_u32(readfds.add((w * 4) as u32), r_out[w])?;
            }
            if writefds.as_u32() != 0 {
                mem.write_u32(writefds.add((w * 4) as u32), w_out[w])?;
            }
            if exceptfds.as_u32() != 0 {
                mem.write_u32(exceptfds.add((w * 4) as u32), e_out[w])?;
            }
        }
        Ok(ready_bits)
    }

    fn socket_send_bytes(
        &mut self,
        fd: u32,
        data: &[u8],
        dest: Option<SocketAddr>,
        mem: &mut (impl Memory + ?Sized),
    ) -> i32 {
        let canon = self.resolve_fd(fd);
        let peer_target = match self.host_sockets.get_mut(&canon) {
            Some(sock) => match &mut sock.backing {
                HostSocketBacking::TcpStream(stream) => {
                    return match stream.write(data) {
                        Ok(n) => n as i32,
                        Err(e) => {
                            let err = io_error_to_errno(&e);
                            sock.so_error = err;
                            self.write_errno(mem, err);
                            -1
                        }
                    };
                }
                HostSocketBacking::UdpSocket(udp) => {
                    let res = if let Some(addr) = dest {
                        udp.send_to(data, addr)
                    } else {
                        udp.send(data)
                    };
                    return match res {
                        Ok(n) => n as i32,
                        Err(e) => {
                            let err = io_error_to_errno(&e);
                            sock.so_error = err;
                            self.write_errno(mem, err);
                            -1
                        }
                    };
                }
                HostSocketBacking::SyntheticConnected { peer_fd, .. } => *peer_fd,
                HostSocketBacking::Unconnected => {
                    if let Some(addr) = dest
                        && sock.sock_type == SOCK_DGRAM
                    {
                        let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                        match UdpSocket::bind(bind_addr) {
                            Ok(udp) => {
                                let _ = udp.set_nonblocking(sock.nonblocking);
                                let res = udp.send_to(data, addr);
                                sock.backing = HostSocketBacking::UdpSocket(udp);
                                return match res {
                                    Ok(n) => n as i32,
                                    Err(e) => {
                                        let err = io_error_to_errno(&e);
                                        sock.so_error = err;
                                        self.write_errno(mem, err);
                                        -1
                                    }
                                };
                            }
                            Err(e) => {
                                self.write_errno(mem, io_error_to_errno(&e));
                                return -1;
                            }
                        }
                    }
                    return data.len() as i32;
                }
                HostSocketBacking::TcpListener(_) => {
                    self.write_errno(mem, 107); // ENOTCONN
                    return -1;
                }
            },
            None if self.socket_fds.contains_key(&canon) => return data.len() as i32,
            None => {
                self.write_errno(mem, 9); // EBADF
                return -1;
            }
        };
        if let Some(pfd) = peer_target {
            if let Some(peer) = self.host_sockets.get_mut(&pfd)
                && let HostSocketBacking::SyntheticConnected { ref mut rx_buf, .. } = peer.backing
            {
                rx_buf.extend(data);
            }
            data.len() as i32
        } else {
            data.len() as i32
        }
    }

    fn socket_recv_bytes(
        &mut self,
        fd: u32,
        max_len: usize,
        mem: &mut (impl Memory + ?Sized),
    ) -> Result<(i32, Vec<u8>, Option<SocketAddr>), MemoryError> {
        let canon = self.resolve_fd(fd);
        let Some(sock) = self.host_sockets.get_mut(&canon) else {
            if self.socket_fds.contains_key(&canon) {
                return Ok((0, Vec::new(), None));
            }
            self.write_errno(mem, 9);
            return Ok((-1, Vec::new(), None));
        };
        match &mut sock.backing {
            HostSocketBacking::TcpStream(stream) => {
                let mut buf = vec![0u8; max_len];
                match stream.read(&mut buf) {
                    Ok(n) => {
                        buf.truncate(n);
                        Ok((n as i32, buf, stream.peer_addr().ok()))
                    }
                    Err(e) => {
                        let err = io_error_to_errno(&e);
                        sock.so_error = err;
                        self.write_errno(mem, err);
                        Ok((-1, Vec::new(), None))
                    }
                }
            }
            HostSocketBacking::UdpSocket(udp) => {
                let mut buf = vec![0u8; max_len];
                match udp.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        buf.truncate(n);
                        Ok((n as i32, buf, Some(src)))
                    }
                    Err(e) => {
                        let err = io_error_to_errno(&e);
                        sock.so_error = err;
                        self.write_errno(mem, err);
                        Ok((-1, Vec::new(), None))
                    }
                }
            }
            HostSocketBacking::SyntheticConnected { rx_buf, .. } => {
                if rx_buf.is_empty() {
                    if sock.nonblocking {
                        self.write_errno(mem, 11); // EAGAIN
                        return Ok((-1, Vec::new(), None));
                    }
                    return Ok((0, Vec::new(), None));
                }
                let n = max_len.min(rx_buf.len());
                let out: Vec<u8> = rx_buf.drain(..n).collect();
                Ok((n as i32, out, None))
            }
            HostSocketBacking::Unconnected => Ok((0, Vec::new(), None)),
            HostSocketBacking::TcpListener(_) => {
                self.write_errno(mem, 107);
                Ok((-1, Vec::new(), None))
            }
        }
    }

    /// Allocates an aligned buffer from the guest heap, returning GuestAddr(0) on OOM
    /// Atomically reserves a bounded `[base, limit)` mmap region synchronized with `shared_mmap` if linked.
    pub fn alloc_mmap_bytes(
        &mut self,
        size: u32,
        align: u32,
        page_align_len: bool,
    ) -> Option<GuestAddr> {
        if size == 0 {
            return None;
        }
        let align_mask = align.max(8).checked_next_power_of_two()?.wrapping_sub(1);
        let limit = self.mmap_limit.as_u32();
        let alloc_len = if page_align_len {
            size.checked_add(0xFFF)? & !0xFFF
        } else {
            size
        };
        if let Some(cursor) = &self.shared_mmap {
            let mut allocated = None;
            let local_cur = self.mmap_current.as_u32();
            let res = cursor.try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                let start = cur.max(local_cur).checked_add(align_mask)? & !align_mask;
                let end = start.checked_add(alloc_len)?;
                let next_cur = end.checked_add(0xFFF)? & !0xFFF;
                if next_cur > limit {
                    return None;
                }
                allocated = Some((start, next_cur));
                Some(next_cur)
            });
            if res.is_ok() {
                if let Some((start, next_cur)) = allocated {
                    self.mmap_current = GuestAddr::new(next_cur);
                    return Some(GuestAddr::new(start));
                }
            }
            return None;
        }

        let start = self.mmap_current.as_u32().checked_add(align_mask)? & !align_mask;
        let end = start.checked_add(alloc_len)?;
        let next_cur = end.checked_add(0xFFF)? & !0xFFF;
        if next_cur > limit {
            return None;
        }
        self.mmap_current = GuestAddr::new(next_cur);
        Some(GuestAddr::new(start))
    }

    fn current_mmap_cursor(&self) -> u32 {
        let local = self.mmap_current.as_u32();
        self.shared_mmap
            .as_ref()
            .map(|c| c.load(Ordering::SeqCst).max(local))
            .unwrap_or(local)
    }

    fn advance_mmap_cursor(&mut self, min_end: u32) {
        if min_end > self.mmap_current.as_u32() {
            self.mmap_current = GuestAddr::new(min_end);
        }
        if let Some(cursor) = &self.shared_mmap {
            cursor.fetch_max(min_end, Ordering::SeqCst);
        }
    }

    pub fn heap_alloc(&mut self, size: u32) -> GuestAddr {
        let align_size = (size + 7) & !7;
        if self.heap_current.add(align_size) <= self.heap_limit {
            let ptr = self.heap_current;
            self.heap_current = self.heap_current.add(align_size);
            ptr
        } else {
            self.alloc_mmap_bytes(align_size, 0x1000, true)
                .unwrap_or(GuestAddr::new(0))
        }
    }

    /// Sets the base guest address for dynamic anonymous mmap allocations
    pub fn set_mmap_current(&mut self, addr: GuestAddr) {
        self.mmap_current = addr;
        if let Some(cursor) = &self.shared_mmap {
            cursor.store(addr.as_u32(), Ordering::SeqCst);
        }
    }

    /// Sets bounded `[base, limit)` range for anonymous mmap and heap spill allocations.
    pub fn set_mmap_bounds(&mut self, base: GuestAddr, limit: GuestAddr) {
        self.mmap_limit = limit;
        self.set_mmap_current(base);
    }

    /// Attaches a shared atomic mmap cursor shared with `DbtEngine` (`SYS_mmap2`) so Bionic heap/mmap and raw syscalls never overlap.
    pub fn set_shared_mmap(&mut self, cursor: Arc<AtomicU32>) {
        let cur = cursor.load(Ordering::SeqCst);
        if cur >= self.mmap_current.as_u32() {
            self.mmap_current = GuestAddr::new(cur);
        } else {
            cursor.store(self.mmap_current.as_u32(), Ordering::SeqCst);
        }
        self.shared_mmap = Some(cursor);
    }

    /// Registers a loaded DSO into the in-process linker registry
    pub fn register_library(&mut self, lib: walzer32_elf::LoadedLibrary) -> u32 {
        let handle = self.dso_registry.register(lib);
        self.dso_refcounts.insert(handle, 1);
        handle
    }

    fn register_known_symbols(&mut self) {
        let funcs = [
            ("__android_log_print", BionicFuncId::AndroidLogPrint),
            ("__android_log_write", BionicFuncId::AndroidLogWrite),
            ("malloc", BionicFuncId::Malloc),
            ("free", BionicFuncId::Free),
            ("calloc", BionicFuncId::Calloc),
            ("realloc", BionicFuncId::Realloc),
            ("memcpy", BionicFuncId::Memcpy),
            ("memset", BionicFuncId::Memset),
            ("memcmp", BionicFuncId::Memcmp),
            ("strlen", BionicFuncId::Strlen),
            ("strcmp", BionicFuncId::Strcmp),
            ("strcpy", BionicFuncId::Strcpy),
            ("abort", BionicFuncId::Abort),
            ("pthread_create", BionicFuncId::PthreadCreate),
            ("pthread_join", BionicFuncId::PthreadJoin),
            ("pthread_self", BionicFuncId::PthreadSelf),
            ("pthread_exit", BionicFuncId::PthreadExit),
            ("pthread_mutex_init", BionicFuncId::PthreadMutexInit),
            ("pthread_mutex_lock", BionicFuncId::PthreadMutexLock),
            ("pthread_mutex_trylock", BionicFuncId::PthreadMutexTrylock),
            ("pthread_mutex_unlock", BionicFuncId::PthreadMutexUnlock),
            ("pthread_mutex_destroy", BionicFuncId::PthreadMutexDestroy),
            ("pthread_once", BionicFuncId::PthreadOnce),
            ("__aeabi_read_tp", BionicFuncId::AeabiReadTp),
            ("mprotect", BionicFuncId::Mprotect),

            // libm math intrinsics (Single-precision f32)
            ("sinf", BionicFuncId::Sinf),
            ("cosf", BionicFuncId::Cosf),
            ("tanf", BionicFuncId::Tanf),
            ("atan2f", BionicFuncId::Atan2f),
            ("sqrtf", BionicFuncId::Sqrtf),
            ("powf", BionicFuncId::Powf),
            ("expf", BionicFuncId::Expf),
            ("logf", BionicFuncId::Logf),
            ("floorf", BionicFuncId::Floorf),
            ("ceilf", BionicFuncId::Ceilf),
            ("fabsf", BionicFuncId::Fabsf),

            // libm math intrinsics (Double-precision f64)
            ("sin", BionicFuncId::Sin),
            ("cos", BionicFuncId::Cos),
            ("tan", BionicFuncId::Tan),
            ("atan2", BionicFuncId::Atan2),
            ("sqrt", BionicFuncId::Sqrt),
            ("pow", BionicFuncId::Pow),
            ("exp", BionicFuncId::Exp),
            ("log", BionicFuncId::Log),
            ("floor", BionicFuncId::Floor),
            ("ceil", BionicFuncId::Ceil),
            ("fabs", BionicFuncId::Fabs),

            // Dynamic Linking (libdl)
            ("dlopen", BionicFuncId::Dlopen),
            ("dlsym", BionicFuncId::Dlsym),
            ("dlclose", BionicFuncId::Dlclose),
            ("dlerror", BionicFuncId::Dlerror),

            // Signal Handling (POSIX / Bionic)
            ("sigaction", BionicFuncId::Sigaction),
            ("sigprocmask", BionicFuncId::Sigprocmask),
            ("sigaltstack", BionicFuncId::Sigaltstack),
            ("raise", BionicFuncId::Raise),
            ("__rt_sigreturn", BionicFuncId::RtSigreturn),

            // System Properties
            ("__system_property_get", BionicFuncId::SystemPropertyGet),
            ("__system_property_find", BionicFuncId::SystemPropertyFind),
            ("__system_property_read", BionicFuncId::SystemPropertyRead),

            // Additional C runtime & Memory
            ("memmove", BionicFuncId::Memmove),
            ("strncmp", BionicFuncId::Strncmp),
            ("strncpy", BionicFuncId::Strncpy),
            ("strcat", BionicFuncId::Strcat),
            ("strncat", BionicFuncId::Strncat),
            ("strchr", BionicFuncId::Strchr),
            ("strrchr", BionicFuncId::Strrchr),
            ("strstr", BionicFuncId::Strstr),
            ("strtol", BionicFuncId::Strtol),
            ("strtoul", BionicFuncId::Strtoul),
            ("atoi", BionicFuncId::Atoi),
            ("snprintf", BionicFuncId::Snprintf),
            ("sprintf", BionicFuncId::Sprintf),

            // POSIX Timing
            ("clock_gettime", BionicFuncId::ClockGettime),
            ("gettimeofday", BionicFuncId::Gettimeofday),

            // C++ ABI & Stack Protector
            ("__cxa_atexit", BionicFuncId::CxaAtexit),
            ("__cxa_finalize", BionicFuncId::CxaFinalize),
            ("__stack_chk_fail", BionicFuncId::StackChkFail),

            // Thread-Local Storage Keys
            ("pthread_key_create", BionicFuncId::PthreadKeyCreate),
            ("pthread_key_delete", BionicFuncId::PthreadKeyDelete),
            ("pthread_setspecific", BionicFuncId::PthreadSetspecific),
            ("pthread_getspecific", BionicFuncId::PthreadGetspecific),

            // Condition Variables
            ("pthread_cond_init", BionicFuncId::PthreadCondInit),
            ("pthread_cond_wait", BionicFuncId::PthreadCondWait),
            ("pthread_cond_timedwait", BionicFuncId::PthreadCondTimedwait),
            ("pthread_cond_signal", BionicFuncId::PthreadCondSignal),
            ("pthread_cond_broadcast", BionicFuncId::PthreadCondBroadcast),
            ("pthread_cond_destroy", BionicFuncId::PthreadCondDestroy),

            // Read-Write Locks
            ("pthread_rwlock_init", BionicFuncId::PthreadRwlockInit),
            ("pthread_rwlock_rdlock", BionicFuncId::PthreadRwlockRdlock),
            ("pthread_rwlock_wrlock", BionicFuncId::PthreadRwlockWrlock),
            ("pthread_rwlock_unlock", BionicFuncId::PthreadRwlockUnlock),
            ("pthread_rwlock_destroy", BionicFuncId::PthreadRwlockDestroy),

            // Process & Thread Identity
            ("getpid", BionicFuncId::Getpid),
            ("gettid", BionicFuncId::Gettid),
            ("getuid", BionicFuncId::Getuid),
            ("geteuid", BionicFuncId::Geteuid),
            ("getgid", BionicFuncId::Getgid),
            ("getegid", BionicFuncId::Getegid),

            // Environment & Scheduling
            ("getenv", BionicFuncId::Getenv),
            ("setenv", BionicFuncId::Setenv),
            ("sched_yield", BionicFuncId::SchedYield),
            ("nanosleep", BionicFuncId::Nanosleep),
            ("usleep", BionicFuncId::Usleep),

            // POSIX Semaphores
            ("sem_init", BionicFuncId::SemInit),
            ("sem_wait", BionicFuncId::SemWait),
            ("sem_trywait", BionicFuncId::SemTrywait),
            ("sem_timedwait", BionicFuncId::SemTrywait),
            ("sem_post", BionicFuncId::SemPost),
            ("sem_getvalue", BionicFuncId::SemGetvalue),
            ("sem_destroy", BionicFuncId::SemDestroy),

            // Thread & Mutex Attributes & Detach
            ("pthread_attr_init", BionicFuncId::PthreadAttrInit),
            ("pthread_attr_destroy", BionicFuncId::PthreadAttrDestroy),
            ("pthread_attr_setstacksize", BionicFuncId::PthreadAttrSetstacksize),
            ("pthread_attr_getstacksize", BionicFuncId::PthreadAttrGetstacksize),
            ("pthread_attr_setdetachstate", BionicFuncId::PthreadAttrSetdetachstate),
            ("pthread_detach", BionicFuncId::PthreadDetach),
            ("pthread_mutexattr_init", BionicFuncId::PthreadMutexattrInit),
            ("pthread_mutexattr_destroy", BionicFuncId::PthreadMutexattrDestroy),
            ("pthread_mutexattr_settype", BionicFuncId::PthreadMutexattrSettype),

            // Exception Unwinding & Error Strings
            ("__gnu_Unwind_Find_exidx", BionicFuncId::GnuUnwindFindExidx),
            ("strerror", BionicFuncId::Strerror),
            ("strerror_r", BionicFuncId::StrerrorR),

            // Dynamic Linker Iteration
            ("dl_iterate_phdr", BionicFuncId::DlIteratePhdr),

            // Atomic Builtins
            ("__atomic_fetch_add_4", BionicFuncId::AtomicFetchAdd4),
            ("__atomic_fetch_sub_4", BionicFuncId::AtomicFetchSub4),
            ("__atomic_fetch_and_4", BionicFuncId::AtomicFetchAnd4),
            ("__atomic_fetch_or_4", BionicFuncId::AtomicFetchOr4),
            ("__atomic_fetch_xor_4", BionicFuncId::AtomicFetchXor4),
            ("__atomic_load_4", BionicFuncId::AtomicLoad4),
            ("__atomic_store_4", BionicFuncId::AtomicStore4),
            ("__atomic_compare_exchange_4", BionicFuncId::AtomicCompareExchange4),
            ("__atomic_exchange_4", BionicFuncId::AtomicExchange4),
            ("__sync_val_compare_and_swap_4", BionicFuncId::SyncValCompareAndSwap4),
            ("__sync_bool_compare_and_swap_4", BionicFuncId::SyncBoolCompareAndSwap4),
            ("__sync_fetch_and_add_4", BionicFuncId::SyncFetchAndAdd4),
            ("__sync_fetch_and_sub_4", BionicFuncId::SyncFetchAndSub4),

            // POSIX Sockets
            ("socket", BionicFuncId::Socket),
            ("connect", BionicFuncId::SocketConnect),
            ("bind", BionicFuncId::SocketBind),
            ("listen", BionicFuncId::SocketListen),
            ("accept", BionicFuncId::SocketAccept),
            ("send", BionicFuncId::SocketSend),
            ("recv", BionicFuncId::SocketRecv),
            ("sendto", BionicFuncId::SocketSendto),
            ("recvfrom", BionicFuncId::SocketRecvfrom),
            ("shutdown", BionicFuncId::SocketShutdown),
            ("close", BionicFuncId::SocketClose),
            ("getsockname", BionicFuncId::SocketGetSockname),
            ("getpeername", BionicFuncId::SocketGetPeername),
            ("setsockopt", BionicFuncId::SocketSetsockopt),
            ("getsockopt", BionicFuncId::SocketGetsockopt),
            ("htons", BionicFuncId::Htons),
            ("htonl", BionicFuncId::Htonl),
            ("ntohs", BionicFuncId::Ntohs),
            ("ntohl", BionicFuncId::Ntohl),
            ("inet_aton", BionicFuncId::InetAton),
            ("inet_ntoa", BionicFuncId::InetNtoa),
            ("pipe", BionicFuncId::Pipe),
            ("read", BionicFuncId::Read),
            ("write", BionicFuncId::Write),
            ("malloc_usable_size", BionicFuncId::MallocUsableSize),
            ("memalign", BionicFuncId::Memalign),
            ("posix_memalign", BionicFuncId::PosixMemalign),
            ("pthread_barrier_init", BionicFuncId::PthreadBarrierInit),
            ("pthread_barrier_wait", BionicFuncId::PthreadBarrierWait),
            ("pthread_barrier_destroy", BionicFuncId::PthreadBarrierDestroy),
            ("clock_nanosleep", BionicFuncId::ClockNanosleep),
            ("dup", BionicFuncId::Dup),
            ("dup2", BionicFuncId::Dup2),
            ("fcntl", BionicFuncId::Fcntl),
            ("select", BionicFuncId::Select),
            ("poll", BionicFuncId::Poll),
            ("getaddrinfo", BionicFuncId::Getaddrinfo),
            ("freeaddrinfo", BionicFuncId::Freeaddrinfo),
            ("getnameinfo", BionicFuncId::Getnameinfo),
            ("gethostbyname", BionicFuncId::Gethostbyname),
            ("gethostbyname_r", BionicFuncId::GethostbynameR),
            ("getifaddrs", BionicFuncId::Getifaddrs),
            ("freeifaddrs", BionicFuncId::Freeifaddrs),
            ("setsid", BionicFuncId::Setsid),
            ("getpgrp", BionicFuncId::Getpgrp),
            ("setpgid", BionicFuncId::Setpgid),
            ("open", BionicFuncId::Open),
            ("openat", BionicFuncId::Openat),
            ("lseek", BionicFuncId::Lseek),
            ("lseek64", BionicFuncId::Lseek64),
            ("stat", BionicFuncId::Stat),
            ("stat64", BionicFuncId::Stat64),
            ("fstat", BionicFuncId::Fstat),
            ("fstat64", BionicFuncId::Fstat64),
            ("lstat", BionicFuncId::Lstat),
            ("lstat64", BionicFuncId::Lstat64),
            ("fstatat", BionicFuncId::Fstatat),
            ("fstatat64", BionicFuncId::Fstatat),
            ("access", BionicFuncId::Access),
            ("faccessat", BionicFuncId::Faccessat),
            ("mkdir", BionicFuncId::Mkdir),
            ("mkdirat", BionicFuncId::Mkdirat),
            ("unlink", BionicFuncId::Unlink),
            ("unlinkat", BionicFuncId::Unlinkat),
            ("getcwd", BionicFuncId::Getcwd),
            ("chdir", BionicFuncId::Chdir),
            ("readlink", BionicFuncId::Readlink),
            ("readlinkat", BionicFuncId::Readlinkat),
            ("rename", BionicFuncId::Rename),
            ("renameat", BionicFuncId::Renameat),
            ("ftruncate", BionicFuncId::Ftruncate),
            ("ftruncate64", BionicFuncId::Ftruncate64),
            ("atanf", BionicFuncId::Atanf),
            ("asinf", BionicFuncId::Asinf),
            ("acosf", BionicFuncId::Acosf),
            ("sinhf", BionicFuncId::Sinhf),
            ("coshf", BionicFuncId::Coshf),
            ("tanhf", BionicFuncId::Tanhf),
            ("log10f", BionicFuncId::Log10f),
            ("log2f", BionicFuncId::Log2f),
            ("exp2f", BionicFuncId::Exp2f),
            ("fmodf", BionicFuncId::Fmodf),
            ("roundf", BionicFuncId::Roundf),
            ("truncf", BionicFuncId::Truncf),
            ("hypotf", BionicFuncId::Hypotf),
            ("copysignf", BionicFuncId::Copysignf),
            ("cbrtf", BionicFuncId::Cbrtf),
            ("ldexpf", BionicFuncId::Ldexpf),
            ("atan", BionicFuncId::Atan),
            ("asin", BionicFuncId::Asin),
            ("acos", BionicFuncId::Acos),
            ("sinh", BionicFuncId::Sinh),
            ("cosh", BionicFuncId::Cosh),
            ("tanh", BionicFuncId::Tanh),
            ("log10", BionicFuncId::Log10),
            ("log2", BionicFuncId::Log2),
            ("exp2", BionicFuncId::Exp2),
            ("fmod", BionicFuncId::Fmod),
            ("round", BionicFuncId::Round),
            ("trunc", BionicFuncId::Trunc),
            ("hypot", BionicFuncId::Hypot),
            ("copysign", BionicFuncId::Copysign),
            ("cbrt", BionicFuncId::Cbrt),
            ("ldexp", BionicFuncId::Ldexp),
            ("opendir",   BionicFuncId::Opendir),
            ("closedir",  BionicFuncId::Closedir),
            ("readdir",   BionicFuncId::Readdir),
            ("readdir64", BionicFuncId::Readdir64),
            ("fdopendir", BionicFuncId::Fdopendir),
            ("dirfd",     BionicFuncId::Dirfd),
            ("rewinddir", BionicFuncId::Rewinddir),
            ("telldir",   BionicFuncId::Telldir),
            ("seekdir",   BionicFuncId::Seekdir),
            ("printf",    BionicFuncId::Printf),
            ("fprintf",   BionicFuncId::Fprintf),
            ("sscanf",    BionicFuncId::Sscanf),
            ("vsscanf",   BionicFuncId::Vsscanf),
            ("vprintf",   BionicFuncId::Vprintf),
            ("vfprintf",  BionicFuncId::Vfprintf),
            ("vsprintf",  BionicFuncId::Vsprintf),
            ("vsnprintf", BionicFuncId::Vsnprintf),
            ("asprintf",  BionicFuncId::Asprintf),
            ("vasprintf", BionicFuncId::Vasprintf),
            ("strtof",    BionicFuncId::Strtof),
            ("strtod",    BionicFuncId::Strtod),
            ("strtold",   BionicFuncId::Strtold),
            ("strdup",    BionicFuncId::Strdup),
            ("strndup",   BionicFuncId::Strndup),
            ("strtok",    BionicFuncId::Strtok),
            ("strtok_r",  BionicFuncId::StrtokR),
            ("strpbrk",   BionicFuncId::Strpbrk),
            ("strcspn",   BionicFuncId::Strcspn),
            ("strspn",    BionicFuncId::Strspn),
            ("memmem",    BionicFuncId::Memmem),
            ("isalnum",   BionicFuncId::Isalnum),
            ("isalpha",   BionicFuncId::Isalpha),
            ("isblank",   BionicFuncId::Isblank),
            ("iscntrl",   BionicFuncId::Iscntrl),
            ("isdigit",   BionicFuncId::Isdigit),
            ("isgraph",   BionicFuncId::Isgraph),
            ("islower",   BionicFuncId::Islower),
            ("isprint",   BionicFuncId::Isprint),
            ("ispunct",   BionicFuncId::Ispunct),
            ("isspace",   BionicFuncId::Isspace),
            ("isupper",   BionicFuncId::Isupper),
            ("isxdigit",  BionicFuncId::Isxdigit),
            ("tolower",   BionicFuncId::Tolower),
            ("toupper",   BionicFuncId::Toupper),
            ("isascii",   BionicFuncId::Isascii),
            ("toascii",   BionicFuncId::Toascii),
            ("setlocale", BionicFuncId::Setlocale),
            ("localeconv", BionicFuncId::Localeconv),
            ("mbstowcs",  BionicFuncId::Mbstowcs),
            ("wcstombs",  BionicFuncId::Wcstombs),
            ("mbtowc",    BionicFuncId::Mbtowc),
            ("wctomb",    BionicFuncId::Wctomb),
            ("wcslen",    BionicFuncId::Wcslen),
            ("wcscpy",    BionicFuncId::Wcscpy),
            ("wcscmp",      BionicFuncId::Wcscmp),
            ("time",        BionicFuncId::Time),
            ("difftime",    BionicFuncId::Difftime),
            ("clock",       BionicFuncId::Clock),
            ("times",       BionicFuncId::Times),
            ("gmtime",      BionicFuncId::Gmtime),
            ("gmtime_r",    BionicFuncId::GmtimeR),
            ("localtime",   BionicFuncId::Localtime),
            ("localtime_r", BionicFuncId::LocaltimeR),
            ("mktime",      BionicFuncId::Mktime),
            ("asctime",     BionicFuncId::Asctime),
            ("asctime_r",   BionicFuncId::AsctimeR),
            ("ctime",       BionicFuncId::Ctime),
            ("ctime_r",     BionicFuncId::CtimeR),
            ("strftime",    BionicFuncId::Strftime),
            ("strptime",    BionicFuncId::Strptime),
            ("mmap",        BionicFuncId::Mmap),
            ("mmap64",      BionicFuncId::Mmap64),
            ("munmap",      BionicFuncId::Munmap),
            ("madvise",     BionicFuncId::Madvise),
            ("msync",       BionicFuncId::Msync),
            ("mremap",      BionicFuncId::Mremap),
            ("mlock",       BionicFuncId::Mlock),
            ("munlock",     BionicFuncId::Munlock),
            ("mlockall",    BionicFuncId::Mlockall),
            ("munlockall",  BionicFuncId::Munlockall),
            ("mincore",     BionicFuncId::Mincore),
            ("android_dlopen_ext",        BionicFuncId::AndroidDlopenExt),
            ("dladdr",                    BionicFuncId::Dladdr),
            ("dladdr1",                   BionicFuncId::Dladdr1),
            ("__android_log_assert",      BionicFuncId::AndroidLogAssert),
            ("__android_log_buf_print",   BionicFuncId::AndroidLogBufPrint),
            ("__android_log_buf_write",   BionicFuncId::AndroidLogBufWrite),
            ("__android_log_vprint",      BionicFuncId::AndroidLogVprint),
            ("__android_log_is_loggable", BionicFuncId::AndroidLogIsLoggable),
            ("__assert",                  BionicFuncId::Assert),
            ("__assert2",                 BionicFuncId::Assert2),
            ("__system_property_set",       BionicFuncId::SystemPropertySet),
            ("__system_property_area_init", BionicFuncId::SystemPropertyAreaInit),
            ("__system_property_add",       BionicFuncId::SystemPropertyAdd),
            ("__system_property_update",    BionicFuncId::SystemPropertyUpdate),
            ("__system_property_wait",      BionicFuncId::SystemPropertyWait),
            ("__system_property_wait_any",  BionicFuncId::SystemPropertyWaitAny),
            ("__system_property_serial",    BionicFuncId::SystemPropertySerial),
            ("__system_property_foreach",   BionicFuncId::SystemPropertyForeach),
            ("android_set_abort_message",   BionicFuncId::AndroidSetAbortMessage),
            ("android_get_abort_message",   BionicFuncId::AndroidGetAbortMessage),
            ("_Unwind_RaiseException",      BionicFuncId::UnwindRaiseException),
            ("_Unwind_ForcedUnwind",        BionicFuncId::UnwindForcedUnwind),
            ("_Unwind_DeleteException",     BionicFuncId::UnwindDeleteException),
            ("_Unwind_Resume",              BionicFuncId::UnwindResume),
            ("_Unwind_GetGR",               BionicFuncId::UnwindGetGR),
            ("_Unwind_SetGR",               BionicFuncId::UnwindSetGR),
            ("_Unwind_GetIP",               BionicFuncId::UnwindGetIP),
            ("_Unwind_SetIP",               BionicFuncId::UnwindSetIP),
            ("__aeabi_unwind_cpp_pr0",      BionicFuncId::AeabiUnwindCppPr0),
            ("__aeabi_unwind_cpp_pr1",      BionicFuncId::AeabiUnwindCppPr1),
            ("__aeabi_unwind_cpp_pr2",      BionicFuncId::AeabiUnwindCppPr2),
            ("__cxa_begin_cleanup",         BionicFuncId::CxaBeginCleanup),
            ("__cxa_end_cleanup",           BionicFuncId::CxaEndCleanup),
            ("_Unwind_Backtrace",           BionicFuncId::UnwindBacktrace),
            ("_Unwind_Complete",            BionicFuncId::UnwindComplete),
            ("inet_ntop",                   BionicFuncId::InetNtop),
            ("inet_pton",                   BionicFuncId::InetPton),
            ("gai_strerror",                BionicFuncId::GaiStrerror),
            ("getservbyname",               BionicFuncId::Getservbyname),
            ("getservbyport",               BionicFuncId::Getservbyport),
            ("getprotobyname",              BionicFuncId::Getprotobyname),
            ("getprotobynumber",            BionicFuncId::Getprotobynumber),
            ("socketpair",                  BionicFuncId::Socketpair),
            ("epoll_create",                BionicFuncId::EpollCreate),
            ("epoll_create1",               BionicFuncId::EpollCreate1),
            ("epoll_ctl",                   BionicFuncId::EpollCtl),
            ("epoll_wait",                  BionicFuncId::EpollWait),
            ("epoll_pwait",                 BionicFuncId::EpollPwait),
            ("pselect",                     BionicFuncId::Pselect),
            ("ppoll",                       BionicFuncId::Ppoll),
            ("timer_create",                BionicFuncId::TimerCreate),
            ("timer_settime",               BionicFuncId::TimerSettime),
            ("timer_gettime",               BionicFuncId::TimerGettime),
            ("timer_getoverrun",            BionicFuncId::TimerGetoverrun),
            ("timer_delete",                BionicFuncId::TimerDelete),
            ("sigpending",                  BionicFuncId::Sigpending),
            ("sigsuspend",                  BionicFuncId::Sigsuspend),
            ("sigwait",                     BionicFuncId::Sigwait),
            ("sigtimedwait",                BionicFuncId::Sigtimedwait),
            ("sigwaitinfo",                 BionicFuncId::Sigwaitinfo),
            ("getrlimit",                   BionicFuncId::Getrlimit),
            ("getrlimit64",                 BionicFuncId::Getrlimit64),
            ("setrlimit",                   BionicFuncId::Setrlimit),
            ("setrlimit64",                 BionicFuncId::Setrlimit64),
            ("prlimit",                     BionicFuncId::Prlimit),
            ("prlimit64",                   BionicFuncId::Prlimit64),
            ("sysinfo",                     BionicFuncId::Sysinfo),
            ("getpagesize",                 BionicFuncId::Getpagesize),
            ("get_nprocs",                  BionicFuncId::GetNprocs),
            ("get_nprocs_conf",             BionicFuncId::GetNprocsConf),
            ("sysconf",                     BionicFuncId::Sysconf),
            ("symlink",                     BionicFuncId::Symlink),
            ("symlinkat",                   BionicFuncId::Symlinkat),
            ("link",                        BionicFuncId::Link),
            ("linkat",                      BionicFuncId::Linkat),
            ("chmod",                       BionicFuncId::Chmod),
            ("fchmod",                      BionicFuncId::Fchmod),
            ("fchmodat",                    BionicFuncId::Fchmodat),
            ("chown",                       BionicFuncId::Chown),
            ("fchown",                      BionicFuncId::Fchown),
            ("lchown",                      BionicFuncId::Lchown),
            ("fchownat",                    BionicFuncId::Fchownat),
            ("mknod",                       BionicFuncId::Mknod),
            ("mknodat",                     BionicFuncId::Mknodat),
            ("sync",                        BionicFuncId::Sync),
            ("fsync",                       BionicFuncId::Fsync),
            ("fdatasync",                   BionicFuncId::Fdatasync),
            ("pipe2",                       BionicFuncId::Pipe2),
            ("dup3",                        BionicFuncId::Dup3),
            ("statfs",                      BionicFuncId::Statfs),
            ("statfs64",                    BionicFuncId::Statfs64),
            ("fstatfs",                     BionicFuncId::Fstatfs),
            ("fstatfs64",                   BionicFuncId::Fstatfs64),
            ("statvfs",                     BionicFuncId::Statvfs),
            ("fstatvfs",                    BionicFuncId::Fstatvfs),
            ("isatty",                      BionicFuncId::Isatty),
            ("ttyname",                     BionicFuncId::Ttyname),
            ("ttyname_r",                   BionicFuncId::TtynameR),
            ("tcgetattr",                   BionicFuncId::Tcgetattr),
            ("tcsetattr",                   BionicFuncId::Tcsetattr),
            ("tcflush",                     BionicFuncId::Tcflush),
            ("tcsendbreak",                 BionicFuncId::Tcsendbreak),
            ("tcdrain",                     BionicFuncId::Tcdrain),
            ("tcflow",                      BionicFuncId::Tcflow),
            ("cfgetispeed",                 BionicFuncId::Cfgetispeed),
            ("cfgetospeed",                 BionicFuncId::Cfgetospeed),
            ("cfsetispeed",                 BionicFuncId::Cfsetispeed),
            ("cfsetospeed",                 BionicFuncId::Cfsetospeed),
            ("cfmakeraw",                   BionicFuncId::Cfmakeraw),
            ("ioctl",                       BionicFuncId::Ioctl),
            ("atrace_begin_body",           BionicFuncId::AtraceBeginBody),
            ("atrace_end_body",             BionicFuncId::AtraceEndBody),
            ("atrace_async_begin_body",     BionicFuncId::AtraceAsyncBeginBody),
            ("atrace_async_end_body",       BionicFuncId::AtraceAsyncEndBody),
            ("atrace_set_tracing_enabled",  BionicFuncId::AtraceSetTracingEnabled),
            ("atrace_init",                 BionicFuncId::AtraceInit),
            ("atrace_int_body",             BionicFuncId::AtraceIntBody),
            ("atrace_int64_body",           BionicFuncId::AtraceInt64Body),
            ("atrace_get_enabled_tags",     BionicFuncId::AtraceGetEnabledTags),
            ("ATrace_beginSection",         BionicFuncId::AtraceBeginBody),
            ("ATrace_endSection",           BionicFuncId::AtraceEndBody),
            ("ATrace_setCounter",           BionicFuncId::AtraceInt64Body),
            ("ATrace_isEnabled",            BionicFuncId::AtraceGetEnabledTags),
            ("eventfd",                     BionicFuncId::Eventfd),
            ("eventfd_read",                BionicFuncId::EventfdRead),
            ("eventfd_write",               BionicFuncId::EventfdWrite),
            ("aio_read",                    BionicFuncId::AioRead),
            ("aio_write",                   BionicFuncId::AioWrite),
            ("aio_error",                   BionicFuncId::AioError),
            ("aio_return",                  BionicFuncId::AioReturn),
            ("aio_suspend",                 BionicFuncId::AioSuspend),
            ("aio_cancel",                  BionicFuncId::AioCancel),
            ("capget",                      BionicFuncId::Capget),
            ("capset",                      BionicFuncId::Capset),
            ("getgroups",                   BionicFuncId::Getgroups),
            ("setgroups",                   BionicFuncId::Setgroups),
            ("getresuid",                   BionicFuncId::Getresuid),
            ("getresgid",                   BionicFuncId::Getresgid),
            ("setresuid",                   BionicFuncId::Setresuid),
            ("setresgid",                   BionicFuncId::Setresgid),
            ("setreuid",                    BionicFuncId::Setreuid),
            ("setregid",                    BionicFuncId::Setregid),
            ("sched_setaffinity",           BionicFuncId::SchedSetaffinity),
            ("sched_getaffinity",           BionicFuncId::SchedGetaffinity),
            ("sched_getcpu",                BionicFuncId::SchedGetcpu),
            ("sched_setscheduler",          BionicFuncId::SchedSetscheduler),
            ("sched_getscheduler",          BionicFuncId::SchedGetscheduler),
            ("sched_setparam",              BionicFuncId::SchedSetparam),
            ("sched_getparam",              BionicFuncId::SchedGetparam),
            ("sched_get_priority_min",      BionicFuncId::SchedGetPriorityMin),
            ("sched_get_priority_max",      BionicFuncId::SchedGetPriorityMax),
            ("sched_rr_get_interval",       BionicFuncId::SchedRrGetInterval),
            ("shm_open",                    BionicFuncId::ShmOpen),
            ("shm_unlink",                  BionicFuncId::ShmUnlink),
            ("memfd_create",                BionicFuncId::MemfdCreate),
            ("ashmem_create_region",        BionicFuncId::AshmemCreateRegion),
            ("ashmem_set_prot_region",      BionicFuncId::AshmemSetProtRegion),
            ("ashmem_get_prot_region",      BionicFuncId::AshmemGetProtRegion),
            ("ashmem_get_size_region",      BionicFuncId::AshmemGetSizeRegion),
            ("ashmem_pin_region",           BionicFuncId::AshmemPinRegion),
            ("ashmem_unpin_region",         BionicFuncId::AshmemUnpinRegion),
            ("pthread_sigmask",             BionicFuncId::PthreadSigmask),
            ("sigqueue",                    BionicFuncId::Sigqueue),
            ("pthread_kill",                BionicFuncId::PthreadKill),
            ("pthread_setname_np",          BionicFuncId::PthreadSetnameNp),
            ("pthread_getname_np",          BionicFuncId::PthreadGetnameNp),
            ("pthread_equal",               BionicFuncId::PthreadEqual),
            ("pthread_getattr_np",          BionicFuncId::PthreadGetattrNp),
            ("android_mallopt",             BionicFuncId::AndroidMallopt),
            ("malloc_info",                 BionicFuncId::MallocInfo),
            ("mallinfo",                    BionicFuncId::Mallinfo),
            ("__android_log_bwrite",         BionicFuncId::AndroidLogBwrite),
            ("__android_log_security_bwrite", BionicFuncId::AndroidLogSecurityBwrite),
            ("__android_log_btwrite",        BionicFuncId::AndroidLogBtwrite),
            ("mq_open",                      BionicFuncId::MqOpen),
            ("mq_close",                     BionicFuncId::MqClose),
            ("mq_unlink",                    BionicFuncId::MqUnlink),
            ("mq_send",                      BionicFuncId::MqSend),
            ("mq_receive",                   BionicFuncId::MqReceive),
            ("mq_timedsend",                 BionicFuncId::MqTimedsend),
            ("mq_timedreceive",              BionicFuncId::MqTimedreceive),
            ("mq_getattr",                   BionicFuncId::MqGetattr),
            ("mq_setattr",                   BionicFuncId::MqSetattr),
            ("if_nametoindex",               BionicFuncId::IfNametoindex),
            ("if_indextoname",               BionicFuncId::IfIndextoname),
            ("if_nameindex",                 BionicFuncId::IfNameindex),
            ("if_freenameindex",             BionicFuncId::IfFreenameindex),
            ("ANativeWindow_acquire",            BionicFuncId::ANativeWindowAcquire),
            ("ANativeWindow_release",            BionicFuncId::ANativeWindowRelease),
            ("ANativeWindow_getWidth",           BionicFuncId::ANativeWindowGetWidth),
            ("ANativeWindow_getHeight",          BionicFuncId::ANativeWindowGetHeight),
            ("ANativeWindow_getFormat",          BionicFuncId::ANativeWindowGetFormat),
            ("ANativeWindow_setBuffersGeometry", BionicFuncId::ANativeWindowSetBuffersGeometry),
            ("ANativeWindow_lock",               BionicFuncId::ANativeWindowLock),
            ("ANativeWindow_unlockAndPost",      BionicFuncId::ANativeWindowUnlockAndPost),
            ("AAssetManager_fromJava",           BionicFuncId::AAssetManagerFromJava),
            ("AAssetManager_open",               BionicFuncId::AAssetManagerOpen),
            ("AAssetManager_openDir",            BionicFuncId::AAssetManagerOpenDir),
            ("AAsset_read",                      BionicFuncId::AAssetRead),
            ("AAsset_seek",                      BionicFuncId::AAssetSeek),
            ("AAsset_seek64",                    BionicFuncId::AAssetSeek64),
            ("AAsset_close",                     BionicFuncId::AAssetClose),
            ("AAsset_getLength",                 BionicFuncId::AAssetGetLength),
            ("AAsset_getLength64",               BionicFuncId::AAssetGetLength64),
            ("AAsset_getRemainingLength",        BionicFuncId::AAssetGetRemainingLength),
            ("AAsset_getRemainingLength64",      BionicFuncId::AAssetGetRemainingLength64),
            ("AAsset_getBuffer",                 BionicFuncId::AAssetGetBuffer),
            ("AAsset_isAllocated",               BionicFuncId::AAssetIsAllocated),
            ("AAssetDir_getNextFileName",        BionicFuncId::AAssetDirGetNextFileName),
            ("AAssetDir_rewind",                 BionicFuncId::AAssetDirRewind),
            ("AAssetDir_close",                  BionicFuncId::AAssetDirClose),
            ("AConfiguration_new",               BionicFuncId::AConfigurationNew),
            ("AConfiguration_delete",            BionicFuncId::AConfigurationDelete),
            ("AConfiguration_fromAssetManager",  BionicFuncId::AConfigurationFromAssetManager),
            ("AConfiguration_copy",              BionicFuncId::AConfigurationCopy),
            ("AConfiguration_getOrientation",    BionicFuncId::AConfigurationGetOrientation),
            ("AConfiguration_setOrientation",    BionicFuncId::AConfigurationSetOrientation),
            ("AConfiguration_getDensity",        BionicFuncId::AConfigurationGetDensity),
            ("AConfiguration_setDensity",        BionicFuncId::AConfigurationSetDensity),
            ("AConfiguration_getSdkVersion",     BionicFuncId::AConfigurationGetSdkVersion),
            ("AConfiguration_setSdkVersion",     BionicFuncId::AConfigurationSetSdkVersion),
            ("AConfiguration_getScreenSize",     BionicFuncId::AConfigurationGetScreenSize),
            ("AConfiguration_setScreenSize",     BionicFuncId::AConfigurationSetScreenSize),
            ("AConfiguration_getScreenLong",     BionicFuncId::AConfigurationGetScreenLong),
            ("AConfiguration_setScreenLong",     BionicFuncId::AConfigurationSetScreenLong),
            ("AConfiguration_getUiModeType",     BionicFuncId::AConfigurationGetUiModeType),
            ("AConfiguration_setUiModeType",     BionicFuncId::AConfigurationSetUiModeType),
            ("AConfiguration_getLanguage",       BionicFuncId::AConfigurationGetLanguage),
            ("AConfiguration_getCountry",        BionicFuncId::AConfigurationGetCountry),
            ("AConfiguration_setLanguage",       BionicFuncId::AConfigurationSetLanguage),
            ("AConfiguration_setCountry",        BionicFuncId::AConfigurationSetCountry),
            ("regcomp",                          BionicFuncId::Regcomp),
            ("regexec",                          BionicFuncId::Regexec),
            ("regerror",                         BionicFuncId::Regerror),
            ("regfree",                          BionicFuncId::Regfree),
            ("fnmatch",                          BionicFuncId::Fnmatch),
            ("glob",                             BionicFuncId::Glob),
            ("globfree",                         BionicFuncId::Globfree),
            ("wordexp",                          BionicFuncId::Wordexp),
            ("wordfree",                         BionicFuncId::Wordfree),
            ("scandir",                          BionicFuncId::Scandir),
            ("scandir64",                        BionicFuncId::Scandir64),
            ("scandirat",                        BionicFuncId::Scandirat),
            ("alphasort",                        BionicFuncId::Alphasort),
            ("alphasort64",                      BionicFuncId::Alphasort64),
            ("versionsort",                      BionicFuncId::Versionsort),
            ("versionsort64",                    BionicFuncId::Versionsort64),
            ("ftw",                              BionicFuncId::Ftw),
            ("ftw64",                            BionicFuncId::Ftw64),
            ("nftw",                             BionicFuncId::Nftw),
            ("nftw64",                           BionicFuncId::Nftw64),
            ("qsort",                            BionicFuncId::Qsort),
            ("bsearch",                          BionicFuncId::Bsearch),
            ("getpwnam",                         BionicFuncId::Getpwnam),
            ("getpwuid",                         BionicFuncId::Getpwuid),
            ("getpwnam_r",                       BionicFuncId::GetpwnamR),
            ("getpwuid_r",                       BionicFuncId::GetpwuidR),
            ("getgrnam",                         BionicFuncId::Getgrnam),
            ("getgrgid",                         BionicFuncId::Getgrgid),
            ("getgrnam_r",                       BionicFuncId::GetgrnamR),
            ("getgrgid_r",                       BionicFuncId::GetgrgidR),
            ("setpwent",                         BionicFuncId::Setpwent),
            ("endpwent",                         BionicFuncId::Endpwent),
            ("getpwent",                         BionicFuncId::Getpwent),
            ("setgrent",                         BionicFuncId::Setgrent),
            ("endgrent",                         BionicFuncId::Endgrent),
            ("getgrent",                         BionicFuncId::Getgrent),
            ("getitimer",                        BionicFuncId::Getitimer),
            ("setitimer",                        BionicFuncId::Setitimer),
            ("alarm",                            BionicFuncId::Alarm),
            ("ualarm",                           BionicFuncId::Ualarm),
            ("timerfd_create",                   BionicFuncId::TimerfdCreate),
            ("timerfd_settime",                  BionicFuncId::TimerfdSettime),
            ("timerfd_gettime",                  BionicFuncId::TimerfdGettime),
            ("profil",                           BionicFuncId::Profil),
            ("fmaf",                             BionicFuncId::Fmaf),
            ("fma",                              BionicFuncId::Fma),
            ("remquof",                          BionicFuncId::Remquof),
            ("remquo",                           BionicFuncId::Remquo),
            ("nextafterf",                       BionicFuncId::Nextafterf),
            ("nextafter",                        BionicFuncId::Nextafter),
            ("nanf",                             BionicFuncId::Nanf),
            ("nan",                              BionicFuncId::Nan),
            ("fdimf",                            BionicFuncId::Fdimf),
            ("fdim",                             BionicFuncId::Fdim),
            ("ilogbf",                           BionicFuncId::Ilogbf),
            ("ilogb",                            BionicFuncId::Ilogb),
            ("logbf",                            BionicFuncId::Logbf),
            ("logb",                             BionicFuncId::Logb),
            ("scalbnf",                          BionicFuncId::Scalbnf),
            ("scalbn",                           BionicFuncId::Scalbn),
            ("scalblnf",                         BionicFuncId::Scalblnf),
            ("scalbln",                          BionicFuncId::Scalbln),
            ("mbrtowc",                          BionicFuncId::Mbrtowc),
            ("wcrtomb",                          BionicFuncId::Wcrtomb),
            ("mbsrtowcs",                        BionicFuncId::Mbsrtowcs),
            ("wcsrtombs",                        BionicFuncId::Wcsrtombs),
            ("wcsncmp",                          BionicFuncId::Wcsncmp),
            ("wcsncpy",                          BionicFuncId::Wcsncpy),
            ("wmemcpy",                          BionicFuncId::Wmemcpy),
            ("wmemset",                          BionicFuncId::Wmemset),
            ("wmemmove",                         BionicFuncId::Wmemmove),
            ("wmemchr",                          BionicFuncId::Wmemchr),
            ("wcscat",                           BionicFuncId::Wcscat),
            ("wcsncat",                          BionicFuncId::Wcsncat),
            ("wcschr",                           BionicFuncId::Wcschr),
            ("wcsrchr",                          BionicFuncId::Wcsrchr),
            ("AThermal_acquireManager",          BionicFuncId::AThermalAcquireManager),
            ("AThermal_releaseManager",          BionicFuncId::AThermalReleaseManager),
            ("AThermal_getCurrentThermalStatus", BionicFuncId::AThermalGetCurrentThermalStatus),
            ("AThermal_registerThermalStatusListener", BionicFuncId::AThermalRegisterThermalStatusListener),
            ("AThermal_unregisterThermalStatusListener", BionicFuncId::AThermalUnregisterThermalStatusListener),
            ("AThermal_getThermalHeadroom",      BionicFuncId::AThermalGetThermalHeadroom),
            ("APerformanceHint_getManager",      BionicFuncId::APerformanceHintGetManager),
            ("APerformanceHint_createSession",   BionicFuncId::APerformanceHintCreateSession),
            ("APerformanceHint_updateTargetWorkDuration", BionicFuncId::APerformanceHintUpdateTargetWorkDuration),
            ("APerformanceHint_reportActualWorkDuration", BionicFuncId::APerformanceHintReportActualWorkDuration),
            ("APerformanceHint_closeSession",    BionicFuncId::APerformanceHintCloseSession),
            ("ALooper_forThread",                BionicFuncId::ALooperForThread),
            ("ALooper_prepare",                  BionicFuncId::ALooperPrepare),
            ("ALooper_acquire",                  BionicFuncId::ALooperAcquire),
            ("ALooper_release",                  BionicFuncId::ALooperRelease),
            ("ALooper_pollOnce",                 BionicFuncId::ALooperPollOnce),
            ("ALooper_pollAll",                  BionicFuncId::ALooperPollAll),
            ("ALooper_wake",                     BionicFuncId::ALooperWake),
            ("ALooper_addFd",                    BionicFuncId::ALooperAddFd),
            ("ALooper_removeFd",                 BionicFuncId::ALooperRemoveFd),
            ("AChoreographer_getInstance",       BionicFuncId::AChoreographerGetInstance),
            ("AChoreographer_postFrameCallback", BionicFuncId::AChoreographerPostFrameCallback),
            ("AChoreographer_postFrameCallbackDelayed", BionicFuncId::AChoreographerPostFrameCallbackDelayed),
            ("AChoreographer_postFrameCallback64", BionicFuncId::AChoreographerPostFrameCallback64),
            ("AChoreographer_postFrameCallbackDelayed64", BionicFuncId::AChoreographerPostFrameCallbackDelayed64),
            ("AChoreographer_registerRefreshRateCallback", BionicFuncId::AChoreographerRegisterRefreshRateCallback),
            ("AChoreographer_unregisterRefreshRateCallback", BionicFuncId::AChoreographerUnregisterRefreshRateCallback),
            ("readv",                            BionicFuncId::Readv),
            ("writev",                           BionicFuncId::Writev),
            ("pread",                            BionicFuncId::Pread),
            ("pwrite",                           BionicFuncId::Pwrite),
            ("pread64",                          BionicFuncId::Pread64),
            ("pwrite64",                         BionicFuncId::Pwrite64),
            ("preadv",                           BionicFuncId::Preadv),
            ("pwritev",                          BionicFuncId::Pwritev),
            ("posix_fallocate",                  BionicFuncId::PosixFallocate),
            ("posix_fallocate64",                BionicFuncId::PosixFallocate64),
            ("fallocate",                        BionicFuncId::Fallocate),
            ("inotify_init",                     BionicFuncId::InotifyInit),
            ("inotify_init1",                    BionicFuncId::InotifyInit1),
            ("inotify_add_watch",                BionicFuncId::InotifyAddWatch),
            ("inotify_rm_watch",                 BionicFuncId::InotifyRmWatch),
            ("signalfd",                         BionicFuncId::Signalfd),
            ("signalfd4",                        BionicFuncId::Signalfd4),
            ("eventfd2",                         BionicFuncId::Eventfd2),
            ("ASensorManager_getInstance",           BionicFuncId::ASensorManagerGetInstance),
            ("ASensorManager_getInstanceForPackage", BionicFuncId::ASensorManagerGetInstanceForPackage),
            ("ASensorManager_getSensorList",         BionicFuncId::ASensorManagerGetSensorList),
            ("ASensorManager_getDefaultSensor",      BionicFuncId::ASensorManagerGetDefaultSensor),
            ("ASensorManager_getDefaultSensorEx",    BionicFuncId::ASensorManagerGetDefaultSensorEx),
            ("ASensorManager_createEventQueue",      BionicFuncId::ASensorManagerCreateEventQueue),
            ("ASensorManager_destroyEventQueue",     BionicFuncId::ASensorManagerDestroyEventQueue),
            ("ASensorEventQueue_enableSensor",       BionicFuncId::ASensorEventQueueEnableSensor),
            ("ASensorEventQueue_disableSensor",      BionicFuncId::ASensorEventQueueDisableSensor),
            ("ASensorEventQueue_setEventRate",       BionicFuncId::ASensorEventQueueSetEventRate),
            ("ASensorEventQueue_hasEvents",          BionicFuncId::ASensorEventQueueHasEvents),
            ("ASensorEventQueue_getEvents",          BionicFuncId::ASensorEventQueueGetEvents),
            ("ASensor_getName",                      BionicFuncId::ASensorGetName),
            ("ASensor_getVendor",                    BionicFuncId::ASensorGetVendor),
            ("ASensor_getType",                      BionicFuncId::ASensorGetType),
            ("ASensor_getResolution",                BionicFuncId::ASensorGetResolution),
            ("ASensor_getMinDelay",                  BionicFuncId::ASensorGetMinDelay),
            ("getxattr",                             BionicFuncId::Getxattr),
            ("lgetxattr",                            BionicFuncId::Lgetxattr),
            ("fgetxattr",                            BionicFuncId::Fgetxattr),
            ("setxattr",                             BionicFuncId::Setxattr),
            ("lsetxattr",                            BionicFuncId::Lsetxattr),
            ("fsetxattr",                            BionicFuncId::Fsetxattr),
            ("listxattr",                            BionicFuncId::Listxattr),
            ("llistxattr",                           BionicFuncId::Llistxattr),
            ("flistxattr",                           BionicFuncId::Flistxattr),
            ("removexattr",                          BionicFuncId::Removexattr),
            ("lremovexattr",                         BionicFuncId::Lremovexattr),
            ("fremovexattr",                         BionicFuncId::Fremovexattr),
            ("AHardwareBuffer_allocate",             BionicFuncId::AHardwareBufferAllocate),
            ("AHardwareBuffer_acquire",              BionicFuncId::AHardwareBufferAcquire),
            ("AHardwareBuffer_release",              BionicFuncId::AHardwareBufferRelease),
            ("AHardwareBuffer_describe",             BionicFuncId::AHardwareBufferDescribe),
            ("AHardwareBuffer_lock",                 BionicFuncId::AHardwareBufferLock),
            ("AHardwareBuffer_unlock",               BionicFuncId::AHardwareBufferUnlock),
            ("AHardwareBuffer_isSupported",          BionicFuncId::AHardwareBufferIsSupported),
            ("AHardwareBuffer_lockPlanes",           BionicFuncId::AHardwareBufferLockPlanes),
            ("AMediaFormat_new",                     BionicFuncId::AMediaFormatNew),
            ("AMediaFormat_delete",                  BionicFuncId::AMediaFormatDelete),
            ("AMediaFormat_setString",               BionicFuncId::AMediaFormatSetString),
            ("AMediaFormat_getString",               BionicFuncId::AMediaFormatGetString),
            ("AMediaFormat_setInt32",                BionicFuncId::AMediaFormatSetInt32),
            ("AMediaFormat_getInt32",                BionicFuncId::AMediaFormatGetInt32),
            ("AMediaFormat_setInt64",                BionicFuncId::AMediaFormatSetInt64),
            ("AMediaFormat_getInt64",                BionicFuncId::AMediaFormatGetInt64),
            ("AMediaFormat_setFloat",                BionicFuncId::AMediaFormatSetFloat),
            ("AMediaFormat_getFloat",                BionicFuncId::AMediaFormatGetFloat),
            ("AMediaFormat_toString",                BionicFuncId::AMediaFormatToString),
            ("AMediaCodec_createDecoderByType",      BionicFuncId::AMediaCodecCreateDecoderByType),
            ("AMediaCodec_createEncoderByType",      BionicFuncId::AMediaCodecCreateEncoderByType),
            ("AMediaCodec_createCodecByName",        BionicFuncId::AMediaCodecCreateCodecByName),
            ("AMediaCodec_delete",                   BionicFuncId::AMediaCodecDelete),
            ("AMediaCodec_configure",                BionicFuncId::AMediaCodecConfigure),
            ("AMediaCodec_start",                    BionicFuncId::AMediaCodecStart),
            ("AMediaCodec_stop",                     BionicFuncId::AMediaCodecStop),
            ("AMediaCodec_flush",                    BionicFuncId::AMediaCodecFlush),
            ("AMediaCodec_dequeueInputBuffer",       BionicFuncId::AMediaCodecDequeueInputBuffer),
            ("AMediaCodec_getInputBuffer",           BionicFuncId::AMediaCodecGetInputBuffer),
            ("AMediaCodec_queueInputBuffer",         BionicFuncId::AMediaCodecQueueInputBuffer),
            ("AMediaCodec_dequeueOutputBuffer",      BionicFuncId::AMediaCodecDequeueOutputBuffer),
            ("AMediaCodec_getOutputBuffer",          BionicFuncId::AMediaCodecGetOutputBuffer),
            ("AMediaCodec_releaseOutputBuffer",      BionicFuncId::AMediaCodecReleaseOutputBuffer),
            ("AMediaCodec_getOutputFormat",          BionicFuncId::AMediaCodecGetOutputFormat),
            ("AInputQueue_attachLooper",             BionicFuncId::AInputQueueAttachLooper),
            ("AInputQueue_detachLooper",             BionicFuncId::AInputQueueDetachLooper),
            ("AInputQueue_hasEvents",                BionicFuncId::AInputQueueHasEvents),
            ("AInputQueue_getEvent",                 BionicFuncId::AInputQueueGetEvent),
            ("AInputQueue_preDispatchEvent",         BionicFuncId::AInputQueuePreDispatchEvent),
            ("AInputQueue_finishEvent",              BionicFuncId::AInputQueueFinishEvent),
            ("ANativeActivity_finish",               BionicFuncId::ANativeActivityFinish),
            ("ANativeActivity_setWindowFormat",      BionicFuncId::ANativeActivitySetWindowFormat),
            ("ANativeActivity_setWindowFlags",       BionicFuncId::ANativeActivitySetWindowFlags),
            ("ANativeActivity_showSoftInput",        BionicFuncId::ANativeActivityShowSoftInput),
            ("ANativeActivity_hideSoftInput",        BionicFuncId::ANativeActivityHideSoftInput),
            ("setjmp",                               BionicFuncId::Setjmp),
            ("longjmp",                              BionicFuncId::Longjmp),
            ("_setjmp",                              BionicFuncId::SetjmpUnderscore),
            ("_longjmp",                             BionicFuncId::LongjmpUnderscore),
            ("sigsetjmp",                            BionicFuncId::Sigsetjmp),
            ("__sigsetjmp",                          BionicFuncId::Sigsetjmp),
            ("siglongjmp",                           BionicFuncId::Siglongjmp),
            ("getrandom",                            BionicFuncId::Getrandom),
            ("prctl",                                BionicFuncId::Prctl),
            ("statx",                                BionicFuncId::Statx),
            ("clock_gettime64",                      BionicFuncId::ClockGettime64),
            ("__aeabi_memcpy",                       BionicFuncId::Memcpy),
            ("__aeabi_memcpy4",                      BionicFuncId::Memcpy),
            ("__aeabi_memcpy8",                      BionicFuncId::Memcpy),
            ("__aeabi_memmove",                      BionicFuncId::Memmove),
            ("__aeabi_memmove4",                     BionicFuncId::Memmove),
            ("__aeabi_memmove8",                     BionicFuncId::Memmove),
            ("__aeabi_memset",                       BionicFuncId::AeabiMemset),
            ("__aeabi_memset4",                      BionicFuncId::AeabiMemset),
            ("__aeabi_memset8",                      BionicFuncId::AeabiMemset),
            ("__aeabi_memclr",                       BionicFuncId::AeabiMemclr),
            ("__aeabi_memclr4",                      BionicFuncId::AeabiMemclr),
            ("__aeabi_memclr8",                      BionicFuncId::AeabiMemclr),
            ("__aeabi_idiv",                         BionicFuncId::AeabiIdiv),
            ("__aeabi_uidiv",                        BionicFuncId::AeabiUidiv),
            ("__aeabi_idivmod",                      BionicFuncId::AeabiIdivmod),
            ("__aeabi_uidivmod",                     BionicFuncId::AeabiUidivmod),
            ("__divsi3",                             BionicFuncId::AeabiIdiv),
            ("__udivsi3",                            BionicFuncId::AeabiUidiv),
            ("__modsi3",                             BionicFuncId::AeabiModsi3),
            ("__umodsi3",                            BionicFuncId::AeabiUmodsi3),
            ("__aeabi_f2lz",                         BionicFuncId::AeabiF2lz),
            ("__cxa_pure_virtual",                   BionicFuncId::CxaPureVirtual),
            ("__errno",                              BionicFuncId::Errno),
            ("fwrite",                               BionicFuncId::Fwrite),
            ("fopen",                                BionicFuncId::Fopen),
            ("fclose",                               BionicFuncId::Fclose),
            ("fread",                                BionicFuncId::Fread),
            ("fseek",                                BionicFuncId::Fseek),
            ("ftell",                                BionicFuncId::Ftell),
            ("fflush",                               BionicFuncId::Fflush),
            ("fgetc",                                BionicFuncId::Fgetc),
            ("getc",                                 BionicFuncId::Fgetc),
            ("fgets",                                BionicFuncId::Fgets),
            ("fputc",                                BionicFuncId::Fputc),
            ("putc",                                 BionicFuncId::Fputc),
            ("putchar",                              BionicFuncId::Fputc),
            ("fputs",                                BionicFuncId::Fputs),
            ("puts",                                 BionicFuncId::Puts),
            ("clearerr",                             BionicFuncId::Clearerr),
            ("rewind",                               BionicFuncId::Clearerr),
            ("ungetc",                               BionicFuncId::Clearerr),
            ("valloc",                               BionicFuncId::Valloc),
            ("memchr",                               BionicFuncId::Memchr),
            ("mkstemp",                              BionicFuncId::Mkstemp),
            ("sleep",                                BionicFuncId::Sleep),
            ("arc4random",                           BionicFuncId::Arc4random),
            ("lrand48",                              BionicFuncId::Lrand48),
            ("srand48",                              BionicFuncId::Srand48),
            ("strcasecmp",                           BionicFuncId::Strcasecmp),
            ("strncasecmp",                          BionicFuncId::Strncasecmp),
            ("strcoll",                              BionicFuncId::Strcasecmp),
            ("strxfrm",                              BionicFuncId::Strcasecmp),
            ("strtoull",                             BionicFuncId::Strtoull),
            ("strtoll",                              BionicFuncId::Strtoll),
            ("atol",                                 BionicFuncId::Atol),
            ("atoll",                                BionicFuncId::Atoll),
            ("bcopy",                                BionicFuncId::Bcopy),
            ("objc_init_cxx_exception",              BionicFuncId::ObjcInitCxxException),
            ("__cxa_allocate_exception",             BionicFuncId::CxaAllocateException),
            ("__gxx_personality_v0",                 BionicFuncId::GxxPersonalityV0),
            ("__cxa_call_unexpected",                BionicFuncId::CxaCallUnexpected),
            ("__cxa_begin_cleanup",                  BionicFuncId::CxaBeginCleanup),
            ("__cxa_type_match",                     BionicFuncId::CxaBeginCleanup),
            ("deflate",                              BionicFuncId::Deflate),
            ("deflateEnd",                           BionicFuncId::DeflateEnd),
            ("deflateInit2_",                        BionicFuncId::DeflateInit2),
            ("deflateInit_",                         BionicFuncId::DeflateInit),
            ("deflateReset",                         BionicFuncId::DeflateReset),
            ("inflate",                              BionicFuncId::Inflate),
            ("inflateEnd",                           BionicFuncId::InflateEnd),
            ("inflateInit2_",                        BionicFuncId::InflateInit2),
            ("inflateInit_",                         BionicFuncId::InflateInit),
            ("inflateReset",                         BionicFuncId::InflateReset),
            ("uncompress",                           BionicFuncId::Uncompress),
            ("compress",                             BionicFuncId::Compress),
            ("compress2",                            BionicFuncId::Compress2),
            ("compressBound",                        BionicFuncId::CompressBound),
            ("crc32",                                BionicFuncId::Crc32),
            ("adler32",                              BionicFuncId::Adler32),
            ("exit",                                 BionicFuncId::ExitStub),
            ("rmdir",                                BionicFuncId::Rmdir),
            ("utime",                                BionicFuncId::Utime),
            ("__fpclassifyd",                        BionicFuncId::Fpclassifyd),
            ("__fpclassifyf",                        BionicFuncId::Fpclassifyf),
            ("__isinf",                              BionicFuncId::Isinf),
            ("isinf",                                BionicFuncId::Isinf),
            ("__isinff",                             BionicFuncId::Isinff),
            ("isinff",                               BionicFuncId::Isinff),
            ("isnan",                                BionicFuncId::Isnan),
            ("__isnan",                              BionicFuncId::Isnan),
            ("isnanf",                               BionicFuncId::Isnanf),
            ("__isnanf",                             BionicFuncId::Isnanf),
            ("rint",                                 BionicFuncId::Rint),
            ("rintf",                                BionicFuncId::Rintf),
            ("fmaxf",                                BionicFuncId::Fmaxf),
            ("fmax",                                 BionicFuncId::Fmax),
            ("frexp",                                BionicFuncId::Frexp),
            ("modf",                                 BionicFuncId::Modf),
            ("btowc",                                BionicFuncId::WideCharStub),
            ("wctob",                                BionicFuncId::WideCharStub),
            ("wctype",                               BionicFuncId::WideCharStub),
            ("iswctype",                             BionicFuncId::WideCharStub),
            ("towlower",                             BionicFuncId::WideCharStub),
            ("towupper",                             BionicFuncId::WideCharStub),
            ("wcscoll",                              BionicFuncId::WideCharStub),
            ("wcsftime",                             BionicFuncId::WideCharStub),
            ("wcsxfrm",                              BionicFuncId::WideCharStub),
            ("wmemcmp",                              BionicFuncId::WideCharStub),
            ("getwc",                                BionicFuncId::WideCharStub),
            ("putwc",                                BionicFuncId::WideCharStub),
            ("ungetwc",                              BionicFuncId::WideCharStub),
            ("bsd_signal",                           BionicFuncId::BsdSignal),
            ("pthread_setschedparam",                BionicFuncId::PthreadSetschedparam),
            ("fdopen",                               BionicFuncId::Fdopen),
            ("tmpfile",                              BionicFuncId::Fdopen),
            ("perror",                               BionicFuncId::Fdopen),
            ("setvbuf",                              BionicFuncId::Fdopen),
            ("fscanf",                               BionicFuncId::Fscanf),
            ("vsyslog",                              BionicFuncId::Fdopen),
            ("gethostname",                          BionicFuncId::Gethostname),
            ("gethostbyaddr",                        BionicFuncId::Gethostbyaddr),
            ("gzopen",                               BionicFuncId::Gzopen),
            ("gzread",                               BionicFuncId::Gzread),
            ("gzgets",                               BionicFuncId::Gzgets),
            ("gzeof",                                BionicFuncId::Gzeof),
            ("gzseek",                               BionicFuncId::Gzseek),
            ("gztell",                               BionicFuncId::Gztell),
            ("gzclose",                              BionicFuncId::Gzclose),
        ];

        for (name, id) in funcs {
            let addr = self.stub_base.add((id as u32) * 8);
            self.symbol_table.insert(name.to_string(), addr);
        }

        // Export data variables
        self.symbol_table.insert("__stack_chk_guard".to_string(), self.stack_chk_guard_addr);
        self.symbol_table.insert("__sF".to_string(), self.stub_base.add(0x4000));
        self.symbol_table.insert("stdin".to_string(), self.stub_base.add(0x4000));
        self.symbol_table.insert("stdout".to_string(), self.stub_base.add(0x4080));
        self.symbol_table.insert("stderr".to_string(), self.stub_base.add(0x4100));
        self.symbol_table.insert("_ctype_".to_string(), self.stub_base.add(0x41e0));
        self.symbol_table.insert("__ctype_ptr__".to_string(), self.stub_base.add(0x41e0));
        self.symbol_table.insert("_tolower_tab_".to_string(), self.stub_base.add(0x41e4));
        self.symbol_table.insert("_toupper_tab_".to_string(), self.stub_base.add(0x41e8));
        self.symbol_table.insert("__page_size".to_string(), self.stub_base.add(0x3810));
        self.symbol_table.insert("_OBJC_CLASS_NXConstantString".to_string(), self.stub_base.add(0x4800));
    }

    /// Initializes stub code into memory at stub_base
    pub fn install_stubs(&self, mem: &mut impl Memory) -> Result<(), MemoryError> {
        for &id in &[
            BionicFuncId::AndroidLogPrint,
            BionicFuncId::AndroidLogWrite,
            BionicFuncId::Malloc,
            BionicFuncId::Free,
            BionicFuncId::Calloc,
            BionicFuncId::Realloc,
            BionicFuncId::Memcpy,
            BionicFuncId::Memset,
            BionicFuncId::Memcmp,
            BionicFuncId::Strlen,
            BionicFuncId::Strcmp,
            BionicFuncId::Strcpy,
            BionicFuncId::Abort,
            BionicFuncId::PthreadCreate,
            BionicFuncId::PthreadJoin,
            BionicFuncId::PthreadSelf,
            BionicFuncId::PthreadExit,
            BionicFuncId::PthreadMutexInit,
            BionicFuncId::PthreadMutexLock,
            BionicFuncId::PthreadMutexTrylock,
            BionicFuncId::PthreadMutexUnlock,
            BionicFuncId::PthreadMutexDestroy,
            BionicFuncId::PthreadOnce,
            BionicFuncId::AeabiReadTp,
            BionicFuncId::Mprotect,
            BionicFuncId::Sinf,
            BionicFuncId::Cosf,
            BionicFuncId::Tanf,
            BionicFuncId::Atan2f,
            BionicFuncId::Sqrtf,
            BionicFuncId::Powf,
            BionicFuncId::Expf,
            BionicFuncId::Logf,
            BionicFuncId::Floorf,
            BionicFuncId::Ceilf,
            BionicFuncId::Fabsf,
            BionicFuncId::Sin,
            BionicFuncId::Cos,
            BionicFuncId::Tan,
            BionicFuncId::Atan2,
            BionicFuncId::Sqrt,
            BionicFuncId::Pow,
            BionicFuncId::Exp,
            BionicFuncId::Log,
            BionicFuncId::Floor,
            BionicFuncId::Ceil,
            BionicFuncId::Fabs,
            BionicFuncId::Dlopen,
            BionicFuncId::Dlsym,
            BionicFuncId::Dlclose,
            BionicFuncId::Dlerror,
            BionicFuncId::Sigaction,
            BionicFuncId::Sigprocmask,
            BionicFuncId::Sigaltstack,
            BionicFuncId::Raise,
            BionicFuncId::RtSigreturn,
            BionicFuncId::SystemPropertyGet,
            BionicFuncId::SystemPropertyFind,
            BionicFuncId::SystemPropertyRead,
            BionicFuncId::Memmove,
            BionicFuncId::Strncmp,
            BionicFuncId::Strncpy,
            BionicFuncId::Strcat,
            BionicFuncId::Strncat,
            BionicFuncId::Strchr,
            BionicFuncId::Strrchr,
            BionicFuncId::Strstr,
            BionicFuncId::Strtol,
            BionicFuncId::Strtoul,
            BionicFuncId::Atoi,
            BionicFuncId::Snprintf,
            BionicFuncId::Sprintf,
            BionicFuncId::ClockGettime,
            BionicFuncId::Gettimeofday,
            BionicFuncId::CxaAtexit,
            BionicFuncId::CxaFinalize,
            BionicFuncId::StackChkFail,
            BionicFuncId::PthreadKeyCreate,
            BionicFuncId::PthreadKeyDelete,
            BionicFuncId::PthreadSetspecific,
            BionicFuncId::PthreadGetspecific,
            BionicFuncId::PthreadCondInit,
            BionicFuncId::PthreadCondWait,
            BionicFuncId::PthreadCondTimedwait,
            BionicFuncId::PthreadCondSignal,
            BionicFuncId::PthreadCondBroadcast,
            BionicFuncId::PthreadCondDestroy,
            BionicFuncId::PthreadRwlockInit,
            BionicFuncId::PthreadRwlockRdlock,
            BionicFuncId::PthreadRwlockWrlock,
            BionicFuncId::PthreadRwlockUnlock,
            BionicFuncId::PthreadRwlockDestroy,
            BionicFuncId::Getpid,
            BionicFuncId::Gettid,
            BionicFuncId::Getuid,
            BionicFuncId::Geteuid,
            BionicFuncId::Getgid,
            BionicFuncId::Getegid,
            BionicFuncId::Getenv,
            BionicFuncId::Setenv,
            BionicFuncId::SchedYield,
            BionicFuncId::Nanosleep,
            BionicFuncId::Usleep,
            BionicFuncId::SemInit,
            BionicFuncId::SemWait,
            BionicFuncId::SemTrywait,
            BionicFuncId::SemPost,
            BionicFuncId::SemGetvalue,
            BionicFuncId::SemDestroy,
            BionicFuncId::PthreadAttrInit,
            BionicFuncId::PthreadAttrDestroy,
            BionicFuncId::PthreadAttrSetstacksize,
            BionicFuncId::PthreadAttrGetstacksize,
            BionicFuncId::PthreadAttrSetdetachstate,
            BionicFuncId::PthreadDetach,
            BionicFuncId::PthreadMutexattrInit,
            BionicFuncId::PthreadMutexattrDestroy,
            BionicFuncId::PthreadMutexattrSettype,
            BionicFuncId::GnuUnwindFindExidx,
            BionicFuncId::Strerror,
            BionicFuncId::StrerrorR,
            BionicFuncId::DlIteratePhdr,
            BionicFuncId::AtomicFetchAdd4,
            BionicFuncId::AtomicFetchSub4,
            BionicFuncId::AtomicFetchAnd4,
            BionicFuncId::AtomicFetchOr4,
            BionicFuncId::AtomicFetchXor4,
            BionicFuncId::AtomicLoad4,
            BionicFuncId::AtomicStore4,
            BionicFuncId::AtomicCompareExchange4,
            BionicFuncId::AtomicExchange4,
            BionicFuncId::SyncValCompareAndSwap4,
            BionicFuncId::SyncBoolCompareAndSwap4,
            BionicFuncId::SyncFetchAndAdd4,
            BionicFuncId::SyncFetchAndSub4,
            BionicFuncId::Socket,
            BionicFuncId::SocketConnect,
            BionicFuncId::SocketBind,
            BionicFuncId::SocketListen,
            BionicFuncId::SocketAccept,
            BionicFuncId::SocketSend,
            BionicFuncId::SocketRecv,
            BionicFuncId::SocketSendto,
            BionicFuncId::SocketRecvfrom,
            BionicFuncId::SocketShutdown,
            BionicFuncId::SocketClose,
            BionicFuncId::SocketGetSockname,
            BionicFuncId::SocketGetPeername,
            BionicFuncId::SocketSetsockopt,
            BionicFuncId::SocketGetsockopt,
            BionicFuncId::Htons,
            BionicFuncId::Htonl,
            BionicFuncId::Ntohs,
            BionicFuncId::Ntohl,
            BionicFuncId::InetAton,
            BionicFuncId::InetNtoa,
            BionicFuncId::Pipe,
            BionicFuncId::Read,
            BionicFuncId::Write,
            BionicFuncId::MallocUsableSize,
            BionicFuncId::Memalign,
            BionicFuncId::PosixMemalign,
            BionicFuncId::PthreadBarrierInit,
            BionicFuncId::PthreadBarrierWait,
            BionicFuncId::PthreadBarrierDestroy,
            BionicFuncId::ClockNanosleep,
            BionicFuncId::Dup,
            BionicFuncId::Dup2,
            BionicFuncId::Fcntl,
            BionicFuncId::Select,
            BionicFuncId::Poll,
            BionicFuncId::Getaddrinfo,
            BionicFuncId::Freeaddrinfo,
            BionicFuncId::Getnameinfo,
            BionicFuncId::Gethostbyname,
            BionicFuncId::GethostbynameR,
            BionicFuncId::Getifaddrs,
            BionicFuncId::Freeifaddrs,
            BionicFuncId::Setsid,
            BionicFuncId::Getpgrp,
            BionicFuncId::Setpgid,
            BionicFuncId::Open,
            BionicFuncId::Openat,
            BionicFuncId::Lseek,
            BionicFuncId::Lseek64,
            BionicFuncId::Stat,
            BionicFuncId::Stat64,
            BionicFuncId::Fstat,
            BionicFuncId::Fstat64,
            BionicFuncId::Lstat,
            BionicFuncId::Lstat64,
            BionicFuncId::Fstatat,
            BionicFuncId::Access,
            BionicFuncId::Faccessat,
            BionicFuncId::Mkdir,
            BionicFuncId::Mkdirat,
            BionicFuncId::Unlink,
            BionicFuncId::Unlinkat,
            BionicFuncId::Getcwd,
            BionicFuncId::Chdir,
            BionicFuncId::Readlink,
            BionicFuncId::Readlinkat,
            BionicFuncId::Rename,
            BionicFuncId::Renameat,
            BionicFuncId::Ftruncate,
            BionicFuncId::Ftruncate64,
            BionicFuncId::Atanf,
            BionicFuncId::Asinf,
            BionicFuncId::Acosf,
            BionicFuncId::Sinhf,
            BionicFuncId::Coshf,
            BionicFuncId::Tanhf,
            BionicFuncId::Log10f,
            BionicFuncId::Log2f,
            BionicFuncId::Exp2f,
            BionicFuncId::Fmodf,
            BionicFuncId::Roundf,
            BionicFuncId::Truncf,
            BionicFuncId::Hypotf,
            BionicFuncId::Copysignf,
            BionicFuncId::Cbrtf,
            BionicFuncId::Ldexpf,
            BionicFuncId::Atan,
            BionicFuncId::Asin,
            BionicFuncId::Acos,
            BionicFuncId::Sinh,
            BionicFuncId::Cosh,
            BionicFuncId::Tanh,
            BionicFuncId::Log10,
            BionicFuncId::Log2,
            BionicFuncId::Exp2,
            BionicFuncId::Fmod,
            BionicFuncId::Round,
            BionicFuncId::Trunc,
            BionicFuncId::Hypot,
            BionicFuncId::Copysign,
            BionicFuncId::Cbrt,
            BionicFuncId::Ldexp,
            // Directory enumeration (Stage 63)
            BionicFuncId::Opendir,
            BionicFuncId::Closedir,
            BionicFuncId::Readdir,
            BionicFuncId::Readdir64,
            BionicFuncId::Fdopendir,
            BionicFuncId::Dirfd,
            BionicFuncId::Rewinddir,
            BionicFuncId::Telldir,
            BionicFuncId::Seekdir,
            // String & Printf family (Stage 64)
            BionicFuncId::Printf,
            BionicFuncId::Fprintf,
            BionicFuncId::Sscanf,
            BionicFuncId::Vsscanf,
            BionicFuncId::Fscanf,
            BionicFuncId::Atol,
            BionicFuncId::Atoll,
            BionicFuncId::Strtoll,
            BionicFuncId::Vprintf,
            BionicFuncId::Vfprintf,
            BionicFuncId::Vsprintf,
            BionicFuncId::Vsnprintf,
            BionicFuncId::Asprintf,
            BionicFuncId::Vasprintf,
            BionicFuncId::Strtof,
            BionicFuncId::Strtod,
            BionicFuncId::Strtold,
            BionicFuncId::Strdup,
            BionicFuncId::Strndup,
            BionicFuncId::Strtok,
            BionicFuncId::StrtokR,
            BionicFuncId::Strpbrk,
            BionicFuncId::Strcspn,
            BionicFuncId::Strspn,
            BionicFuncId::Memmem,
            BionicFuncId::Isalnum,
            BionicFuncId::Isalpha,
            BionicFuncId::Isblank,
            BionicFuncId::Iscntrl,
            BionicFuncId::Isdigit,
            BionicFuncId::Isgraph,
            BionicFuncId::Islower,
            BionicFuncId::Isprint,
            BionicFuncId::Ispunct,
            BionicFuncId::Isspace,
            BionicFuncId::Isupper,
            BionicFuncId::Isxdigit,
            BionicFuncId::Tolower,
            BionicFuncId::Toupper,
            BionicFuncId::Isascii,
            BionicFuncId::Toascii,
            BionicFuncId::Setlocale,
            BionicFuncId::Localeconv,
            BionicFuncId::Mbstowcs,
            BionicFuncId::Wcstombs,
            BionicFuncId::Mbtowc,
            BionicFuncId::Wctomb,
            BionicFuncId::Wcslen,
            BionicFuncId::Wcscpy,
            BionicFuncId::Wcscmp,
            BionicFuncId::Time,
            BionicFuncId::Difftime,
            BionicFuncId::Clock,
            BionicFuncId::Times,
            BionicFuncId::Gmtime,
            BionicFuncId::GmtimeR,
            BionicFuncId::Localtime,
            BionicFuncId::LocaltimeR,
            BionicFuncId::Mktime,
            BionicFuncId::Asctime,
            BionicFuncId::AsctimeR,
            BionicFuncId::Ctime,
            BionicFuncId::CtimeR,
            BionicFuncId::Strftime,
            BionicFuncId::Strptime,
            BionicFuncId::Mmap,
            BionicFuncId::Mmap64,
            BionicFuncId::Munmap,
            BionicFuncId::Madvise,
            BionicFuncId::Msync,
            BionicFuncId::Mremap,
            BionicFuncId::Mlock,
            BionicFuncId::Munlock,
            BionicFuncId::Mlockall,
            BionicFuncId::Munlockall,
            BionicFuncId::Mincore,
            BionicFuncId::AndroidDlopenExt,
            BionicFuncId::Dladdr,
            BionicFuncId::Dladdr1,
            BionicFuncId::AndroidLogAssert,
            BionicFuncId::AndroidLogBufPrint,
            BionicFuncId::AndroidLogBufWrite,
            BionicFuncId::AndroidLogVprint,
            BionicFuncId::AndroidLogIsLoggable,
            BionicFuncId::Assert,
            BionicFuncId::Assert2,
            BionicFuncId::SystemPropertySet,
            BionicFuncId::SystemPropertyAreaInit,
            BionicFuncId::SystemPropertyAdd,
            BionicFuncId::SystemPropertyUpdate,
            BionicFuncId::SystemPropertyWait,
            BionicFuncId::SystemPropertyWaitAny,
            BionicFuncId::SystemPropertySerial,
            BionicFuncId::SystemPropertyForeach,
            BionicFuncId::AndroidSetAbortMessage,
            BionicFuncId::AndroidGetAbortMessage,
            BionicFuncId::UnwindRaiseException,
            BionicFuncId::UnwindForcedUnwind,
            BionicFuncId::UnwindDeleteException,
            BionicFuncId::UnwindResume,
            BionicFuncId::UnwindGetGR,
            BionicFuncId::UnwindSetGR,
            BionicFuncId::UnwindGetIP,
            BionicFuncId::UnwindSetIP,
            BionicFuncId::AeabiUnwindCppPr0,
            BionicFuncId::AeabiUnwindCppPr1,
            BionicFuncId::AeabiUnwindCppPr2,
            BionicFuncId::CxaBeginCleanup,
            BionicFuncId::CxaEndCleanup,
            BionicFuncId::UnwindBacktrace,
            BionicFuncId::UnwindComplete,
            BionicFuncId::InetNtop,
            BionicFuncId::InetPton,
            BionicFuncId::GaiStrerror,
            BionicFuncId::Getservbyname,
            BionicFuncId::Getservbyport,
            BionicFuncId::Getprotobyname,
            BionicFuncId::Getprotobynumber,
            BionicFuncId::Socketpair,
            BionicFuncId::EpollCreate,
            BionicFuncId::EpollCreate1,
            BionicFuncId::EpollCtl,
            BionicFuncId::EpollWait,
            BionicFuncId::EpollPwait,
            BionicFuncId::Pselect,
            BionicFuncId::Ppoll,
            BionicFuncId::TimerCreate,
            BionicFuncId::TimerSettime,
            BionicFuncId::TimerGettime,
            BionicFuncId::TimerGetoverrun,
            BionicFuncId::TimerDelete,
            BionicFuncId::Sigpending,
            BionicFuncId::Sigsuspend,
            BionicFuncId::Sigwait,
            BionicFuncId::Sigtimedwait,
            BionicFuncId::Sigwaitinfo,
            BionicFuncId::Getrlimit,
            BionicFuncId::Getrlimit64,
            BionicFuncId::Setrlimit,
            BionicFuncId::Setrlimit64,
            BionicFuncId::Prlimit,
            BionicFuncId::Prlimit64,
            BionicFuncId::Sysinfo,
            BionicFuncId::Getpagesize,
            BionicFuncId::GetNprocs,
            BionicFuncId::GetNprocsConf,
            BionicFuncId::Sysconf,
            BionicFuncId::Symlink,
            BionicFuncId::Symlinkat,
            BionicFuncId::Link,
            BionicFuncId::Linkat,
            BionicFuncId::Chmod,
            BionicFuncId::Fchmod,
            BionicFuncId::Fchmodat,
            BionicFuncId::Chown,
            BionicFuncId::Fchown,
            BionicFuncId::Lchown,
            BionicFuncId::Fchownat,
            BionicFuncId::Mknod,
            BionicFuncId::Mknodat,
            BionicFuncId::Sync,
            BionicFuncId::Fsync,
            BionicFuncId::Fdatasync,
            BionicFuncId::Pipe2,
            BionicFuncId::Dup3,
            BionicFuncId::Statfs,
            BionicFuncId::Statfs64,
            BionicFuncId::Fstatfs,
            BionicFuncId::Fstatfs64,
            BionicFuncId::Statvfs,
            BionicFuncId::Fstatvfs,
            BionicFuncId::Isatty,
            BionicFuncId::Ttyname,
            BionicFuncId::TtynameR,
            BionicFuncId::Tcgetattr,
            BionicFuncId::Tcsetattr,
            BionicFuncId::Tcflush,
            BionicFuncId::Tcsendbreak,
            BionicFuncId::Tcdrain,
            BionicFuncId::Tcflow,
            BionicFuncId::Cfgetispeed,
            BionicFuncId::Cfgetospeed,
            BionicFuncId::Cfsetispeed,
            BionicFuncId::Cfsetospeed,
            BionicFuncId::Cfmakeraw,
            BionicFuncId::Ioctl,
            BionicFuncId::AtraceBeginBody,
            BionicFuncId::AtraceEndBody,
            BionicFuncId::AtraceAsyncBeginBody,
            BionicFuncId::AtraceAsyncEndBody,
            BionicFuncId::AtraceSetTracingEnabled,
            BionicFuncId::AtraceInit,
            BionicFuncId::AtraceIntBody,
            BionicFuncId::AtraceInt64Body,
            BionicFuncId::AtraceGetEnabledTags,
            BionicFuncId::Eventfd,
            BionicFuncId::EventfdRead,
            BionicFuncId::EventfdWrite,
            BionicFuncId::AioRead,
            BionicFuncId::AioWrite,
            BionicFuncId::AioError,
            BionicFuncId::AioReturn,
            BionicFuncId::AioSuspend,
            BionicFuncId::AioCancel,
            BionicFuncId::Capget,
            BionicFuncId::Capset,
            BionicFuncId::Getgroups,
            BionicFuncId::Setgroups,
            BionicFuncId::Getresuid,
            BionicFuncId::Getresgid,
            BionicFuncId::Setresuid,
            BionicFuncId::Setresgid,
            BionicFuncId::Setreuid,
            BionicFuncId::Setregid,
            BionicFuncId::SchedSetaffinity,
            BionicFuncId::SchedGetaffinity,
            BionicFuncId::SchedGetcpu,
            BionicFuncId::SchedSetscheduler,
            BionicFuncId::SchedGetscheduler,
            BionicFuncId::SchedSetparam,
            BionicFuncId::SchedGetparam,
            BionicFuncId::SchedGetPriorityMin,
            BionicFuncId::SchedGetPriorityMax,
            BionicFuncId::SchedRrGetInterval,
            BionicFuncId::ShmOpen,
            BionicFuncId::ShmUnlink,
            BionicFuncId::MemfdCreate,
            BionicFuncId::AshmemCreateRegion,
            BionicFuncId::AshmemSetProtRegion,
            BionicFuncId::AshmemGetProtRegion,
            BionicFuncId::AshmemGetSizeRegion,
            BionicFuncId::AshmemPinRegion,
            BionicFuncId::AshmemUnpinRegion,
            BionicFuncId::PthreadSigmask,
            BionicFuncId::Sigqueue,
            BionicFuncId::PthreadKill,
            BionicFuncId::PthreadSetnameNp,
            BionicFuncId::PthreadGetnameNp,
            BionicFuncId::PthreadEqual,
            BionicFuncId::PthreadGetattrNp,
            BionicFuncId::AndroidMallopt,
            BionicFuncId::MallocInfo,
            BionicFuncId::Mallinfo,
            BionicFuncId::AndroidLogBwrite,
            BionicFuncId::AndroidLogSecurityBwrite,
            BionicFuncId::AndroidLogBtwrite,
            BionicFuncId::MqOpen,
            BionicFuncId::MqClose,
            BionicFuncId::MqUnlink,
            BionicFuncId::MqSend,
            BionicFuncId::MqReceive,
            BionicFuncId::MqTimedsend,
            BionicFuncId::MqTimedreceive,
            BionicFuncId::MqGetattr,
            BionicFuncId::MqSetattr,
            BionicFuncId::IfNametoindex,
            BionicFuncId::IfIndextoname,
            BionicFuncId::IfNameindex,
            BionicFuncId::IfFreenameindex,
            BionicFuncId::ANativeWindowAcquire,
            BionicFuncId::ANativeWindowRelease,
            BionicFuncId::ANativeWindowGetWidth,
            BionicFuncId::ANativeWindowGetHeight,
            BionicFuncId::ANativeWindowGetFormat,
            BionicFuncId::ANativeWindowSetBuffersGeometry,
            BionicFuncId::ANativeWindowLock,
            BionicFuncId::ANativeWindowUnlockAndPost,
            BionicFuncId::AAssetManagerFromJava,
            BionicFuncId::AAssetManagerOpen,
            BionicFuncId::AAssetManagerOpenDir,
            BionicFuncId::AAssetRead,
            BionicFuncId::AAssetSeek,
            BionicFuncId::AAssetSeek64,
            BionicFuncId::AAssetClose,
            BionicFuncId::AAssetGetLength,
            BionicFuncId::AAssetGetLength64,
            BionicFuncId::AAssetGetRemainingLength,
            BionicFuncId::AAssetGetRemainingLength64,
            BionicFuncId::AAssetGetBuffer,
            BionicFuncId::AAssetIsAllocated,
            BionicFuncId::AAssetDirGetNextFileName,
            BionicFuncId::AAssetDirRewind,
            BionicFuncId::AAssetDirClose,
            BionicFuncId::AConfigurationNew,
            BionicFuncId::AConfigurationDelete,
            BionicFuncId::AConfigurationFromAssetManager,
            BionicFuncId::AConfigurationCopy,
            BionicFuncId::AConfigurationGetOrientation,
            BionicFuncId::AConfigurationSetOrientation,
            BionicFuncId::AConfigurationGetDensity,
            BionicFuncId::AConfigurationSetDensity,
            BionicFuncId::AConfigurationGetSdkVersion,
            BionicFuncId::AConfigurationSetSdkVersion,
            BionicFuncId::AConfigurationGetScreenSize,
            BionicFuncId::AConfigurationSetScreenSize,
            BionicFuncId::AConfigurationGetScreenLong,
            BionicFuncId::AConfigurationSetScreenLong,
            BionicFuncId::AConfigurationGetUiModeType,
            BionicFuncId::AConfigurationSetUiModeType,
            BionicFuncId::AConfigurationGetLanguage,
            BionicFuncId::AConfigurationGetCountry,
            BionicFuncId::AConfigurationSetLanguage,
            BionicFuncId::AConfigurationSetCountry,
            BionicFuncId::Regcomp,
            BionicFuncId::Regexec,
            BionicFuncId::Regerror,
            BionicFuncId::Regfree,
            BionicFuncId::Fnmatch,
            BionicFuncId::Glob,
            BionicFuncId::Globfree,
            BionicFuncId::Wordexp,
            BionicFuncId::Wordfree,
            BionicFuncId::Scandir,
            BionicFuncId::Scandir64,
            BionicFuncId::Scandirat,
            BionicFuncId::Alphasort,
            BionicFuncId::Alphasort64,
            BionicFuncId::Versionsort,
            BionicFuncId::Versionsort64,
            BionicFuncId::Ftw,
            BionicFuncId::Ftw64,
            BionicFuncId::Nftw,
            BionicFuncId::Nftw64,
            BionicFuncId::Qsort,
            BionicFuncId::Bsearch,
            BionicFuncId::Getpwnam,
            BionicFuncId::Getpwuid,
            BionicFuncId::GetpwnamR,
            BionicFuncId::GetpwuidR,
            BionicFuncId::Getgrnam,
            BionicFuncId::Getgrgid,
            BionicFuncId::GetgrnamR,
            BionicFuncId::GetgrgidR,
            BionicFuncId::Setpwent,
            BionicFuncId::Endpwent,
            BionicFuncId::Getpwent,
            BionicFuncId::Setgrent,
            BionicFuncId::Endgrent,
            BionicFuncId::Getgrent,
            BionicFuncId::Getitimer,
            BionicFuncId::Setitimer,
            BionicFuncId::Alarm,
            BionicFuncId::Ualarm,
            BionicFuncId::TimerfdCreate,
            BionicFuncId::TimerfdSettime,
            BionicFuncId::TimerfdGettime,
            BionicFuncId::Profil,
            BionicFuncId::Fmaf,
            BionicFuncId::Fma,
            BionicFuncId::Remquof,
            BionicFuncId::Remquo,
            BionicFuncId::Nextafterf,
            BionicFuncId::Nextafter,
            BionicFuncId::Nanf,
            BionicFuncId::Nan,
            BionicFuncId::Fdimf,
            BionicFuncId::Fdim,
            BionicFuncId::Ilogbf,
            BionicFuncId::Ilogb,
            BionicFuncId::Logbf,
            BionicFuncId::Logb,
            BionicFuncId::Scalbnf,
            BionicFuncId::Scalbn,
            BionicFuncId::Scalblnf,
            BionicFuncId::Scalbln,
            BionicFuncId::Mbrtowc,
            BionicFuncId::Wcrtomb,
            BionicFuncId::Mbsrtowcs,
            BionicFuncId::Wcsrtombs,
            BionicFuncId::Wcsncmp,
            BionicFuncId::Wcsncpy,
            BionicFuncId::Wmemcpy,
            BionicFuncId::Wmemset,
            BionicFuncId::Wmemmove,
            BionicFuncId::Wmemchr,
            BionicFuncId::Wcscat,
            BionicFuncId::Wcsncat,
            BionicFuncId::Wcschr,
            BionicFuncId::Wcsrchr,
            BionicFuncId::AThermalAcquireManager,
            BionicFuncId::AThermalReleaseManager,
            BionicFuncId::AThermalGetCurrentThermalStatus,
            BionicFuncId::AThermalRegisterThermalStatusListener,
            BionicFuncId::AThermalUnregisterThermalStatusListener,
            BionicFuncId::AThermalGetThermalHeadroom,
            BionicFuncId::APerformanceHintGetManager,
            BionicFuncId::APerformanceHintCreateSession,
            BionicFuncId::APerformanceHintUpdateTargetWorkDuration,
            BionicFuncId::APerformanceHintReportActualWorkDuration,
            BionicFuncId::APerformanceHintCloseSession,
            BionicFuncId::ALooperForThread,
            BionicFuncId::ALooperPrepare,
            BionicFuncId::ALooperAcquire,
            BionicFuncId::ALooperRelease,
            BionicFuncId::ALooperPollOnce,
            BionicFuncId::ALooperPollAll,
            BionicFuncId::ALooperWake,
            BionicFuncId::ALooperAddFd,
            BionicFuncId::ALooperRemoveFd,
            BionicFuncId::AChoreographerGetInstance,
            BionicFuncId::AChoreographerPostFrameCallback,
            BionicFuncId::AChoreographerPostFrameCallbackDelayed,
            BionicFuncId::AChoreographerPostFrameCallback64,
            BionicFuncId::AChoreographerPostFrameCallbackDelayed64,
            BionicFuncId::AChoreographerRegisterRefreshRateCallback,
            BionicFuncId::AChoreographerUnregisterRefreshRateCallback,
            BionicFuncId::Readv,
            BionicFuncId::Writev,
            BionicFuncId::Pread,
            BionicFuncId::Pwrite,
            BionicFuncId::Pread64,
            BionicFuncId::Pwrite64,
            BionicFuncId::Preadv,
            BionicFuncId::Pwritev,
            BionicFuncId::PosixFallocate,
            BionicFuncId::PosixFallocate64,
            BionicFuncId::Fallocate,
            BionicFuncId::InotifyInit,
            BionicFuncId::InotifyInit1,
            BionicFuncId::InotifyAddWatch,
            BionicFuncId::InotifyRmWatch,
            BionicFuncId::Signalfd,
            BionicFuncId::Signalfd4,
            BionicFuncId::Eventfd2,
            BionicFuncId::ASensorManagerGetInstance,
            BionicFuncId::ASensorManagerGetInstanceForPackage,
            BionicFuncId::ASensorManagerGetSensorList,
            BionicFuncId::ASensorManagerGetDefaultSensor,
            BionicFuncId::ASensorManagerGetDefaultSensorEx,
            BionicFuncId::ASensorManagerCreateEventQueue,
            BionicFuncId::ASensorManagerDestroyEventQueue,
            BionicFuncId::ASensorEventQueueEnableSensor,
            BionicFuncId::ASensorEventQueueDisableSensor,
            BionicFuncId::ASensorEventQueueSetEventRate,
            BionicFuncId::ASensorEventQueueHasEvents,
            BionicFuncId::ASensorEventQueueGetEvents,
            BionicFuncId::ASensorGetName,
            BionicFuncId::ASensorGetVendor,
            BionicFuncId::ASensorGetType,
            BionicFuncId::ASensorGetResolution,
            BionicFuncId::ASensorGetMinDelay,
            BionicFuncId::Getxattr,
            BionicFuncId::Lgetxattr,
            BionicFuncId::Fgetxattr,
            BionicFuncId::Setxattr,
            BionicFuncId::Lsetxattr,
            BionicFuncId::Fsetxattr,
            BionicFuncId::Listxattr,
            BionicFuncId::Llistxattr,
            BionicFuncId::Flistxattr,
            BionicFuncId::Removexattr,
            BionicFuncId::Lremovexattr,
            BionicFuncId::Fremovexattr,
            BionicFuncId::AHardwareBufferAllocate,
            BionicFuncId::AHardwareBufferAcquire,
            BionicFuncId::AHardwareBufferRelease,
            BionicFuncId::AHardwareBufferDescribe,
            BionicFuncId::AHardwareBufferLock,
            BionicFuncId::AHardwareBufferUnlock,
            BionicFuncId::AHardwareBufferIsSupported,
            BionicFuncId::AHardwareBufferLockPlanes,
            BionicFuncId::AMediaFormatNew,
            BionicFuncId::AMediaFormatDelete,
            BionicFuncId::AMediaFormatSetString,
            BionicFuncId::AMediaFormatGetString,
            BionicFuncId::AMediaFormatSetInt32,
            BionicFuncId::AMediaFormatGetInt32,
            BionicFuncId::AMediaFormatSetInt64,
            BionicFuncId::AMediaFormatGetInt64,
            BionicFuncId::AMediaFormatSetFloat,
            BionicFuncId::AMediaFormatGetFloat,
            BionicFuncId::AMediaFormatToString,
            BionicFuncId::AMediaCodecCreateDecoderByType,
            BionicFuncId::AMediaCodecCreateEncoderByType,
            BionicFuncId::AMediaCodecCreateCodecByName,
            BionicFuncId::AMediaCodecDelete,
            BionicFuncId::AMediaCodecConfigure,
            BionicFuncId::AMediaCodecStart,
            BionicFuncId::AMediaCodecStop,
            BionicFuncId::AMediaCodecFlush,
            BionicFuncId::AMediaCodecDequeueInputBuffer,
            BionicFuncId::AMediaCodecGetInputBuffer,
            BionicFuncId::AMediaCodecQueueInputBuffer,
            BionicFuncId::AMediaCodecDequeueOutputBuffer,
            BionicFuncId::AMediaCodecGetOutputBuffer,
            BionicFuncId::AMediaCodecReleaseOutputBuffer,
            BionicFuncId::AMediaCodecGetOutputFormat,
            BionicFuncId::AInputQueueAttachLooper,
            BionicFuncId::AInputQueueDetachLooper,
            BionicFuncId::AInputQueueHasEvents,
            BionicFuncId::AInputQueueGetEvent,
            BionicFuncId::AInputQueuePreDispatchEvent,
            BionicFuncId::AInputQueueFinishEvent,
            BionicFuncId::ANativeActivityFinish,
            BionicFuncId::ANativeActivitySetWindowFormat,
            BionicFuncId::ANativeActivitySetWindowFlags,
            BionicFuncId::ANativeActivityShowSoftInput,
            BionicFuncId::ANativeActivityHideSoftInput,
            BionicFuncId::Setjmp,
            BionicFuncId::Longjmp,
            BionicFuncId::SetjmpUnderscore,
            BionicFuncId::LongjmpUnderscore,
            BionicFuncId::Sigsetjmp,
            BionicFuncId::Siglongjmp,
            BionicFuncId::Getrandom,
            BionicFuncId::Prctl,
            BionicFuncId::Statx,
            BionicFuncId::ClockGettime64,
            BionicFuncId::AeabiMemset,
            BionicFuncId::AeabiMemclr,
            BionicFuncId::AeabiIdiv,
            BionicFuncId::AeabiUidiv,
            BionicFuncId::AeabiIdivmod,
            BionicFuncId::AeabiUidivmod,
            BionicFuncId::AeabiModsi3,
            BionicFuncId::AeabiUmodsi3,
            BionicFuncId::AeabiF2lz,
            BionicFuncId::CxaPureVirtual,
            BionicFuncId::Errno,
            BionicFuncId::Fwrite,
            BionicFuncId::Fopen,
            BionicFuncId::Fclose,
            BionicFuncId::Fread,
            BionicFuncId::Fseek,
            BionicFuncId::Ftell,
            BionicFuncId::Fflush,
            BionicFuncId::Fgetc,
            BionicFuncId::Fgets,
            BionicFuncId::Fputc,
            BionicFuncId::Fputs,
            BionicFuncId::Puts,
            BionicFuncId::Clearerr,
            BionicFuncId::Valloc,
            BionicFuncId::Memchr,
            BionicFuncId::Mkstemp,
            BionicFuncId::Sleep,
            BionicFuncId::Arc4random,
            BionicFuncId::Lrand48,
            BionicFuncId::Srand48,
            BionicFuncId::Strcasecmp,
            BionicFuncId::Strncasecmp,
            BionicFuncId::Strtoull,
            BionicFuncId::Bcopy,
            BionicFuncId::ObjcInitCxxException,
            BionicFuncId::CxaAllocateException,
            BionicFuncId::GxxPersonalityV0,
            BionicFuncId::CxaCallUnexpected,
            BionicFuncId::ExitStub,
            BionicFuncId::Rmdir,
            BionicFuncId::Utime,
            BionicFuncId::WideCharStub,
            BionicFuncId::BsdSignal,
            BionicFuncId::PthreadSetschedparam,
            BionicFuncId::Fdopen,
            BionicFuncId::Gethostname,
            BionicFuncId::Gethostbyaddr,
            BionicFuncId::Crc32,
            BionicFuncId::Adler32,
            BionicFuncId::Uncompress,
            BionicFuncId::Compress,
            BionicFuncId::Compress2,
            BionicFuncId::CompressBound,
            BionicFuncId::InflateInit,
            BionicFuncId::InflateInit2,
            BionicFuncId::Inflate,
            BionicFuncId::InflateReset,
            BionicFuncId::InflateEnd,
            BionicFuncId::DeflateInit,
            BionicFuncId::DeflateInit2,
            BionicFuncId::Deflate,
            BionicFuncId::DeflateReset,
            BionicFuncId::DeflateEnd,
            BionicFuncId::Gzopen,
            BionicFuncId::Gzread,
            BionicFuncId::Gzgets,
            BionicFuncId::Gzeof,
            BionicFuncId::Gzseek,
            BionicFuncId::Gztell,
            BionicFuncId::Gzclose,
            BionicFuncId::Fpclassifyd,
            BionicFuncId::Fpclassifyf,
            BionicFuncId::Isinf,
            BionicFuncId::Isinff,
            BionicFuncId::Isnan,
            BionicFuncId::Isnanf,
            BionicFuncId::Rint,
            BionicFuncId::Rintf,
            BionicFuncId::Fmaxf,
            BionicFuncId::Fmax,
            BionicFuncId::Frexp,
            BionicFuncId::Modf,
        ] {
            let addr = self.stub_base.add((id as u32) * 8);
            let svc_code = 0xEF00_0000 | (BIONIC_SVC_MAGIC | (id as u32)); // SVC #(BIONIC_SVC_MAGIC | id)
            let bx_lr = 0xE12F_FF1E; // BX lr

            mem.write_u32(addr, svc_code)?;
            mem.write_u32(addr.add(4), bx_lr)?;
        }
        // Initialize sensor strings
        for s in &self.sensors {
            let mut nb = s.name.as_bytes().to_vec();
            nb.push(0);
            mem.write_bytes(s.name_addr, &nb)?;
            let mut vb = s.vendor.as_bytes().to_vec();
            vb.push(0);
            mem.write_bytes(s.vendor_addr, &vb)?;
        }

        // Initialize stack protector canary word
        mem.write_u32(self.stack_chk_guard_addr, 0x000A_0DFF)?;

        // Initialize __page_size (4096)
        mem.write_u32(self.stub_base.add(0x3810), 4096)?;

        // Initialize __errno (0)
        mem.write_u32(self.stub_base.add(0x3820), 0)?;

        // Silence / guard dummy function stub (mov r0, #0; bx lr)
        mem.write_u32(self.stub_base.add(0x3824), 0xE3A0_0000)?;
        mem.write_u32(self.stub_base.add(0x3828), 0xE12F_FF1E)?;

        // Initialize locale strings & localeconv structure
        let locale_str_addr = self.stub_base.add(0x3D00);
        let dot_addr        = self.stub_base.add(0x3D10);
        let empty_addr      = self.stub_base.add(0x3D18);
        let lconv_addr      = self.stub_base.add(0x3D40);

        mem.write_bytes(locale_str_addr, b"C.UTF-8\0")?;
        mem.write_bytes(dot_addr, b".\0")?;
        mem.write_u8(empty_addr, 0)?;

        // decimal_point -> dot_addr
        mem.write_u32(lconv_addr, dot_addr.as_u32())?;
        // thousands_sep through negative_sign (9 pointers) -> empty_addr
        for i in 1..10 {
            mem.write_u32(lconv_addr.add((i * 4) as u32), empty_addr.as_u32())?;
        }
        // numeric / monetary formats: 127 (CHAR_MAX)
        for i in 40..48 {
            mem.write_u8(lconv_addr.add(i as u32), 127)?;
        }

        // Initialize __sF (stdin, stdout, stderr FILE structures)
        // 0x4000: stdin (fd 0)
        mem.write_u32(self.stub_base.add(0x4000 + 12), 0)?;
        mem.write_u16(self.stub_base.add(0x4000 + 10), 0x0008)?;
        // 0x4080: stdout (fd 1)
        mem.write_u32(self.stub_base.add(0x4080 + 12), 1)?;
        mem.write_u16(self.stub_base.add(0x4080 + 10), 0x0008)?;
        // 0x4100: stderr (fd 2)
        mem.write_u32(self.stub_base.add(0x4100 + 12), 2)?;
        mem.write_u16(self.stub_base.add(0x4100 + 10), 0x0008)?;

        // Legacy Bionic inline functions use (_ctype_ + 1)[c] and likewise
        // for the case tables. The exported pointers must include the EOF slot.
        mem.write_u32(self.stub_base.add(0x41e0), self.stub_base.add(0x4200).as_u32())?;
        mem.write_u32(self.stub_base.add(0x41e4), self.stub_base.add(0x4320).as_u32())?;
        mem.write_u32(self.stub_base.add(0x41e8), self.stub_base.add(0x4540).as_u32())?;

        // Initialize _ctype_ table (257 bytes at 0x4200..0x4301)
        let mut ctype_table = vec![0u8; 257];
        for c in 0..=255u8 {
            let mut flags = 0u8;
            if c.is_ascii_uppercase() { flags |= 0x01; }
            if c.is_ascii_lowercase() { flags |= 0x02; }
            if c.is_ascii_digit() { flags |= 0x04; }
            if c == b' ' || (0x09..=0x0D).contains(&c) { flags |= 0x08; }
            if c == b' ' { flags |= 0x80; }
            if c.is_ascii_punctuation() { flags |= 0x10; }
            if c.is_ascii_control() { flags |= 0x20; }
            if c.is_ascii_hexdigit() && !c.is_ascii_digit() { flags |= 0x40; }
            ctype_table[c as usize + 1] = flags;
        }
        mem.write_bytes(self.stub_base.add(0x4200), &ctype_table)?;

        // Initialize _tolower_tab_ (0x4320..0x4522) and _toupper_tab_ (0x4540..0x4742)
        // Each entry is `i16` (index 0 = EOF = -1; indices 1..=256 = chars 0..=255), safely below 0x4800.
        let mut tolower_tab = vec![0u8; 257 * 2];
        let mut toupper_tab = vec![0u8; 257 * 2];
        tolower_tab[0..2].copy_from_slice(&(-1i16).to_le_bytes());
        toupper_tab[0..2].copy_from_slice(&(-1i16).to_le_bytes());
        for c in 0..=255u8 {
            let off = (c as usize + 1) * 2;
            tolower_tab[off..off + 2].copy_from_slice(&(c.to_ascii_lowercase() as i16).to_le_bytes());
            toupper_tab[off..off + 2].copy_from_slice(&(c.to_ascii_uppercase() as i16).to_le_bytes());
        }
        mem.write_bytes(self.stub_base.add(0x4320), &tolower_tab)?;
        mem.write_bytes(self.stub_base.add(0x4540), &toupper_tab)?;

        // Initialize _OBJC_CLASS_NXConstantString dummy struct at 0x4800
        let nx_addr = self.stub_base.add(0x4800);
        let name_addr = self.stub_base.add(0x4840);
        mem.write_bytes(name_addr, b"NXConstantString\0")?;
        mem.write_u32(nx_addr, nx_addr.as_u32())?; // isa = self
        mem.write_u32(nx_addr.add(4), 0)?;          // super_class = nil
        mem.write_u32(nx_addr.add(8), name_addr.as_u32())?; // name = "NXConstantString"
        mem.write_u32(nx_addr.add(12), 0)?;         // version = 0
        mem.write_u32(nx_addr.add(16), 0)?;         // info = 0
        mem.write_u32(nx_addr.add(20), 16)?;        // instance_size = 16

        Ok(())
    }

    /// Handles a Bionic SVC call invoked by 32-bit guest code
    pub fn handle_svc(
        &mut self,
        svc_imm: u32,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        if (svc_imm & 0xFF0000) != BIONIC_SVC_MAGIC {
            return Ok(false); // Not a Bionic SVC
        }

        let func_id_raw = svc_imm & 0xFFFF;
        let func_id = match BionicFuncId::from_u32(func_id_raw) {
            Some(id) => id,
            None => return Ok(false),
        };

        match func_id {
            BionicFuncId::Malloc => {
                let size = cpu.reg(Reg::R0);
                let ptr = self.alloc_guest_memory(size, 8, mem);
                if ptr.as_u32() == 0 {
                    self.write_errno(mem, 12); // ENOMEM
                }
                cpu.set_reg(Reg::R0, ptr.as_u32());
            }
            BionicFuncId::Free => {
                let ptr = cpu.reg(Reg::R0);
                self.free_guest_memory(ptr);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Calloc => {
                let num = cpu.reg(Reg::R0);
                let size = cpu.reg(Reg::R1);
                let Some(total) = num.checked_mul(size) else {
                    self.write_errno(mem, 12); // ENOMEM
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                };
                let ptr = self.alloc_guest_memory(total, 8, mem);
                if ptr.as_u32() == 0 {
                    self.write_errno(mem, 12); // ENOMEM
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                }
                const ZEROES: [u8; 1024] = [0u8; 1024];
                let mut remaining = total as usize;
                let mut cur = ptr;
                while remaining > 0 {
                    let chunk = remaining.min(ZEROES.len());
                    let _ = mem.write_bytes(cur, &ZEROES[..chunk]);
                    cur = cur.add(chunk as u32);
                    remaining -= chunk;
                }
                cpu.set_reg(Reg::R0, ptr.as_u32());
            }
            BionicFuncId::Realloc => {
                let old_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let new_size = cpu.reg(Reg::R1);
                if old_ptr.as_u32() == 0 {
                    let ptr = self.alloc_guest_memory(new_size, 8, mem);
                    if ptr.as_u32() == 0 {
                        self.write_errno(mem, 12);
                    }
                    cpu.set_reg(Reg::R0, ptr.as_u32());
                } else if new_size == 0 {
                    self.free_guest_memory(old_ptr.as_u32());
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let old_size = self.heap_allocations.get(&old_ptr.as_u32()).copied().unwrap_or(new_size);
                    let old_bucket = self.heap_block_sizes.get(&old_ptr.as_u32()).copied().unwrap_or(old_size);
                    if new_size <= old_bucket {
                        self.heap_allocations.insert(old_ptr.as_u32(), new_size);
                        cpu.set_reg(Reg::R0, old_ptr.as_u32());
                    } else {
                        let new_ptr = self.alloc_guest_memory(new_size, 8, mem);
                        if new_ptr.as_u32() == 0 {
                            self.write_errno(mem, 12);
                            cpu.set_reg(Reg::R0, 0);
                            return Ok(true);
                        }
                        let copy_len = (old_size.min(new_size)) as usize;
                        if copy_len > 0 {
                            let mut buf = [0u8; 2048];
                            let mut cur_src = old_ptr;
                            let mut cur_dst = new_ptr;
                            let mut rem = copy_len;
                            while rem > 0 {
                                let chunk = rem.min(buf.len());
                                if mem.read_bytes(cur_src, &mut buf[..chunk]).is_ok() {
                                    let _ = mem.write_bytes(cur_dst, &buf[..chunk]);
                                }
                                cur_src = cur_src.add(chunk as u32);
                                cur_dst = cur_dst.add(chunk as u32);
                                rem -= chunk;
                            }
                        }
                        self.free_guest_memory(old_ptr.as_u32());
                        cpu.set_reg(Reg::R0, new_ptr.as_u32());
                    }
                }
            }
            BionicFuncId::Memcpy => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let src = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;

                let mut cur_src = src;
                let mut cur_dst = dst;
                let mut rem = count;
                let mut buf = [0u8; 2048];
                while rem > 0 {
                    let chunk = rem.min(buf.len());
                    mem.read_bytes(cur_src, &mut buf[..chunk])?;
                    mem.write_bytes(cur_dst, &buf[..chunk])?;
                    cur_src = cur_src.add(chunk as u32);
                    cur_dst = cur_dst.add(chunk as u32);
                    rem -= chunk;
                }
                cpu.set_reg(Reg::R0, dst.as_u32());
            }
            BionicFuncId::Memset => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let val = (cpu.reg(Reg::R1) & 0xFF) as u8;
                let count = cpu.reg(Reg::R2) as usize;

                let buf = vec![val; count];
                mem.write_bytes(dst, &buf)?;
                cpu.set_reg(Reg::R0, dst.as_u32());
            }
            BionicFuncId::Memcmp => {
                let s1 = GuestAddr::new(cpu.reg(Reg::R0));
                let s2 = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;
                let mut diff = 0i32;
                for i in 0..n {
                    let b1 = mem.read_u8(s1.add(i as u32))?;
                    let b2 = mem.read_u8(s2.add(i as u32))?;
                    if b1 != b2 {
                        diff = (b1 as i32) - (b2 as i32);
                        break;
                    }
                }
                cpu.set_reg(Reg::R0, diff as u32);
            }
            BionicFuncId::Strlen => {
                let str_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let mut len = 0u32;
                while mem.read_u8(str_ptr.add(len))? != 0 {
                    len += 1;
                }
                cpu.set_reg(Reg::R0, len);
            }
            BionicFuncId::Strcmp => {
                let s1 = GuestAddr::new(cpu.reg(Reg::R0));
                let s2 = GuestAddr::new(cpu.reg(Reg::R1));
                let mut idx = 0u32;
                let diff;
                loop {
                    let b1 = mem.read_u8(s1.add(idx))?;
                    let b2 = mem.read_u8(s2.add(idx))?;
                    if b1 != b2 || b1 == 0 {
                        diff = (b1 as i32) - (b2 as i32);
                        break;
                    }
                    idx += 1;
                }
                cpu.set_reg(Reg::R0, diff as u32);
            }
            BionicFuncId::Strcpy => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let src = GuestAddr::new(cpu.reg(Reg::R1));
                let mut idx = 0u32;
                loop {
                    let byte = mem.read_u8(src.add(idx))?;
                    mem.write_u8(dst.add(idx), byte)?;
                    if byte == 0 {
                        break;
                    }
                    idx += 1;
                }
                cpu.set_reg(Reg::R0, dst.as_u32());
            }
            BionicFuncId::AndroidLogPrint => {
                let prio = cpu.reg(Reg::R0);
                let tag_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let fmt_addr = GuestAddr::new(cpu.reg(Reg::R2));

                let tag = Self::read_c_string(mem, tag_addr)?;
                let fmt = Self::read_c_string(mem, fmt_addr)?;

                #[cfg(target_os = "android")]
                {
                    if let (Ok(c_tag), Ok(c_text)) = (std::ffi::CString::new(tag.as_bytes()), std::ffi::CString::new(fmt.as_bytes())) {
                        unsafe {
                            __android_log_print(prio as i32, c_tag.as_ptr(), b"%s\0".as_ptr() as *const _, c_text.as_ptr());
                        }
                    }
                }
                #[cfg(not(target_os = "android"))]
                {
                    eprintln!("[GuestLog] [{}] {}", tag, fmt);
                }

                self.logs.push(LogMessage {
                    priority: prio,
                    tag,
                    text: fmt,
                });

                cpu.set_reg(Reg::R0, 1); // Success
            }
            BionicFuncId::AndroidLogWrite => {
                let prio = cpu.reg(Reg::R0);
                let tag_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let text_addr = GuestAddr::new(cpu.reg(Reg::R2));

                let tag = Self::read_c_string(mem, tag_addr)?;
                let text = Self::read_c_string(mem, text_addr)?;

                #[cfg(target_os = "android")]
                {
                    if let (Ok(c_tag), Ok(c_text)) = (std::ffi::CString::new(tag.as_bytes()), std::ffi::CString::new(text.as_bytes())) {
                        unsafe {
                            __android_log_print(prio as i32, c_tag.as_ptr(), b"%s\0".as_ptr() as *const _, c_text.as_ptr());
                        }
                    }
                }
                #[cfg(not(target_os = "android"))]
                {
                    eprintln!("[GuestLog] [{}] {}", tag, text);
                }

                self.logs.push(LogMessage {
                    priority: prio,
                    tag,
                    text,
                });

                cpu.set_reg(Reg::R0, 1);
            }
            BionicFuncId::Abort => {
                let lr = cpu.lr();
                let sp = GuestAddr::new(cpu.sp());
                let _r0 = cpu.reg(Reg::R0);
                let _r1 = cpu.reg(Reg::R1);
                let _r2 = cpu.reg(Reg::R2);
                let _r3 = cpu.reg(Reg::R3);
                let _r4 = cpu.reg(Reg::R4);
                let _r5 = cpu.reg(Reg::R5);
                let _r6 = cpu.reg(Reg::R6);
                let _r7 = cpu.reg(Reg::R7);
                let _r8 = cpu.reg(Reg::R8);
                let _r9 = cpu.reg(Reg::R9);
                let _r10 = cpu.reg(Reg::R10);
                let _r11 = cpu.reg(Reg::R11);
                let _r12 = cpu.reg(Reg::R12);

                let mut stack_words = [0u32; 32];
                for i in 0..32 {
                    stack_words[i] = mem.read_u32(sp.add((i * 4) as u32)).unwrap_or(0);
                }

                #[cfg(target_os = "android")]
                unsafe {
                    let tag = b"Walzer32\0".as_ptr() as *const std::os::raw::c_char;
                    let fmt = b"Walzer32: bionic abort()! lr=0x%08x sp=0x%08x r0=0x%08x r1=0x%08x r2=0x%08x r3=0x%08x r4=0x%08x r5=0x%08x r6=0x%08x r7=0x%08x r8=0x%08x r11=0x%08x r12=0x%08x\n\0".as_ptr() as *const std::os::raw::c_char;
                    __android_log_print(6, tag, fmt, lr, sp.as_u32(), _r0, _r1, _r2, _r3, _r4, _r5, _r6, _r7, _r8, _r11, _r12);

                    let read_str = |addr: u32| -> String {
                        if addr >= 0x10000 && addr < 0x80000000 {
                            let mut buf = Vec::new();
                            for i in 0..64 {
                                if let Ok(b) = mem.read_u8(GuestAddr::new(addr + i)) {
                                    if b == 0 { break; }
                                    if b >= 32 && b < 127 { buf.push(b); }
                                    else { buf.push(b'.'); }
                                } else { break; }
                            }
                            String::from_utf8_lossy(&buf).to_string()
                        } else {
                            String::new()
                        }
                    };

                    for i in 0..13 {
                        let reg_enum = match i {
                            0 => Reg::R0, 1 => Reg::R1, 2 => Reg::R2, 3 => Reg::R3,
                            4 => Reg::R4, 5 => Reg::R5, 6 => Reg::R6, 7 => Reg::R7,
                            8 => Reg::R8, 9 => Reg::R9, 10 => Reg::R10, 11 => Reg::R11,
                            _ => Reg::R12,
                        };
                        let val = cpu.reg(reg_enum);
                        let s = read_str(val);
                        if !s.is_empty() {
                            let s_cstr = std::ffi::CString::new(format!("  r{}: 0x{:08x} -> \"{}\"", i, val, s)).unwrap_or_default();
                            __android_log_print(6, tag, b"%s\n\0".as_ptr() as *const std::os::raw::c_char, s_cstr.as_ptr());
                        }
                    }

                    for i in (0..32).step_by(4) {
                        let line = std::ffi::CString::new(format!(
                            "  sp+0x{:02x}: 0x{:08x} 0x{:08x} 0x{:08x} 0x{:08x}",
                            i * 4, stack_words[i], stack_words[i+1], stack_words[i+2], stack_words[i+3]
                        )).unwrap_or_default();
                        __android_log_print(6, tag, b"%s\n\0".as_ptr() as *const std::os::raw::c_char, line.as_ptr());
                    }

                    for i in 0..32 {
                        let val = stack_words[i];
                        let s = read_str(val);
                        if s.len() >= 3 {
                            let s_cstr = std::ffi::CString::new(format!("  stack[0x{:02x}]: 0x{:08x} -> \"{}\"", i * 4, val, s)).unwrap_or_default();
                            __android_log_print(6, tag, b"%s\n\0".as_ptr() as *const std::os::raw::c_char, s_cstr.as_ptr());
                        }
                    }
                }
                #[cfg(not(target_os = "android"))]
                eprintln!("Walzer32: bionic abort() called! lr=0x{:08x} sp=0x{:08x}", lr, sp.as_u32());
                return Err(MemoryError::Unmapped(GuestAddr::new(0xDEAD_DEAD)));
            }
            BionicFuncId::PthreadCreate => {
                let thread_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let _attr = cpu.reg(Reg::R1);
                let start_routine = GuestAddr::new(cpu.reg(Reg::R2));
                let arg = cpu.reg(Reg::R3);

                let tid = self.next_thread_id;
                self.next_thread_id += 1;

                // Allocate thread stack: 256 KB with heap overflow protection
                let stack_size = 256 * 1024;
                let stack_base = if self.heap_current.add(stack_size) <= self.heap_limit {
                    let p = self.heap_current;
                    self.heap_current = self.heap_current.add(stack_size);
                    let _ = mem.commit_range(p, stack_size as usize);
                    p
                } else if let Some(p) = self.alloc_mmap_bytes(stack_size, 0x1000, true) {
                    let _ = mem.commit_range(p, stack_size as usize);
                    p
                } else {
                    self.next_thread_id -= 1;
                    cpu.set_reg(Reg::R0, 11); // EAGAIN
                    return Ok(true);
                };
                let stack_top = stack_base.add(stack_size - 8);

                // Allocate TLS: 1024 bytes
                let tls_ptr = if self.heap_current.add(1024) <= self.heap_limit {
                    let p = self.heap_current;
                    self.heap_current = self.heap_current.add(1024);
                    let _ = mem.commit_range(p, 1024);
                    p
                } else if let Some(p) = self.alloc_mmap_bytes(1024, 0x1000, true) {
                    let _ = mem.commit_range(p, 1024);
                    p
                } else {
                    self.next_thread_id -= 1;
                    cpu.set_reg(Reg::R0, 12); // ENOMEM
                    return Ok(true);
                };

                let desc = ThreadDescriptor {
                    id: tid,
                    start_routine,
                    arg,
                    stack_top,
                    tls_ptr,
                    retval: None,
                    joined: false,
                };
                self.threads.insert(tid, desc);

                if thread_ptr.as_u32() != 0 {
                    mem.write_u32(thread_ptr, tid)?;
                }

                if self.runtime_mt_enabled {
                    self.thread_coordinator.register(tid);
                    self.pending_spawns.push(PendingThreadSpawn {
                        tid,
                        start_routine,
                        arg,
                        stack_top,
                        tls_ptr,
                    });
                }

                cpu.set_reg(Reg::R0, 0); // 0 = Success
            }
            BionicFuncId::PthreadJoin => {
                let tid = cpu.reg(Reg::R0);
                let retval_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                if self.runtime_mt_enabled && self.thread_coordinator.is_tracked(tid) {
                    if let Some(retval) = self.thread_coordinator.try_get_finished(tid) {
                        if let Some(desc) = self.threads.get_mut(&tid) {
                            desc.joined = true;
                            desc.retval = Some(retval);
                        }
                        if retval_ptr.as_u32() != 0 {
                            mem.write_u32(retval_ptr, retval)?;
                        }
                        self.pthread_specific.retain(|&(t, _), _| t != tid);
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        self.pending_blocking_op = Some(BlockingBionicOp::ThreadJoin { tid, retval_ptr });
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else if let Some(desc) = self.threads.get_mut(&tid) {
                    desc.joined = true;
                    if retval_ptr.as_u32() != 0 {
                        mem.write_u32(retval_ptr, desc.retval.unwrap_or(0))?;
                    }
                    self.pthread_specific.retain(|&(t, _), _| t != tid);
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 3); // ESRCH
                }
            }
            BionicFuncId::PthreadSelf => {
                cpu.set_reg(Reg::R0, self.current_thread_id);
            }
            BionicFuncId::PthreadExit => {
                let retval = cpu.reg(Reg::R0);
                self.pending_blocking_op = Some(BlockingBionicOp::ExitThread { retval });
            }
            BionicFuncId::PthreadMutexInit => {
                let mutex_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let attr_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let init_val = if attr_ptr.as_u32() != 0 {
                    let raw_type = mem.read_u32(attr_ptr).unwrap_or(0);
                    match raw_type {
                        1 => 0x4000,
                        2 => 0x8000,
                        other => other & 0xC000,
                    }
                } else {
                    0
                };
                if mutex_ptr.as_u32() != 0 {
                    mem.write_u32(mutex_ptr, init_val)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadMutexLock => {
                let mutex_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let tid = self.current_thread_id.max(1);
                if mutex_ptr.as_u32() != 0 {
                    let _val_before = mem.read_u32(mutex_ptr).unwrap_or(0);
                    match try_lock_bionic_mutex(mem, mutex_ptr, tid)? {
                        MutexLockState::Acquired => {
                            cpu.set_reg(Reg::R0, 0);
                        }
                        MutexLockState::Contended => {
                            if self.runtime_mt_enabled && (!self.threads.is_empty() || !self.pending_spawns.is_empty()) {
                                self.pending_blocking_op = Some(BlockingBionicOp::MutexLock { mutex_ptr });
                            } else {
                                let _ = force_lock_bionic_mutex(mem, mutex_ptr, tid);
                                cpu.set_reg(Reg::R0, 0);
                            }
                        }
                        MutexLockState::Deadlock => {
                            cpu.set_reg(Reg::R0, 35); // EDEADLK
                        }
                    }
                } else {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                }
            }
            BionicFuncId::PthreadMutexTrylock => {
                let mutex_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let tid = self.current_thread_id.max(1);
                if mutex_ptr.as_u32() != 0 {
                    match try_lock_bionic_mutex(mem, mutex_ptr, tid)? {
                        MutexLockState::Acquired => {
                            cpu.set_reg(Reg::R0, 0);
                        }
                        MutexLockState::Contended => {
                            cpu.set_reg(Reg::R0, 16); // EBUSY
                        }
                        MutexLockState::Deadlock => {
                            cpu.set_reg(Reg::R0, 35); // EDEADLK
                        }
                    }
                } else {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                }
            }
            BionicFuncId::PthreadMutexUnlock => {
                let mutex_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let _val_before = mem.read_u32(mutex_ptr).unwrap_or(0);
                let tid = self.current_thread_id.max(1);
                let ret = if mutex_ptr.as_u32() != 0 {
                    futex_mutex_unlock(mem, &self.futex, mutex_ptr, tid)?
                } else {
                    22 // EINVAL
                };
                cpu.set_reg(Reg::R0, ret);
            }
            BionicFuncId::PthreadMutexDestroy => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadOnce => {
                let once_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if once_ptr.as_u32() != 0 {
                    mem.write_u32(once_ptr, 1)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AeabiReadTp => {
                cpu.set_reg(Reg::R0, cpu.tls_ptr);
            }
            BionicFuncId::Mprotect => {
                let addr = GuestAddr::new(cpu.reg(Reg::R0));
                let len = cpu.reg(Reg::R1) as usize;
                let prot = cpu.reg(Reg::R2);
                let page_addr = GuestAddr::new(addr.as_u32() & !0xFFF);
                let page_offset = (addr.as_u32() & 0xFFF) as usize;
                let aligned_len = (len + page_offset + 0xFFF) & !0xFFF;
                match mem.mprotect(page_addr, aligned_len, prot) {
                    Ok(()) => cpu.set_reg(Reg::R0, 0),
                    Err(_) => cpu.set_reg(Reg::R0, (-12i32) as u32), // -ENOMEM
                }
            }

            // ── Math intrinsics (Single-precision f32) ─────────────────────────
            BionicFuncId::Sinf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.sin(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Cosf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.cos(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Tanf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.tan(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Atan2f => {
                let y = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R1)), true);
                let res = cpu.sanitize_f32(y.atan2(x), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Sqrtf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.sqrt(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Powf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let y = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R1)), true);
                let res = cpu.sanitize_f32(x.powf(y), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Expf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.exp(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Logf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.ln(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Floorf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.floor(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Ceilf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.ceil(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Fabsf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.abs(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }

            // ── Math intrinsics (Double-precision f64) ─────────────────────────
            BionicFuncId::Sin => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.sin(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Cos => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.cos(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Tan => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.tan(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Atan2 => {
                let y_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x_bits = (cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32);
                let y = cpu.sanitize_f64(f64::from_bits(y_bits), true);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(y.atan2(x), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Sqrt => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.sqrt(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Pow => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let y_bits = (cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let y = cpu.sanitize_f64(f64::from_bits(y_bits), true);
                let res = cpu.sanitize_f64(x.powf(y), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Exp => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.exp(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Log => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.ln(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Floor => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.floor(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Ceil => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.ceil(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Fabs => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.abs(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }

            // ── Dynamic Linking (libdl) ─────────────────────────────────────────
            BionicFuncId::Dlopen | BionicFuncId::AndroidDlopenExt => {
                let filename_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let _flags = cpu.reg(Reg::R1);
                let extinfo_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let mut resolved_fd_filename = None;
                if func_id == BionicFuncId::AndroidDlopenExt && filename_ptr.as_u32() == 0 && extinfo_ptr.as_u32() != 0 {
                    let ext_flags = mem.read_u32(extinfo_ptr).unwrap_or(0);
                    // ANDROID_DLEXT_USE_LIBRARY_FD = 0x10
                    if (ext_flags & 0x10) != 0 {
                        if let Ok(lib_fd) = mem.read_u32(extinfo_ptr.add(16)) {
                            if let Some(path) = self.vfs.fd_path(lib_fd) {
                                resolved_fd_filename = Some(path.to_string());
                            }
                        }
                    }
                }

                if filename_ptr.as_u32() == 0 && resolved_fd_filename.is_none() {
                    cpu.set_reg(Reg::R0, RTLD_DEFAULT);
                } else {
                    let filename = if let Some(f) = resolved_fd_filename {
                        f
                    } else {
                        Self::read_c_string(mem, filename_ptr)?
                    };
                    let basename = filename.rsplit('/').next().unwrap_or(&filename);

                    if self.properties.is_library_silenced(basename) {
                        cpu.set_reg(Reg::R0, 0xB100_511E);
                    } else if matches!(
                        basename,
                        "libc.so"
                            | "libm.so"
                            | "libdl.so"
                            | "liblog.so"
                            | "libz.so"
                            | "libstdc++.so"
                            | "libGLESv2.so"
                            | "libGLESv1_CM.so"
                            | "libGLESv3.so"
                            | "libEGL.so"
                            | "libOpenSLES.so"
                            | "libaaudio.so"
                            | "libandroid.so"
                            | "libvulkan.so"
                            | "libjnigraphics.so"
                            | "libnativewindow.so"
                    ) {
                        cpu.set_reg(Reg::R0, 0xB100_0001);
                    } else if let Some((h, _)) = self.dso_registry.find_by_soname(basename) {
                        *self.dso_refcounts.entry(h).or_insert(0) += 1;
                        cpu.set_reg(Reg::R0, h);
                    } else if let Some((h, _)) = self.dso_registry.find_by_soname(&filename) {
                        *self.dso_refcounts.entry(h).or_insert(0) += 1;
                        cpu.set_reg(Reg::R0, h);
                    } else {
                        let candidates = [
                            filename.clone(),
                            format!("/lib/armeabi-v7a/{}", basename),
                            format!("/data/app/lib/arm/{}", basename),
                            format!("/system/lib/{}", basename),
                            format!("/vendor/lib/{}", basename),
                            format!("/data/local/tmp/{}", basename),
                        ];
                        let found_bytes = candidates
                            .iter()
                            .find_map(|p| self.vfs.get_file(p))
                            .map(|arc| (*arc).clone());

                        if let Some(elf_bytes) = found_bytes {
                            if self.deferred_dlopen {
                                self.pending_dlopen = Some(PendingDlopen {
                                    filename: basename.to_string(),
                                    elf_bytes,
                                });
                                cpu.set_reg(Reg::R0, 0);
                            } else {
                                let base_u32 = self.current_mmap_cursor().saturating_add(0xFFFF) & !0xFFFF;
                                let base = GuestAddr::new(base_u32);
                                if base_u32 >= self.mmap_limit.as_u32() {
                                    self.last_dlerror = Some(format!(
                                        "dlopen failed loading \"{}\": mmap limit exceeded",
                                        filename
                                    ));
                                    cpu.set_reg(Reg::R0, 0);
                                } else {
                                    match walzer32_elf::ElfLoader::load(&elf_bytes, base, mem, self) {
                                        Ok(loaded) => {
                                            let aligned_end = base
                                                .as_u32()
                                                .saturating_add((loaded.total_size as u32).saturating_add(0xFFFF) & !0xFFFF);
                                            if aligned_end > self.mmap_limit.as_u32() {
                                                self.last_dlerror = Some(format!(
                                                    "dlopen failed loading \"{}\": image exceeds mmap limit",
                                                    filename
                                                ));
                                                cpu.set_reg(Reg::R0, 0);
                                            } else {
                                                self.advance_mmap_cursor(aligned_end);
                                                let handle = self.dso_registry.register(loaded);
                                                self.dso_refcounts.insert(handle, 1);
                                                cpu.set_reg(Reg::R0, handle);
                                            }
                                        }
                                        Err(e) => {
                                            self.last_dlerror = Some(format!(
                                                "dlopen failed loading \"{}\": {}",
                                                filename, e
                                            ));
                                            cpu.set_reg(Reg::R0, 0);
                                        }
                                    }
                                }
                            }
                        } else {
                            self.last_dlerror =
                                Some(format!("dlopen failed: library \"{}\" not found", filename));
                            cpu.set_reg(Reg::R0, 0);
                        }
                    }
                }
            }
            BionicFuncId::Dlsym => {
                let handle = cpu.reg(Reg::R0);
                let symbol_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let sym_name = Self::read_c_string(mem, symbol_ptr)?;

                let resolved = if handle == 0xB100_511E || self.properties.is_library_silenced(&sym_name) {
                    Some(self.stub_base.add(0x3824))
                } else if handle == RTLD_DEFAULT || handle == 0xFFFF_FFFF {
                    self.dso_registry
                        .dlsym(RTLD_DEFAULT, &sym_name, None)
                        .or_else(|| self.symbol_table.get(&sym_name).copied())
                } else if handle == RTLD_NEXT {
                    self.dso_registry
                        .dlsym(RTLD_NEXT, &sym_name, None)
                } else if handle == 0xB100_0001 {
                    self.symbol_table.get(&sym_name).copied()
                } else {
                    self.dso_registry
                        .dlsym(handle, &sym_name, None)
                        .or_else(|| self.symbol_table.get(&sym_name).copied())
                };

                if let Some(addr) = resolved {
                    cpu.set_reg(Reg::R0, addr.as_u32());
                } else {
                    self.last_dlerror = Some(format!("undefined symbol \"{}\"", sym_name));
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Dlclose => {
                let handle = cpu.reg(Reg::R0);
                if handle == RTLD_DEFAULT || handle == 0xB100_0001 || handle == 0xB100_511E {
                    cpu.set_reg(Reg::R0, 0);
                } else if let Some(rc) = self.dso_refcounts.get_mut(&handle) {
                    if *rc > 0 {
                        *rc -= 1;
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        self.last_dlerror = Some(format!("library handle {} already closed", handle));
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                } else if self.dso_registry.get(handle).is_some() {
                    self.dso_refcounts.insert(handle, 0);
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.last_dlerror = Some(format!("invalid library handle {}", handle));
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::Dlerror => {
                if let Some(err) = self.last_dlerror.take() {
                    let mut bytes = err.into_bytes();
                    bytes.push(0);
                    if bytes.len() > 512 {
                        bytes.truncate(511);
                        bytes.push(0);
                    }
                    mem.write_bytes(self.dlerror_addr, &bytes)?;
                    cpu.set_reg(Reg::R0, self.dlerror_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Sigaction => {
                let sig = cpu.reg(Reg::R0);
                let act_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let oldact_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let new_act = if act_ptr.as_u32() != 0 {
                    match walzer32_rt::signals::GuestSigaction::read_from_mem(mem, act_ptr, 8) {
                        Ok(a) => Some(a),
                        Err(_) => {
                            cpu.set_reg(Reg::R0, (-14i32) as u32);
                            return Ok(true);
                        }
                    }
                } else {
                    None
                };

                match self.signal_state.set_action(sig, new_act) {
                    Ok(old_act) => {
                        if oldact_ptr.as_u32() != 0 {
                            if old_act.write_to_mem(mem, oldact_ptr, 8).is_err() {
                                cpu.set_reg(Reg::R0, (-14i32) as u32);
                                return Ok(true);
                            }
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    Err(err) => {
                        cpu.set_reg(Reg::R0, err as u32);
                    }
                }
            }
            BionicFuncId::Sigprocmask | BionicFuncId::PthreadSigmask => {
                let how = cpu.reg(Reg::R0);
                let set_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let oldset_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let set = if set_ptr.as_u32() != 0 {
                    let low = match mem.read_u32(set_ptr) {
                        Ok(v) => v as u64,
                        Err(_) => {
                            cpu.set_reg(Reg::R0, (-14i32) as u32);
                            return Ok(true);
                        }
                    };
                    let high = match mem.read_u32(set_ptr.add(4)) {
                        Ok(v) => v as u64,
                        Err(_) => {
                            cpu.set_reg(Reg::R0, (-14i32) as u32);
                            return Ok(true);
                        }
                    };
                    Some((high << 32) | low)
                } else {
                    None
                };

                match self.signal_state.sigprocmask(how, set) {
                    Ok(old_mask) => {
                        if oldset_ptr.as_u32() != 0 {
                            if mem.write_u32(oldset_ptr, old_mask as u32).is_err()
                                || mem.write_u32(oldset_ptr.add(4), (old_mask >> 32) as u32).is_err()
                            {
                                cpu.set_reg(Reg::R0, (-14i32) as u32);
                                return Ok(true);
                            }
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    Err(err) => {
                        cpu.set_reg(Reg::R0, err as u32);
                    }
                }
            }
            BionicFuncId::Sigaltstack => {
                let ss_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let oss_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                let new_ss = if ss_ptr.as_u32() != 0 {
                    match walzer32_rt::signals::GuestStackT::read_from_mem(mem, ss_ptr) {
                        Ok(ss) => Some(ss),
                        Err(_) => {
                            cpu.set_reg(Reg::R0, (-14i32) as u32);
                            return Ok(true);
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
                                return Ok(true);
                            }
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    Err(err) => {
                        cpu.set_reg(Reg::R0, err as u32);
                    }
                }
            }
            BionicFuncId::Raise => {
                let sig = cpu.reg(Reg::R0);
                let old_pc = cpu.pc();
                let raise_svc = 0xEF00_0000 | (BIONIC_SVC_MAGIC | (BionicFuncId::Raise as u32));
                let resume_pc = if mem.read_u32(old_pc) == Ok(raise_svc) {
                    old_pc.add(4)
                } else {
                    old_pc
                };
                cpu.set_pc(resume_pc);
                let rt_sigreturn_stub = self.stub_base.add((BionicFuncId::RtSigreturn as u32) * 8);
                match self.signal_state.deliver_signal(sig, None, cpu, mem, Some(rt_sigreturn_stub), None) {
                    Ok(true) => {
                        // Signal delivered: CPU state (PC, SP, LR, R0-R2) adjusted to run handler
                    }
                    Ok(false) => {
                        cpu.set_pc(resume_pc);
                        cpu.set_reg(Reg::R0, 0);
                    }
                    Err(_) => {
                        cpu.set_pc(resume_pc);
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                    }
                }
            }
            BionicFuncId::RtSigreturn => {
                match self.signal_state.restore_sigreturn(cpu, mem) {
                    Ok(()) => {}
                    Err(_) => {
                        cpu.set_reg(Reg::R0, (-14i32) as u32);
                    }
                }
            }
            BionicFuncId::SystemPropertyGet => {
                let name_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let value_out = GuestAddr::new(cpu.reg(Reg::R1));
                let name = Self::read_c_string(mem, name_addr)?;
                let len = self.properties.system_property_get(&name, value_out, mem)?;
                cpu.set_reg(Reg::R0, len as u32);
            }
            BionicFuncId::SystemPropertyFind => {
                let name_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let name = Self::read_c_string(mem, name_addr)?;
                let pi_addr = self.properties.system_property_find(&name, mem)?;
                cpu.set_reg(Reg::R0, pi_addr.as_u32());
            }
            BionicFuncId::SystemPropertyRead => {
                let pi_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let name_out = GuestAddr::new(cpu.reg(Reg::R1));
                let val_out = GuestAddr::new(cpu.reg(Reg::R2));
                let len = self.properties.system_property_read(pi_addr, name_out, val_out, mem)?;
                cpu.set_reg(Reg::R0, len as u32);
            }
            BionicFuncId::SystemPropertySet => {
                let name_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let val_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let name = Self::read_c_string(mem, name_addr)?;
                let val = Self::read_c_string(mem, val_addr)?;
                let res = self.properties.system_property_set(&name, &val, mem)?;
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::SystemPropertyAreaInit => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::SystemPropertyAdd => {
                let name_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let namelen = cpu.reg(Reg::R1) as usize;
                let val_addr = GuestAddr::new(cpu.reg(Reg::R2));
                let valuelen = cpu.reg(Reg::R3) as usize;

                let mut name_bytes = vec![0u8; namelen.min(32)];
                mem.read_bytes(name_addr, &mut name_bytes)?;
                let name = String::from_utf8_lossy(&name_bytes).trim_end_matches('\0').to_string();

                let mut val_bytes = vec![0u8; valuelen.min(92)];
                mem.read_bytes(val_addr, &mut val_bytes)?;
                let val = String::from_utf8_lossy(&val_bytes).trim_end_matches('\0').to_string();

                let res = self.properties.system_property_set(&name, &val, mem)?;
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::SystemPropertyUpdate => {
                let pi_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let val_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let val = Self::read_c_string(mem, val_addr)?;
                let res = self.properties.system_property_update(pi_addr, &val, mem)?;
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::SystemPropertyWait | BionicFuncId::SystemPropertyWaitAny => {
                let pi_addr = if func_id == BionicFuncId::SystemPropertyWait {
                    GuestAddr::new(cpu.reg(Reg::R0))
                } else {
                    GuestAddr::new(0)
                };
                let seq_addr = if func_id == BionicFuncId::SystemPropertyWait {
                    GuestAddr::new(cpu.reg(Reg::R1))
                } else {
                    GuestAddr::new(cpu.reg(Reg::R0))
                };
                let new_seq_addr = if func_id == BionicFuncId::SystemPropertyWait {
                    GuestAddr::new(cpu.reg(Reg::R2))
                } else {
                    GuestAddr::new(cpu.reg(Reg::R1))
                };

                let old_seq = if seq_addr.as_u32() != 0 {
                    mem.read_u32(seq_addr).unwrap_or(0)
                } else {
                    0
                };
                let next_seq = if pi_addr.as_u32() != 0 {
                    let cur = mem.read_u32(pi_addr.add(32)).unwrap_or(1);
                    if cur == old_seq { cur.wrapping_add(1) } else { cur }
                } else {
                    old_seq.wrapping_add(1)
                };
                if new_seq_addr.as_u32() != 0 {
                    mem.write_u32(new_seq_addr, next_seq)?;
                }
                cpu.set_reg(Reg::R0, 1);
            }
            BionicFuncId::SystemPropertySerial => {
                let pi_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let serial = self.properties.system_property_serial(pi_addr, mem)?;
                cpu.set_reg(Reg::R0, serial);
            }
            BionicFuncId::SystemPropertyForeach => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AndroidSetAbortMessage => {
                let msg_addr = GuestAddr::new(cpu.reg(Reg::R0));
                if msg_addr.as_u32() != 0 {
                    let msg = Self::read_c_string(mem, msg_addr).unwrap_or_default();
                    let abort_buf = self.stub_base.add(0x3E00);
                    let bytes = msg.as_bytes();
                    let len = bytes.len().min(240);
                    mem.write_u32(abort_buf, len as u32)?;
                    mem.write_bytes(abort_buf.add(4), &bytes[..len])?;
                    mem.write_u8(abort_buf.add(4 + len as u32), 0)?;
                    self.abort_message = Some(msg.clone());
                    self.logs.push(LogMessage {
                        priority: 7, // ANDROID_LOG_FATAL
                        tag: "abort".to_string(),
                        text: msg,
                    });
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AndroidGetAbortMessage => {
                if self.abort_message.is_some() {
                    cpu.set_reg(Reg::R0, self.stub_base.add(0x3E00).as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }

            // Exception Handling & Unwinding (Stage 70)
            BionicFuncId::UnwindRaiseException | BionicFuncId::UnwindForcedUnwind => {
                // Returns _URC_END_OF_STACK (5) in absence of personality/unwind handler
                cpu.set_reg(Reg::R0, 5);
            }
            BionicFuncId::UnwindDeleteException => {
                let exc_addr = GuestAddr::new(cpu.reg(Reg::R0));
                if exc_addr.as_u32() != 0 {
                    let _ = mem.write_u32(exc_addr.add(8), 0);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::UnwindResume => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::UnwindGetGR => {
                let ctx_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let idx = cpu.reg(Reg::R1);
                if ctx_addr.as_u32() != 0 && idx < 16 {
                    let val = mem.read_u32(ctx_addr.add(idx * 4)).unwrap_or(0);
                    cpu.set_reg(Reg::R0, val);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::UnwindSetGR => {
                let ctx_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let idx = cpu.reg(Reg::R1);
                let val = cpu.reg(Reg::R2);
                if ctx_addr.as_u32() != 0 && idx < 16 {
                    let _ = mem.write_u32(ctx_addr.add(idx * 4), val);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::UnwindGetIP => {
                let ctx_addr = GuestAddr::new(cpu.reg(Reg::R0));
                if ctx_addr.as_u32() != 0 {
                    let pc = mem.read_u32(ctx_addr.add(15 * 4)).unwrap_or(0);
                    cpu.set_reg(Reg::R0, pc & !1);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::UnwindSetIP => {
                let ctx_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let val = cpu.reg(Reg::R1);
                if ctx_addr.as_u32() != 0 {
                    let _ = mem.write_u32(ctx_addr.add(15 * 4), val);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AeabiUnwindCppPr0 | BionicFuncId::AeabiUnwindCppPr1 | BionicFuncId::AeabiUnwindCppPr2 => {
                // Personality routines return _URC_CONTINUE_UNWIND (8)
                cpu.set_reg(Reg::R0, 8);
            }
            BionicFuncId::CxaBeginCleanup | BionicFuncId::CxaEndCleanup => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::UnwindBacktrace => {
                // Returns _URC_END_OF_STACK (5)
                cpu.set_reg(Reg::R0, 5);
            }
            BionicFuncId::UnwindComplete => {
                cpu.set_reg(Reg::R0, 0);
            }

            // POSIX Network & Socket Extensions (Stage 71)
            BionicFuncId::InetNtop => {
                let af = cpu.reg(Reg::R0) as i32;
                let src_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let dst_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let size = cpu.reg(Reg::R3);

                if af == 2 && src_ptr.as_u32() != 0 && dst_ptr.as_u32() != 0 {
                    let mut b = [0u8; 4];
                    mem.read_bytes(src_ptr, &mut b)?;
                    let s = format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
                    let bytes = s.as_bytes();
                    if (bytes.len() + 1) as u32 <= size {
                        mem.write_bytes(dst_ptr, bytes)?;
                        mem.write_u8(dst_ptr.add(bytes.len() as u32), 0)?;
                        cpu.set_reg(Reg::R0, dst_ptr.as_u32());
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::InetPton => {
                let af = cpu.reg(Reg::R0) as i32;
                let src_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let dst_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                if af == 2 && src_ptr.as_u32() != 0 && dst_ptr.as_u32() != 0 {
                    let s = Self::read_c_string(mem, src_ptr).unwrap_or_default();
                    if let Ok(addr) = s.parse::<std::net::Ipv4Addr>() {
                        mem.write_bytes(dst_ptr, &addr.octets())?;
                        cpu.set_reg(Reg::R0, 1);
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::GaiStrerror => {
                let errcode = cpu.reg(Reg::R0);
                let msg = match errcode {
                    0 => "Success",
                    1 => "Address family for hostname not supported",
                    2 => "Temporary failure in name resolution",
                    3 => "Bad value for ai_flags",
                    4 => "Non-recoverable failure in name resolution",
                    5 => "ai_family not supported",
                    6 => "Memory allocation failure",
                    7 => "No address associated with hostname",
                    8 => "hostname nor servname provided, or not known",
                    9 => "servname not supported for ai_socktype",
                    10 => "ai_socktype not supported",
                    11 => "System error returned in errno",
                    _ => "Unknown error",
                };
                let bytes = msg.as_bytes();
                mem.write_bytes(self.strerror_addr, bytes)?;
                mem.write_u8(self.strerror_addr.add(bytes.len() as u32), 0)?;
                cpu.set_reg(Reg::R0, self.strerror_addr.as_u32());
            }
            BionicFuncId::Getservbyname => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let name = if name_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, name_ptr).unwrap_or_default()
                } else {
                    String::new()
                };

                let port_opt = match name.as_str() {
                    "http" => Some(80u16),
                    "https" => Some(443u16),
                    "ftp" => Some(21u16),
                    "ssh" => Some(22u16),
                    "domain" | "dns" => Some(53u16),
                    "smtp" => Some(25u16),
                    "ntp" => Some(123u16),
                    _ => None,
                };

                if let Some(port) = port_opt {
                    let s_addr = self.stub_base.add(0x3E40);
                    let name_buf = self.stub_base.add(0x3E60);
                    let proto_buf = self.stub_base.add(0x3E70);

                    let mut nb = name.as_bytes().to_vec();
                    nb.push(0);
                    mem.write_bytes(name_buf, &nb)?;
                    mem.write_bytes(proto_buf, b"tcp\0")?;

                    mem.write_u32(s_addr, name_buf.as_u32())?;
                    mem.write_u32(s_addr.add(4), 0)?;
                    mem.write_u32(s_addr.add(8), (port.to_be() as i32) as u32)?;
                    mem.write_u32(s_addr.add(12), proto_buf.as_u32())?;

                    cpu.set_reg(Reg::R0, s_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Getservbyport => {
                let raw_port = cpu.reg(Reg::R0) as u16;
                let host_port = u16::from_be(raw_port);

                let name_opt = match host_port {
                    80 => Some("http"),
                    443 => Some("https"),
                    21 => Some("ftp"),
                    22 => Some("ssh"),
                    53 => Some("domain"),
                    25 => Some("smtp"),
                    123 => Some("ntp"),
                    _ => None,
                };

                if let Some(name) = name_opt {
                    let s_addr = self.stub_base.add(0x3E40);
                    let name_buf = self.stub_base.add(0x3E60);
                    let proto_buf = self.stub_base.add(0x3E70);

                    let mut nb = name.as_bytes().to_vec();
                    nb.push(0);
                    mem.write_bytes(name_buf, &nb)?;
                    mem.write_bytes(proto_buf, b"tcp\0")?;

                    mem.write_u32(s_addr, name_buf.as_u32())?;
                    mem.write_u32(s_addr.add(4), 0)?;
                    mem.write_u32(s_addr.add(8), (raw_port as i32) as u32)?;
                    mem.write_u32(s_addr.add(12), proto_buf.as_u32())?;

                    cpu.set_reg(Reg::R0, s_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Getprotobyname => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let name = if name_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, name_ptr).unwrap_or_default()
                } else {
                    String::new()
                };

                let proto_opt = match name.as_str() {
                    "ip" => Some(0u32),
                    "icmp" => Some(1u32),
                    "tcp" => Some(6u32),
                    "udp" => Some(17u32),
                    "ipv6" => Some(41u32),
                    _ => None,
                };

                if let Some(proto) = proto_opt {
                    let p_addr = self.stub_base.add(0x3E80);
                    let name_buf = self.stub_base.add(0x3EA0);

                    let mut nb = name.as_bytes().to_vec();
                    nb.push(0);
                    mem.write_bytes(name_buf, &nb)?;

                    mem.write_u32(p_addr, name_buf.as_u32())?;
                    mem.write_u32(p_addr.add(4), 0)?;
                    mem.write_u32(p_addr.add(8), proto)?;

                    cpu.set_reg(Reg::R0, p_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Getprotobynumber => {
                let proto = cpu.reg(Reg::R0);
                let name_opt = match proto {
                    0 => Some("ip"),
                    1 => Some("icmp"),
                    6 => Some("tcp"),
                    17 => Some("udp"),
                    41 => Some("ipv6"),
                    _ => None,
                };

                if let Some(name) = name_opt {
                    let p_addr = self.stub_base.add(0x3E80);
                    let name_buf = self.stub_base.add(0x3EA0);

                    let mut nb = name.as_bytes().to_vec();
                    nb.push(0);
                    mem.write_bytes(name_buf, &nb)?;

                    mem.write_u32(p_addr, name_buf.as_u32())?;
                    mem.write_u32(p_addr.add(4), 0)?;
                    mem.write_u32(p_addr.add(8), proto)?;

                    cpu.set_reg(Reg::R0, p_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Socketpair => {
                let domain = cpu.reg(Reg::R0) as i32;
                let sock_type = cpu.reg(Reg::R1) as i32;
                let proto = cpu.reg(Reg::R2) as i32;
                let sv_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                if sv_ptr.as_u32() != 0 {
                    let fd1 = self.alloc_guest_fd();
                    self.socket_fds.insert(fd1, (domain, sock_type, true));
                    let fd2 = self.alloc_guest_fd();
                    self.socket_fds.insert(fd2, (domain, sock_type, true));

                    let mut s1 = GuestSocketState::new(domain, sock_type, proto);
                    s1.connected = true;
                    s1.backing = HostSocketBacking::SyntheticConnected {
                        rx_buf: VecDeque::new(),
                        peer_fd: Some(fd2),
                    };
                    let mut s2 = GuestSocketState::new(domain, sock_type, proto);
                    s2.connected = true;
                    s2.backing = HostSocketBacking::SyntheticConnected {
                        rx_buf: VecDeque::new(),
                        peer_fd: Some(fd1),
                    };
                    self.host_sockets.insert(fd1, s1);
                    self.host_sockets.insert(fd2, s2);

                    mem.write_u32(sv_ptr, fd1)?;
                    mem.write_u32(sv_ptr.add(4), fd2)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 14); // EFAULT
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::EpollCreate | BionicFuncId::EpollCreate1 => {
                let epfd = self.alloc_guest_fd();
                self.epoll_fds.insert(epfd, Vec::new());
                cpu.set_reg(Reg::R0, epfd);
            }
            BionicFuncId::EpollCtl => {
                let epfd = cpu.reg(Reg::R0);
                let op = cpu.reg(Reg::R1);
                let target_fd = cpu.reg(Reg::R2);
                let event_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                if let Some(regs) = self.epoll_fds.get_mut(&epfd) {
                    match op {
                        1 => { // EPOLL_CTL_ADD
                            let events = if event_ptr.as_u32() != 0 {
                                mem.read_u32(event_ptr).unwrap_or(0)
                            } else {
                                0
                            };
                            let data = if event_ptr.as_u32() != 0 {
                                (mem.read_u32(event_ptr.add(4)).unwrap_or(0) as u64)
                                    | ((mem.read_u32(event_ptr.add(8)).unwrap_or(0) as u64) << 32)
                            } else {
                                0
                            };
                            regs.retain(|r| r.fd != target_fd);
                            regs.push(EpollRegistration {
                                fd: target_fd,
                                events,
                                data,
                            });
                            cpu.set_reg(Reg::R0, 0);
                        }
                        2 => { // EPOLL_CTL_DEL
                            regs.retain(|r| r.fd != target_fd);
                            cpu.set_reg(Reg::R0, 0);
                        }
                        3 => { // EPOLL_CTL_MOD
                            if let Some(r) = regs.iter_mut().find(|r| r.fd == target_fd) {
                                if event_ptr.as_u32() != 0 {
                                    r.events = mem.read_u32(event_ptr).unwrap_or(0);
                                    r.data = (mem.read_u32(event_ptr.add(4)).unwrap_or(0) as u64)
                                        | ((mem.read_u32(event_ptr.add(8)).unwrap_or(0) as u64) << 32);
                                }
                                cpu.set_reg(Reg::R0, 0);
                            } else {
                                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                            }
                        }
                        _ => cpu.set_reg(Reg::R0, 0xFFFF_FFFF),
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::EpollWait | BionicFuncId::EpollPwait => {
                let epfd = self.resolve_fd(cpu.reg(Reg::R0));
                let events_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let maxevents = cpu.reg(Reg::R2);
                let timeout_ms = cpu.reg(Reg::R3) as i32;

                if !self.epoll_fds.contains_key(&epfd) || events_ptr.as_u32() == 0 || maxevents == 0 {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    let regs = self.epoll_fds.get(&epfd).cloned().unwrap_or_default();
                    let wait_cap = if timeout_ms < 0 {
                        Duration::from_millis(200)
                    } else {
                        Duration::from_millis((timeout_ms as u64).min(5000))
                    };
                    let deadline = Instant::now() + wait_cap;
                    let mut ready_events: Vec<(u32, u64)> = Vec::new();
                    loop {
                        ready_events.clear();
                        for r in &regs {
                            let ev = self.check_fd_readiness(r.fd, r.events);
                            if ev != 0 {
                                ready_events.push((ev, r.data));
                                if ready_events.len() >= maxevents as usize {
                                    break;
                                }
                            }
                        }
                        if !ready_events.is_empty() || regs.is_empty() || timeout_ms == 0 || Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    for (i, (ev, data)) in ready_events.iter().enumerate() {
                        let slot = events_ptr.add((i as u32) * 12);
                        mem.write_u32(slot, *ev)?;
                        mem.write_u32(slot.add(4), *data as u32)?;
                        mem.write_u32(slot.add(8), (*data >> 32) as u32)?;
                    }
                    cpu.set_reg(Reg::R0, ready_events.len() as u32);
                }
            }
            BionicFuncId::Pselect => {
                let nfds = cpu.reg(Reg::R0);
                let readfds = GuestAddr::new(cpu.reg(Reg::R1));
                let writefds = GuestAddr::new(cpu.reg(Reg::R2));
                let exceptfds = GuestAddr::new(cpu.reg(Reg::R3));
                let tmo_sp = mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0);
                let timeout_ms = if tmo_sp != 0 {
                    let sec = mem.read_u32(GuestAddr::new(tmo_sp)).unwrap_or(0) as u64;
                    let nsec = mem.read_u32(GuestAddr::new(tmo_sp + 4)).unwrap_or(0) as u64;
                    (sec.saturating_mul(1000)).saturating_add(nsec / 1_000_000).min(5000) as i32
                } else {
                    0
                };
                let count = self.run_select_poll(nfds, readfds, writefds, exceptfds, timeout_ms, mem)?;
                cpu.set_reg(Reg::R0, count);
            }
            BionicFuncId::Ppoll => {
                let fds_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let nfds = cpu.reg(Reg::R1);
                let tmo_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let timeout_ms = if fds_ptr.as_u32() != 0 && tmo_ptr.as_u32() != 0 {
                    let sec = mem.read_u32(tmo_ptr).unwrap_or(0) as u64;
                    let nsec = mem.read_u32(tmo_ptr.add(4)).unwrap_or(0) as u64;
                    (sec.saturating_mul(1000)).saturating_add(nsec / 1_000_000).min(5000) as i32
                } else {
                    0
                };
                let count = self.run_poll_fds(fds_ptr, nfds, timeout_ms, mem)?;
                cpu.set_reg(Reg::R0, count);
            }

            // High-Resolution Timers & POSIX Signals Extensions (Stage 72)
            BionicFuncId::TimerCreate => {
                let clockid = cpu.reg(Reg::R0);
                let sevp = GuestAddr::new(cpu.reg(Reg::R1));
                let timerid_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let sigev_signo = if sevp.as_u32() != 0 {
                    mem.read_u32(sevp.add(4)).unwrap_or(14) // default SIGALRM = 14
                } else {
                    14
                };

                let timerid = self.next_timer_id;
                self.next_timer_id += 1;

                self.timers.insert(timerid, PosixTimer {
                    clockid,
                    sigev_signo,
                    interval_sec: 0,
                    interval_nsec: 0,
                    value_sec: 0,
                    value_nsec: 0,
                    overrun_count: 0,
                });

                if timerid_ptr.as_u32() != 0 {
                    mem.write_u32(timerid_ptr, timerid)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::TimerSettime => {
                let timerid = cpu.reg(Reg::R0);
                let _flags = cpu.reg(Reg::R1);
                let new_val_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let old_val_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                if let Some(timer) = self.timers.get_mut(&timerid) {
                    if old_val_ptr.as_u32() != 0 {
                        mem.write_u32(old_val_ptr, timer.interval_sec)?;
                        mem.write_u32(old_val_ptr.add(4), timer.interval_nsec)?;
                        mem.write_u32(old_val_ptr.add(8), timer.value_sec)?;
                        mem.write_u32(old_val_ptr.add(12), timer.value_nsec)?;
                    }
                    if new_val_ptr.as_u32() != 0 {
                        timer.interval_sec = mem.read_u32(new_val_ptr).unwrap_or(0);
                        timer.interval_nsec = mem.read_u32(new_val_ptr.add(4)).unwrap_or(0);
                        timer.value_sec = mem.read_u32(new_val_ptr.add(8)).unwrap_or(0);
                        timer.value_nsec = mem.read_u32(new_val_ptr.add(12)).unwrap_or(0);
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::TimerGettime => {
                let timerid = cpu.reg(Reg::R0);
                let curr_val_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                if let Some(timer) = self.timers.get(&timerid) {
                    if curr_val_ptr.as_u32() != 0 {
                        mem.write_u32(curr_val_ptr, timer.interval_sec)?;
                        mem.write_u32(curr_val_ptr.add(4), timer.interval_nsec)?;
                        mem.write_u32(curr_val_ptr.add(8), timer.value_sec)?;
                        mem.write_u32(curr_val_ptr.add(12), timer.value_nsec)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::TimerGetoverrun => {
                let timerid = cpu.reg(Reg::R0);
                if let Some(timer) = self.timers.get(&timerid) {
                    cpu.set_reg(Reg::R0, timer.overrun_count);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::TimerDelete => {
                let timerid = cpu.reg(Reg::R0);
                if self.timers.remove(&timerid).is_some() {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Sigpending => {
                let set_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if set_ptr.as_u32() != 0 {
                    let pending = self.signal_state.pending_mask;
                    mem.write_u32(set_ptr, pending as u32)?;
                    mem.write_u32(set_ptr.add(4), (pending >> 32) as u32)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Sigsuspend => {
                // Temporarily unblocks signals and waits. Stub: return -1 with EINTR
                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
            }
            BionicFuncId::Sigwait => {
                let set_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let sig_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                if set_ptr.as_u32() != 0 {
                    let low = mem.read_u32(set_ptr).unwrap_or(0);
                    let sig = if low != 0 {
                        low.trailing_zeros() + 1
                    } else {
                        14 // default SIGALRM
                    };
                    if sig_ptr.as_u32() != 0 {
                        mem.write_u32(sig_ptr, sig)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                }
            }
            BionicFuncId::Sigtimedwait | BionicFuncId::Sigwaitinfo => {
                let set_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let info_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                if set_ptr.as_u32() != 0 {
                    let low = mem.read_u32(set_ptr).unwrap_or(0);
                    let sig = if low != 0 {
                        low.trailing_zeros() + 1
                    } else {
                        14
                    };
                    if info_ptr.as_u32() != 0 {
                        mem.write_u32(info_ptr, sig)?; // si_signo
                        mem.write_u32(info_ptr.add(4), 0)?; // si_errno
                        mem.write_u32(info_ptr.add(8), 0)?; // si_code
                    }
                    cpu.set_reg(Reg::R0, sig);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }

            // Process Resource Limits & System Info (Stage 73)
            BionicFuncId::Getrlimit | BionicFuncId::Getrlimit64 => {
                let res = cpu.reg(Reg::R0);
                let rlp = GuestAddr::new(cpu.reg(Reg::R1));
                let (cur, max) = self.rlimits.get(&res).copied().unwrap_or((u64::MAX, u64::MAX));

                if rlp.as_u32() != 0 {
                    if func_id == BionicFuncId::Getrlimit {
                        let cur32 = if cur > u32::MAX as u64 { u32::MAX } else { cur as u32 };
                        let max32 = if max > u32::MAX as u64 { u32::MAX } else { max as u32 };
                        mem.write_u32(rlp, cur32)?;
                        mem.write_u32(rlp.add(4), max32)?;
                    } else {
                        mem.write_u32(rlp, cur as u32)?;
                        mem.write_u32(rlp.add(4), (cur >> 32) as u32)?;
                        mem.write_u32(rlp.add(8), max as u32)?;
                        mem.write_u32(rlp.add(12), (max >> 32) as u32)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Setrlimit | BionicFuncId::Setrlimit64 => {
                let res = cpu.reg(Reg::R0);
                let rlp = GuestAddr::new(cpu.reg(Reg::R1));

                if rlp.as_u32() != 0 {
                    let (cur, max) = if func_id == BionicFuncId::Setrlimit {
                        let c = mem.read_u32(rlp).unwrap_or(0) as u64;
                        let m = mem.read_u32(rlp.add(4)).unwrap_or(0) as u64;
                        (c, m)
                    } else {
                        let c = (mem.read_u32(rlp).unwrap_or(0) as u64)
                            | ((mem.read_u32(rlp.add(4)).unwrap_or(0) as u64) << 32);
                        let m = (mem.read_u32(rlp.add(8)).unwrap_or(0) as u64)
                            | ((mem.read_u32(rlp.add(12)).unwrap_or(0) as u64) << 32);
                        (c, m)
                    };
                    self.rlimits.insert(res, (cur, max));
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Prlimit | BionicFuncId::Prlimit64 => {
                let _pid = cpu.reg(Reg::R0);
                let res = cpu.reg(Reg::R1);
                let new_lim = GuestAddr::new(cpu.reg(Reg::R2));
                let old_lim = GuestAddr::new(cpu.reg(Reg::R3));

                let (cur, max) = self.rlimits.get(&res).copied().unwrap_or((u64::MAX, u64::MAX));

                if old_lim.as_u32() != 0 {
                    if func_id == BionicFuncId::Prlimit {
                        let cur32 = if cur > u32::MAX as u64 { u32::MAX } else { cur as u32 };
                        let max32 = if max > u32::MAX as u64 { u32::MAX } else { max as u32 };
                        mem.write_u32(old_lim, cur32)?;
                        mem.write_u32(old_lim.add(4), max32)?;
                    } else {
                        mem.write_u32(old_lim, cur as u32)?;
                        mem.write_u32(old_lim.add(4), (cur >> 32) as u32)?;
                        mem.write_u32(old_lim.add(8), max as u32)?;
                        mem.write_u32(old_lim.add(12), (max >> 32) as u32)?;
                    }
                }

                if new_lim.as_u32() != 0 {
                    let (nc, nm) = if func_id == BionicFuncId::Prlimit {
                        let c = mem.read_u32(new_lim).unwrap_or(0) as u64;
                        let m = mem.read_u32(new_lim.add(4)).unwrap_or(0) as u64;
                        (c, m)
                    } else {
                        let c = (mem.read_u32(new_lim).unwrap_or(0) as u64)
                            | ((mem.read_u32(new_lim.add(4)).unwrap_or(0) as u64) << 32);
                        let m = (mem.read_u32(new_lim.add(8)).unwrap_or(0) as u64)
                            | ((mem.read_u32(new_lim.add(12)).unwrap_or(0) as u64) << 32);
                        (c, m)
                    };
                    self.rlimits.insert(res, (nc, nm));
                }

                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Sysinfo => {
                let info_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if info_ptr.as_u32() != 0 {
                    mem.write_u32(info_ptr, 3600)?; // uptime = 1 hour
                    mem.write_u32(info_ptr.add(4), 65536)?; // loads[0]
                    mem.write_u32(info_ptr.add(8), 65536)?; // loads[1]
                    mem.write_u32(info_ptr.add(12), 65536)?; // loads[2]
                    mem.write_u32(info_ptr.add(16), 0x8000_0000)?; // totalram = 2 GB
                    mem.write_u32(info_ptr.add(20), 0x4000_0000)?; // freeram = 1 GB
                    mem.write_u32(info_ptr.add(24), 0)?; // sharedram
                    mem.write_u32(info_ptr.add(28), 0)?; // bufferram
                    mem.write_u32(info_ptr.add(32), 0)?; // totalswap
                    mem.write_u32(info_ptr.add(36), 0)?; // freeswap
                    mem.write_u16(info_ptr.add(40), 42)?; // procs
                    mem.write_u16(info_ptr.add(42), 0)?; // pad
                    mem.write_u32(info_ptr.add(44), 0)?; // totalhigh
                    mem.write_u32(info_ptr.add(48), 0)?; // freehigh
                    mem.write_u32(info_ptr.add(52), 1)?; // mem_unit = 1 byte
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Getpagesize => {
                cpu.set_reg(Reg::R0, 4096);
            }
            BionicFuncId::GetNprocs | BionicFuncId::GetNprocsConf => {
                let nprocs = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(4);
                cpu.set_reg(Reg::R0, nprocs);
            }
            BionicFuncId::Sysconf => {
                let name = cpu.reg(Reg::R0);
                let nprocs = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(4);
                let val = match name {
                    0 => 131072,   // _SC_ARG_MAX
                    1 => 1024,     // _SC_CHILD_MAX
                    2 | 6 => 100,  // _SC_CLK_TCK
                    3 => 65536,    // _SC_NGROUPS_MAX
                    4 | 5 => 1024, // _SC_OPEN_MAX
                    29 | 30 | 39 | 40 => 4096, // _SC_PAGESIZE / _SC_PAGE_SIZE
                    85 => 1048576, // _SC_PHYS_PAGES (4GB / 4KB)
                    86 => 524288,  // _SC_AVPHYS_PAGES (2GB / 4KB)
                    96 => nprocs,  // _SC_NPROCESSORS_CONF
                    97 => nprocs,  // _SC_NPROCESSORS_ONLN
                    _ => 0xFFFF_FFFF,
                };
                cpu.set_reg(Reg::R0, val);
            }

            // Extended Filesystem & Path APIs (Stage 74)
            BionicFuncId::Symlink | BionicFuncId::Symlinkat |
            BionicFuncId::Link | BionicFuncId::Linkat |
            BionicFuncId::Chmod | BionicFuncId::Fchmod | BionicFuncId::Fchmodat |
            BionicFuncId::Chown | BionicFuncId::Fchown | BionicFuncId::Lchown | BionicFuncId::Fchownat |
            BionicFuncId::Mknod | BionicFuncId::Mknodat |
            BionicFuncId::Sync | BionicFuncId::Fsync | BionicFuncId::Fdatasync => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Pipe2 => {
                let arr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let _flags = cpu.reg(Reg::R1);
                let read_fd = self.alloc_guest_fd();
                self.pipe_fds.insert(read_fd, (0, Vec::new()));
                let write_fd = self.alloc_guest_fd();
                self.pipe_fds.insert(read_fd, (write_fd, Vec::new()));
                if arr_ptr.as_u32() != 0 {
                    mem.write_u32(arr_ptr, read_fd)?;
                    mem.write_u32(arr_ptr.add(4), write_fd)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Dup3 => {
                let old_fd = cpu.reg(Reg::R0);
                let new_fd = cpu.reg(Reg::R1);
                let _flags = cpu.reg(Reg::R2);
                if old_fd == new_fd {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF); // EINVAL per POSIX
                } else {
                    let res_fd = self.duplicate_guest_fd(old_fd, Some(new_fd));
                    cpu.set_reg(Reg::R0, res_fd);
                }
            }
            BionicFuncId::Statfs | BionicFuncId::Statfs64 | BionicFuncId::Fstatfs | BionicFuncId::Fstatfs64 |
            BionicFuncId::Statvfs | BionicFuncId::Fstatvfs => {
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if buf_ptr.as_u32() != 0 {
                    // struct statfs / statvfs:
                    // 0: f_type (0xEF53 = ext4)
                    // 4: f_bsize (4096)
                    // 8: f_blocks (10485760 = 40GB)
                    // 12: f_bfree (5242880 = 20GB)
                    // 16: f_bavail (5242880)
                    // 20: f_files (1000000)
                    // 24: f_ffree (900000)
                    // 28: f_fsid.val[0]
                    // 32: f_fsid.val[1]
                    // 36: f_namelen (255)
                    // 40: f_frsize (4096)
                    // 44: f_flags (0)
                    mem.write_u32(buf_ptr, 0xEF53)?;
                    mem.write_u32(buf_ptr.add(4), 4096)?;
                    mem.write_u32(buf_ptr.add(8), 10_485_760)?;
                    mem.write_u32(buf_ptr.add(12), 5_242_880)?;
                    mem.write_u32(buf_ptr.add(16), 5_242_880)?;
                    mem.write_u32(buf_ptr.add(20), 1_000_000)?;
                    mem.write_u32(buf_ptr.add(24), 900_000)?;
                    mem.write_u32(buf_ptr.add(28), 0)?;
                    mem.write_u32(buf_ptr.add(32), 0)?;
                    mem.write_u32(buf_ptr.add(36), 255)?;
                    mem.write_u32(buf_ptr.add(40), 4096)?;
                    mem.write_u32(buf_ptr.add(44), 0)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            // Terminal / TTY & IOCTL APIs (Stage 75)
            BionicFuncId::Isatty => {
                let fd = cpu.reg(Reg::R0);
                if fd <= 2 {
                    cpu.set_reg(Reg::R0, 1);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Ttyname => {
                let fd = cpu.reg(Reg::R0);
                if fd <= 2 {
                    let dev_pts = b"/dev/pts/0\0";
                    mem.write_bytes(self.ttyname_addr, dev_pts)?;
                    cpu.set_reg(Reg::R0, self.ttyname_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::TtynameR => {
                let fd = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let buflen = cpu.reg(Reg::R2);
                if fd > 2 {
                    cpu.set_reg(Reg::R0, 25); // ENOTTY
                } else if buflen < 11 {
                    cpu.set_reg(Reg::R0, 34); // ERANGE
                } else if buf_ptr.as_u32() != 0 {
                    let dev_pts = b"/dev/pts/0\0";
                    mem.write_bytes(buf_ptr, dev_pts)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 14); // EFAULT
                }
            }
            BionicFuncId::Tcgetattr => {
                let termios_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if termios_ptr.as_u32() != 0 {
                    // struct termios:
                    // 0:  c_iflag (ICRNL | IXON = 0x0500)
                    // 4:  c_oflag (OPOST | ONLCR = 0x0005)
                    // 8:  c_cflag (B38400 | CS8 | CREAD = 0x00BF)
                    // 12: c_lflag (ISIG | ICANON | ECHO | ECHOE = 0x8A3B)
                    // 16: c_line (0)
                    // 17..48: c_cc (32 bytes control characters)
                    mem.write_u32(termios_ptr, 0x0500)?;
                    mem.write_u32(termios_ptr.add(4), 0x0005)?;
                    mem.write_u32(termios_ptr.add(8), 0x00BF)?;
                    mem.write_u32(termios_ptr.add(12), 0x8A3B)?;
                    mem.write_u8(termios_ptr.add(16), 0)?;
                    let mut cc = [0u8; 32];
                    cc[5] = 0; // VTIME
                    cc[6] = 1; // VMIN
                    mem.write_bytes(termios_ptr.add(17), &cc)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Tcsetattr | BionicFuncId::Tcflush | BionicFuncId::Tcsendbreak |
            BionicFuncId::Tcdrain | BionicFuncId::Tcflow => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Cfgetispeed | BionicFuncId::Cfgetospeed => {
                let termios_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if termios_ptr.as_u32() != 0 {
                    let c_cflag = mem.read_u32(termios_ptr.add(8))?;
                    let speed = c_cflag & 0x100F;
                    cpu.set_reg(Reg::R0, speed);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Cfsetispeed | BionicFuncId::Cfsetospeed => {
                let termios_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let speed = cpu.reg(Reg::R1);
                if termios_ptr.as_u32() != 0 {
                    let c_cflag = mem.read_u32(termios_ptr.add(8))?;
                    let updated = (c_cflag & !0x100F) | (speed & 0x100F);
                    mem.write_u32(termios_ptr.add(8), updated)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Cfmakeraw => {
                let termios_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if termios_ptr.as_u32() != 0 {
                    let iflag = mem.read_u32(termios_ptr)?;
                    let oflag = mem.read_u32(termios_ptr.add(4))?;
                    let cflag = mem.read_u32(termios_ptr.add(8))?;
                    let lflag = mem.read_u32(termios_ptr.add(12))?;

                    mem.write_u32(termios_ptr, iflag & !0x05FF)?;
                    mem.write_u32(termios_ptr.add(4), oflag & !0x0001)?;
                    mem.write_u32(termios_ptr.add(8), (cflag & !0x0130) | 0x0030)?;
                    mem.write_u32(termios_ptr.add(12), lflag & !0x804B)?;
                    mem.write_u8(termios_ptr.add(17 + 5), 0)?;
                    mem.write_u8(termios_ptr.add(17 + 6), 1)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Ioctl => {
                let _fd = cpu.reg(Reg::R0);
                let request = cpu.reg(Reg::R1);
                let argp = GuestAddr::new(cpu.reg(Reg::R2));
                match request {
                    0x5413 => {
                        // TIOCGWINSZ: struct winsize { ws_row, ws_col, ws_xpixel, ws_ypixel }
                        if argp.as_u32() != 0 {
                            mem.write_u16(argp, 24)?;
                            mem.write_u16(argp.add(2), 80)?;
                            mem.write_u16(argp.add(4), 0)?;
                            mem.write_u16(argp.add(6), 0)?;
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    0x541B => {
                        // FIONREAD
                        if argp.as_u32() != 0 {
                            mem.write_u32(argp, 0)?;
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    0x5401 => {
                        // TCGETS
                        if argp.as_u32() != 0 {
                            mem.write_u32(argp, 0x0500)?;
                            mem.write_u32(argp.add(4), 0x0005)?;
                            mem.write_u32(argp.add(8), 0x00BF)?;
                            mem.write_u32(argp.add(12), 0x8A3B)?;
                            mem.write_u8(argp.add(16), 0)?;
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    _ => {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }
            // System Event Tracing & Android Trace (Stage 76)
            BionicFuncId::AtraceInit => {
                // Initialize tracing state, default no-op per Bionic
            }
            BionicFuncId::AtraceSetTracingEnabled => {
                let enabled = cpu.reg(Reg::R0) != 0;
                self.atrace_enabled = enabled;
            }
            BionicFuncId::AtraceGetEnabledTags => {
                if self.atrace_enabled {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                    cpu.set_reg(Reg::R1, 0xFFFF_FFFF);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                    cpu.set_reg(Reg::R1, 0);
                }
            }
            BionicFuncId::AtraceBeginBody => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if self.atrace_enabled && name_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    self.atrace_events.push(AtraceEvent::Begin(name));
                }
            }
            BionicFuncId::AtraceEndBody => {
                if self.atrace_enabled {
                    self.atrace_events.push(AtraceEvent::End);
                }
            }
            BionicFuncId::AtraceAsyncBeginBody => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let cookie = cpu.reg(Reg::R1) as i32;
                if self.atrace_enabled && name_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    self.atrace_events.push(AtraceEvent::AsyncBegin(name, cookie));
                }
            }
            BionicFuncId::AtraceAsyncEndBody => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let cookie = cpu.reg(Reg::R1) as i32;
                if self.atrace_enabled && name_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    self.atrace_events.push(AtraceEvent::AsyncEnd(name, cookie));
                }
            }
            BionicFuncId::AtraceIntBody => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let value = cpu.reg(Reg::R1) as i32;
                if self.atrace_enabled && name_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    self.atrace_events.push(AtraceEvent::Counter(name, value as i64));
                }
            }
            BionicFuncId::AtraceInt64Body => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let low = cpu.reg(Reg::R2) as u64;
                let high = cpu.reg(Reg::R3) as u64;
                let value = (high << 32) | low;
                if self.atrace_enabled && name_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    self.atrace_events.push(AtraceEvent::Counter(name, value as i64));
                }
            }
            // EventFD & POSIX Asynchronous I/O APIs (Stage 77)
            BionicFuncId::Eventfd => {
                let initval = cpu.reg(Reg::R0);
                let flags = cpu.reg(Reg::R1);
                let fd = self.alloc_guest_fd();
                self.eventfd_table.insert(fd, (initval as u64, flags));
                cpu.set_reg(Reg::R0, fd);
            }
            BionicFuncId::EventfdRead => {
                let fd = cpu.reg(Reg::R0);
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if let Some((counter, flags)) = self.eventfd_table.get_mut(&fd) {
                    let val = if *flags & 1 != 0 {
                        if *counter > 0 {
                            *counter -= 1;
                            1u64
                        } else {
                            0u64
                        }
                    } else {
                        let c = *counter;
                        *counter = 0;
                        c
                    };
                    if val_ptr.as_u32() != 0 {
                        mem.write_u32(val_ptr, (val & 0xFFFF_FFFF) as u32)?;
                        mem.write_u32(val_ptr.add(4), (val >> 32) as u32)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::EventfdWrite => {
                let fd = cpu.reg(Reg::R0);
                let low = cpu.reg(Reg::R2) as u64;
                let high = cpu.reg(Reg::R3) as u64;
                let val = if low == 0 && high == 0 && cpu.reg(Reg::R1) != 0 {
                    cpu.reg(Reg::R1) as u64
                } else {
                    (high << 32) | low
                };
                if let Some((counter, _flags)) = self.eventfd_table.get_mut(&fd) {
                    *counter = (*counter).saturating_add(val);
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::AioRead | BionicFuncId::AioWrite | BionicFuncId::AioError |
            BionicFuncId::AioSuspend => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AioReturn => {
                let aiocbp = GuestAddr::new(cpu.reg(Reg::R0));
                if aiocbp.as_u32() != 0 {
                    let nbytes = mem.read_u32(aiocbp.add(20)).unwrap_or(0);
                    cpu.set_reg(Reg::R0, nbytes);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AioCancel => {
                cpu.set_reg(Reg::R0, 2); // AIO_ALLDONE
            }
            // POSIX Extended Capabilities & Credentials (Stage 78)
            BionicFuncId::Capget => {
                let hdrp = GuestAddr::new(cpu.reg(Reg::R0));
                let datap = GuestAddr::new(cpu.reg(Reg::R1));
                if hdrp.as_u32() != 0 {
                    mem.write_u32(hdrp, 0x2008_0522)?; // _LINUX_CAPABILITY_VERSION_3
                }
                if datap.as_u32() != 0 {
                    mem.write_u32(datap, 0)?;
                    mem.write_u32(datap.add(4), 0)?;
                    mem.write_u32(datap.add(8), 0)?;
                    mem.write_u32(datap.add(12), 0)?;
                    mem.write_u32(datap.add(16), 0)?;
                    mem.write_u32(datap.add(20), 0)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Capset | BionicFuncId::Setgroups |
            BionicFuncId::Setresuid | BionicFuncId::Setresgid |
            BionicFuncId::Setreuid | BionicFuncId::Setregid => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Getgroups => {
                let size = cpu.reg(Reg::R0) as usize;
                let list_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if size == 0 {
                    cpu.set_reg(Reg::R0, 1);
                } else if list_ptr.as_u32() != 0 {
                    mem.write_u32(list_ptr, 10000)?; // AID_APP_START
                    cpu.set_reg(Reg::R0, 1);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Getresuid | BionicFuncId::Getresgid => {
                let r_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let e_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let s_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if r_ptr.as_u32() != 0 {
                    mem.write_u32(r_ptr, 10000)?;
                }
                if e_ptr.as_u32() != 0 {
                    mem.write_u32(e_ptr, 10000)?;
                }
                if s_ptr.as_u32() != 0 {
                    mem.write_u32(s_ptr, 10000)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            // CPU Affinity & Multi-core Thread Scheduling APIs (Stage 79)
            BionicFuncId::SchedSetaffinity => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::SchedGetaffinity => {
                let _pid = cpu.reg(Reg::R0);
                let cpusetsize = cpu.reg(Reg::R1) as usize;
                let mask_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if mask_ptr.as_u32() != 0 {
                    let nprocs = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(4);
                    let mask = if nprocs >= 32 { 0xFFFF_FFFF } else { (1u32 << nprocs) - 1 };
                    mem.write_u32(mask_ptr, mask)?;
                    if cpusetsize > 4 {
                        for i in 4..cpusetsize {
                            mem.write_u8(mask_ptr.add(i as u32), 0)?;
                        }
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SchedGetcpu => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::SchedGetscheduler => {
                cpu.set_reg(Reg::R0, 0); // SCHED_OTHER (0)
            }
            BionicFuncId::SchedSetscheduler | BionicFuncId::SchedSetparam => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::SchedGetparam => {
                let param_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if param_ptr.as_u32() != 0 {
                    mem.write_u32(param_ptr, 0)?; // sched_priority = 0
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::SchedGetPriorityMin => {
                let policy = cpu.reg(Reg::R0);
                let min_pri = if policy == 1 || policy == 2 { 1 } else { 0 };
                cpu.set_reg(Reg::R0, min_pri);
            }
            BionicFuncId::SchedGetPriorityMax => {
                let policy = cpu.reg(Reg::R0);
                let max_pri = if policy == 1 || policy == 2 { 99 } else { 0 };
                cpu.set_reg(Reg::R0, max_pri);
            }
            BionicFuncId::SchedRrGetInterval => {
                let tp_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if tp_ptr.as_u32() != 0 {
                    mem.write_u32(tp_ptr, 0)?; // tv_sec = 0
                    mem.write_u32(tp_ptr.add(4), 10_000_000)?; // tv_nsec = 10ms
                }
                cpu.set_reg(Reg::R0, 0);
            }
            // POSIX Shared Memory, Anonymous Files & Android Ashmem (Stage 80)
            BionicFuncId::ShmOpen => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let oflag = cpu.reg(Reg::R1);
                let _mode = cpu.reg(Reg::R2);
                let name = if name_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, name_ptr).unwrap_or_else(|_| "shm".to_string())
                } else {
                    "shm".to_string()
                };
                let fd = match self.vfs.open("/dev/ashmem", oflag) {
                    Ok(fd) => {
                        if let Some(region) = self.vfs.ashmem_regions.get_mut(&fd) {
                            region.name = format!("/dev/shm/{}", name.trim_start_matches('/'));
                        }
                        fd
                    }
                    Err(_) => 0xFFFF_FFFF,
                };
                cpu.set_reg(Reg::R0, fd);
            }
            BionicFuncId::ShmUnlink => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::MemfdCreate => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let _flags = cpu.reg(Reg::R1);
                let name = if name_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, name_ptr).unwrap_or_else(|_| "memfd".to_string())
                } else {
                    "memfd".to_string()
                };
                let fd = match self.vfs.open("/dev/ashmem", 2) {
                    Ok(fd) => {
                        if let Some(region) = self.vfs.ashmem_regions.get_mut(&fd) {
                            region.name = name;
                        }
                        fd
                    }
                    Err(_) => 0xFFFF_FFFF,
                };
                cpu.set_reg(Reg::R0, fd);
            }
            BionicFuncId::AshmemCreateRegion => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let size = cpu.reg(Reg::R1) as usize;
                let name = if name_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, name_ptr).unwrap_or_else(|_| "ashmem".to_string())
                } else {
                    "ashmem".to_string()
                };
                let fd = match self.vfs.open("/dev/ashmem", 2) {
                    Ok(fd) => {
                        if let Some(region) = self.vfs.ashmem_regions.get_mut(&fd) {
                            region.name = name;
                            region.size = size;
                            if let Ok(mut lock) = region.data.lock() {
                                lock.resize(size, 0);
                            }
                            region.is_initialized = true;
                        }
                        fd
                    }
                    Err(_) => 0xFFFF_FFFF,
                };
                cpu.set_reg(Reg::R0, fd);
            }
            BionicFuncId::AshmemSetProtRegion => {
                let fd = cpu.reg(Reg::R0);
                let prot = cpu.reg(Reg::R1);
                if let Some(region) = self.vfs.ashmem_regions.get_mut(&fd) {
                    region.prot_mask = prot;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::AshmemGetProtRegion => {
                let fd = cpu.reg(Reg::R0);
                if let Some(region) = self.vfs.ashmem_regions.get(&fd) {
                    cpu.set_reg(Reg::R0, region.prot_mask);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::AshmemGetSizeRegion => {
                let fd = cpu.reg(Reg::R0);
                if let Some(region) = self.vfs.ashmem_regions.get(&fd) {
                    cpu.set_reg(Reg::R0, region.size as u32);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::AshmemPinRegion | BionicFuncId::AshmemUnpinRegion => {
                cpu.set_reg(Reg::R0, 0);
            }
            // Advanced Signal Masking & Extended Pthread APIs (Stage 81)
            BionicFuncId::PthreadKill => {
                let thread = cpu.reg(Reg::R0);
                self.thread_coordinator.interrupt(thread);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Sigqueue => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadSetnameNp => {
                let thread = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if name_ptr.as_u32() != 0 {
                    if let Ok(name) = Self::read_c_string(mem, name_ptr) {
                        self.thread_names.insert(thread, name);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadGetnameNp => {
                let thread = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let buflen = cpu.reg(Reg::R2) as usize;
                let name = self.thread_names.get(&thread).map(|s| s.as_str()).unwrap_or("main");
                let bytes = name.as_bytes();
                if bytes.len() + 1 > buflen {
                    cpu.set_reg(Reg::R0, 34); // ERANGE
                } else if buf_ptr.as_u32() != 0 {
                    mem.write_bytes(buf_ptr, bytes)?;
                    mem.write_u8(buf_ptr.add(bytes.len() as u32), 0)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 14); // EFAULT
                }
            }
            BionicFuncId::PthreadEqual => {
                let t1 = cpu.reg(Reg::R0);
                let t2 = cpu.reg(Reg::R1);
                cpu.set_reg(Reg::R0, if t1 == t2 { 1 } else { 0 });
            }
            BionicFuncId::PthreadGetattrNp => {
                let attr_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if attr_ptr.as_u32() != 0 {
                    mem.write_u32(attr_ptr, 0)?; // flags / detachstate
                    mem.write_u32(attr_ptr.add(4), self.stack_addr.as_u32())?; // stackaddr
                    mem.write_u32(attr_ptr.add(8), self.stack_size)?; // stacksize
                    mem.write_u32(attr_ptr.add(12), 4096)?; // guardsize
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            // Android Memory Management & Security Log Extensions (Stage 82)
            BionicFuncId::AndroidMallopt => {
                cpu.set_reg(Reg::R0, 1);
            }
            BionicFuncId::MallocInfo => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Mallinfo => {
                let ret_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if ret_ptr.as_u32() != 0 {
                    let heap_used = self.heap_current.as_u32().saturating_sub(0x0002_0000);
                    let heap_free = self.heap_limit.as_u32().saturating_sub(self.heap_current.as_u32());
                    mem.write_u32(ret_ptr, heap_used)?; // arena
                    mem.write_u32(ret_ptr.add(4), 1)?; // ordblks
                    mem.write_u32(ret_ptr.add(8), 0)?; // smblks
                    mem.write_u32(ret_ptr.add(12), 0)?; // hblks
                    mem.write_u32(ret_ptr.add(16), 0)?; // usmblks
                    mem.write_u32(ret_ptr.add(20), 0)?; // fsmblks
                    mem.write_u32(ret_ptr.add(24), heap_used)?; // uordblks
                    mem.write_u32(ret_ptr.add(28), heap_free)?; // fordblks
                    mem.write_u32(ret_ptr.add(32), 0)?; // keepcost
                    mem.write_u32(ret_ptr.add(36), 0)?;
                }
                cpu.set_reg(Reg::R0, ret_ptr.as_u32());
            }
            BionicFuncId::AndroidLogBwrite | BionicFuncId::AndroidLogSecurityBwrite => {
                let len = cpu.reg(Reg::R2);
                cpu.set_reg(Reg::R0, len);
            }
            BionicFuncId::AndroidLogBtwrite => {
                let len = cpu.reg(Reg::R3);
                cpu.set_reg(Reg::R0, len);
            }
            // POSIX Message Queues (Stage 83)
            BionicFuncId::MqOpen => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let _oflag = cpu.reg(Reg::R1);
                let name = if name_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, name_ptr).unwrap_or_else(|_| "mq".to_string())
                } else {
                    "mq".to_string()
                };
                let mqdes = self.next_mqdes;
                self.next_mqdes += 1;
                self.mqueue_table.insert(mqdes, (name, VecDeque::new()));
                cpu.set_reg(Reg::R0, mqdes);
            }
            BionicFuncId::MqClose => {
                let mqdes = cpu.reg(Reg::R0);
                self.mqueue_table.remove(&mqdes);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::MqUnlink => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::MqSend | BionicFuncId::MqTimedsend => {
                let mqdes = cpu.reg(Reg::R0);
                let msg_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let msg_len = cpu.reg(Reg::R2) as usize;
                let prio = cpu.reg(Reg::R3);
                if let Some((_, queue)) = self.mqueue_table.get_mut(&mqdes) {
                    let mut buf = vec![0u8; msg_len];
                    if msg_len > 0 && msg_ptr.as_u32() != 0 {
                        mem.read_bytes(msg_ptr, &mut buf)?;
                    }
                    queue.push_back((buf, prio));
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::MqReceive | BionicFuncId::MqTimedreceive => {
                let mqdes = cpu.reg(Reg::R0);
                let msg_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let max_len = cpu.reg(Reg::R2) as usize;
                let prio_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                if let Some((_, queue)) = self.mqueue_table.get_mut(&mqdes) {
                    if let Some((msg, prio)) = queue.pop_front() {
                        let count = msg.len().min(max_len);
                        if msg_ptr.as_u32() != 0 && count > 0 {
                            mem.write_bytes(msg_ptr, &msg[..count])?;
                        }
                        if prio_ptr.as_u32() != 0 {
                            mem.write_u32(prio_ptr, prio)?;
                        }
                        cpu.set_reg(Reg::R0, count as u32);
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::MqGetattr => {
                let mqdes = cpu.reg(Reg::R0);
                let attr_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if let Some((_, queue)) = self.mqueue_table.get(&mqdes) {
                    if attr_ptr.as_u32() != 0 {
                        mem.write_u32(attr_ptr, 0)?; // mq_flags
                        mem.write_u32(attr_ptr.add(4), 10)?; // mq_maxmsg
                        mem.write_u32(attr_ptr.add(8), 8192)?; // mq_msgsize
                        mem.write_u32(attr_ptr.add(12), queue.len() as u32)?; // mq_curmsgs
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::MqSetattr => {
                cpu.set_reg(Reg::R0, 0);
            }
            // Extended Network Interface Discovery (Stage 84)
            BionicFuncId::IfNametoindex => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let idx = if name_ptr.as_u32() != 0 {
                    if let Ok(name) = Self::read_c_string(mem, name_ptr) {
                        match name.as_str() {
                            "lo" => 1,
                            "wlan0" => 2,
                            "rmnet0" => 3,
                            "eth0" => 4,
                            _ => 0,
                        }
                    } else {
                        0
                    }
                } else {
                    0
                };
                cpu.set_reg(Reg::R0, idx);
            }
            BionicFuncId::IfIndextoname => {
                let ifindex = cpu.reg(Reg::R0);
                let ifname_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let name_opt: Option<&[u8]> = match ifindex {
                    1 => Some(b"lo\0"),
                    2 => Some(b"wlan0\0"),
                    3 => Some(b"rmnet0\0"),
                    4 => Some(b"eth0\0"),
                    _ => None,
                };
                if let Some(bytes) = name_opt {
                    if ifname_ptr.as_u32() != 0 {
                        mem.write_bytes(ifname_ptr, bytes)?;
                        cpu.set_reg(Reg::R0, ifname_ptr.as_u32());
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::IfNameindex => {
                let base = self.stub_base.add(0xD00);
                // struct if_nameindex { unsigned int if_index; char *if_name; };
                // 1: lo
                mem.write_u32(base, 1)?;
                mem.write_u32(base.add(4), base.add(0x40).as_u32())?;
                mem.write_bytes(base.add(0x40), b"lo\0")?;

                // 2: wlan0
                mem.write_u32(base.add(8), 2)?;
                mem.write_u32(base.add(12), base.add(0x50).as_u32())?;
                mem.write_bytes(base.add(0x50), b"wlan0\0")?;

                // 3: rmnet0
                mem.write_u32(base.add(16), 3)?;
                mem.write_u32(base.add(20), base.add(0x60).as_u32())?;
                mem.write_bytes(base.add(0x60), b"rmnet0\0")?;

                // Terminator { 0, NULL }
                mem.write_u32(base.add(24), 0)?;
                mem.write_u32(base.add(28), 0)?;

                cpu.set_reg(Reg::R0, base.as_u32());
            }
            BionicFuncId::IfFreenameindex => {
                cpu.set_reg(Reg::R0, 0);
            }
            // Android Native Window (ANativeWindow) NDK APIs (Stage 85)
            BionicFuncId::ANativeWindowAcquire | BionicFuncId::ANativeWindowRelease => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::ANativeWindowGetWidth => {
                cpu.set_reg(Reg::R0, self.surface_width);
            }
            BionicFuncId::ANativeWindowGetHeight => {
                cpu.set_reg(Reg::R0, self.surface_height);
            }
            BionicFuncId::ANativeWindowGetFormat => {
                cpu.set_reg(Reg::R0, self.surface_format);
            }
            BionicFuncId::ANativeWindowSetBuffersGeometry => {
                let width = cpu.reg(Reg::R1);
                let height = cpu.reg(Reg::R2);
                let format = cpu.reg(Reg::R3);
                if width > 0 {
                    self.surface_width = width;
                }
                if height > 0 {
                    self.surface_height = height;
                }
                if format > 0 {
                    self.surface_format = format;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::ANativeWindowLock => {
                let out_buffer_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if out_buffer_ptr.as_u32() != 0 {
                    mem.write_u32(out_buffer_ptr, self.surface_width)?;
                    mem.write_u32(out_buffer_ptr.add(4), self.surface_height)?;
                    mem.write_u32(out_buffer_ptr.add(8), self.surface_width)?;
                    mem.write_u32(out_buffer_ptr.add(12), self.surface_format)?;
                    mem.write_u32(out_buffer_ptr.add(16), 0x7200_0000)?;
                    for i in 0..6 {
                        mem.write_u32(out_buffer_ptr.add(20 + i * 4), 0)?;
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::ANativeWindowUnlockAndPost => {
                cpu.set_reg(Reg::R0, 0);
            }
            // Android Asset Manager & Configuration NDK APIs (Stage 86)
            BionicFuncId::AAssetManagerFromJava => {
                // AAssetManager_fromJava(JNIEnv* env, jobject assetManager) -> AAssetManager*
                cpu.set_reg(Reg::R0, 0xA55E_7000);
            }
            BionicFuncId::AAssetManagerOpen => {
                // AAssetManager_open(mgr, filename, mode) -> AAsset*
                let filename_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mut asset_handle = 0u32;
                if filename_ptr.as_u32() != 0 {
                    if let Ok(path) = Self::read_c_string(mem, filename_ptr) {
                        let clean_path = path.trim_start_matches('/');
                        let data_opt = self.asset_store.get(&path)
                            .or_else(|| self.asset_store.get(clean_path))
                            .cloned()
                            .or_else(|| self.vfs.get_file(&path).map(|a| (*a).clone()))
                            .or_else(|| self.vfs.get_file(clean_path).map(|a| (*a).clone()))
                            .or_else(|| self.vfs.get_file(&format!("/assets/{}", clean_path)).map(|a| (*a).clone()))
                            .or_else(|| self.vfs.get_file(&format!("/android_asset/{}", clean_path)).map(|a| (*a).clone()));

                        if let Some(data) = data_opt {
                            let align_size = ((data.len() as u32) + 15) & !15;
                            let buf_addr = if self.heap_current.add(align_size) <= self.heap_limit {
                                let ptr = self.heap_current;
                                self.heap_current = self.heap_current.add(align_size);
                                let _ = mem.write_bytes(ptr, &data);
                                ptr
                            } else {
                                GuestAddr::new(0)
                            };

                            let handle = self.next_asset_handle;
                            self.next_asset_handle += 1;
                            self.asset_handles.insert(handle, (data, 0, buf_addr));
                            asset_handle = handle;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, asset_handle);
            }
            BionicFuncId::AAssetManagerOpenDir => {
                // AAssetManager_openDir(mgr, dirName) -> AAssetDir*
                let dirname_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let dir_name = if dirname_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, dirname_ptr).unwrap_or_default()
                } else {
                    String::new()
                };

                let prefix = if dir_name.is_empty() {
                    String::new()
                } else {
                    let mut p = dir_name.trim_start_matches('/').to_string();
                    if !p.ends_with('/') {
                        p.push('/');
                    }
                    p
                };

                let mut file_set = std::collections::BTreeSet::new();
                for k in self.asset_store.keys() {
                    let clean = k.trim_start_matches('/');
                    if prefix.is_empty() {
                        let comp = clean.split('/').next().unwrap_or("");
                        if !comp.is_empty() {
                            file_set.insert(comp.to_string());
                        }
                    } else if clean.starts_with(&prefix) {
                        let rest = &clean[prefix.len()..];
                        let comp = rest.split('/').next().unwrap_or("");
                        if !comp.is_empty() {
                            file_set.insert(comp.to_string());
                        }
                    }
                }

                let vfs_paths = [
                    if dir_name.is_empty() { "/assets".to_string() } else { format!("/assets/{}", dir_name.trim_start_matches('/')) },
                    dir_name.clone(),
                ];
                for vp in &vfs_paths {
                    if let Some(entries) = self.vfs.list_dir(vp) {
                        for e in entries {
                            file_set.insert(e);
                        }
                    }
                }

                let files: Vec<String> = file_set.into_iter().collect();
                let name_buf_addr = if self.heap_current.add(256) <= self.heap_limit {
                    let ptr = self.heap_current;
                    self.heap_current = self.heap_current.add(256);
                    ptr
                } else {
                    GuestAddr::new(0)
                };

                let handle = self.next_asset_dir;
                self.next_asset_dir += 1;
                self.asset_dirs.insert(handle, (files, 0, name_buf_addr));
                cpu.set_reg(Reg::R0, handle);
            }
            BionicFuncId::AAssetDirGetNextFileName => {
                let dir_handle = cpu.reg(Reg::R0);
                let mut res_ptr = 0u32;
                if let Some((files, cursor, name_buf)) = self.asset_dirs.get_mut(&dir_handle) {
                    if *cursor < files.len() && name_buf.as_u32() != 0 {
                        let filename = &files[*cursor];
                        *cursor += 1;
                        let bytes = filename.as_bytes();
                        if mem.write_bytes(*name_buf, bytes).is_ok() && mem.write_u8(name_buf.add(bytes.len() as u32), 0).is_ok() {
                            res_ptr = name_buf.as_u32();
                        }
                    }
                }
                cpu.set_reg(Reg::R0, res_ptr);
            }
            BionicFuncId::AAssetDirRewind => {
                let dir_handle = cpu.reg(Reg::R0);
                if let Some((_, cursor, _)) = self.asset_dirs.get_mut(&dir_handle) {
                    *cursor = 0;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AAssetDirClose => {
                let dir_handle = cpu.reg(Reg::R0);
                self.asset_dirs.remove(&dir_handle);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AAssetRead => {
                let asset_handle = cpu.reg(Reg::R0);
                let buf = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;
                if let Some((data, cursor, _)) = self.asset_handles.get_mut(&asset_handle) {
                    if *cursor >= data.len() {
                        cpu.set_reg(Reg::R0, 0); // EOF
                    } else {
                        let avail = data.len() - *cursor;
                        let to_read = avail.min(count);
                        mem.write_bytes(buf, &data[*cursor..*cursor + to_read])?;
                        *cursor += to_read;
                        cpu.set_reg(Reg::R0, to_read as u32);
                    }
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32);
                }
            }
            BionicFuncId::AAssetSeek => {
                let asset_handle = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32;
                let whence = cpu.reg(Reg::R2) as i32;
                if let Some((data, cursor, _)) = self.asset_handles.get_mut(&asset_handle) {
                    let new_pos: i64 = match whence {
                        0 => offset as i64,                      // SEEK_SET
                        1 => (*cursor as i64) + (offset as i64),   // SEEK_CUR
                        2 => (data.len() as i64) + (offset as i64),// SEEK_END
                        _ => -1,
                    };
                    if new_pos < 0 {
                        cpu.set_reg(Reg::R0, (-1i32) as u32);
                    } else {
                        *cursor = new_pos as usize;
                        cpu.set_reg(Reg::R0, *cursor as u32);
                    }
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32);
                }
            }
            BionicFuncId::AAssetSeek64 => {
                let asset_handle = cpu.reg(Reg::R0);
                let (offset, whence) = if cpu.reg(Reg::R3) <= 2 {
                    let lo = cpu.reg(Reg::R1) as u64;
                    let hi = cpu.reg(Reg::R2) as u64;
                    ((lo | (hi << 32)) as i64, cpu.reg(Reg::R3) as i32)
                } else {
                    let lo = cpu.reg(Reg::R2) as u64;
                    let hi = cpu.reg(Reg::R3) as u64;
                    let sp = GuestAddr::new(cpu.sp());
                    let w = mem.read_u32(sp).unwrap_or(0) as i32;
                    ((lo | (hi << 32)) as i64, w)
                };

                if let Some((data, cursor, _)) = self.asset_handles.get_mut(&asset_handle) {
                    let new_pos: i64 = match whence {
                        0 => offset,
                        1 => (*cursor as i64) + offset,
                        2 => (data.len() as i64) + offset,
                        _ => -1,
                    };
                    if new_pos < 0 {
                        cpu.set_reg(Reg::R0, u32::MAX);
                        cpu.set_reg(Reg::R1, u32::MAX);
                    } else {
                        *cursor = new_pos as usize;
                        let pos_u64 = *cursor as u64;
                        cpu.set_reg(Reg::R0, (pos_u64 & 0xFFFF_FFFF) as u32);
                        cpu.set_reg(Reg::R1, ((pos_u64 >> 32) & 0xFFFF_FFFF) as u32);
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                    cpu.set_reg(Reg::R1, u32::MAX);
                }
            }
            BionicFuncId::AAssetClose => {
                let asset_handle = cpu.reg(Reg::R0);
                self.asset_handles.remove(&asset_handle);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AAssetGetLength => {
                let asset_handle = cpu.reg(Reg::R0);
                if let Some((data, _, _)) = self.asset_handles.get(&asset_handle) {
                    cpu.set_reg(Reg::R0, data.len() as u32);
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32);
                }
            }
            BionicFuncId::AAssetGetLength64 => {
                let asset_handle = cpu.reg(Reg::R0);
                if let Some((data, _, _)) = self.asset_handles.get(&asset_handle) {
                    let len = data.len() as u64;
                    cpu.set_reg(Reg::R0, (len & 0xFFFF_FFFF) as u32);
                    cpu.set_reg(Reg::R1, ((len >> 32) & 0xFFFF_FFFF) as u32);
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                    cpu.set_reg(Reg::R1, u32::MAX);
                }
            }
            BionicFuncId::AAssetGetRemainingLength => {
                let asset_handle = cpu.reg(Reg::R0);
                if let Some((data, cursor, _)) = self.asset_handles.get(&asset_handle) {
                    let rem = data.len().saturating_sub(*cursor);
                    cpu.set_reg(Reg::R0, rem as u32);
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32);
                }
            }
            BionicFuncId::AAssetGetRemainingLength64 => {
                let asset_handle = cpu.reg(Reg::R0);
                if let Some((data, cursor, _)) = self.asset_handles.get(&asset_handle) {
                    let rem = (data.len().saturating_sub(*cursor)) as u64;
                    cpu.set_reg(Reg::R0, (rem & 0xFFFF_FFFF) as u32);
                    cpu.set_reg(Reg::R1, ((rem >> 32) & 0xFFFF_FFFF) as u32);
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                    cpu.set_reg(Reg::R1, u32::MAX);
                }
            }
            BionicFuncId::AAssetGetBuffer => {
                let asset_handle = cpu.reg(Reg::R0);
                if let Some((_, _, buf_addr)) = self.asset_handles.get(&asset_handle) {
                    cpu.set_reg(Reg::R0, buf_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AAssetIsAllocated => {
                cpu.set_reg(Reg::R0, 1);
            }
            BionicFuncId::AConfigurationNew => {
                let handle = self.next_config_id;
                self.next_config_id += 1;
                self.configurations.insert(handle, AndroidConfiguration::default());
                cpu.set_reg(Reg::R0, handle);
            }
            BionicFuncId::AConfigurationDelete => {
                let handle = cpu.reg(Reg::R0);
                self.configurations.remove(&handle);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationFromAssetManager => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationCopy => {
                let dest_handle = cpu.reg(Reg::R0);
                let src_handle = cpu.reg(Reg::R1);
                if let Some(src) = self.configurations.get(&src_handle).cloned() {
                    self.configurations.insert(dest_handle, src);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationGetOrientation => {
                let handle = cpu.reg(Reg::R0);
                let val = self.configurations.get(&handle).map(|c| c.orientation).unwrap_or(1);
                cpu.set_reg(Reg::R0, val as u32);
            }
            BionicFuncId::AConfigurationSetOrientation => {
                let handle = cpu.reg(Reg::R0);
                let val = cpu.reg(Reg::R1) as i32;
                if let Some(cfg) = self.configurations.get_mut(&handle) {
                    cfg.orientation = val;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationGetDensity => {
                let handle = cpu.reg(Reg::R0);
                let val = self.configurations.get(&handle).map(|c| c.density).unwrap_or(320);
                cpu.set_reg(Reg::R0, val as u32);
            }
            BionicFuncId::AConfigurationSetDensity => {
                let handle = cpu.reg(Reg::R0);
                let val = cpu.reg(Reg::R1) as i32;
                if let Some(cfg) = self.configurations.get_mut(&handle) {
                    cfg.density = val;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationGetSdkVersion => {
                let handle = cpu.reg(Reg::R0);
                let val = self.configurations.get(&handle).map(|c| c.sdk_version).unwrap_or(28);
                cpu.set_reg(Reg::R0, val as u32);
            }
            BionicFuncId::AConfigurationSetSdkVersion => {
                let handle = cpu.reg(Reg::R0);
                let val = cpu.reg(Reg::R1) as i32;
                if let Some(cfg) = self.configurations.get_mut(&handle) {
                    cfg.sdk_version = val;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationGetScreenSize => {
                let handle = cpu.reg(Reg::R0);
                let val = self.configurations.get(&handle).map(|c| c.screen_size).unwrap_or(2);
                cpu.set_reg(Reg::R0, val as u32);
            }
            BionicFuncId::AConfigurationSetScreenSize => {
                let handle = cpu.reg(Reg::R0);
                let val = cpu.reg(Reg::R1) as i32;
                if let Some(cfg) = self.configurations.get_mut(&handle) {
                    cfg.screen_size = val;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationGetScreenLong => {
                let handle = cpu.reg(Reg::R0);
                let val = self.configurations.get(&handle).map(|c| c.screen_long).unwrap_or(1);
                cpu.set_reg(Reg::R0, val as u32);
            }
            BionicFuncId::AConfigurationSetScreenLong => {
                let handle = cpu.reg(Reg::R0);
                let val = cpu.reg(Reg::R1) as i32;
                if let Some(cfg) = self.configurations.get_mut(&handle) {
                    cfg.screen_long = val;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationGetUiModeType => {
                let handle = cpu.reg(Reg::R0);
                let val = self.configurations.get(&handle).map(|c| c.ui_mode_type).unwrap_or(1);
                cpu.set_reg(Reg::R0, val as u32);
            }
            BionicFuncId::AConfigurationSetUiModeType => {
                let handle = cpu.reg(Reg::R0);
                let val = cpu.reg(Reg::R1) as i32;
                if let Some(cfg) = self.configurations.get_mut(&handle) {
                    cfg.ui_mode_type = val;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationGetLanguage => {
                let handle = cpu.reg(Reg::R0);
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let lang = self.configurations.get(&handle).map(|c| c.language).unwrap_or(*b"en\0\0");
                if out_ptr.as_u32() != 0 {
                    mem.write_bytes(out_ptr, &lang[..2])?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationGetCountry => {
                let handle = cpu.reg(Reg::R0);
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let country = self.configurations.get(&handle).map(|c| c.country).unwrap_or(*b"US\0\0");
                if out_ptr.as_u32() != 0 {
                    mem.write_bytes(out_ptr, &country[..2])?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationSetLanguage => {
                let handle = cpu.reg(Reg::R0);
                let in_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if in_ptr.as_u32() != 0 {
                    let mut buf = [0u8; 2];
                    if mem.read_bytes(in_ptr, &mut buf).is_ok() {
                        if let Some(cfg) = self.configurations.get_mut(&handle) {
                            cfg.language = [buf[0], buf[1], 0, 0];
                        }
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AConfigurationSetCountry => {
                let handle = cpu.reg(Reg::R0);
                let in_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if in_ptr.as_u32() != 0 {
                    let mut buf = [0u8; 2];
                    if mem.read_bytes(in_ptr, &mut buf).is_ok() {
                        if let Some(cfg) = self.configurations.get_mut(&handle) {
                            cfg.country = [buf[0], buf[1], 0, 0];
                        }
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            // POSIX Regular Expressions & Pattern Matching APIs (Stage 87)
            BionicFuncId::Regcomp => {
                let preg_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let regex_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let cflags = cpu.reg(Reg::R2) as i32;
                if preg_ptr.as_u32() != 0 && regex_ptr.as_u32() != 0 {
                    if let Ok(pattern) = Self::read_c_string(mem, regex_ptr) {
                        let sub_count = count_capture_groups(&pattern);
                        let handle = self.next_regex_handle;
                        self.next_regex_handle += 1;
                        self.regex_table.insert(handle, CompiledRegex { pattern, cflags, sub_count });

                        mem.write_u32(preg_ptr, 0x0283)?; // re_magic
                        mem.write_u32(preg_ptr.add(4), sub_count as u32)?; // re_nsub
                        mem.write_u32(preg_ptr.add(8), 0)?; // re_endp
                        mem.write_u32(preg_ptr.add(12), handle)?; // re_g

                        cpu.set_reg(Reg::R0, 0); // REG_OK
                    } else {
                        cpu.set_reg(Reg::R0, 2); // REG_BADPAT
                    }
                } else {
                    cpu.set_reg(Reg::R0, 2);
                }
            }
            BionicFuncId::Regexec => {
                let preg_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let string_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let nmatch = cpu.reg(Reg::R2) as usize;
                let pmatch_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                let mut res = 1; // REG_NOMATCH
                if preg_ptr.as_u32() != 0 && string_ptr.as_u32() != 0 {
                    let handle = mem.read_u32(preg_ptr.add(12)).unwrap_or(0);
                    if let Some(compiled) = self.regex_table.get(&handle) {
                        if let Ok(text) = Self::read_c_string(mem, string_ptr) {
                            if let Some(caps) = regex_match_internal(&compiled.pattern, &text, compiled.cflags) {
                                res = 0; // REG_OK
                                if pmatch_ptr.as_u32() != 0 && nmatch > 0 {
                                    for i in 0..nmatch {
                                        let match_addr = pmatch_ptr.add((i * 8) as u32);
                                        if let Some(&(so, eo)) = caps.get(&i) {
                                            mem.write_u32(match_addr, so as u32)?;
                                            mem.write_u32(match_addr.add(4), eo as u32)?;
                                        } else {
                                            mem.write_u32(match_addr, u32::MAX)?;
                                            mem.write_u32(match_addr.add(4), u32::MAX)?;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                cpu.set_reg(Reg::R0, res);
            }
            BionicFuncId::Regerror => {
                let errcode = cpu.reg(Reg::R0);
                let errbuf_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let errbuf_size = cpu.reg(Reg::R3) as usize;

                let msg = match errcode {
                    0 => "Success\0",
                    1 => "No match\0",
                    _ => "Regex error\0",
                };
                let bytes = msg.as_bytes();
                if errbuf_ptr.as_u32() != 0 && errbuf_size > 0 {
                    let to_copy = errbuf_size.min(bytes.len());
                    mem.write_bytes(errbuf_ptr, &bytes[..to_copy])?;
                    if to_copy > 0 {
                        mem.write_u8(errbuf_ptr.add((to_copy - 1) as u32), 0)?;
                    }
                }
                cpu.set_reg(Reg::R0, bytes.len() as u32);
            }
            BionicFuncId::Regfree => {
                let preg_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if preg_ptr.as_u32() != 0 {
                    if let Ok(handle) = mem.read_u32(preg_ptr.add(12)) {
                        self.regex_table.remove(&handle);
                        let _ = mem.write_u32(preg_ptr.add(12), 0);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Fnmatch => {
                let pat_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let str_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let flags = cpu.reg(Reg::R2) as i32;

                let mut matched = false;
                if pat_ptr.as_u32() != 0 && str_ptr.as_u32() != 0 {
                    if let (Ok(pat), Ok(s)) = (Self::read_c_string(mem, pat_ptr), Self::read_c_string(mem, str_ptr)) {
                        matched = fnmatch_internal(&pat, &s, flags);
                    }
                }
                cpu.set_reg(Reg::R0, if matched { 0 } else { 1 });
            }
            BionicFuncId::Glob => {
                let pat_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let flags = cpu.reg(Reg::R1);
                let pglob_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                let mut ret = 3; // GLOB_NOMATCH
                if pat_ptr.as_u32() != 0 && pglob_ptr.as_u32() != 0 {
                    if let Ok(pattern) = Self::read_c_string(mem, pat_ptr) {
                        let mut matches = Vec::new();
                        for path in self.vfs.virtual_files.keys() {
                            if fnmatch_internal(&pattern, path, 2) {
                                matches.push(path.clone());
                            }
                        }
                        for path in self.asset_store.keys() {
                            if fnmatch_internal(&pattern, path, 2) && !matches.contains(path) {
                                matches.push(path.clone());
                            }
                        }

                        if !matches.is_empty() {
                            if (flags & 4) == 0 { // GLOB_NOSORT = 4
                                matches.sort();
                            }

                            let mut ptrs = Vec::new();
                            for m in &matches {
                                let bytes = m.as_bytes();
                                let align_len = ((bytes.len() as u32) + 1 + 3) & !3;
                                if self.heap_current.add(align_len) <= self.heap_limit {
                                    let str_addr = self.heap_current;
                                    self.heap_current = self.heap_current.add(align_len);
                                    mem.write_bytes(str_addr, bytes)?;
                                    mem.write_u8(str_addr.add(bytes.len() as u32), 0)?;
                                    ptrs.push(str_addr.as_u32());
                                }
                            }

                            let array_len = ((ptrs.len() + 1) * 4) as u32;
                            if self.heap_current.add(array_len) <= self.heap_limit {
                                let array_addr = self.heap_current;
                                self.heap_current = self.heap_current.add(array_len);
                                for (i, p) in ptrs.iter().enumerate() {
                                    mem.write_u32(array_addr.add((i * 4) as u32), *p)?;
                                }
                                mem.write_u32(array_addr.add((ptrs.len() * 4) as u32), 0)?;

                                mem.write_u32(pglob_ptr, ptrs.len() as u32)?;
                                mem.write_u32(pglob_ptr.add(4), array_addr.as_u32())?;
                                mem.write_u32(pglob_ptr.add(8), 0)?;
                                ret = 0;
                            }
                        }
                    }
                }
                cpu.set_reg(Reg::R0, ret);
            }
            BionicFuncId::Globfree => {
                let pglob_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if pglob_ptr.as_u32() != 0 {
                    let _ = mem.write_u32(pglob_ptr, 0);
                    let _ = mem.write_u32(pglob_ptr.add(4), 0);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Wordexp => {
                let words_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let pwordexp_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                let mut ret = 1;
                if words_ptr.as_u32() != 0 && pwordexp_ptr.as_u32() != 0 {
                    if let Ok(raw_words) = Self::read_c_string(mem, words_ptr) {
                        let mut expanded_words = Vec::new();
                        for token in raw_words.split_whitespace() {
                            if token.starts_with('$') {
                                let var_name = token.trim_start_matches('$').trim_matches(|c| c == '{' || c == '}');
                                let val = self.env_vars.get(var_name).cloned().unwrap_or_default();
                                expanded_words.push(val);
                            } else {
                                expanded_words.push(token.to_string());
                            }
                        }

                        let mut ptrs = Vec::new();
                        for word in &expanded_words {
                            let bytes = word.as_bytes();
                            let align_len = ((bytes.len() as u32) + 1 + 3) & !3;
                            if self.heap_current.add(align_len) <= self.heap_limit {
                                let str_addr = self.heap_current;
                                self.heap_current = self.heap_current.add(align_len);
                                mem.write_bytes(str_addr, bytes)?;
                                mem.write_u8(str_addr.add(bytes.len() as u32), 0)?;
                                ptrs.push(str_addr.as_u32());
                            }
                        }

                        let array_len = ((ptrs.len() + 1) * 4) as u32;
                        if self.heap_current.add(array_len) <= self.heap_limit {
                            let array_addr = self.heap_current;
                            self.heap_current = self.heap_current.add(array_len);
                            for (i, p) in ptrs.iter().enumerate() {
                                mem.write_u32(array_addr.add((i * 4) as u32), *p)?;
                            }
                            mem.write_u32(array_addr.add((ptrs.len() * 4) as u32), 0)?;

                            mem.write_u32(pwordexp_ptr, ptrs.len() as u32)?;
                            mem.write_u32(pwordexp_ptr.add(4), array_addr.as_u32())?;
                            mem.write_u32(pwordexp_ptr.add(8), 0)?;
                            ret = 0;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, ret);
            }
            BionicFuncId::Wordfree => {
                let pwordexp_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if pwordexp_ptr.as_u32() != 0 {
                    let _ = mem.write_u32(pwordexp_ptr, 0);
                    let _ = mem.write_u32(pwordexp_ptr.add(4), 0);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            // POSIX File Tree Walk, Directory Scanning & Standard Sorting APIs (Stage 88)
            BionicFuncId::Scandir | BionicFuncId::Scandir64 => {
                // int scandir(const char *dirp, struct dirent ***namelist, filter, compar)
                let dirp_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let namelist_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mut count = -1i32;

                if dirp_ptr.as_u32() != 0 {
                    if let Ok(dir_path) = Self::read_c_string(mem, dirp_ptr) {
                        let norm = if dir_path.ends_with('/') { dir_path.clone() } else { format!("{}/", dir_path) };
                        let mut entries_opt = self.vfs.list_dir(&dir_path).or_else(|| self.vfs.list_dir(&norm));
                        if entries_opt.is_none() {
                            let mut set = std::collections::BTreeSet::new();
                            let prefix = norm.trim_start_matches('/');
                            for k in self.asset_store.keys() {
                                let clean = k.trim_start_matches('/');
                                if clean.starts_with(prefix) {
                                    let rest = &clean[prefix.len()..];
                                    let comp = rest.split('/').next().unwrap_or("");
                                    if !comp.is_empty() {
                                        set.insert(comp.to_string());
                                    }
                                }
                            }
                            if !set.is_empty() {
                                entries_opt = Some(set.into_iter().collect());
                            } else if dir_path == "/" || dir_path == "/proc" || dir_path == "/sys" || dir_path == "/data" {
                                entries_opt = Some(Vec::new());
                            }
                        }

                        if let Some(mut entries) = entries_opt {
                            entries.sort();
                            let mut ptrs = Vec::new();
                            for (idx, name) in entries.iter().enumerate() {
                                let align_size = 280u32;
                                if self.heap_current.add(align_size) <= self.heap_limit {
                                    let d_addr = self.heap_current;
                                    self.heap_current = self.heap_current.add(align_size);

                                    let ino = (idx + 1) as u64;
                                    mem.write_u32(d_addr, ino as u32)?;
                                    mem.write_u32(d_addr.add(4), (ino >> 32) as u32)?;
                                    mem.write_u32(d_addr.add(8), 0)?;
                                    mem.write_u32(d_addr.add(12), 0)?;
                                    mem.write_u16(d_addr.add(16), 280u16)?;
                                    mem.write_u8(d_addr.add(18), 8u8)?; // DT_REG

                                    let name_bytes = name.as_bytes();
                                    let len = name_bytes.len().min(255);
                                    mem.write_bytes(d_addr.add(19), &name_bytes[..len])?;
                                    mem.write_u8(d_addr.add(19 + len as u32), 0)?;

                                    ptrs.push(d_addr.as_u32());
                                }
                            }

                            if namelist_ptr.as_u32() != 0 {
                                let array_len = ((ptrs.len() + 1) * 4) as u32;
                                if self.heap_current.add(array_len) <= self.heap_limit {
                                    let array_addr = self.heap_current;
                                    self.heap_current = self.heap_current.add(array_len);

                                    for (i, &p) in ptrs.iter().enumerate() {
                                        mem.write_u32(array_addr.add((i * 4) as u32), p)?;
                                    }
                                    mem.write_u32(array_addr.add((ptrs.len() * 4) as u32), 0)?;

                                    mem.write_u32(namelist_ptr, array_addr.as_u32())?;
                                    count = ptrs.len() as i32;
                                }
                            } else {
                                count = ptrs.len() as i32;
                            }
                        }
                    }
                }
                cpu.set_reg(Reg::R0, count as u32);
            }
            BionicFuncId::Scandirat => {
                let dirfd = cpu.reg(Reg::R0);
                let dirp_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let namelist_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let mut resolved_path = String::new();
                if dirp_ptr.as_u32() != 0 {
                    if let Ok(rel) = Self::read_c_string(mem, dirp_ptr) {
                        if rel.starts_with('/') {
                            resolved_path = rel;
                        } else {
                            let base = self.vfs.fd_path(dirfd).unwrap_or_else(|| "/".to_string());
                            resolved_path = if base.ends_with('/') {
                                format!("{}{}", base, rel)
                            } else {
                                format!("{}/{}", base, rel)
                            };
                        }
                    }
                }

                let mut count = -1i32;
                if !resolved_path.is_empty() {
                    if let Some(mut entries) = self.vfs.list_dir(&resolved_path) {
                        entries.sort();
                        let mut ptrs = Vec::new();
                        for (idx, name) in entries.iter().enumerate() {
                            let align_size = 280u32;
                            if self.heap_current.add(align_size) <= self.heap_limit {
                                let d_addr = self.heap_current;
                                self.heap_current = self.heap_current.add(align_size);

                                let ino = (idx + 1) as u64;
                                mem.write_u32(d_addr, ino as u32)?;
                                mem.write_u32(d_addr.add(4), (ino >> 32) as u32)?;
                                mem.write_u32(d_addr.add(8), 0)?;
                                mem.write_u32(d_addr.add(12), 0)?;
                                mem.write_u16(d_addr.add(16), 280u16)?;
                                mem.write_u8(d_addr.add(18), 8u8)?;

                                let name_bytes = name.as_bytes();
                                let len = name_bytes.len().min(255);
                                mem.write_bytes(d_addr.add(19), &name_bytes[..len])?;
                                mem.write_u8(d_addr.add(19 + len as u32), 0)?;

                                ptrs.push(d_addr.as_u32());
                            }
                        }

                        if namelist_ptr.as_u32() != 0 {
                            let array_len = ((ptrs.len() + 1) * 4) as u32;
                            if self.heap_current.add(array_len) <= self.heap_limit {
                                let array_addr = self.heap_current;
                                self.heap_current = self.heap_current.add(array_len);

                                for (i, &p) in ptrs.iter().enumerate() {
                                    mem.write_u32(array_addr.add((i * 4) as u32), p)?;
                                }
                                mem.write_u32(array_addr.add((ptrs.len() * 4) as u32), 0)?;

                                mem.write_u32(namelist_ptr, array_addr.as_u32())?;
                                count = ptrs.len() as i32;
                            }
                        } else {
                            count = ptrs.len() as i32;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, count as u32);
            }
            BionicFuncId::Alphasort | BionicFuncId::Alphasort64 => {
                let a_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let b_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mut cmp_res = 0i32;

                if a_ptr.as_u32() != 0 && b_ptr.as_u32() != 0 {
                    if let (Ok(d1_addr_raw), Ok(d2_addr_raw)) = (mem.read_u32(a_ptr), mem.read_u32(b_ptr)) {
                        let d1_name = GuestAddr::new(d1_addr_raw).add(19);
                        let d2_name = GuestAddr::new(d2_addr_raw).add(19);
                        if let (Ok(s1), Ok(s2)) = (Self::read_c_string(mem, d1_name), Self::read_c_string(mem, d2_name)) {
                            cmp_res = match s1.cmp(&s2) {
                                std::cmp::Ordering::Less => -1,
                                std::cmp::Ordering::Equal => 0,
                                std::cmp::Ordering::Greater => 1,
                            };
                        }
                    }
                }
                cpu.set_reg(Reg::R0, cmp_res as u32);
            }
            BionicFuncId::Versionsort | BionicFuncId::Versionsort64 => {
                let a_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let b_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mut cmp_res = 0i32;

                if a_ptr.as_u32() != 0 && b_ptr.as_u32() != 0 {
                    if let (Ok(d1_addr_raw), Ok(d2_addr_raw)) = (mem.read_u32(a_ptr), mem.read_u32(b_ptr)) {
                        let d1_name = GuestAddr::new(d1_addr_raw).add(19);
                        let d2_name = GuestAddr::new(d2_addr_raw).add(19);
                        if let (Ok(s1), Ok(s2)) = (Self::read_c_string(mem, d1_name), Self::read_c_string(mem, d2_name)) {
                            cmp_res = Self::version_compare(&s1, &s2);
                        }
                    }
                }
                cpu.set_reg(Reg::R0, cmp_res as u32);
            }
            BionicFuncId::Ftw | BionicFuncId::Ftw64 | BionicFuncId::Nftw | BionicFuncId::Nftw64 => {
                let dirpath_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let mut ret = -1i32;

                if dirpath_ptr.as_u32() != 0 {
                    if let Ok(dir_path) = Self::read_c_string(mem, dirpath_ptr) {
                        let norm = if dir_path.ends_with('/') { dir_path.clone() } else { format!("{}/", dir_path) };
                        let exists = self.vfs.list_dir(&dir_path).is_some()
                            || self.vfs.list_dir(&norm).is_some()
                            || self.vfs.get_file(&dir_path).is_some()
                            || dir_path == "/" || dir_path == "/proc" || dir_path == "/sys" || dir_path == "/data";

                        if exists {
                            ret = 0;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, ret as u32);
            }
            BionicFuncId::Qsort => {
                let base_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let nmemb = cpu.reg(Reg::R1) as usize;
                let size = cpu.reg(Reg::R2) as usize;
                let _compar = cpu.reg(Reg::R3);

                if base_ptr.as_u32() != 0 && nmemb > 1 && size > 0 {
                    let total_bytes = nmemb.saturating_mul(size);
                    let mut buf = vec![0u8; total_bytes];
                    if mem.read_bytes(base_ptr, &mut buf).is_ok() {
                        let mut chunks: Vec<Vec<u8>> = buf.chunks(size).map(|c| c.to_vec()).collect();
                        if size == 4 {
                            chunks.sort_by_key(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
                        } else {
                            chunks.sort();
                        }
                        let mut offset = 0;
                        for chunk in chunks {
                            let _ = mem.write_bytes(base_ptr.add(offset as u32), &chunk);
                            offset += size;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Bsearch => {
                let key_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let base_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let nmemb = cpu.reg(Reg::R2) as usize;
                let size = cpu.reg(Reg::R3) as usize;

                let mut found_addr = 0u32;
                if key_ptr.as_u32() != 0 && base_ptr.as_u32() != 0 && nmemb > 0 && size > 0 {
                    let mut key_buf = vec![0u8; size];
                    if mem.read_bytes(key_ptr, &mut key_buf).is_ok() {
                        for i in 0..nmemb {
                            let elem_addr = base_ptr.add((i * size) as u32);
                            let mut elem_buf = vec![0u8; size];
                            if mem.read_bytes(elem_addr, &mut elem_buf).is_ok() && elem_buf == key_buf {
                                found_addr = elem_addr.as_u32();
                                break;
                            }
                        }
                    }
                }
                cpu.set_reg(Reg::R0, found_addr);
            }
            // System User & Group Database Emulation (Stage 89)
            BionicFuncId::Getpwuid => {
                let uid = cpu.reg(Reg::R0);
                let (name, gid, dir, shell) = Self::lookup_user(uid, None);
                let pwd_addr = self.stub_base.add(0x1A00);
                let str_addr = self.stub_base.add(0x1A40);

                let _ = Self::write_passwd(mem, pwd_addr, str_addr, &name, uid, gid, &dir, &shell);
                cpu.set_reg(Reg::R0, pwd_addr.as_u32());
            }
            BionicFuncId::Getpwnam => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let mut res_addr = 0u32;
                if name_ptr.as_u32() != 0 {
                    if let Ok(name_str) = Self::read_c_string(mem, name_ptr) {
                        let (name, uid, gid, dir, shell) = Self::lookup_user_by_name(&name_str);
                        let pwd_addr = self.stub_base.add(0x1A00);
                        let str_addr = self.stub_base.add(0x1A40);
                        let _ = Self::write_passwd(mem, pwd_addr, str_addr, &name, uid, gid, &dir, &shell);
                        res_addr = pwd_addr.as_u32();
                    }
                }
                cpu.set_reg(Reg::R0, res_addr);
            }
            BionicFuncId::GetpwuidR => {
                let uid = cpu.reg(Reg::R0);
                let pwd_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let buflen = cpu.reg(Reg::R3) as usize;
                let sp = GuestAddr::new(cpu.sp());
                let result_ptr = GuestAddr::new(mem.read_u32(sp).unwrap_or(0));

                let (name, gid, dir, shell) = Self::lookup_user(uid, None);
                let needed = name.len() + 1 + 2 + dir.len() + 1 + shell.len() + 1 + 16;
                if buflen < needed {
                    if result_ptr.as_u32() != 0 {
                        let _ = mem.write_u32(result_ptr, 0);
                    }
                    cpu.set_reg(Reg::R0, 34); // ERANGE
                } else {
                    let _ = Self::write_passwd(mem, pwd_ptr, buf_ptr, &name, uid, gid, &dir, &shell);
                    if result_ptr.as_u32() != 0 {
                        let _ = mem.write_u32(result_ptr, pwd_ptr.as_u32());
                    }
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::GetpwnamR => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let pwd_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let buflen = cpu.reg(Reg::R3) as usize;
                let sp = GuestAddr::new(cpu.sp());
                let result_ptr = GuestAddr::new(mem.read_u32(sp).unwrap_or(0));

                let mut err = 0u32;
                if name_ptr.as_u32() != 0 {
                    if let Ok(name_str) = Self::read_c_string(mem, name_ptr) {
                        let (name, uid, gid, dir, shell) = Self::lookup_user_by_name(&name_str);
                        let needed = name.len() + 1 + 2 + dir.len() + 1 + shell.len() + 1 + 16;
                        if buflen < needed {
                            err = 34; // ERANGE
                            if result_ptr.as_u32() != 0 {
                                let _ = mem.write_u32(result_ptr, 0);
                            }
                        } else {
                            let _ = Self::write_passwd(mem, pwd_ptr, buf_ptr, &name, uid, gid, &dir, &shell);
                            if result_ptr.as_u32() != 0 {
                                let _ = mem.write_u32(result_ptr, pwd_ptr.as_u32());
                            }
                        }
                    } else {
                        err = 2; // ENOENT
                        if result_ptr.as_u32() != 0 {
                            let _ = mem.write_u32(result_ptr, 0);
                        }
                    }
                }
                cpu.set_reg(Reg::R0, err);
            }
            BionicFuncId::Getgrgid => {
                let gid = cpu.reg(Reg::R0);
                let name = Self::lookup_group(gid);
                let grp_addr = self.stub_base.add(0x1C00);
                let str_addr = self.stub_base.add(0x1C40);

                let _ = Self::write_group(mem, grp_addr, str_addr, &name, gid);
                cpu.set_reg(Reg::R0, grp_addr.as_u32());
            }
            BionicFuncId::Getgrnam => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let mut res_addr = 0u32;
                if name_ptr.as_u32() != 0 {
                    if let Ok(name_str) = Self::read_c_string(mem, name_ptr) {
                        let (name, gid) = Self::lookup_group_by_name(&name_str);
                        let grp_addr = self.stub_base.add(0x1C00);
                        let str_addr = self.stub_base.add(0x1C40);
                        let _ = Self::write_group(mem, grp_addr, str_addr, &name, gid);
                        res_addr = grp_addr.as_u32();
                    }
                }
                cpu.set_reg(Reg::R0, res_addr);
            }
            BionicFuncId::GetgrgidR => {
                let gid = cpu.reg(Reg::R0);
                let grp_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let buflen = cpu.reg(Reg::R3) as usize;
                let sp = GuestAddr::new(cpu.sp());
                let result_ptr = GuestAddr::new(mem.read_u32(sp).unwrap_or(0));

                let name = Self::lookup_group(gid);
                let needed = name.len() + 1 + 2 + 16;
                if buflen < needed {
                    if result_ptr.as_u32() != 0 {
                        let _ = mem.write_u32(result_ptr, 0);
                    }
                    cpu.set_reg(Reg::R0, 34); // ERANGE
                } else {
                    let _ = Self::write_group(mem, grp_ptr, buf_ptr, &name, gid);
                    if result_ptr.as_u32() != 0 {
                        let _ = mem.write_u32(result_ptr, grp_ptr.as_u32());
                    }
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::GetgrnamR => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let grp_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let buflen = cpu.reg(Reg::R3) as usize;
                let sp = GuestAddr::new(cpu.sp());
                let result_ptr = GuestAddr::new(mem.read_u32(sp).unwrap_or(0));

                let mut err = 0u32;
                if name_ptr.as_u32() != 0 {
                    if let Ok(name_str) = Self::read_c_string(mem, name_ptr) {
                        let (name, gid) = Self::lookup_group_by_name(&name_str);
                        let needed = name.len() + 1 + 2 + 16;
                        if buflen < needed {
                            err = 34; // ERANGE
                            if result_ptr.as_u32() != 0 {
                                let _ = mem.write_u32(result_ptr, 0);
                            }
                        } else {
                            let _ = Self::write_group(mem, grp_ptr, buf_ptr, &name, gid);
                            if result_ptr.as_u32() != 0 {
                                let _ = mem.write_u32(result_ptr, grp_ptr.as_u32());
                            }
                        }
                    } else {
                        err = 2; // ENOENT
                        if result_ptr.as_u32() != 0 {
                            let _ = mem.write_u32(result_ptr, 0);
                        }
                    }
                }
                cpu.set_reg(Reg::R0, err);
            }
            BionicFuncId::Setpwent => {
                self.pwent_index = 0;
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Endpwent => {
                self.pwent_index = 0;
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Getpwent => {
                let users = [
                    ("root", 0, 0, "/", "/system/bin/sh"),
                    ("system", 1000, 1000, "/data/system", "/system/bin/sh"),
                    ("shell", 2000, 2000, "/", "/system/bin/sh"),
                    ("u0_a100", 10100, 10100, "/data/data/com.walzer32.app", "/system/bin/sh"),
                ];
                if self.pwent_index < users.len() {
                    let (name, uid, gid, dir, shell) = users[self.pwent_index];
                    self.pwent_index += 1;
                    let pwd_addr = self.stub_base.add(0x1A00);
                    let str_addr = self.stub_base.add(0x1A40);
                    let _ = Self::write_passwd(mem, pwd_addr, str_addr, name, uid, gid, dir, shell);
                    cpu.set_reg(Reg::R0, pwd_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0); // NULL = EOF
                }
            }
            BionicFuncId::Setgrent => {
                self.grent_index = 0;
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Endgrent => {
                self.grent_index = 0;
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Getgrent => {
                let groups = [
                    ("root", 0),
                    ("system", 1000),
                    ("shell", 2000),
                    ("inet", 3003),
                    ("net_raw", 3004),
                    ("u0_a100", 10100),
                ];
                if self.grent_index < groups.len() {
                    let (name, gid) = groups[self.grent_index];
                    self.grent_index += 1;
                    let grp_addr = self.stub_base.add(0x1C00);
                    let str_addr = self.stub_base.add(0x1C40);
                    let _ = Self::write_group(mem, grp_addr, str_addr, name, gid);
                    cpu.set_reg(Reg::R0, grp_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            // POSIX Interval Timers, Timer File Descriptors & Alarms (Stage 90)
            BionicFuncId::Getitimer => {
                let which = cpu.reg(Reg::R0);
                let curr_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if curr_ptr.as_u32() != 0 {
                    let (isec, iusec, vsec, vusec) = self.itimers.get(&which).cloned().unwrap_or((0, 0, 0, 0));
                    mem.write_u32(curr_ptr, isec)?;
                    mem.write_u32(curr_ptr.add(4), iusec)?;
                    mem.write_u32(curr_ptr.add(8), vsec)?;
                    mem.write_u32(curr_ptr.add(12), vusec)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Setitimer => {
                let which = cpu.reg(Reg::R0);
                let new_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let old_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                if old_ptr.as_u32() != 0 {
                    let (isec, iusec, vsec, vusec) = self.itimers.get(&which).cloned().unwrap_or((0, 0, 0, 0));
                    mem.write_u32(old_ptr, isec)?;
                    mem.write_u32(old_ptr.add(4), iusec)?;
                    mem.write_u32(old_ptr.add(8), vsec)?;
                    mem.write_u32(old_ptr.add(12), vusec)?;
                }

                if new_ptr.as_u32() != 0 {
                    let isec = mem.read_u32(new_ptr)?;
                    let iusec = mem.read_u32(new_ptr.add(4))?;
                    let vsec = mem.read_u32(new_ptr.add(8))?;
                    let vusec = mem.read_u32(new_ptr.add(12))?;
                    self.itimers.insert(which, (isec, iusec, vsec, vusec));
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Alarm => {
                let seconds = cpu.reg(Reg::R0);
                let prev = self.alarm_remaining;
                self.alarm_remaining = seconds;
                cpu.set_reg(Reg::R0, prev);
            }
            BionicFuncId::Ualarm => {
                let value = cpu.reg(Reg::R0);
                let interval = cpu.reg(Reg::R1);
                let prev = self.itimers.get(&0).map(|&(_, _, _, v)| v).unwrap_or(0);
                self.itimers.insert(0, (0, interval, 0, value));
                cpu.set_reg(Reg::R0, prev);
            }
            BionicFuncId::TimerfdCreate => {
                let clockid = cpu.reg(Reg::R0);
                let fd = self.alloc_guest_fd();
                self.timerfd_table.insert(fd, (clockid, 0, 0, 0, 0, 0));
                cpu.set_reg(Reg::R0, fd);
            }
            BionicFuncId::TimerfdSettime => {
                let fd = cpu.reg(Reg::R0);
                let _flags = cpu.reg(Reg::R1);
                let new_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let old_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                let mut ret = 0xFFFF_FFFF;
                if let Some((_clockid, isec, insec, vsec, vnsec, expirations)) = self.timerfd_table.get_mut(&fd) {
                    if old_ptr.as_u32() != 0 {
                        mem.write_u32(old_ptr, *isec)?;
                        mem.write_u32(old_ptr.add(4), *insec)?;
                        mem.write_u32(old_ptr.add(8), *vsec)?;
                        mem.write_u32(old_ptr.add(12), *vnsec)?;
                    }
                    if new_ptr.as_u32() != 0 {
                        *isec = mem.read_u32(new_ptr)?;
                        *insec = mem.read_u32(new_ptr.add(4))?;
                        *vsec = mem.read_u32(new_ptr.add(8))?;
                        *vnsec = mem.read_u32(new_ptr.add(12))?;
                        *expirations = 1;
                    }
                    ret = 0;
                }
                cpu.set_reg(Reg::R0, ret);
            }
            BionicFuncId::TimerfdGettime => {
                let fd = cpu.reg(Reg::R0);
                let curr_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mut ret = 0xFFFF_FFFF;
                if let Some((_clk, isec, insec, vsec, vnsec, _)) = self.timerfd_table.get(&fd) {
                    if curr_ptr.as_u32() != 0 {
                        mem.write_u32(curr_ptr, *isec)?;
                        mem.write_u32(curr_ptr.add(4), *insec)?;
                        mem.write_u32(curr_ptr.add(8), *vsec)?;
                        mem.write_u32(curr_ptr.add(12), *vnsec)?;
                    }
                    ret = 0;
                }
                cpu.set_reg(Reg::R0, ret);
            }
            BionicFuncId::Profil => {
                cpu.set_reg(Reg::R0, 0);
            }
            // Extended Math & Floating Point Functions (Stage 91)
            BionicFuncId::Fmaf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let y = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R1)), true);
                let z = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R2)), true);
                let res = cpu.sanitize_f32(x.mul_add(y, z), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Fma => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let y_bits = (cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32);
                let sp = GuestAddr::new(cpu.sp());
                let z_low = mem.read_u32(sp).unwrap_or(0) as u64;
                let z_high = mem.read_u32(sp.add(4)).unwrap_or(0) as u64;
                let z_bits = z_low | (z_high << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let y = cpu.sanitize_f64(f64::from_bits(y_bits), true);
                let z = cpu.sanitize_f64(f64::from_bits(z_bits), true);
                let res = cpu.sanitize_f64(x.mul_add(y, z), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Remquof => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let y = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R1)), true);
                let quo_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let rem = if y != 0.0 {
                    let q = (x / y).round() as i32;
                    if quo_ptr.as_u32() != 0 {
                        let _ = mem.write_u32(quo_ptr, q as u32);
                    }
                    x - (q as f32) * y
                } else {
                    f32::NAN
                };
                let res = cpu.sanitize_f32(rem, false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Remquo => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let y_bits = (cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32);
                let sp = GuestAddr::new(cpu.sp());
                let quo_ptr = GuestAddr::new(mem.read_u32(sp).unwrap_or(0));
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let y = cpu.sanitize_f64(f64::from_bits(y_bits), true);
                let rem = if y != 0.0 {
                    let q = (x / y).round() as i64;
                    if quo_ptr.as_u32() != 0 {
                        let _ = mem.write_u32(quo_ptr, (q & 0x7FFF_FFFF) as u32);
                    }
                    x - (q as f64) * y
                } else {
                    f64::NAN
                };
                let res = cpu.sanitize_f64(rem, false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Nextafterf => {
                let x_bits = cpu.reg(Reg::R0);
                let y_bits = cpu.reg(Reg::R1);
                let x = cpu.sanitize_f32(f32::from_bits(x_bits), true);
                let y = cpu.sanitize_f32(f32::from_bits(y_bits), true);
                let res = if x.is_nan() || y.is_nan() {
                    f32::NAN
                } else if x == y {
                    y
                } else if x == 0.0 {
                    let next_bits = 1u32 | (y_bits & 0x8000_0000);
                    f32::from_bits(next_bits)
                } else if (x > 0.0) == (x < y) {
                    f32::from_bits(x_bits + 1)
                } else {
                    f32::from_bits(x_bits - 1)
                };
                let res_san = cpu.sanitize_f32(res, false);
                cpu.set_reg(Reg::R0, res_san.to_bits());
                cpu.set_s_reg(0, res_san);
            }
            BionicFuncId::Nextafter => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let y_bits = (cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let y = cpu.sanitize_f64(f64::from_bits(y_bits), true);
                let res = if x.is_nan() || y.is_nan() {
                    f64::NAN
                } else if x == y {
                    y
                } else if x == 0.0 {
                    let next_bits = 1u64 | (y_bits & 0x8000_0000_0000_0000);
                    f64::from_bits(next_bits)
                } else if (x > 0.0) == (x < y) {
                    f64::from_bits(x_bits + 1)
                } else {
                    f64::from_bits(x_bits - 1)
                };
                let res_san = cpu.sanitize_f64(res, false);
                let res_bits = res_san.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res_san);
            }
            BionicFuncId::Nanf => {
                let nan = f32::NAN;
                cpu.set_reg(Reg::R0, nan.to_bits());
                cpu.set_s_reg(0, nan);
            }
            BionicFuncId::Nan => {
                let nan = f64::NAN;
                let nan_bits = nan.to_bits();
                cpu.set_reg(Reg::R0, nan_bits as u32);
                cpu.set_reg(Reg::R1, (nan_bits >> 32) as u32);
                cpu.set_d_reg(0, nan);
            }
            BionicFuncId::Fdimf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let y = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R1)), true);
                let res = if x.is_nan() || y.is_nan() {
                    f32::NAN
                } else if x > y {
                    x - y
                } else {
                    0.0f32
                };
                let res_san = cpu.sanitize_f32(res, false);
                cpu.set_reg(Reg::R0, res_san.to_bits());
                cpu.set_s_reg(0, res_san);
            }
            BionicFuncId::Fdim => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let y_bits = (cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let y = cpu.sanitize_f64(f64::from_bits(y_bits), true);
                let res = if x.is_nan() || y.is_nan() {
                    f64::NAN
                } else if x > y {
                    x - y
                } else {
                    0.0f64
                };
                let res_san = cpu.sanitize_f64(res, false);
                let res_bits = res_san.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res_san);
            }
            BionicFuncId::Ilogbf => {
                let x = f32::from_bits(cpu.reg(Reg::R0));
                let res = if x == 0.0 {
                    i32::MIN
                } else if x.is_nan() || x.is_infinite() {
                    i32::MAX
                } else {
                    ((x.to_bits() >> 23) & 0xFF) as i32 - 127
                };
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::Ilogb => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = f64::from_bits(x_bits);
                let res = if x == 0.0 {
                    i32::MIN
                } else if x.is_nan() || x.is_infinite() {
                    i32::MAX
                } else {
                    ((x_bits >> 52) & 0x7FF) as i32 - 1023
                };
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::Logbf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = if x == 0.0 {
                    f32::NEG_INFINITY
                } else if x.is_nan() {
                    f32::NAN
                } else if x.is_infinite() {
                    f32::INFINITY
                } else {
                    (((x.to_bits() >> 23) & 0xFF) as i32 - 127) as f32
                };
                let res_san = cpu.sanitize_f32(res, false);
                cpu.set_reg(Reg::R0, res_san.to_bits());
                cpu.set_s_reg(0, res_san);
            }
            BionicFuncId::Logb => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = if x == 0.0 {
                    f64::NEG_INFINITY
                } else if x.is_nan() {
                    f64::NAN
                } else if x.is_infinite() {
                    f64::INFINITY
                } else {
                    (((x_bits >> 52) & 0x7FF) as i32 - 1023) as f64
                };
                let res_san = cpu.sanitize_f64(res, false);
                let res_bits = res_san.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res_san);
            }
            BionicFuncId::Scalbnf | BionicFuncId::Scalblnf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let n = (cpu.reg(Reg::R1) as i32).clamp(-126, 127);
                let factor = (2.0f32).powi(n);
                let res = cpu.sanitize_f32(x * factor, false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Scalbn | BionicFuncId::Scalbln => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let n = (cpu.reg(Reg::R2) as i32).clamp(-1022, 1023);
                let factor = (2.0f64).powi(n);
                let res = cpu.sanitize_f64(x * factor, false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            // Extended Multibyte & Wide Character POSIX APIs (Stage 92)
            BionicFuncId::Mbrtowc => {
                // size_t mbrtowc(wchar_t *pwc, const char *s, size_t n, mbstate_t *ps)
                let pwc_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let s_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;

                if s_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else if n == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX - 1); // (size_t)-2
                } else {
                    let b0 = mem.read_u8(s_ptr)?;
                    if b0 == 0 {
                        if pwc_ptr.as_u32() != 0 {
                            mem.write_u32(pwc_ptr, 0)?;
                        }
                        cpu.set_reg(Reg::R0, 0);
                    } else if (b0 & 0x80) == 0 {
                        // 1 byte
                        if pwc_ptr.as_u32() != 0 {
                            mem.write_u32(pwc_ptr, b0 as u32)?;
                        }
                        cpu.set_reg(Reg::R0, 1);
                    } else if (b0 & 0xE0) == 0xC0 {
                        // 2 bytes
                        if n < 2 {
                            cpu.set_reg(Reg::R0, u32::MAX - 1);
                        } else {
                            let b1 = mem.read_u8(s_ptr.add(1))?;
                            let cp = (((b0 & 0x1F) as u32) << 6) | ((b1 & 0x3F) as u32);
                            if pwc_ptr.as_u32() != 0 {
                                mem.write_u32(pwc_ptr, cp)?;
                            }
                            cpu.set_reg(Reg::R0, 2);
                        }
                    } else if (b0 & 0xF0) == 0xE0 {
                        // 3 bytes
                        if n < 3 {
                            cpu.set_reg(Reg::R0, u32::MAX - 1);
                        } else {
                            let b1 = mem.read_u8(s_ptr.add(1))?;
                            let b2 = mem.read_u8(s_ptr.add(2))?;
                            let cp = (((b0 & 0x0F) as u32) << 12) | (((b1 & 0x3F) as u32) << 6) | ((b2 & 0x3F) as u32);
                            if pwc_ptr.as_u32() != 0 {
                                mem.write_u32(pwc_ptr, cp)?;
                            }
                            cpu.set_reg(Reg::R0, 3);
                        }
                    } else if (b0 & 0xF8) == 0xF0 {
                        // 4 bytes
                        if n < 4 {
                            cpu.set_reg(Reg::R0, u32::MAX - 1);
                        } else {
                            let b1 = mem.read_u8(s_ptr.add(1))?;
                            let b2 = mem.read_u8(s_ptr.add(2))?;
                            let b3 = mem.read_u8(s_ptr.add(3))?;
                            let cp = (((b0 & 0x07) as u32) << 18) | (((b1 & 0x3F) as u32) << 12) | (((b2 & 0x3F) as u32) << 6) | ((b3 & 0x3F) as u32);
                            if pwc_ptr.as_u32() != 0 {
                                mem.write_u32(pwc_ptr, cp)?;
                            }
                            cpu.set_reg(Reg::R0, 4);
                        }
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX); // -1 (EILSEQ)
                    }
                }
            }
            BionicFuncId::Wcrtomb => {
                // size_t wcrtomb(char *s, wchar_t wc, mbstate_t *ps)
                let s_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let wc = cpu.reg(Reg::R1);

                if s_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 1);
                } else if wc <= 0x7F {
                    mem.write_u8(s_ptr, wc as u8)?;
                    cpu.set_reg(Reg::R0, 1);
                } else if wc <= 0x7FF {
                    mem.write_u8(s_ptr, (0xC0 | ((wc >> 6) & 0x1F)) as u8)?;
                    mem.write_u8(s_ptr.add(1), (0x80 | (wc & 0x3F)) as u8)?;
                    cpu.set_reg(Reg::R0, 2);
                } else if wc <= 0xFFFF {
                    mem.write_u8(s_ptr, (0xE0 | ((wc >> 12) & 0x0F)) as u8)?;
                    mem.write_u8(s_ptr.add(1), (0x80 | ((wc >> 6) & 0x3F)) as u8)?;
                    mem.write_u8(s_ptr.add(2), (0x80 | (wc & 0x3F)) as u8)?;
                    cpu.set_reg(Reg::R0, 3);
                } else if wc <= 0x10FFFF {
                    mem.write_u8(s_ptr, (0xF0 | ((wc >> 18) & 0x07)) as u8)?;
                    mem.write_u8(s_ptr.add(1), (0x80 | ((wc >> 12) & 0x3F)) as u8)?;
                    mem.write_u8(s_ptr.add(2), (0x80 | ((wc >> 6) & 0x3F)) as u8)?;
                    mem.write_u8(s_ptr.add(3), (0x80 | (wc & 0x3F)) as u8)?;
                    cpu.set_reg(Reg::R0, 4);
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::Mbsrtowcs => {
                // size_t mbsrtowcs(wchar_t *dest, const char **src, size_t len, mbstate_t *ps)
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_pptr = GuestAddr::new(cpu.reg(Reg::R1));
                let len = cpu.reg(Reg::R2) as usize;

                let mut written = 0usize;
                if src_pptr.as_u32() != 0 {
                    let mut src_ptr = GuestAddr::new(mem.read_u32(src_pptr).unwrap_or(0));
                    if src_ptr.as_u32() != 0 {
                        loop {
                            let b0 = mem.read_u8(src_ptr)?;
                            if b0 == 0 {
                                if dest_ptr.as_u32() != 0 && written < len {
                                    mem.write_u32(dest_ptr.add((written * 4) as u32), 0)?;
                                }
                                let _ = mem.write_u32(src_pptr, 0); // null out *src
                                break;
                            }
                            let (cp, consumed) = if (b0 & 0x80) == 0 {
                                (b0 as u32, 1u32)
                            } else if (b0 & 0xE0) == 0xC0 {
                                let b1 = mem.read_u8(src_ptr.add(1))?;
                                ((((b0 & 0x1F) as u32) << 6) | ((b1 & 0x3F) as u32), 2u32)
                            } else if (b0 & 0xF0) == 0xE0 {
                                let b1 = mem.read_u8(src_ptr.add(1))?;
                                let b2 = mem.read_u8(src_ptr.add(2))?;
                                ((((b0 & 0x0F) as u32) << 12) | (((b1 & 0x3F) as u32) << 6) | ((b2 & 0x3F) as u32), 3u32)
                            } else {
                                let b1 = mem.read_u8(src_ptr.add(1))?;
                                let b2 = mem.read_u8(src_ptr.add(2))?;
                                let b3 = mem.read_u8(src_ptr.add(3))?;
                                ((((b0 & 0x07) as u32) << 18) | (((b1 & 0x3F) as u32) << 12) | (((b2 & 0x3F) as u32) << 6) | ((b3 & 0x3F) as u32), 4u32)
                            };

                            if dest_ptr.as_u32() != 0 {
                                if written >= len {
                                    let _ = mem.write_u32(src_pptr, src_ptr.as_u32());
                                    break;
                                }
                                mem.write_u32(dest_ptr.add((written * 4) as u32), cp)?;
                            }
                            written += 1;
                            src_ptr = src_ptr.add(consumed);
                        }
                    }
                }
                cpu.set_reg(Reg::R0, written as u32);
            }
            BionicFuncId::Wcsrtombs => {
                // size_t wcsrtombs(char *dest, const wchar_t **src, size_t len, mbstate_t *ps)
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_pptr = GuestAddr::new(cpu.reg(Reg::R1));
                let len = cpu.reg(Reg::R2) as usize;

                let mut written = 0usize;
                if src_pptr.as_u32() != 0 {
                    let mut src_ptr = GuestAddr::new(mem.read_u32(src_pptr).unwrap_or(0));
                    if src_ptr.as_u32() != 0 {
                        loop {
                            let wc = mem.read_u32(src_ptr)?;
                            if wc == 0 {
                                if dest_ptr.as_u32() != 0 && written < len {
                                    mem.write_u8(dest_ptr.add(written as u32), 0)?;
                                }
                                let _ = mem.write_u32(src_pptr, 0);
                                break;
                            }
                            let mut buf = [0u8; 4];
                            let clen = if wc <= 0x7F {
                                buf[0] = wc as u8;
                                1
                            } else if wc <= 0x7FF {
                                buf[0] = (0xC0 | ((wc >> 6) & 0x1F)) as u8;
                                buf[1] = (0x80 | (wc & 0x3F)) as u8;
                                2
                            } else if wc <= 0xFFFF {
                                buf[0] = (0xE0 | ((wc >> 12) & 0x0F)) as u8;
                                buf[1] = (0x80 | ((wc >> 6) & 0x3F)) as u8;
                                buf[2] = (0x80 | (wc & 0x3F)) as u8;
                                3
                            } else {
                                buf[0] = (0xF0 | ((wc >> 18) & 0x07)) as u8;
                                buf[1] = (0x80 | ((wc >> 12) & 0x3F)) as u8;
                                buf[2] = (0x80 | ((wc >> 6) & 0x3F)) as u8;
                                buf[3] = (0x80 | (wc & 0x3F)) as u8;
                                4
                            };

                            if dest_ptr.as_u32() != 0 {
                                if written + clen > len {
                                    let _ = mem.write_u32(src_pptr, src_ptr.as_u32());
                                    break;
                                }
                                for i in 0..clen {
                                    mem.write_u8(dest_ptr.add((written + i) as u32), buf[i])?;
                                }
                            }
                            written += clen;
                            src_ptr = src_ptr.add(4);
                        }
                    }
                }
                cpu.set_reg(Reg::R0, written as u32);
            }
            BionicFuncId::Wcsncmp => {
                let s1_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let s2_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;

                let mut diff = 0i32;
                for i in 0..n {
                    let w1 = mem.read_u32(s1_ptr.add((i * 4) as u32)).unwrap_or(0);
                    let w2 = mem.read_u32(s2_ptr.add((i * 4) as u32)).unwrap_or(0);
                    if w1 != w2 {
                        diff = if w1 < w2 { -1 } else { 1 };
                        break;
                    }
                    if w1 == 0 {
                        break;
                    }
                }
                cpu.set_reg(Reg::R0, diff as u32);
            }
            BionicFuncId::Wcsncpy => {
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;

                let mut null_seen = false;
                for i in 0..n {
                    let off = (i * 4) as u32;
                    let wc = if null_seen {
                        0
                    } else {
                        let val = mem.read_u32(src_ptr.add(off)).unwrap_or(0);
                        if val == 0 {
                            null_seen = true;
                        }
                        val
                    };
                    mem.write_u32(dest_ptr.add(off), wc)?;
                }
                cpu.set_reg(Reg::R0, dest_ptr.as_u32());
            }
            BionicFuncId::Wmemcpy => {
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;

                for i in 0..n {
                    let off = (i * 4) as u32;
                    let val = mem.read_u32(src_ptr.add(off))?;
                    mem.write_u32(dest_ptr.add(off), val)?;
                }
                cpu.set_reg(Reg::R0, dest_ptr.as_u32());
            }
            BionicFuncId::Wmemset => {
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let wc = cpu.reg(Reg::R1);
                let n = cpu.reg(Reg::R2) as usize;

                for i in 0..n {
                    mem.write_u32(dest_ptr.add((i * 4) as u32), wc)?;
                }
                cpu.set_reg(Reg::R0, dest_ptr.as_u32());
            }
            BionicFuncId::Wmemmove => {
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;

                let mut vals = Vec::with_capacity(n);
                for i in 0..n {
                    vals.push(mem.read_u32(src_ptr.add((i * 4) as u32))?);
                }
                for i in 0..n {
                    mem.write_u32(dest_ptr.add((i * 4) as u32), vals[i])?;
                }
                cpu.set_reg(Reg::R0, dest_ptr.as_u32());
            }
            BionicFuncId::Wmemchr => {
                let s_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let c = cpu.reg(Reg::R1);
                let n = cpu.reg(Reg::R2) as usize;

                let mut found_addr = 0u32;
                for i in 0..n {
                    let cur = s_ptr.add((i * 4) as u32);
                    if let Ok(val) = mem.read_u32(cur) {
                        if val == c {
                            found_addr = cur.as_u32();
                            break;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, found_addr);
            }
            BionicFuncId::Wcscat => {
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                // Find end of dest
                let mut d_len = 0u32;
                while mem.read_u32(dest_ptr.add(d_len * 4)).unwrap_or(0) != 0 {
                    d_len += 1;
                }
                let mut s_idx = 0u32;
                loop {
                    let wc = mem.read_u32(src_ptr.add(s_idx * 4)).unwrap_or(0);
                    mem.write_u32(dest_ptr.add((d_len + s_idx) * 4), wc)?;
                    if wc == 0 {
                        break;
                    }
                    s_idx += 1;
                }
                cpu.set_reg(Reg::R0, dest_ptr.as_u32());
            }
            BionicFuncId::Wcsncat => {
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;

                let mut d_len = 0u32;
                while mem.read_u32(dest_ptr.add(d_len * 4)).unwrap_or(0) != 0 {
                    d_len += 1;
                }
                for i in 0..n {
                    let wc = mem.read_u32(src_ptr.add((i * 4) as u32)).unwrap_or(0);
                    mem.write_u32(dest_ptr.add((d_len + i as u32) * 4), wc)?;
                    if wc == 0 {
                        break;
                    }
                }
                mem.write_u32(dest_ptr.add((d_len + n as u32) * 4), 0)?;
                cpu.set_reg(Reg::R0, dest_ptr.as_u32());
            }
            BionicFuncId::Wcschr => {
                let wcs_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let wc = cpu.reg(Reg::R1);

                let mut found = 0u32;
                let mut i = 0u32;
                loop {
                    let cur = wcs_ptr.add(i * 4);
                    let val = mem.read_u32(cur).unwrap_or(0);
                    if val == wc {
                        found = cur.as_u32();
                        break;
                    }
                    if val == 0 {
                        break;
                    }
                    i += 1;
                }
                cpu.set_reg(Reg::R0, found);
            }
            BionicFuncId::Wcsrchr => {
                let wcs_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let wc = cpu.reg(Reg::R1);

                let mut found = 0u32;
                let mut i = 0u32;
                loop {
                    let cur = wcs_ptr.add(i * 4);
                    let val = mem.read_u32(cur).unwrap_or(0);
                    if val == wc {
                        found = cur.as_u32();
                    }
                    if val == 0 {
                        break;
                    }
                    i += 1;
                }
                cpu.set_reg(Reg::R0, found);
            }

            // Android Thermal & Performance NDK APIs (Stage 93)
            BionicFuncId::AThermalAcquireManager => {
                self.thermal_manager_refcount += 1;
                cpu.set_reg(Reg::R0, 0x7000_1000);
            }
            BionicFuncId::AThermalReleaseManager => {
                let mgr = cpu.reg(Reg::R0);
                if mgr == 0x7000_1000 && self.thermal_manager_refcount > 0 {
                    self.thermal_manager_refcount -= 1;
                }
            }
            BionicFuncId::AThermalGetCurrentThermalStatus => {
                let mgr = cpu.reg(Reg::R0);
                if mgr == 0 || self.thermal_manager_refcount == 0 {
                    cpu.set_reg(Reg::R0, (-1i32) as u32); // ATHERMAL_STATUS_ERROR
                } else {
                    cpu.set_reg(Reg::R0, self.thermal_status as u32);
                }
            }
            BionicFuncId::AThermalRegisterThermalStatusListener => {
                let mgr = cpu.reg(Reg::R0);
                let cb = cpu.reg(Reg::R1);
                let data = cpu.reg(Reg::R2);
                if mgr == 0 || cb == 0 || self.thermal_manager_refcount == 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                } else {
                    if !self.thermal_listeners.iter().any(|&(c, d)| c == cb && d == data) {
                        self.thermal_listeners.push((cb, data));
                    }
                    cpu.set_reg(Reg::R0, 0); // OK
                }
            }
            BionicFuncId::AThermalUnregisterThermalStatusListener => {
                let mgr = cpu.reg(Reg::R0);
                let cb = cpu.reg(Reg::R1);
                let data = cpu.reg(Reg::R2);
                if mgr == 0 || cb == 0 || self.thermal_manager_refcount == 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                } else if let Some(pos) = self.thermal_listeners.iter().position(|&(c, d)| c == cb && d == data) {
                    self.thermal_listeners.remove(pos);
                    cpu.set_reg(Reg::R0, 0); // OK
                } else {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                }
            }
            BionicFuncId::AThermalGetThermalHeadroom => {
                let mgr = cpu.reg(Reg::R0);
                let forecast = cpu.reg(Reg::R1) as i32;
                if mgr == 0 || self.thermal_manager_refcount == 0 || !(0..=60).contains(&forecast) {
                    let nan = f32::NAN;
                    cpu.set_reg(Reg::R0, nan.to_bits());
                    cpu.set_s_reg(0, nan);
                } else {
                    let val = self.thermal_headroom;
                    cpu.set_reg(Reg::R0, val.to_bits());
                    cpu.set_s_reg(0, val);
                }
            }
            BionicFuncId::APerformanceHintGetManager => {
                cpu.set_reg(Reg::R0, 0x7000_2000);
            }
            BionicFuncId::APerformanceHintCreateSession => {
                let mgr = cpu.reg(Reg::R0);
                let tids_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let size = cpu.reg(Reg::R2) as usize;

                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let target_duration_ns = if sp.as_u32() != 0 {
                    let low = mem.read_u32(sp).unwrap_or(0) as u64;
                    let high = mem.read_u32(sp.add(4)).unwrap_or(0) as u64;
                    let val = (low | (high << 32)) as i64;
                    if val != 0 { val } else { cpu.reg(Reg::R3) as i64 }
                } else {
                    cpu.reg(Reg::R3) as i64
                };

                if mgr == 0 || size == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let mut thread_ids = Vec::with_capacity(size);
                    for i in 0..size {
                        let tid = mem.read_u32(tids_ptr.add((i * 4) as u32)).unwrap_or(0) as i32;
                        thread_ids.push(tid);
                    }
                    let sid = self.next_perf_session_id;
                    self.next_perf_session_id += 1;
                    self.perf_sessions.insert(sid, PerfHintSession {
                        thread_ids,
                        target_duration_ns,
                        actual_duration_ns: 0,
                    });
                    cpu.set_reg(Reg::R0, sid);
                }
            }
            BionicFuncId::APerformanceHintUpdateTargetWorkDuration => {
                let sid = cpu.reg(Reg::R0);
                let low = cpu.reg(Reg::R2) as u64;
                let high = cpu.reg(Reg::R3) as u64;
                let duration = (low | (high << 32)) as i64;

                if duration <= 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32);
                } else if let Some(session) = self.perf_sessions.get_mut(&sid) {
                    session.target_duration_ns = duration;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, (-22i32) as u32);
                }
            }
            BionicFuncId::APerformanceHintReportActualWorkDuration => {
                let sid = cpu.reg(Reg::R0);
                let low = cpu.reg(Reg::R2) as u64;
                let high = cpu.reg(Reg::R3) as u64;
                let duration = (low | (high << 32)) as i64;

                if duration <= 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32);
                } else if let Some(session) = self.perf_sessions.get_mut(&sid) {
                    session.actual_duration_ns = duration;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, (-22i32) as u32);
                }
            }
            BionicFuncId::APerformanceHintCloseSession => {
                let sid = cpu.reg(Reg::R0);
                self.perf_sessions.remove(&sid);
                cpu.set_reg(Reg::R0, 0);
            }

            // Android Looper & Choreographer NDK APIs (Stage 94)
            BionicFuncId::ALooperForThread => {
                let tid = self.current_thread_id;
                if let Some(looper) = self.loopers.get(&tid) {
                    cpu.set_reg(Reg::R0, looper.handle);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::ALooperPrepare => {
                let opts = cpu.reg(Reg::R0);
                let tid = self.current_thread_id;
                let handle = 0x7100_0000 | tid;
                let allow_non = (opts & 1) != 0;
                self.loopers.entry(tid).or_insert(AndroidLooper {
                    handle,
                    refcount: 1,
                    allow_non_callbacks: allow_non,
                    woken: false,
                    fds: HashMap::new(),
                });
                cpu.set_reg(Reg::R0, handle);
            }
            BionicFuncId::ALooperAcquire => {
                let handle = cpu.reg(Reg::R0);
                for looper in self.loopers.values_mut() {
                    if looper.handle == handle {
                        looper.refcount += 1;
                        break;
                    }
                }
            }
            BionicFuncId::ALooperRelease => {
                let handle = cpu.reg(Reg::R0);
                let mut to_remove = None;
                for (tid, looper) in self.loopers.iter_mut() {
                    if looper.handle == handle {
                        if looper.refcount > 0 {
                            looper.refcount -= 1;
                        }
                        if looper.refcount == 0 {
                            to_remove = Some(*tid);
                        }
                        break;
                    }
                }
                if let Some(tid) = to_remove {
                    self.loopers.remove(&tid);
                }
            }
            BionicFuncId::ALooperWake => {
                let handle = cpu.reg(Reg::R0);
                for looper in self.loopers.values_mut() {
                    if looper.handle == handle {
                        looper.woken = true;
                        break;
                    }
                }
            }
            BionicFuncId::ALooperAddFd => {
                let handle = cpu.reg(Reg::R0);
                let fd = cpu.reg(Reg::R1) as i32;
                let ident = cpu.reg(Reg::R2) as i32;
                let events = cpu.reg(Reg::R3) as i32;

                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let callback = if sp.as_u32() != 0 { mem.read_u32(sp).unwrap_or(0) } else { 0 };
                let data = if sp.as_u32() != 0 { mem.read_u32(sp.add(4)).unwrap_or(0) } else { 0 };

                let mut success = false;
                for looper in self.loopers.values_mut() {
                    if looper.handle == handle {
                        looper.fds.insert(fd, LooperFdRegistration {
                            fd,
                            ident,
                            events,
                            callback,
                            data,
                        });
                        success = true;
                        break;
                    }
                }
                cpu.set_reg(Reg::R0, if success { 1 } else { u32::MAX });
            }
            BionicFuncId::ALooperRemoveFd => {
                let handle = cpu.reg(Reg::R0);
                let fd = cpu.reg(Reg::R1) as i32;
                let mut res = 0i32;
                for looper in self.loopers.values_mut() {
                    if looper.handle == handle {
                        if looper.fds.remove(&fd).is_some() {
                            res = 1;
                        }
                        break;
                    }
                }
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::ALooperPollOnce | BionicFuncId::ALooperPollAll => {
                let timeout_millis = cpu.reg(Reg::R0) as i32;
                let out_fd_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let out_events_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let out_data_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                let tid = self.current_thread_id;
                let ret = if let Some(looper) = self.loopers.get_mut(&tid) {
                    if looper.woken {
                        looper.woken = false;
                        -1 // ALOOPER_POLL_WAKE
                    } else if timeout_millis == 0 {
                        -3 // ALOOPER_POLL_TIMEOUT
                    } else if let Some((&fd, reg)) = looper.fds.iter().next() {
                        if out_fd_ptr.as_u32() != 0 {
                            let _ = mem.write_u32(out_fd_ptr, fd as u32);
                        }
                        if out_events_ptr.as_u32() != 0 {
                            let _ = mem.write_u32(out_events_ptr, reg.events as u32);
                        }
                        if out_data_ptr.as_u32() != 0 {
                            let _ = mem.write_u32(out_data_ptr, reg.data);
                        }
                        if reg.callback != 0 {
                            -2 // ALOOPER_POLL_CALLBACK
                        } else {
                            reg.ident
                        }
                    } else {
                        -3 // ALOOPER_POLL_TIMEOUT
                    }
                } else {
                    -4 // ALOOPER_POLL_ERROR
                };
                cpu.set_reg(Reg::R0, ret as u32);
            }
            BionicFuncId::AChoreographerGetInstance => {
                cpu.set_reg(Reg::R0, 0x7200_0001);
            }
            BionicFuncId::AChoreographerPostFrameCallback => {
                let cb = cpu.reg(Reg::R1);
                let data = cpu.reg(Reg::R2);
                if cb != 0 {
                    self.choreo_callbacks.push(ChoreographerFrameCallback {
                        callback: cb,
                        data,
                        delay_ms: 0,
                        is_64: false,
                    });
                }
            }
            BionicFuncId::AChoreographerPostFrameCallbackDelayed => {
                let cb = cpu.reg(Reg::R1);
                let data = cpu.reg(Reg::R2);
                let delay = cpu.reg(Reg::R3);
                if cb != 0 {
                    self.choreo_callbacks.push(ChoreographerFrameCallback {
                        callback: cb,
                        data,
                        delay_ms: delay,
                        is_64: false,
                    });
                }
            }
            BionicFuncId::AChoreographerPostFrameCallback64 => {
                let cb = cpu.reg(Reg::R1);
                let data = cpu.reg(Reg::R2);
                if cb != 0 {
                    self.choreo_callbacks.push(ChoreographerFrameCallback {
                        callback: cb,
                        data,
                        delay_ms: 0,
                        is_64: true,
                    });
                }
            }
            BionicFuncId::AChoreographerPostFrameCallbackDelayed64 => {
                let cb = cpu.reg(Reg::R1);
                let data = cpu.reg(Reg::R2);
                let delay = cpu.reg(Reg::R3);
                if cb != 0 {
                    self.choreo_callbacks.push(ChoreographerFrameCallback {
                        callback: cb,
                        data,
                        delay_ms: delay,
                        is_64: true,
                    });
                }
            }
            BionicFuncId::AChoreographerRegisterRefreshRateCallback => {
                let cb = cpu.reg(Reg::R1);
                let data = cpu.reg(Reg::R2);
                if cb != 0 && !self.choreo_refresh_callbacks.iter().any(|&(c, d)| c == cb && d == data) {
                    self.choreo_refresh_callbacks.push((cb, data));
                }
            }
            BionicFuncId::AChoreographerUnregisterRefreshRateCallback => {
                let cb = cpu.reg(Reg::R1);
                let data = cpu.reg(Reg::R2);
                if let Some(pos) = self.choreo_refresh_callbacks.iter().position(|&(c, d)| c == cb && d == data) {
                    self.choreo_refresh_callbacks.remove(pos);
                }
            }

            // POSIX Vector & Positional File I/O (Stage 95)
            BionicFuncId::Readv => {
                let fd = cpu.reg(Reg::R0);
                let iov_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let iovcnt = cpu.reg(Reg::R2) as usize;

                let mut total_read = 0usize;
                for i in 0..iovcnt {
                    let base = mem.read_u32(iov_ptr.add((i * 8) as u32)).unwrap_or(0);
                    let len = mem.read_u32(iov_ptr.add((i * 8 + 4) as u32)).unwrap_or(0) as usize;
                    if len == 0 || base == 0 {
                        continue;
                    }
                    if let Some((_write_fd, buf)) = self.pipe_fds.get_mut(&fd) {
                        let n = len.min(buf.len());
                        let data: Vec<u8> = buf.drain(..n).collect();
                        for (idx, b) in data.iter().enumerate() {
                            mem.write_u8(GuestAddr::new(base).add(idx as u32), *b)?;
                        }
                        total_read += n;
                        if n < len {
                            break;
                        }
                    } else {
                        let mut tmp = vec![0u8; len];
                        match self.vfs.read(fd, &mut tmp) {
                            Ok(n) => {
                                for idx in 0..n {
                                    mem.write_u8(GuestAddr::new(base).add(idx as u32), tmp[idx])?;
                                }
                                total_read += n;
                                if n < len {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
                cpu.set_reg(Reg::R0, total_read as u32);
            }
            BionicFuncId::Writev => {
                let fd = cpu.reg(Reg::R0);
                let iov_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let iovcnt = cpu.reg(Reg::R2) as usize;

                let mut total_written = 0usize;
                for i in 0..iovcnt {
                    let base = mem.read_u32(iov_ptr.add((i * 8) as u32)).unwrap_or(0);
                    let len = mem.read_u32(iov_ptr.add((i * 8 + 4) as u32)).unwrap_or(0) as usize;
                    if len == 0 || base == 0 {
                        continue;
                    }
                    let mut data = Vec::with_capacity(len);
                    for idx in 0..len {
                        data.push(mem.read_u8(GuestAddr::new(base).add(idx as u32))?);
                    }

                    let read_fd_opt = self.pipe_fds.iter()
                        .find(|(_, (w, _))| *w == fd)
                        .map(|(r, _)| *r);
                    if let Some(read_fd) = read_fd_opt {
                        if let Some((_, buf)) = self.pipe_fds.get_mut(&read_fd) {
                            buf.extend_from_slice(&data);
                        }
                        total_written += len;
                    } else if fd == 1 || fd == 2 {
                        total_written += len;
                    } else {
                        match self.vfs.write(fd, &data) {
                            Ok(n) => total_written += n,
                            Err(_) => total_written += len,
                        }
                    }
                }
                cpu.set_reg(Reg::R0, total_written as u32);
            }
            BionicFuncId::Pread => {
                let fd = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;
                let offset = cpu.reg(Reg::R3) as i32 as i64;

                let orig = self.vfs.seek(fd, 0, 1);
                let _ = self.vfs.seek(fd, offset, 0);
                let mut tmp = vec![0u8; count];
                let ret = match self.vfs.read(fd, &mut tmp) {
                    Ok(n) => {
                        for i in 0..n {
                            mem.write_u8(buf_ptr.add(i as u32), tmp[i])?;
                        }
                        n as u32
                    }
                    Err(_) => u32::MAX,
                };
                if let Ok(pos) = orig {
                    let _ = self.vfs.seek(fd, pos as i64, 0);
                }
                cpu.set_reg(Reg::R0, ret);
            }
            BionicFuncId::Pwrite => {
                let fd = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;
                let offset = cpu.reg(Reg::R3) as i32 as i64;

                let mut data = Vec::with_capacity(count);
                for i in 0..count {
                    data.push(mem.read_u8(buf_ptr.add(i as u32))?);
                }
                let orig = self.vfs.seek(fd, 0, 1);
                let _ = self.vfs.seek(fd, offset, 0);
                let ret = match self.vfs.write(fd, &data) {
                    Ok(n) => n as u32,
                    Err(_) => count as u32,
                };
                if let Ok(pos) = orig {
                    let _ = self.vfs.seek(fd, pos as i64, 0);
                }
                cpu.set_reg(Reg::R0, ret);
            }
            BionicFuncId::Pread64 => {
                let fd = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;

                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let low = if sp.as_u32() != 0 { mem.read_u32(sp).unwrap_or(0) as u64 } else { 0 };
                let high = if sp.as_u32() != 0 { mem.read_u32(sp.add(4)).unwrap_or(0) as u64 } else { 0 };
                let offset_val = (low | (high << 32)) as i64;
                let offset = if offset_val != 0 { offset_val } else { cpu.reg(Reg::R3) as i32 as i64 };

                let orig = self.vfs.seek(fd, 0, 1);
                let _ = self.vfs.seek(fd, offset, 0);
                let mut tmp = vec![0u8; count];
                let ret = match self.vfs.read(fd, &mut tmp) {
                    Ok(n) => {
                        for i in 0..n {
                            mem.write_u8(buf_ptr.add(i as u32), tmp[i])?;
                        }
                        n as u32
                    }
                    Err(_) => u32::MAX,
                };
                if let Ok(pos) = orig {
                    let _ = self.vfs.seek(fd, pos as i64, 0);
                }
                cpu.set_reg(Reg::R0, ret);
            }
            BionicFuncId::Pwrite64 => {
                let fd = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;

                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let low = if sp.as_u32() != 0 { mem.read_u32(sp).unwrap_or(0) as u64 } else { 0 };
                let high = if sp.as_u32() != 0 { mem.read_u32(sp.add(4)).unwrap_or(0) as u64 } else { 0 };
                let offset_val = (low | (high << 32)) as i64;
                let offset = if offset_val != 0 { offset_val } else { cpu.reg(Reg::R3) as i32 as i64 };

                let mut data = Vec::with_capacity(count);
                for i in 0..count {
                    data.push(mem.read_u8(buf_ptr.add(i as u32))?);
                }
                let orig = self.vfs.seek(fd, 0, 1);
                let _ = self.vfs.seek(fd, offset, 0);
                let ret = match self.vfs.write(fd, &data) {
                    Ok(n) => n as u32,
                    Err(_) => count as u32,
                };
                if let Ok(pos) = orig {
                    let _ = self.vfs.seek(fd, pos as i64, 0);
                }
                cpu.set_reg(Reg::R0, ret);
            }
            BionicFuncId::Preadv => {
                let fd = cpu.reg(Reg::R0);
                let iov_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let iovcnt = cpu.reg(Reg::R2) as usize;
                let offset = cpu.reg(Reg::R3) as i32 as i64;

                let orig = self.vfs.seek(fd, 0, 1);
                let _ = self.vfs.seek(fd, offset, 0);
                let mut total_read = 0usize;
                for i in 0..iovcnt {
                    let base = mem.read_u32(iov_ptr.add((i * 8) as u32)).unwrap_or(0);
                    let len = mem.read_u32(iov_ptr.add((i * 8 + 4) as u32)).unwrap_or(0) as usize;
                    if len == 0 || base == 0 {
                        continue;
                    }
                    let mut tmp = vec![0u8; len];
                    match self.vfs.read(fd, &mut tmp) {
                        Ok(n) => {
                            for idx in 0..n {
                                mem.write_u8(GuestAddr::new(base).add(idx as u32), tmp[idx])?;
                            }
                            total_read += n;
                            if n < len {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if let Ok(pos) = orig {
                    let _ = self.vfs.seek(fd, pos as i64, 0);
                }
                cpu.set_reg(Reg::R0, total_read as u32);
            }
            BionicFuncId::Pwritev => {
                let fd = cpu.reg(Reg::R0);
                let iov_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let iovcnt = cpu.reg(Reg::R2) as usize;
                let offset = cpu.reg(Reg::R3) as i32 as i64;

                let orig = self.vfs.seek(fd, 0, 1);
                let _ = self.vfs.seek(fd, offset, 0);
                let mut total_written = 0usize;
                for i in 0..iovcnt {
                    let base = mem.read_u32(iov_ptr.add((i * 8) as u32)).unwrap_or(0);
                    let len = mem.read_u32(iov_ptr.add((i * 8 + 4) as u32)).unwrap_or(0) as usize;
                    if len == 0 || base == 0 {
                        continue;
                    }
                    let mut data = Vec::with_capacity(len);
                    for idx in 0..len {
                        data.push(mem.read_u8(GuestAddr::new(base).add(idx as u32))?);
                    }
                    match self.vfs.write(fd, &data) {
                        Ok(n) => total_written += n,
                        Err(_) => total_written += len,
                    }
                }
                if let Ok(pos) = orig {
                    let _ = self.vfs.seek(fd, pos as i64, 0);
                }
                cpu.set_reg(Reg::R0, total_written as u32);
            }
            BionicFuncId::PosixFallocate => {
                let fd = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32;
                let len = cpu.reg(Reg::R2) as i32;

                if offset < 0 || len <= 0 {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                } else if self.vfs.fstat64(fd).is_err() {
                    cpu.set_reg(Reg::R0, 9); // EBADF
                } else {
                    cpu.set_reg(Reg::R0, 0); // OK
                }
            }
            BionicFuncId::PosixFallocate64 => {
                let fd = cpu.reg(Reg::R0);
                // AAPCS: R0=fd, R1=padding, R2:R3=offset(64), [SP]:[SP+4]=len(64)
                let off_low = cpu.reg(Reg::R2) as u64;
                let off_high = cpu.reg(Reg::R3) as u64;
                let offset = (off_low | (off_high << 32)) as i64;

                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let len_low = if sp.as_u32() != 0 { mem.read_u32(sp).unwrap_or(0) as u64 } else { 0 };
                let len_high = if sp.as_u32() != 0 { mem.read_u32(sp.add(4)).unwrap_or(0) as u64 } else { 0 };
                let len = (len_low | (len_high << 32)) as i64;

                if offset < 0 || len <= 0 {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                } else if self.vfs.fstat64(fd).is_err() {
                    cpu.set_reg(Reg::R0, 9); // EBADF
                } else {
                    cpu.set_reg(Reg::R0, 0); // OK
                }
            }
            BionicFuncId::Fallocate => {
                let fd = cpu.reg(Reg::R0);
                let _mode = cpu.reg(Reg::R1);
                let offset = cpu.reg(Reg::R2) as i32;
                let len = cpu.reg(Reg::R3) as i32;

                if offset < 0 || len <= 0 || self.vfs.fstat64(fd).is_err() {
                    cpu.set_reg(Reg::R0, u32::MAX); // -1
                } else {
                    cpu.set_reg(Reg::R0, 0); // OK
                }
            }

            // Linux Inotify & Signal FD Subsystem (Stage 96)
            BionicFuncId::InotifyInit => {
                let fd = self.alloc_guest_fd();
                self.inotify_instances.insert(fd, InotifyInstance {
                    flags: 0,
                    watches: HashMap::new(),
                    next_wd: 1,
                    events: VecDeque::new(),
                });
                cpu.set_reg(Reg::R0, fd);
            }
            BionicFuncId::InotifyInit1 => {
                let flags = cpu.reg(Reg::R0) as i32;
                let fd = self.alloc_guest_fd();
                self.inotify_instances.insert(fd, InotifyInstance {
                    flags,
                    watches: HashMap::new(),
                    next_wd: 1,
                    events: VecDeque::new(),
                });
                cpu.set_reg(Reg::R0, fd);
            }
            BionicFuncId::InotifyAddWatch => {
                let fd = cpu.reg(Reg::R0);
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mask = cpu.reg(Reg::R2);

                if path_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    if let Some(instance) = self.inotify_instances.get_mut(&fd) {
                        let existing_wd = instance.watches.values().find(|w| w.path == path).map(|w| w.wd);
                        let wd = if let Some(wd) = existing_wd {
                            if let Some(w) = instance.watches.get_mut(&wd) {
                                w.mask = mask;
                            }
                            wd
                        } else {
                            let wd = instance.next_wd;
                            instance.next_wd += 1;
                            instance.watches.insert(wd, InotifyWatch {
                                wd,
                                path,
                                mask,
                            });
                            wd
                        };
                        cpu.set_reg(Reg::R0, wd as u32);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                }
            }
            BionicFuncId::InotifyRmWatch => {
                let fd = cpu.reg(Reg::R0);
                let wd = cpu.reg(Reg::R1) as i32;

                if let Some(instance) = self.inotify_instances.get_mut(&fd) {
                    if instance.watches.remove(&wd).is_some() {
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::Signalfd | BionicFuncId::Signalfd4 => {
                let fd = cpu.reg(Reg::R0);
                let mask_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mask = if mask_ptr.as_u32() != 0 {
                    let low = mem.read_u32(mask_ptr).unwrap_or(0) as u64;
                    let high = mem.read_u32(mask_ptr.add(4)).unwrap_or(0) as u64;
                    low | (high << 32)
                } else {
                    0
                };
                let target_fd = if fd == u32::MAX {
                    self.alloc_guest_fd()
                } else {
                    fd
                };
                self.signalfd_table.insert(target_fd, mask);
                cpu.set_reg(Reg::R0, target_fd);
            }
            BionicFuncId::Eventfd2 => {
                let initval = cpu.reg(Reg::R0) as u64;
                let flags = cpu.reg(Reg::R1);
                let fd = self.alloc_guest_fd();
                self.eventfd_table.insert(fd, (initval, flags));
                cpu.set_reg(Reg::R0, fd);
            }

            // Android Sensors NDK Subsystem (Stage 97)
            BionicFuncId::ASensorManagerGetInstance | BionicFuncId::ASensorManagerGetInstanceForPackage => {
                cpu.set_reg(Reg::R0, 0x7300_FFFF);
            }
            BionicFuncId::ASensorManagerGetSensorList => {
                let list_out_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if list_out_ptr.as_u32() != 0 {
                    let table_addr = self.stub_base.add(0x3A00);
                    for (i, _) in self.sensors.iter().enumerate() {
                        let handle = 0x7300_0000 | (i as u32);
                        mem.write_u32(table_addr.add((i * 4) as u32), handle)?;
                    }
                    mem.write_u32(list_out_ptr, table_addr.as_u32())?;
                }
                cpu.set_reg(Reg::R0, self.sensors.len() as u32);
            }
            BionicFuncId::ASensorManagerGetDefaultSensor | BionicFuncId::ASensorManagerGetDefaultSensorEx => {
                let sensor_type = cpu.reg(Reg::R1) as i32;
                if let Some(idx) = self.sensors.iter().position(|s| s.sensor_type == sensor_type) {
                    cpu.set_reg(Reg::R0, 0x7300_0000 | (idx as u32));
                } else {
                    cpu.set_reg(Reg::R0, 0); // NULL
                }
            }
            BionicFuncId::ASensorManagerCreateEventQueue => {
                let looper = cpu.reg(Reg::R1);
                let ident = cpu.reg(Reg::R2) as i32;
                let callback = cpu.reg(Reg::R3);
                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let data = if sp.as_u32() != 0 { mem.read_u32(sp).unwrap_or(0) } else { 0 };

                let qid = self.next_sensor_queue_id;
                self.next_sensor_queue_id += 1;
                self.sensor_queues.insert(qid, SensorEventQueue {
                    queue_id: qid,
                    looper_handle: looper,
                    ident,
                    callback,
                    data,
                    enabled_sensors: HashSet::new(),
                    event_rates_us: HashMap::new(),
                    events: VecDeque::new(),
                });
                cpu.set_reg(Reg::R0, qid);
            }
            BionicFuncId::ASensorManagerDestroyEventQueue => {
                let qid = cpu.reg(Reg::R1);
                self.sensor_queues.remove(&qid);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::ASensorEventQueueEnableSensor => {
                let qid = cpu.reg(Reg::R0);
                let sensor_handle = cpu.reg(Reg::R1);
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    let st = self.sensors[idx].sensor_type;
                    if let Some(q) = self.sensor_queues.get_mut(&qid) {
                        q.enabled_sensors.insert(st);
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::ASensorEventQueueDisableSensor => {
                let qid = cpu.reg(Reg::R0);
                let sensor_handle = cpu.reg(Reg::R1);
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    let st = self.sensors[idx].sensor_type;
                    if let Some(q) = self.sensor_queues.get_mut(&qid) {
                        q.enabled_sensors.remove(&st);
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::ASensorEventQueueSetEventRate => {
                let qid = cpu.reg(Reg::R0);
                let sensor_handle = cpu.reg(Reg::R1);
                let usec = cpu.reg(Reg::R2) as i32;
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    let st = self.sensors[idx].sensor_type;
                    if let Some(q) = self.sensor_queues.get_mut(&qid) {
                        q.event_rates_us.insert(st, usec);
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::ASensorEventQueueHasEvents => {
                let qid = cpu.reg(Reg::R0);
                let has = if let Some(q) = self.sensor_queues.get(&qid) {
                    if !q.events.is_empty() { 1 } else { 0 }
                } else {
                    0
                };
                cpu.set_reg(Reg::R0, has);
            }
            BionicFuncId::ASensorEventQueueGetEvents => {
                let qid = cpu.reg(Reg::R0);
                let events_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;

                let mut written = 0usize;
                if let Some(q) = self.sensor_queues.get_mut(&qid) {
                    while written < count && !q.events.is_empty() {
                        let ev = q.events.pop_front().unwrap();
                        let base = events_ptr.add((written * 104) as u32);
                        // Zero 104 bytes
                        for k in 0..104 {
                            mem.write_u8(base.add(k as u32), 0)?;
                        }
                        // version = 104
                        mem.write_u32(base, 104)?;
                        // sensor = type
                        mem.write_u32(base.add(4), ev.sensor_type as u32)?;
                        // type = type
                        mem.write_u32(base.add(8), ev.sensor_type as u32)?;
                        // timestamp at offset 16 (64-bit)
                        mem.write_u32(base.add(16), ev.timestamp_ns as u32)?;
                        mem.write_u32(base.add(20), (ev.timestamp_ns >> 32) as u32)?;
                        // vector values at offset 24 (3 x f32)
                        mem.write_u32(base.add(24), ev.values[0].to_bits())?;
                        mem.write_u32(base.add(28), ev.values[1].to_bits())?;
                        mem.write_u32(base.add(32), ev.values[2].to_bits())?;

                        written += 1;
                    }
                }
                cpu.set_reg(Reg::R0, written as u32);
            }
            BionicFuncId::ASensorGetName => {
                let sensor_handle = cpu.reg(Reg::R0);
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    cpu.set_reg(Reg::R0, self.sensors[idx].name_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::ASensorGetVendor => {
                let sensor_handle = cpu.reg(Reg::R0);
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    cpu.set_reg(Reg::R0, self.sensors[idx].vendor_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::ASensorGetType => {
                let sensor_handle = cpu.reg(Reg::R0);
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    cpu.set_reg(Reg::R0, self.sensors[idx].sensor_type as u32);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::ASensorGetResolution => {
                let sensor_handle = cpu.reg(Reg::R0);
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    let r = self.sensors[idx].resolution;
                    cpu.set_reg(Reg::R0, r.to_bits());
                    cpu.set_s_reg(0, r);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                    cpu.set_s_reg(0, 0.0);
                }
            }
            BionicFuncId::ASensorGetMinDelay => {
                let sensor_handle = cpu.reg(Reg::R0);
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    cpu.set_reg(Reg::R0, self.sensors[idx].min_delay_us as u32);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }

            // Linux Extended Attributes Subsystem (Stage 98)
            BionicFuncId::Getxattr | BionicFuncId::Lgetxattr => {
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let size = cpu.reg(Reg::R3) as usize;

                if path_ptr.as_u32() == 0 || name_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    let name = Self::read_c_string(mem, name_ptr)?;

                    let default_val = if name == "security.selinux" {
                        Some(b"u:object_r:app_data_file:s0\0".to_vec())
                    } else {
                        None
                    };

                    let val_opt = self.xattrs.get(&path)
                        .and_then(|m| m.get(&name).cloned())
                        .or(default_val);

                    if let Some(val) = val_opt {
                        if size == 0 {
                            cpu.set_reg(Reg::R0, val.len() as u32);
                        } else if size < val.len() {
                            cpu.set_reg(Reg::R0, u32::MAX); // ERANGE
                        } else {
                            mem.write_bytes(val_ptr, &val)?;
                            cpu.set_reg(Reg::R0, val.len() as u32);
                        }
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX); // ENODATA
                    }
                }
            }
            BionicFuncId::Fgetxattr => {
                let fd = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let size = cpu.reg(Reg::R3) as usize;

                if name_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let path = self.vfs.fd_path(fd).unwrap_or_else(|| format!("/proc/self/fd/{}", fd));
                    let name = Self::read_c_string(mem, name_ptr)?;

                    let default_val = if name == "security.selinux" {
                        Some(b"u:object_r:app_data_file:s0\0".to_vec())
                    } else {
                        None
                    };

                    let val_opt = self.xattrs.get(&path)
                        .and_then(|m| m.get(&name).cloned())
                        .or(default_val);

                    if let Some(val) = val_opt {
                        if size == 0 {
                            cpu.set_reg(Reg::R0, val.len() as u32);
                        } else if size < val.len() {
                            cpu.set_reg(Reg::R0, u32::MAX);
                        } else {
                            mem.write_bytes(val_ptr, &val)?;
                            cpu.set_reg(Reg::R0, val.len() as u32);
                        }
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                }
            }
            BionicFuncId::Setxattr | BionicFuncId::Lsetxattr => {
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let size = cpu.reg(Reg::R3) as usize;

                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let flags = if sp.as_u32() != 0 { mem.read_u32(sp).unwrap_or(0) } else { 0 };

                if path_ptr.as_u32() == 0 || name_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    let name = Self::read_c_string(mem, name_ptr)?;

                    let mut val_bytes = vec![0u8; size];
                    if size > 0 && val_ptr.as_u32() != 0 {
                        mem.read_bytes(val_ptr, &mut val_bytes)?;
                    }

                    let exists = self.xattrs.get(&path).map(|m| m.contains_key(&name)).unwrap_or(false);
                    // XATTR_CREATE = 1 (fail if exists), XATTR_REPLACE = 2 (fail if not exists)
                    if flags == 1 && exists {
                        cpu.set_reg(Reg::R0, u32::MAX); // EEXIST
                    } else if flags == 2 && !exists {
                        cpu.set_reg(Reg::R0, u32::MAX); // ENODATA
                    } else {
                        self.xattrs.entry(path).or_default().insert(name, val_bytes);
                        cpu.set_reg(Reg::R0, 0); // OK
                    }
                }
            }
            BionicFuncId::Fsetxattr => {
                let fd = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let size = cpu.reg(Reg::R3) as usize;

                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let flags = if sp.as_u32() != 0 { mem.read_u32(sp).unwrap_or(0) } else { 0 };

                if name_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let path = self.vfs.fd_path(fd).unwrap_or_else(|| format!("/proc/self/fd/{}", fd));
                    let name = Self::read_c_string(mem, name_ptr)?;

                    let mut val_bytes = vec![0u8; size];
                    if size > 0 && val_ptr.as_u32() != 0 {
                        mem.read_bytes(val_ptr, &mut val_bytes)?;
                    }

                    let exists = self.xattrs.get(&path).map(|m| m.contains_key(&name)).unwrap_or(false);
                    if flags == 1 && exists {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    } else if flags == 2 && !exists {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    } else {
                        self.xattrs.entry(path).or_default().insert(name, val_bytes);
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }
            BionicFuncId::Listxattr | BionicFuncId::Llistxattr => {
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let list_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let size = cpu.reg(Reg::R2) as usize;

                if path_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    let mut list_bytes = Vec::new();
                    // Always include security.selinux
                    list_bytes.extend_from_slice(b"security.selinux\0");
                    if let Some(m) = self.xattrs.get(&path) {
                        for k in m.keys() {
                            if k != "security.selinux" {
                                list_bytes.extend_from_slice(k.as_bytes());
                                list_bytes.push(0);
                            }
                        }
                    }

                    if size == 0 {
                        cpu.set_reg(Reg::R0, list_bytes.len() as u32);
                    } else if size < list_bytes.len() {
                        cpu.set_reg(Reg::R0, u32::MAX); // ERANGE
                    } else {
                        mem.write_bytes(list_ptr, &list_bytes)?;
                        cpu.set_reg(Reg::R0, list_bytes.len() as u32);
                    }
                }
            }
            BionicFuncId::Flistxattr => {
                let fd = cpu.reg(Reg::R0);
                let list_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let size = cpu.reg(Reg::R2) as usize;

                let path = self.vfs.fd_path(fd).unwrap_or_else(|| format!("/proc/self/fd/{}", fd));
                let mut list_bytes = Vec::new();
                list_bytes.extend_from_slice(b"security.selinux\0");
                if let Some(m) = self.xattrs.get(&path) {
                    for k in m.keys() {
                        if k != "security.selinux" {
                            list_bytes.extend_from_slice(k.as_bytes());
                            list_bytes.push(0);
                        }
                    }
                }

                if size == 0 {
                    cpu.set_reg(Reg::R0, list_bytes.len() as u32);
                } else if size < list_bytes.len() {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    mem.write_bytes(list_ptr, &list_bytes)?;
                    cpu.set_reg(Reg::R0, list_bytes.len() as u32);
                }
            }
            BionicFuncId::Removexattr | BionicFuncId::Lremovexattr => {
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                if path_ptr.as_u32() == 0 || name_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    let name = Self::read_c_string(mem, name_ptr)?;

                    if let Some(m) = self.xattrs.get_mut(&path) {
                        if m.remove(&name).is_some() {
                            cpu.set_reg(Reg::R0, 0);
                        } else {
                            cpu.set_reg(Reg::R0, u32::MAX);
                        }
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                }
            }
            BionicFuncId::Fremovexattr => {
                let fd = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                if name_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let path = self.vfs.fd_path(fd).unwrap_or_else(|| format!("/proc/self/fd/{}", fd));
                    let name = Self::read_c_string(mem, name_ptr)?;

                    if let Some(m) = self.xattrs.get_mut(&path) {
                        if m.remove(&name).is_some() {
                            cpu.set_reg(Reg::R0, 0);
                        } else {
                            cpu.set_reg(Reg::R0, u32::MAX);
                        }
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                }
            }

            // Android Native Hardware Buffer NDK APIs (Stage 99)
            BionicFuncId::AHardwareBufferAllocate => {
                let desc_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let out_buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                if desc_ptr.as_u32() == 0 || out_buf_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                } else {
                    let width = mem.read_u32(desc_ptr).unwrap_or(0);
                    let height = mem.read_u32(desc_ptr.add(4)).unwrap_or(0);
                    let layers = mem.read_u32(desc_ptr.add(8)).unwrap_or(1).max(1);
                    let format = mem.read_u32(desc_ptr.add(12)).unwrap_or(1);
                    let usage_low = mem.read_u32(desc_ptr.add(16)).unwrap_or(0) as u64;
                    let usage_high = mem.read_u32(desc_ptr.add(20)).unwrap_or(0) as u64;
                    let usage = usage_low | (usage_high << 32);

                    if width == 0 || height == 0 {
                        cpu.set_reg(Reg::R0, (-22i32) as u32);
                    } else {
                        let bpp = match format {
                            1 | 2 => 4usize, // RGBA_8888, RGBX_8888
                            3 => 3usize,     // RGB_888
                            4 => 2usize,     // RGB_565
                            0x16 => 8usize,  // RGBA_16F
                            0x21 => 1usize,  // BLOB
                            _ => 4usize,
                        };
                        let stride = width;
                        let Some(byte_size) = (stride as usize)
                            .checked_mul(height as usize)
                            .and_then(|v| v.checked_mul(layers as usize))
                            .and_then(|v| v.checked_mul(bpp))
                        else {
                            cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                            return Ok(true);
                        };
                        let Some(alloc_u32) = u32::try_from(byte_size).ok() else {
                            cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                            return Ok(true);
                        };
                        let data_addr = self.alloc_guest_memory(alloc_u32, 16, mem);
                        if data_addr.as_u32() == 0 {
                            cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                            return Ok(true);
                        }

                        // Zero buffer memory
                        let zero_chunk = vec![0u8; 1024];
                        let mut rem = byte_size;
                        let mut off = 0u32;
                        while rem > 0 {
                            let sz = rem.min(1024);
                            let _ = mem.write_bytes(data_addr.add(off), &zero_chunk[..sz]);
                            rem -= sz;
                            off += sz as u32;
                        }

                        let handle = self.next_hwbuffer_id;
                        self.next_hwbuffer_id += 1;
                        self.hw_buffers.insert(handle, HardwareBufferData {
                            handle,
                            refcount: 1,
                            width,
                            height,
                            layers,
                            format,
                            usage,
                            stride,
                            data_addr,
                            byte_size,
                            is_locked: false,
                        });

                        mem.write_u32(out_buf_ptr, handle)?;
                        cpu.set_reg(Reg::R0, 0); // OK
                    }
                }
            }
            BionicFuncId::AHardwareBufferAcquire => {
                let handle = cpu.reg(Reg::R0);
                if let Some(buf) = self.hw_buffers.get_mut(&handle) {
                    buf.refcount += 1;
                }
            }
            BionicFuncId::AHardwareBufferRelease => {
                let handle = cpu.reg(Reg::R0);
                let mut should_remove = false;
                if let Some(buf) = self.hw_buffers.get_mut(&handle) {
                    if buf.refcount > 0 {
                        buf.refcount -= 1;
                    }
                    if buf.refcount == 0 {
                        should_remove = true;
                    }
                }
                if should_remove {
                    if let Some(removed) = self.hw_buffers.remove(&handle) {
                        self.free_guest_memory(removed.data_addr.as_u32());
                    }
                }
            }
            BionicFuncId::AHardwareBufferDescribe => {
                let handle = cpu.reg(Reg::R0);
                let out_desc = GuestAddr::new(cpu.reg(Reg::R1));
                if out_desc.as_u32() != 0 {
                    if let Some(buf) = self.hw_buffers.get(&handle) {
                        mem.write_u32(out_desc, buf.width)?;
                        mem.write_u32(out_desc.add(4), buf.height)?;
                        mem.write_u32(out_desc.add(8), buf.layers)?;
                        mem.write_u32(out_desc.add(12), buf.format)?;
                        mem.write_u32(out_desc.add(16), buf.usage as u32)?;
                        mem.write_u32(out_desc.add(20), (buf.usage >> 32) as u32)?;
                        mem.write_u32(out_desc.add(24), buf.stride)?;
                        mem.write_u32(out_desc.add(28), 0)?; // rfu0
                        mem.write_u32(out_desc.add(32), 0)?; // rfu1 low
                        mem.write_u32(out_desc.add(36), 0)?; // rfu1 high
                    }
                }
            }
            BionicFuncId::AHardwareBufferLock => {
                let handle = cpu.reg(Reg::R0);
                // AAPCS: R0=buffer, R1=padding, R2:R3=usage(64), [SP]=fence, [SP+4]=rect, [SP+8]=outVirtualAddress
                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let out_vaddr_ptr = if sp.as_u32() != 0 {
                    GuestAddr::new(mem.read_u32(sp.add(8)).unwrap_or(0))
                } else {
                    GuestAddr::new(0)
                };

                if let Some(buf) = self.hw_buffers.get_mut(&handle) {
                    buf.is_locked = true;
                    if out_vaddr_ptr.as_u32() != 0 {
                        mem.write_u32(out_vaddr_ptr, buf.data_addr.as_u32())?;
                    }
                    cpu.set_reg(Reg::R0, 0); // OK
                } else {
                    cpu.set_reg(Reg::R0, (-22i32) as u32); // -EINVAL
                }
            }
            BionicFuncId::AHardwareBufferUnlock => {
                let handle = cpu.reg(Reg::R0);
                let fence_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                if let Some(buf) = self.hw_buffers.get_mut(&handle) {
                    buf.is_locked = false;
                    if fence_ptr.as_u32() != 0 {
                        mem.write_u32(fence_ptr, (-1i32) as u32)?;
                    }
                    cpu.set_reg(Reg::R0, 0); // OK
                } else {
                    cpu.set_reg(Reg::R0, (-22i32) as u32);
                }
            }
            BionicFuncId::AHardwareBufferIsSupported => {
                let desc_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if desc_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let width = mem.read_u32(desc_ptr).unwrap_or(0);
                    let height = mem.read_u32(desc_ptr.add(4)).unwrap_or(0);
                    let format = mem.read_u32(desc_ptr.add(12)).unwrap_or(0);
                    let supported = width > 0 && width <= 8192 && height > 0 && height <= 8192 && (format == 1 || format == 2 || format == 3 || format == 4 || format == 0x16 || format == 0x21);
                    cpu.set_reg(Reg::R0, if supported { 1 } else { 0 });
                }
            }
            BionicFuncId::AHardwareBufferLockPlanes => {
                let handle = cpu.reg(Reg::R0);
                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let out_planes_ptr = if sp.as_u32() != 0 {
                    GuestAddr::new(mem.read_u32(sp.add(8)).unwrap_or(0))
                } else {
                    GuestAddr::new(0)
                };

                if let Some(buf) = self.hw_buffers.get_mut(&handle) {
                    buf.is_locked = true;
                    if out_planes_ptr.as_u32() != 0 {
                        // struct AHardwareBuffer_Planes { uint32_t planeCount; AHardwareBuffer_Plane planes[4]; }
                        // struct AHardwareBuffer_Plane { void* data; uint32_t pixelStride; uint32_t rowStride; }
                        mem.write_u32(out_planes_ptr, 1)?; // planeCount = 1
                        let bpp = match buf.format {
                            1 | 2 => 4u32,
                            3 => 3u32,
                            4 => 2u32,
                            0x16 => 8u32,
                            _ => 1u32,
                        };
                        mem.write_u32(out_planes_ptr.add(4), buf.data_addr.as_u32())?; // data
                        mem.write_u32(out_planes_ptr.add(8), bpp)?; // pixelStride
                        mem.write_u32(out_planes_ptr.add(12), buf.stride * bpp)?; // rowStride
                    }
                    cpu.set_reg(Reg::R0, 0); // OK
                } else {
                    cpu.set_reg(Reg::R0, (-22i32) as u32);
                }
            }

            // Android Media NDK Subsystem (Stage 100)
            BionicFuncId::AMediaFormatNew => {
                let id = self.next_media_format_id;
                self.next_media_format_id += 1;
                self.media_formats.insert(id, MediaFormatData::default());
                cpu.set_reg(Reg::R0, id);
            }
            BionicFuncId::AMediaFormatDelete => {
                let id = cpu.reg(Reg::R0);
                self.media_formats.remove(&id);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AMediaFormatSetString => {
                let id = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                if id != 0 && name_ptr.as_u32() != 0 && val_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    let val = Self::read_c_string(mem, val_ptr)?;
                    let str_addr = self.heap_alloc(val.len() as u32 + 1);
                    let mut b = val.as_bytes().to_vec();
                    b.push(0);
                    mem.write_bytes(str_addr, &b)?;

                    if let Some(fmt) = self.media_formats.get_mut(&id) {
                        fmt.strings.insert(name, (val, str_addr));
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AMediaFormatGetString => {
                let id = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let mut found = false;
                if id != 0 && name_ptr.as_u32() != 0 && out_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    if let Some(fmt) = self.media_formats.get(&id) {
                        if let Some((_, str_addr)) = fmt.strings.get(&name) {
                            mem.write_u32(out_ptr, str_addr.as_u32())?;
                            found = true;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, if found { 1 } else { 0 });
            }
            BionicFuncId::AMediaFormatSetInt32 => {
                let id = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let val = cpu.reg(Reg::R2) as i32;

                if id != 0 && name_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    if let Some(fmt) = self.media_formats.get_mut(&id) {
                        fmt.int32s.insert(name, val);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AMediaFormatGetInt32 => {
                let id = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let mut found = false;
                if id != 0 && name_ptr.as_u32() != 0 && out_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    if let Some(fmt) = self.media_formats.get(&id) {
                        if let Some(&val) = fmt.int32s.get(&name) {
                            mem.write_u32(out_ptr, val as u32)?;
                            found = true;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, if found { 1 } else { 0 });
            }
            BionicFuncId::AMediaFormatSetInt64 => {
                let id = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                // 64-bit value in R2:R3 or stack
                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let val = if sp.as_u32() != 0 {
                    let low = mem.read_u32(sp).unwrap_or(0) as u64;
                    let high = mem.read_u32(sp.add(4)).unwrap_or(0) as u64;
                    let v = (low | (high << 32)) as i64;
                    if v != 0 { v } else { ((cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32)) as i64 }
                } else {
                    ((cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32)) as i64
                };

                if id != 0 && name_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    if let Some(fmt) = self.media_formats.get_mut(&id) {
                        fmt.int64s.insert(name, val);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AMediaFormatGetInt64 => {
                let id = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let mut found = false;
                if id != 0 && name_ptr.as_u32() != 0 && out_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    if let Some(fmt) = self.media_formats.get(&id) {
                        if let Some(&val) = fmt.int64s.get(&name) {
                            mem.write_u32(out_ptr, val as u32)?;
                            mem.write_u32(out_ptr.add(4), (val >> 32) as u32)?;
                            found = true;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, if found { 1 } else { 0 });
            }
            BionicFuncId::AMediaFormatSetFloat => {
                let id = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let val = cpu.s_reg(0);

                if id != 0 && name_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    if let Some(fmt) = self.media_formats.get_mut(&id) {
                        fmt.floats.insert(name, val);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AMediaFormatGetFloat => {
                let id = cpu.reg(Reg::R0);
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let mut found = false;
                if id != 0 && name_ptr.as_u32() != 0 && out_ptr.as_u32() != 0 {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    if let Some(fmt) = self.media_formats.get(&id) {
                        if let Some(&val) = fmt.floats.get(&name) {
                            mem.write_u32(out_ptr, val.to_bits())?;
                            found = true;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, if found { 1 } else { 0 });
            }
            BionicFuncId::AMediaFormatToString => {
                let id = cpu.reg(Reg::R0);
                let repr_opt = self.media_formats.get(&id).map(|fmt| {
                    (fmt.debug_str_addr, format!("AMediaFormat{{strings={:?}, int32s={:?}}}", fmt.strings.keys(), fmt.int32s))
                });
                if let Some((curr_addr, repr)) = repr_opt {
                    let addr = if curr_addr.as_u32() != 0 {
                        curr_addr
                    } else {
                        let new_addr = self.heap_alloc(repr.len() as u32 + 1);
                        let mut b = repr.into_bytes();
                        b.push(0);
                        let _ = mem.write_bytes(new_addr, &b);
                        if let Some(fmt) = self.media_formats.get_mut(&id) {
                            fmt.debug_str_addr = new_addr;
                        }
                        new_addr
                    };
                    cpu.set_reg(Reg::R0, addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AMediaCodecCreateDecoderByType => {
                let mime_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let mime = if mime_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, mime_ptr).unwrap_or_else(|_| "video/avc".to_string())
                } else {
                    "video/avc".to_string()
                };

                let handle = self.next_media_codec_id;
                self.next_media_codec_id += 1;
                self.media_codecs.insert(handle, MediaCodecData {
                    handle,
                    name: format!("walzer32.decoder.{}", mime),
                    mime_type: mime,
                    is_encoder: false,
                    is_started: false,
                    format_id: 0,
                    surface_handle: 0,
                    input_buffers: Vec::new(),
                    output_buffers: Vec::new(),
                    input_queue: VecDeque::new(),
                    output_queue: VecDeque::new(),
                });
                cpu.set_reg(Reg::R0, handle);
            }
            BionicFuncId::AMediaCodecCreateEncoderByType => {
                let mime_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let mime = if mime_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, mime_ptr).unwrap_or_else(|_| "video/avc".to_string())
                } else {
                    "video/avc".to_string()
                };

                let handle = self.next_media_codec_id;
                self.next_media_codec_id += 1;
                self.media_codecs.insert(handle, MediaCodecData {
                    handle,
                    name: format!("walzer32.encoder.{}", mime),
                    mime_type: mime,
                    is_encoder: true,
                    is_started: false,
                    format_id: 0,
                    surface_handle: 0,
                    input_buffers: Vec::new(),
                    output_buffers: Vec::new(),
                    input_queue: VecDeque::new(),
                    output_queue: VecDeque::new(),
                });
                cpu.set_reg(Reg::R0, handle);
            }
            BionicFuncId::AMediaCodecCreateCodecByName => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let name = if name_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, name_ptr).unwrap_or_else(|_| "c2.android.avc.decoder".to_string())
                } else {
                    "c2.android.avc.decoder".to_string()
                };

                let handle = self.next_media_codec_id;
                self.next_media_codec_id += 1;
                self.media_codecs.insert(handle, MediaCodecData {
                    handle,
                    name,
                    mime_type: "video/avc".to_string(),
                    is_encoder: false,
                    is_started: false,
                    format_id: 0,
                    surface_handle: 0,
                    input_buffers: Vec::new(),
                    output_buffers: Vec::new(),
                    input_queue: VecDeque::new(),
                    output_queue: VecDeque::new(),
                });
                cpu.set_reg(Reg::R0, handle);
            }
            BionicFuncId::AMediaCodecDelete => {
                let handle = cpu.reg(Reg::R0);
                self.media_codecs.remove(&handle);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AMediaCodecConfigure => {
                let handle = cpu.reg(Reg::R0);
                let fmt_id = cpu.reg(Reg::R1);
                let surface = cpu.reg(Reg::R2);

                if self.media_codecs.contains_key(&handle) {
                    let mut in_bufs = Vec::with_capacity(4);
                    let mut out_bufs = Vec::with_capacity(4);
                    for _ in 0..4 {
                        in_bufs.push((self.heap_alloc(65536), 65536));
                        out_bufs.push((self.heap_alloc(65536), 65536));
                    }

                    if let Some(codec) = self.media_codecs.get_mut(&handle) {
                        codec.format_id = fmt_id;
                        codec.surface_handle = surface;
                        codec.input_buffers = in_bufs;
                        codec.output_buffers = out_bufs;
                        codec.input_queue.clear();
                        codec.output_queue.clear();
                        for i in 0..4 {
                            codec.input_queue.push_back(i);
                        }
                    }
                    cpu.set_reg(Reg::R0, 0); // AMEDIA_OK
                } else {
                    cpu.set_reg(Reg::R0, (-10003i32) as u32); // AMEDIA_ERROR_INVALID_OBJECT
                }
            }
            BionicFuncId::AMediaCodecStart => {
                let handle = cpu.reg(Reg::R0);
                if let Some(codec) = self.media_codecs.get_mut(&handle) {
                    codec.is_started = true;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, (-10003i32) as u32);
                }
            }
            BionicFuncId::AMediaCodecStop => {
                let handle = cpu.reg(Reg::R0);
                if let Some(codec) = self.media_codecs.get_mut(&handle) {
                    codec.is_started = false;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, (-10003i32) as u32);
                }
            }
            BionicFuncId::AMediaCodecFlush => {
                let handle = cpu.reg(Reg::R0);
                if let Some(codec) = self.media_codecs.get_mut(&handle) {
                    codec.output_queue.clear();
                    codec.input_queue.clear();
                    for i in 0..codec.input_buffers.len() {
                        codec.input_queue.push_back(i);
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, (-10003i32) as u32);
                }
            }
            BionicFuncId::AMediaCodecDequeueInputBuffer => {
                let handle = cpu.reg(Reg::R0);
                if let Some(codec) = self.media_codecs.get_mut(&handle) {
                    if let Some(idx) = codec.input_queue.pop_front() {
                        cpu.set_reg(Reg::R0, idx as u32);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX); // -1 (INFO_TRY_AGAIN_LATER)
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::AMediaCodecGetInputBuffer => {
                let handle = cpu.reg(Reg::R0);
                let idx = cpu.reg(Reg::R1) as usize;
                let out_size_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                if let Some(codec) = self.media_codecs.get(&handle) {
                    if idx < codec.input_buffers.len() {
                        let (addr, size) = codec.input_buffers[idx];
                        if out_size_ptr.as_u32() != 0 {
                            mem.write_u32(out_size_ptr, size as u32)?;
                        }
                        cpu.set_reg(Reg::R0, addr.as_u32());
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AMediaCodecQueueInputBuffer => {
                let handle = cpu.reg(Reg::R0);
                let idx = cpu.reg(Reg::R1) as usize;
                let _offset = cpu.reg(Reg::R2) as usize;
                let size = cpu.reg(Reg::R3) as usize;

                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let pts = if sp.as_u32() != 0 {
                    let low = mem.read_u32(sp).unwrap_or(0) as u64;
                    let high = mem.read_u32(sp.add(4)).unwrap_or(0) as u64;
                    (low | (high << 32)) as i64
                } else {
                    0
                };
                let flags = if sp.as_u32() != 0 {
                    mem.read_u32(sp.add(8)).unwrap_or(0)
                } else {
                    0
                };

                if let Some(codec) = self.media_codecs.get_mut(&handle) {
                    if idx < codec.input_buffers.len() {
                        // Produce matching output buffer
                        let out_idx = idx % codec.output_buffers.len();
                        codec.output_queue.push_back((out_idx, size, pts, flags));
                        codec.input_queue.push_back(idx);
                        cpu.set_reg(Reg::R0, 0); // AMEDIA_OK
                    } else {
                        cpu.set_reg(Reg::R0, (-10004i32) as u32);
                    }
                } else {
                    cpu.set_reg(Reg::R0, (-10003i32) as u32);
                }
            }
            BionicFuncId::AMediaCodecDequeueOutputBuffer => {
                let handle = cpu.reg(Reg::R0);
                let info_ptr = GuestAddr::new(cpu.reg(Reg::R1));

                if let Some(codec) = self.media_codecs.get_mut(&handle) {
                    if let Some((idx, size, pts, flags)) = codec.output_queue.pop_front() {
                        if info_ptr.as_u32() != 0 {
                            mem.write_u32(info_ptr, 0)?; // offset
                            mem.write_u32(info_ptr.add(4), size as u32)?; // size
                            mem.write_u32(info_ptr.add(8), pts as u32)?; // time low
                            mem.write_u32(info_ptr.add(12), (pts >> 32) as u32)?; // time high
                            mem.write_u32(info_ptr.add(16), flags)?; // flags
                        }
                        cpu.set_reg(Reg::R0, idx as u32);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX); // -1 (TRY_AGAIN_LATER)
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::AMediaCodecGetOutputBuffer => {
                let handle = cpu.reg(Reg::R0);
                let idx = cpu.reg(Reg::R1) as usize;
                let out_size_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                if let Some(codec) = self.media_codecs.get(&handle) {
                    if idx < codec.output_buffers.len() {
                        let (addr, size) = codec.output_buffers[idx];
                        if out_size_ptr.as_u32() != 0 {
                            mem.write_u32(out_size_ptr, size as u32)?;
                        }
                        cpu.set_reg(Reg::R0, addr.as_u32());
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AMediaCodecReleaseOutputBuffer => {
                let handle = cpu.reg(Reg::R0);
                if self.media_codecs.contains_key(&handle) {
                    cpu.set_reg(Reg::R0, 0); // AMEDIA_OK
                } else {
                    cpu.set_reg(Reg::R0, (-10003i32) as u32);
                }
            }
            BionicFuncId::AMediaCodecGetOutputFormat => {
                let handle = cpu.reg(Reg::R0);
                if let Some(codec) = self.media_codecs.get(&handle) {
                    cpu.set_reg(Reg::R0, codec.format_id);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AInputQueueAttachLooper => {
                let queue_handle = cpu.reg(Reg::R0);
                let looper_handle = cpu.reg(Reg::R1);
                let ident = cpu.reg(Reg::R2) as i32;
                let callback = cpu.reg(Reg::R3);
                let data = mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0);

                let q = self.input_queues.entry(queue_handle).or_insert_with(|| InputQueueState {
                    handle: queue_handle,
                    attached_looper: looper_handle,
                    ident,
                    data,
                    callback,
                    pending_events: Vec::new(),
                    active_events: Vec::new(),
                });
                q.attached_looper = looper_handle;
                q.ident = ident;
                q.data = data;
                q.callback = callback;

                for looper in self.loopers.values_mut() {
                    if looper.handle == looper_handle {
                        let fake_fd = 0x1000 + (queue_handle as i32);
                        looper.fds.insert(fake_fd, LooperFdRegistration {
                            fd: fake_fd,
                            ident,
                            events: 1, // ALOOPER_EVENT_INPUT
                            callback,
                            data,
                        });
                        break;
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AInputQueueDetachLooper => {
                let queue_handle = cpu.reg(Reg::R0);
                if let Some(q) = self.input_queues.get_mut(&queue_handle) {
                    let looper_handle = q.attached_looper;
                    for looper in self.loopers.values_mut() {
                        if looper.handle == looper_handle {
                            looper.fds.remove(&(0x1000 + (queue_handle as i32)));
                            break;
                        }
                    }
                    q.attached_looper = 0;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AInputQueueHasEvents => {
                let queue_handle = cpu.reg(Reg::R0);
                let has = self.input_queues.get(&queue_handle).map(|q| !q.pending_events.is_empty()).unwrap_or(false);
                cpu.set_reg(Reg::R0, if has { 1 } else { 0 });
            }
            BionicFuncId::AInputQueueGetEvent => {
                let queue_handle = cpu.reg(Reg::R0);
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if let Some(q) = self.input_queues.get_mut(&queue_handle) {
                    if let Some(ev) = q.pending_events.pop() {
                        q.active_events.push(ev);
                        let _ = mem.write_u32(out_ptr, ev);
                        cpu.set_reg(Reg::R0, 0); // 0 = SUCCESS
                    } else {
                        cpu.set_reg(Reg::R0, (-11i32) as u32); // -EAGAIN
                    }
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32);
                }
            }
            BionicFuncId::AInputQueuePreDispatchEvent => {
                // Return 0: event not consumed by pre-dispatch, deliver to app
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AInputQueueFinishEvent => {
                let queue_handle = cpu.reg(Reg::R0);
                let event = cpu.reg(Reg::R1);
                if let Some(q) = self.input_queues.get_mut(&queue_handle) {
                    q.active_events.retain(|&e| e != event);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::ANativeActivityFinish |
            BionicFuncId::ANativeActivitySetWindowFormat |
            BionicFuncId::ANativeActivitySetWindowFlags |
            BionicFuncId::ANativeActivityShowSoftInput |
            BionicFuncId::ANativeActivityHideSoftInput => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Setjmp | BionicFuncId::SetjmpUnderscore | BionicFuncId::Sigsetjmp => {
                let env = GuestAddr::new(cpu.reg(Reg::R0));
                // AAPCS32 Callee-saved core registers: R4..R11
                mem.write_u32(env, cpu.reg(Reg::R4))?;
                mem.write_u32(env.add(4), cpu.reg(Reg::R5))?;
                mem.write_u32(env.add(8), cpu.reg(Reg::R6))?;
                mem.write_u32(env.add(12), cpu.reg(Reg::R7))?;
                mem.write_u32(env.add(16), cpu.reg(Reg::R8))?;
                mem.write_u32(env.add(20), cpu.reg(Reg::R9))?;
                mem.write_u32(env.add(24), cpu.reg(Reg::R10))?;
                mem.write_u32(env.add(28), cpu.reg(Reg::R11))?;
                // Stack pointer and return address (LR)
                mem.write_u32(env.add(32), cpu.sp())?;
                mem.write_u32(env.add(36), cpu.reg(Reg::LR))?;
                // VFP callee-saved registers D8..D15
                for i in 8..=15u8 {
                    let dval = cpu.d_reg_u64(i);
                    let off = 40 + (i as u32 - 8) * 8;
                    mem.write_u32(env.add(off), dval as u32)?;
                    mem.write_u32(env.add(off + 4), (dval >> 32) as u32)?;
                }
                // Save signal mask (words 26-28)
                mem.write_u32(env.add(104), 1)?; // flag: sigmask saved
                mem.write_u32(env.add(108), self.signal_state.blocked_mask as u32)?;
                mem.write_u32(env.add(112), (self.signal_state.blocked_mask >> 32) as u32)?;

                // Direct return from setjmp is always 0
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Longjmp | BionicFuncId::LongjmpUnderscore | BionicFuncId::Siglongjmp => {
                let env = GuestAddr::new(cpu.reg(Reg::R0));
                let val = cpu.reg(Reg::R1);
                let ret_val = if val == 0 { 1 } else { val };

                // Restore R4..R11
                cpu.set_reg(Reg::R4, mem.read_u32(env)?);
                cpu.set_reg(Reg::R5, mem.read_u32(env.add(4))?);
                cpu.set_reg(Reg::R6, mem.read_u32(env.add(8))?);
                cpu.set_reg(Reg::R7, mem.read_u32(env.add(12))?);
                cpu.set_reg(Reg::R8, mem.read_u32(env.add(16))?);
                cpu.set_reg(Reg::R9, mem.read_u32(env.add(20))?);
                cpu.set_reg(Reg::R10, mem.read_u32(env.add(24))?);
                cpu.set_reg(Reg::R11, mem.read_u32(env.add(28))?);

                // Restore SP and LR (the caller's return PC at setjmp)
                let sp = mem.read_u32(env.add(32))?;
                let lr = mem.read_u32(env.add(36))?;
                cpu.set_sp(sp);
                cpu.set_reg(Reg::LR, lr);

                // Restore VFP D8..D15
                for i in 8..=15u8 {
                    let off = 40 + (i as u32 - 8) * 8;
                    let low = mem.read_u32(env.add(off))? as u64;
                    let high = mem.read_u32(env.add(off + 4))? as u64;
                    cpu.set_d_reg_u64(i, (high << 32) | low);
                }

                // Restore signal mask if saved
                if mem.read_u32(env.add(104))? != 0 {
                    let low = mem.read_u32(env.add(108))? as u64;
                    let high = mem.read_u32(env.add(112))? as u64;
                    self.signal_state.blocked_mask = (high << 32) | low;
                }

                // Return value in R0
                cpu.set_reg(Reg::R0, ret_val);
            }
            BionicFuncId::Getrandom => {
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let len = cpu.reg(Reg::R1) as usize;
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
                    mem.write_bytes(buf_ptr, &bytes)?;
                }
                cpu.set_reg(Reg::R0, len as u32);
            }
            BionicFuncId::Prctl => {
                let opt = cpu.reg(Reg::R0);
                match opt {
                    15 => { // PR_SET_NAME
                        cpu.set_reg(Reg::R0, 0);
                    }
                    16 => { // PR_GET_NAME
                        let name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                        if name_ptr.as_u32() != 0 {
                            let _ = mem.write_bytes(name_ptr, b"walzer32-worker\0");
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    _ => {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }
            BionicFuncId::Statx => {
                let sp = GuestAddr::new(cpu.sp());
                let buf_addr = if let Ok(stack_arg) = mem.read_u32(sp) {
                    GuestAddr::new(stack_arg)
                } else {
                    GuestAddr::new(cpu.reg(Reg::R4))
                };
                if buf_addr.as_u32() != 0 {
                    let mut zeroes = [0u8; 256];
                    let mode = 0o100644u16;
                    zeroes[0x1C..0x1E].copy_from_slice(&mode.to_le_bytes());
                    let sz = 4096u64;
                    zeroes[0x38..0x40].copy_from_slice(&sz.to_le_bytes());
                    let _ = mem.write_bytes(buf_addr, &zeroes);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::ClockGettime64 => {
                let tp_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if tp_ptr.as_u32() != 0 {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let sec = now.as_secs();
                    let nsec = now.subsec_nanos() as u64;
                    mem.write_u32(tp_ptr, sec as u32)?;
                    mem.write_u32(tp_ptr.add(4), (sec >> 32) as u32)?;
                    mem.write_u32(tp_ptr.add(8), nsec as u32)?;
                    mem.write_u32(tp_ptr.add(12), (nsec >> 32) as u32)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AeabiMemset => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let count = cpu.reg(Reg::R1) as usize;
                let val = (cpu.reg(Reg::R2) & 0xFF) as u8;
                let buf = vec![val; count];
                mem.write_bytes(dst, &buf)?;
                cpu.set_reg(Reg::R0, dst.as_u32());
            }
            BionicFuncId::AeabiMemclr => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let count = cpu.reg(Reg::R1) as usize;
                let buf = vec![0u8; count];
                mem.write_bytes(dst, &buf)?;
                cpu.set_reg(Reg::R0, dst.as_u32());
            }
            BionicFuncId::AeabiIdiv => {
                let num = cpu.reg(Reg::R0) as i32;
                let den = cpu.reg(Reg::R1) as i32;
                let res = if den == 0 { 0 } else if num == i32::MIN && den == -1 { i32::MIN } else { num / den };
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::AeabiUidiv => {
                let num = cpu.reg(Reg::R0);
                let den = cpu.reg(Reg::R1);
                let res = if den == 0 { 0 } else { num / den };
                cpu.set_reg(Reg::R0, res);
            }
            BionicFuncId::AeabiIdivmod => {
                let num = cpu.reg(Reg::R0) as i32;
                let den = cpu.reg(Reg::R1) as i32;
                let (quot, rem) = if den == 0 { (0, 0) } else if num == i32::MIN && den == -1 { (i32::MIN, 0) } else { (num / den, num % den) };
                cpu.set_reg(Reg::R0, quot as u32);
                cpu.set_reg(Reg::R1, rem as u32);
            }
            BionicFuncId::AeabiUidivmod => {
                let num = cpu.reg(Reg::R0);
                let den = cpu.reg(Reg::R1);
                let (quot, rem) = if den == 0 { (0, 0) } else { (num / den, num % den) };
                cpu.set_reg(Reg::R0, quot);
                cpu.set_reg(Reg::R1, rem);
            }
            BionicFuncId::AeabiModsi3 => {
                let num = cpu.reg(Reg::R0) as i32;
                let den = cpu.reg(Reg::R1) as i32;
                let rem = if den == 0 { 0 } else if num == i32::MIN && den == -1 { 0 } else { num % den };
                cpu.set_reg(Reg::R0, rem as u32);
            }
            BionicFuncId::AeabiUmodsi3 => {
                let num = cpu.reg(Reg::R0);
                let den = cpu.reg(Reg::R1);
                let rem = if den == 0 { 0 } else { num % den };
                cpu.set_reg(Reg::R0, rem);
            }
            BionicFuncId::AeabiF2lz => {
                let f_bits = cpu.reg(Reg::R0);
                let f = f32::from_bits(f_bits);
                let val = f as i64;
                cpu.set_reg(Reg::R0, val as u32);
                cpu.set_reg(Reg::R1, (val >> 32) as u32);
            }
            BionicFuncId::CxaPureVirtual => {
                eprintln!("[Walzer32] pure virtual function called!");
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Memmove => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let src = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;
                let mut buf = vec![0u8; count];
                mem.read_bytes(src, &mut buf)?;
                mem.write_bytes(dst, &buf)?;
                cpu.set_reg(Reg::R0, dst.as_u32());
            }
            BionicFuncId::Strncmp => {
                let s1_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let s2_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;
                let mut diff = 0i32;
                for i in 0..n {
                    let b1 = mem.read_u8(s1_addr.add(i as u32))?;
                    let b2 = mem.read_u8(s2_addr.add(i as u32))?;
                    if b1 != b2 {
                        diff = (b1 as i32) - (b2 as i32);
                        break;
                    }
                    if b1 == 0 {
                        break;
                    }
                }
                cpu.set_reg(Reg::R0, diff as u32);
            }
            BionicFuncId::Strncpy => {
                let dst_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;
                let mut reached_null = false;
                for i in 0..n {
                    let b = if reached_null {
                        0
                    } else {
                        let byte = mem.read_u8(src_addr.add(i as u32))?;
                        if byte == 0 {
                            reached_null = true;
                        }
                        byte
                    };
                    mem.write_u8(dst_addr.add(i as u32), b)?;
                }
                cpu.set_reg(Reg::R0, dst_addr.as_u32());
            }
            BionicFuncId::Strcat => {
                let dst_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let mut dst_len = 0u32;
                while mem.read_u8(dst_addr.add(dst_len))? != 0 {
                    dst_len += 1;
                }
                let mut src_idx = 0u32;
                loop {
                    let b = mem.read_u8(src_addr.add(src_idx))?;
                    mem.write_u8(dst_addr.add(dst_len + src_idx), b)?;
                    if b == 0 {
                        break;
                    }
                    src_idx += 1;
                }
                cpu.set_reg(Reg::R0, dst_addr.as_u32());
            }
            BionicFuncId::Strncat => {
                let dst_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as u32;
                let mut dst_len = 0u32;
                while mem.read_u8(dst_addr.add(dst_len))? != 0 {
                    dst_len += 1;
                }
                let mut i = 0u32;
                while i < n {
                    let b = mem.read_u8(src_addr.add(i))?;
                    if b == 0 {
                        break;
                    }
                    mem.write_u8(dst_addr.add(dst_len + i), b)?;
                    i += 1;
                }
                mem.write_u8(dst_addr.add(dst_len + i), 0)?;
                cpu.set_reg(Reg::R0, dst_addr.as_u32());
            }
            BionicFuncId::Strchr => {
                let s_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let c = (cpu.reg(Reg::R1) & 0xFF) as u8;
                let mut idx = 0u32;
                let mut found = 0u32;
                loop {
                    let b = mem.read_u8(s_addr.add(idx))?;
                    if b == c {
                        found = s_addr.add(idx).as_u32();
                        break;
                    }
                    if b == 0 {
                        break;
                    }
                    idx += 1;
                }
                cpu.set_reg(Reg::R0, found);
            }
            BionicFuncId::Strrchr => {
                let s_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let c = (cpu.reg(Reg::R1) & 0xFF) as u8;
                let mut idx = 0u32;
                let mut last_found = 0u32;
                loop {
                    let b = mem.read_u8(s_addr.add(idx))?;
                    if b == c {
                        last_found = s_addr.add(idx).as_u32();
                    }
                    if b == 0 {
                        break;
                    }
                    idx += 1;
                }
                cpu.set_reg(Reg::R0, last_found);
            }
            BionicFuncId::Strstr => {
                let haystack_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let needle_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let haystack = Self::read_c_string(mem, haystack_addr)?;
                let needle = Self::read_c_string(mem, needle_addr)?;
                let res = if needle.is_empty() {
                    haystack_addr.as_u32()
                } else if let Some(pos) = haystack.find(&needle) {
                    haystack_addr.add(pos as u32).as_u32()
                } else {
                    0
                };
                cpu.set_reg(Reg::R0, res);
            }
            BionicFuncId::Strtol | BionicFuncId::Strtoul | BionicFuncId::Strtoll | BionicFuncId::Strtoull => {
                let s_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let endptr_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let base = cpu.reg(Reg::R2);
                let s = if s_addr.as_u32() != 0 {
                    Self::read_c_string(mem, s_addr).unwrap_or_default()
                } else {
                    String::new()
                };
                let (signed, is_64) = match func_id {
                    BionicFuncId::Strtol => (true, false),
                    BionicFuncId::Strtoul => (false, false),
                    BionicFuncId::Strtoll => (true, true),
                    BionicFuncId::Strtoull => (false, true),
                    _ => unreachable!(),
                };
                let (lo, hi, consumed) = eval_c_int_from_cstr(&s, base, signed, is_64);
                if endptr_addr.as_u32() != 0 && s_addr.as_u32() != 0 {
                    mem.write_u32(endptr_addr, s_addr.as_u32() + consumed as u32)?;
                }
                cpu.set_reg(Reg::R0, lo);
                if let Some(hi_val) = hi {
                    cpu.set_reg(Reg::R1, hi_val);
                }
            }
            BionicFuncId::Atoi | BionicFuncId::Atol | BionicFuncId::Atoll => {
                let s_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let s = if s_addr.as_u32() != 0 {
                    Self::read_c_string(mem, s_addr).unwrap_or_default()
                } else {
                    String::new()
                };
                let is_64 = func_id == BionicFuncId::Atoll;
                let (lo, hi, _) = eval_c_int_from_cstr(&s, 10, true, is_64);
                cpu.set_reg(Reg::R0, lo);
                if let Some(hi_val) = hi {
                    cpu.set_reg(Reg::R1, hi_val);
                }
            }
            BionicFuncId::Snprintf => {
                let buf_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let size = cpu.reg(Reg::R1) as usize;
                let fmt_addr = GuestAddr::new(cpu.reg(Reg::R2));
                let fmt = Self::read_c_string(mem, fmt_addr)?;
                let r3 = cpu.reg(Reg::R3);
                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let formatted = format_c_string_args(&fmt, &[r3], sp, mem)?;
                let bytes = formatted.as_bytes();
                let total_len = bytes.len();
                if size > 0 && buf_addr.as_u32() != 0 {
                    let to_copy = std::cmp::min(total_len, size - 1);
                    mem.write_bytes(buf_addr, &bytes[..to_copy])?;
                    mem.write_u8(buf_addr.add(to_copy as u32), 0)?;
                }
                cpu.set_reg(Reg::R0, total_len as u32);
            }
            BionicFuncId::Sprintf => {
                let buf_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let fmt_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let fmt = Self::read_c_string(mem, fmt_addr)?;
                let r2 = cpu.reg(Reg::R2);
                let r3 = cpu.reg(Reg::R3);
                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let formatted = format_c_string_args(&fmt, &[r2, r3], sp, mem)?;
                let bytes = formatted.as_bytes();
                let total_len = bytes.len();
                if buf_addr.as_u32() != 0 {
                    mem.write_bytes(buf_addr, bytes)?;
                    mem.write_u8(buf_addr.add(total_len as u32), 0)?;
                }
                cpu.set_reg(Reg::R0, total_len as u32);
            }
            BionicFuncId::ClockGettime => {
                let _clk_id = cpu.reg(Reg::R0);
                let tp = GuestAddr::new(cpu.reg(Reg::R1));
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                if tp.as_u32() != 0 {
                    mem.write_u32(tp, now.as_secs() as u32)?;
                    mem.write_u32(tp.add(4), now.subsec_nanos())?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Gettimeofday => {
                let tv = GuestAddr::new(cpu.reg(Reg::R0));
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                if tv.as_u32() != 0 {
                    mem.write_u32(tv, now.as_secs() as u32)?;
                    mem.write_u32(tv.add(4), now.subsec_micros())?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::CxaAtexit => {
                let func = GuestAddr::new(cpu.reg(Reg::R0));
                let arg = cpu.reg(Reg::R1);
                let dso = GuestAddr::new(cpu.reg(Reg::R2));
                self.atexit_handlers.push((func, arg, dso));
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::CxaFinalize => {
                let dso = GuestAddr::new(cpu.reg(Reg::R0));
                if dso.as_u32() == 0 {
                    self.atexit_handlers.clear();
                } else {
                    self.atexit_handlers.retain(|(_, _, d)| *d != dso);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::StackChkFail => {
                self.stack_chk_failed = true;
                self.logs.push(LogMessage {
                    priority: 6,
                    tag: "DEBUG".to_string(),
                    text: "*** stack smashing detected ***: terminated".to_string(),
                });
                return Err(MemoryError::Unmapped(GuestAddr::new(0xDEAD_CAFE)));
            }
            BionicFuncId::PthreadKeyCreate => {
                let key_out = GuestAddr::new(cpu.reg(Reg::R0));
                let dtor = cpu.reg(Reg::R1);
                let dtor_opt = if dtor != 0 { Some(GuestAddr::new(dtor)) } else { None };
                let key = self.next_key_id;
                self.next_key_id += 1;
                self.pthread_keys.insert(key, dtor_opt);
                if key_out.as_u32() != 0 {
                    mem.write_u32(key_out, key)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadKeyDelete => {
                let key = cpu.reg(Reg::R0);
                self.pthread_keys.remove(&key);
                self.pthread_specific.retain(|&(_, k), _| k != key);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadSetspecific => {
                let key = cpu.reg(Reg::R0);
                let val = cpu.reg(Reg::R1);
                if !self.pthread_keys.contains_key(&key) {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                } else {
                    self.pthread_specific.insert((self.current_thread_id, key), val);
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::PthreadGetspecific => {
                let key = cpu.reg(Reg::R0);
                let val = self.pthread_specific.get(&(self.current_thread_id, key)).copied().unwrap_or(0);
                cpu.set_reg(Reg::R0, val);
            }
            BionicFuncId::PthreadCondInit => {
                let cond_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if cond_ptr.as_u32() != 0 {
                    mem.write_u32(cond_ptr, 0)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadCondWait | BionicFuncId::PthreadCondTimedwait => {
                if self.runtime_mt_enabled {
                    let cond_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                    let mutex_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                    let is_timedwait = matches!(func_id, BionicFuncId::PthreadCondTimedwait);
                    let timeout = if is_timedwait {
                        let ts_addr = GuestAddr::new(cpu.reg(Reg::R2));
                        if ts_addr.as_u32() != 0 {
                            let tv_sec = mem.read_u32(ts_addr)? as i32;
                            let tv_nsec = mem.read_u32(ts_addr.add(4))? as i32;
                            if tv_sec >= 0 && (0..1_000_000_000).contains(&tv_nsec) {
                                let abs = std::time::Duration::new(tv_sec as u64, tv_nsec as u32);
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default();
                                Some(abs.saturating_sub(now))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let expected_seq = if cond_ptr.as_u32() != 0 {
                        mem.read_u32(cond_ptr)?
                    } else {
                        0
                    };
                    self.pending_blocking_op = Some(BlockingBionicOp::CondWait {
                        cond_ptr,
                        mutex_ptr,
                        expected_seq,
                        timeout,
                        is_timedwait,
                    });
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadCondSignal | BionicFuncId::PthreadCondBroadcast => {
                let cond_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if cond_ptr.as_u32() != 0 {
                    let count = if matches!(func_id, BionicFuncId::PthreadCondSignal) {
                        1
                    } else {
                        i32::MAX as u32
                    };
                    futex_cond_signal(mem, &self.futex, cond_ptr, count)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadCondDestroy => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadRwlockInit => {
                let rw_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if rw_ptr.as_u32() != 0 {
                    mem.write_u32(rw_ptr, 0)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadRwlockRdlock | BionicFuncId::PthreadRwlockWrlock
            | BionicFuncId::PthreadRwlockUnlock | BionicFuncId::PthreadRwlockDestroy => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Getpid => {
                cpu.set_reg(Reg::R0, self.pid);
            }
            BionicFuncId::Gettid => {
                cpu.set_reg(Reg::R0, self.current_thread_id);
            }
            BionicFuncId::Getuid | BionicFuncId::Geteuid | BionicFuncId::Getgid | BionicFuncId::Getegid => {
                cpu.set_reg(Reg::R0, 10000); // AID_APP_START
            }
            BionicFuncId::Getenv => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if name_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    if let Some(val) = self.env_vars.get(&name).cloned() {
                        let addr = if let Some(&cached_addr) = self.env_addrs.get(&name) {
                            cached_addr
                        } else {
                            let alloc_addr = self.heap_current;
                            let val_bytes = val.as_bytes();
                            let alloc_len = val_bytes.len() + 1;
                            let aligned_len = (alloc_len + 7) & !7;
                            self.heap_current = self.heap_current.add(aligned_len as u32);
                            mem.write_bytes(alloc_addr, val_bytes)?;
                            mem.write_u8(alloc_addr.add(val_bytes.len() as u32), 0)?;
                            self.env_addrs.insert(name, alloc_addr);
                            alloc_addr
                        };
                        cpu.set_reg(Reg::R0, addr.as_u32());
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }
            BionicFuncId::Setenv => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let overwrite = cpu.reg(Reg::R2);
                if name_ptr.as_u32() == 0 || val_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF); // -1
                } else {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    let val = Self::read_c_string(mem, val_ptr)?;

                    if overwrite != 0 || !self.env_vars.contains_key(&name) {
                        self.env_vars.insert(name.clone(), val);
                        self.env_addrs.remove(&name);
                    }
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::SchedYield => {
                std::thread::yield_now();
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Nanosleep => {
                let req_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let rem_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if req_ptr.as_u32() != 0 {
                    let tv_sec = mem.read_u32(req_ptr)?;
                    let tv_nsec = mem.read_u32(req_ptr.add(4))?;
                    let total_nanos = (tv_sec as u64) * 1_000_000_000 + (tv_nsec as u64);
                    let sleep_nanos = total_nanos.min(10_000_000);
                    if sleep_nanos > 0 {
                        std::thread::sleep(std::time::Duration::from_nanos(sleep_nanos));
                    }
                }
                if rem_ptr.as_u32() != 0 {
                    mem.write_u32(rem_ptr, 0)?;
                    mem.write_u32(rem_ptr.add(4), 0)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Usleep => {
                let usec = cpu.reg(Reg::R0) as u64;
                let sleep_micros = usec.min(10_000);
                if sleep_micros > 0 {
                    std::thread::sleep(std::time::Duration::from_micros(sleep_micros));
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::SemInit => {
                let sem_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let value = cpu.reg(Reg::R2);
                if sem_ptr.as_u32() != 0 {
                    mem.write_u32(sem_ptr, value)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SemWait => {
                let sem_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if sem_ptr.as_u32() != 0 {
                    let val = mem.read_u32(sem_ptr)?;
                    if val > 0 {
                        mem.write_u32(sem_ptr, val - 1)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SemTrywait => {
                let sem_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if sem_ptr.as_u32() != 0 {
                    let val = mem.read_u32(sem_ptr)?;
                    if val > 0 {
                        mem.write_u32(sem_ptr, val - 1)?;
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        cpu.set_reg(Reg::R0, 0xFFFF_FFFF); // -1 (EAGAIN)
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SemPost => {
                let sem_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if sem_ptr.as_u32() != 0 {
                    let val = mem.read_u32(sem_ptr)?;
                    mem.write_u32(sem_ptr, val.saturating_add(1))?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SemGetvalue => {
                let sem_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let sval_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if sem_ptr.as_u32() != 0 && sval_ptr.as_u32() != 0 {
                    let val = mem.read_u32(sem_ptr)?;
                    mem.write_u32(sval_ptr, val)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SemDestroy => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadAttrInit => {
                let attr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if attr_ptr.as_u32() != 0 {
                    mem.write_u32(attr_ptr, 0)?; // flags / detachstate = 0 (JOINABLE)
                    mem.write_u32(attr_ptr.add(4), 0)?; // stackbase
                    mem.write_u32(attr_ptr.add(8), 1024 * 1024)?; // default stacksize = 1MB
                    mem.write_u32(attr_ptr.add(12), 4096)?; // guardsize = 4KB
                    mem.write_u32(attr_ptr.add(16), 0)?; // sched_policy
                    mem.write_u32(attr_ptr.add(20), 0)?; // sched_priority
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                }
            }
            BionicFuncId::PthreadAttrDestroy => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadAttrSetstacksize => {
                let attr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let stacksize = cpu.reg(Reg::R1);
                if attr_ptr.as_u32() != 0 {
                    mem.write_u32(attr_ptr.add(8), stacksize)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                }
            }
            BionicFuncId::PthreadAttrGetstacksize => {
                let attr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let stacksize_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if attr_ptr.as_u32() != 0 && stacksize_ptr.as_u32() != 0 {
                    let sz = mem.read_u32(attr_ptr.add(8))?;
                    mem.write_u32(stacksize_ptr, sz)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                }
            }
            BionicFuncId::PthreadAttrSetdetachstate => {
                let attr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let detachstate = cpu.reg(Reg::R1);
                if attr_ptr.as_u32() != 0 {
                    mem.write_u32(attr_ptr, detachstate)?;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                }
            }
            BionicFuncId::PthreadDetach => {
                let thread_id = cpu.reg(Reg::R0);
                if let Some(desc) = self.threads.get_mut(&thread_id) {
                    desc.joined = true;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadMutexattrInit => {
                let attr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if attr_ptr.as_u32() != 0 {
                    mem.write_u32(attr_ptr, 0)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadMutexattrDestroy => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::PthreadMutexattrSettype => {
                let attr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let mtype = cpu.reg(Reg::R1);
                if attr_ptr.as_u32() != 0 {
                    mem.write_u32(attr_ptr, mtype)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::GnuUnwindFindExidx => {
                let pc = GuestAddr::new(cpu.reg(Reg::R0));
                let pcount_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if let Some(lib) = self.dso_registry.find_by_pc(pc) {
                    if let Some(exidx_addr) = lib.exidx_addr {
                        if pcount_ptr.as_u32() != 0 {
                            mem.write_u32(pcount_ptr, lib.exidx_count as u32)?;
                        }
                        cpu.set_reg(Reg::R0, exidx_addr.as_u32());
                    } else {
                        if pcount_ptr.as_u32() != 0 {
                            mem.write_u32(pcount_ptr, 0)?;
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    if pcount_ptr.as_u32() != 0 {
                        mem.write_u32(pcount_ptr, 0)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Strerror => {
                let errnum = cpu.reg(Reg::R0);
                let err_str = Self::errnum_to_str(errnum);
                let bytes = err_str.as_bytes();
                mem.write_bytes(self.strerror_addr, bytes)?;
                mem.write_u8(self.strerror_addr.add(bytes.len() as u32), 0)?;
                cpu.set_reg(Reg::R0, self.strerror_addr.as_u32());
            }
            BionicFuncId::StrerrorR => {
                let errnum = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let buflen = cpu.reg(Reg::R2);
                if buf_ptr.as_u32() == 0 || buflen == 0 {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                } else {
                    let err_str = Self::errnum_to_str(errnum);
                    let bytes = err_str.as_bytes();
                    let copy_len = (buflen - 1).min(bytes.len() as u32) as usize;
                    mem.write_bytes(buf_ptr, &bytes[..copy_len])?;
                    mem.write_u8(buf_ptr.add(copy_len as u32), 0)?;
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::DlIteratePhdr => {
                // dl_iterate_phdr(callback, data)
                // callback: fn(*const dl_phdr_info, size_t, *mut void) -> i32
                // dl_phdr_info: { dlpi_addr: u32, dlpi_name_ptr: u32, dlpi_phdr: u32, dlpi_phnum: u16 }
                // We stub this: iterate all loaded libraries, call back for each.
                // For simplicity in DBT: we return 0 (no libraries enumerated, callback not invoked)
                // This matches Android behavior when no phdr callback has been registered.
                // Real unwind stacks use __gnu_Unwind_Find_exidx instead.
                cpu.set_reg(Reg::R0, 0);
            }

            // --- Atomic Builtins ---
            BionicFuncId::AtomicFetchAdd4 | BionicFuncId::SyncFetchAndAdd4 => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let val = cpu.reg(Reg::R1);
                if ptr.as_u32() != 0 {
                    let old = atomic_rmw_u32(mem, ptr, |cur| cur.wrapping_add(val))?;
                    cpu.set_reg(Reg::R0, old);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AtomicFetchSub4 | BionicFuncId::SyncFetchAndSub4 => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let val = cpu.reg(Reg::R1);
                if ptr.as_u32() != 0 {
                    let old = atomic_rmw_u32(mem, ptr, |cur| cur.wrapping_sub(val))?;
                    cpu.set_reg(Reg::R0, old);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AtomicFetchAnd4 => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let val = cpu.reg(Reg::R1);
                if ptr.as_u32() != 0 {
                    let old = atomic_rmw_u32(mem, ptr, |cur| cur & val)?;
                    cpu.set_reg(Reg::R0, old);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AtomicFetchOr4 => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let val = cpu.reg(Reg::R1);
                if ptr.as_u32() != 0 {
                    let old = atomic_rmw_u32(mem, ptr, |cur| cur | val)?;
                    cpu.set_reg(Reg::R0, old);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AtomicFetchXor4 => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let val = cpu.reg(Reg::R1);
                if ptr.as_u32() != 0 {
                    let old = atomic_rmw_u32(mem, ptr, |cur| cur ^ val)?;
                    cpu.set_reg(Reg::R0, old);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AtomicLoad4 => {
                // __atomic_load_4(ptr, memorder) -> val
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if ptr.as_u32() != 0 {
                    let val = mem.read_u32(ptr)?;
                    cpu.set_reg(Reg::R0, val);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AtomicStore4 => {
                // __atomic_store_4(ptr, val, memorder)
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let val = cpu.reg(Reg::R1);
                if ptr.as_u32() != 0 {
                    let _ = atomic_rmw_u32(mem, ptr, |_| val)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AtomicCompareExchange4 => {
                // __atomic_compare_exchange_4(ptr, expected_ptr, desired, weak, success_mo, fail_mo) -> bool
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let expected_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let desired = cpu.reg(Reg::R2);
                if ptr.as_u32() != 0 && expected_ptr.as_u32() != 0 {
                    let expected = mem.read_u32(expected_ptr)?;
                    let actual = mem.atomic_cmpxchg_u32(ptr, expected, desired)?;
                    if actual == expected {
                        cpu.set_reg(Reg::R0, 1); // true: success
                    } else {
                        mem.write_u32(expected_ptr, actual)?; // update expected to actual
                        cpu.set_reg(Reg::R0, 0); // false: failure
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::AtomicExchange4 => {
                // __atomic_exchange_4(ptr, val, memorder) -> old_val
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let val = cpu.reg(Reg::R1);
                if ptr.as_u32() != 0 {
                    let old = atomic_rmw_u32(mem, ptr, |_| val)?;
                    cpu.set_reg(Reg::R0, old);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::SyncValCompareAndSwap4 => {
                // __sync_val_compare_and_swap_4(ptr, old, new) -> old_value
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let expected = cpu.reg(Reg::R1);
                let desired = cpu.reg(Reg::R2);
                if ptr.as_u32() != 0 {
                    let actual = mem.atomic_cmpxchg_u32(ptr, expected, desired)?;
                    cpu.set_reg(Reg::R0, actual);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::SyncBoolCompareAndSwap4 => {
                // __sync_bool_compare_and_swap_4(ptr, old, new) -> bool
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let expected = cpu.reg(Reg::R1);
                let desired = cpu.reg(Reg::R2);
                if ptr.as_u32() != 0 {
                    let actual = mem.atomic_cmpxchg_u32(ptr, expected, desired)?;
                    cpu.set_reg(Reg::R0, u32::from(actual == expected));
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }

            // --- POSIX Sockets ---
            BionicFuncId::Socket => {
                // socket(domain, type, protocol) -> fd or -1
                let domain = cpu.reg(Reg::R0) as i32;
                let sock_type = cpu.reg(Reg::R1) as i32;
                let protocol = cpu.reg(Reg::R2) as i32;
                let fd = self.alloc_guest_fd();
                self.socket_fds.insert(fd, (domain, sock_type, false));
                self.host_sockets
                    .insert(fd, GuestSocketState::new(domain, sock_type, protocol));
                cpu.set_reg(Reg::R0, fd);
            }
            BionicFuncId::SocketConnect => {
                // connect(sockfd, addr, addrlen) -> 0 or -1
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let addr_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let addrlen = cpu.reg(Reg::R2);
                let parsed = read_guest_sockaddr(mem, addr_ptr, addrlen)?;
                if !self.host_sockets.contains_key(&fd) && !self.socket_fds.contains_key(&fd) {
                    self.write_errno(mem, 9); // EBADF
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else if let Some(target_addr) = parsed.filter(|a| a.port() != 0) {
                    let sock_type = self.host_sockets.get(&fd).map(|s| s.sock_type).unwrap_or(SOCK_STREAM);
                    let nonblocking = self.host_sockets.get(&fd).map(|s| s.nonblocking).unwrap_or(false);
                    if sock_type == SOCK_DGRAM {
                        let existing_udp = match self.host_sockets.get(&fd).map(|s| &s.backing) {
                            Some(HostSocketBacking::UdpSocket(u)) => u.try_clone().ok(),
                            _ => None,
                        };
                        let bind_target = if target_addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                        let udp_res = match existing_udp {
                            Some(u) => Ok(u),
                            None => UdpSocket::bind(bind_target),
                        };
                        match udp_res.and_then(|u| {
                            u.connect(target_addr)?;
                            let _ = u.set_nonblocking(nonblocking);
                            Ok(u)
                        }) {
                            Ok(u) => {
                                if let Some(s) = self.host_sockets.get_mut(&fd) {
                                    s.connected = true;
                                    s.so_error = 0;
                                    s.backing = HostSocketBacking::UdpSocket(u);
                                }
                                if let Some(e) = self.socket_fds.get_mut(&fd) {
                                    e.2 = true;
                                }
                                cpu.set_reg(Reg::R0, 0);
                            }
                            Err(e) => {
                                let err = io_error_to_errno(&e);
                                self.write_errno(mem, err);
                                if let Some(s) = self.host_sockets.get_mut(&fd) {
                                    s.so_error = err;
                                }
                                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                            }
                        }
                    } else {
                        let connect_timeout = Duration::from_secs(5);
                        match TcpStream::connect_timeout(&target_addr, connect_timeout) {
                            Ok(stream) => {
                                if let Some(s) = self.host_sockets.get_mut(&fd) {
                                    if let Some(ms) = s.rcv_timeout_ms {
                                        let _ = stream.set_read_timeout(Some(Duration::from_millis(ms)));
                                    }
                                    if let Some(ms) = s.snd_timeout_ms {
                                        let _ = stream.set_write_timeout(Some(Duration::from_millis(ms)));
                                    }
                                    let _ = stream.set_nonblocking(s.nonblocking);
                                    s.connected = true;
                                    s.so_error = 0;
                                    s.backing = HostSocketBacking::TcpStream(stream);
                                }
                                if let Some(e) = self.socket_fds.get_mut(&fd) {
                                    e.2 = true;
                                }
                                cpu.set_reg(Reg::R0, 0);
                            }
                            Err(e) => {
                                let err = io_error_to_errno(&e);
                                self.write_errno(mem, err);
                                if let Some(s) = self.host_sockets.get_mut(&fd) {
                                    s.so_error = err;
                                }
                                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                            }
                        }
                    }
                } else {
                    if let Some(s) = self.host_sockets.get_mut(&fd) {
                        s.connected = true;
                    }
                    if let Some(e) = self.socket_fds.get_mut(&fd) {
                        e.2 = true;
                    }
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::SocketBind => {
                // bind(sockfd, addr, addrlen) -> 0 or -1
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let addr_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let addrlen = cpu.reg(Reg::R2);
                let parsed = read_guest_sockaddr(mem, addr_ptr, addrlen)?;
                if !self.host_sockets.contains_key(&fd) && !self.socket_fds.contains_key(&fd) {
                    self.write_errno(mem, 9);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else if let Some(bind_addr) = parsed {
                    let sock_type = self.host_sockets.get(&fd).map(|s| s.sock_type).unwrap_or(SOCK_STREAM);
                    let nonblocking = self.host_sockets.get(&fd).map(|s| s.nonblocking).unwrap_or(false);
                    if sock_type == SOCK_DGRAM {
                        match UdpSocket::bind(bind_addr) {
                            Ok(u) => {
                                let _ = u.set_nonblocking(nonblocking);
                                if let Some(s) = self.host_sockets.get_mut(&fd) {
                                    s.backing = HostSocketBacking::UdpSocket(u);
                                    s.so_error = 0;
                                }
                                cpu.set_reg(Reg::R0, 0);
                            }
                            Err(e) => {
                                self.write_errno(mem, io_error_to_errno(&e));
                                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                            }
                        }
                    } else {
                        match TcpListener::bind(bind_addr) {
                            Ok(listener) => {
                                let _ = listener.set_nonblocking(nonblocking);
                                if let Some(s) = self.host_sockets.get_mut(&fd) {
                                    s.backing = HostSocketBacking::TcpListener(listener);
                                    s.so_error = 0;
                                }
                                cpu.set_reg(Reg::R0, 0);
                            }
                            Err(e) => {
                                self.write_errno(mem, io_error_to_errno(&e));
                                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                            }
                        }
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::SocketListen => {
                // listen(sockfd, backlog) -> 0 or -1
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                if let Some(s) = self.host_sockets.get(&fd) {
                    s.apply_nonblocking();
                    cpu.set_reg(Reg::R0, 0);
                } else if self.socket_fds.contains_key(&fd) {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 9);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SocketAccept => {
                // accept(sockfd, addr, addrlen) -> new_fd or -1
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let addr_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let addrlen_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if !self.host_sockets.contains_key(&fd) && !self.socket_fds.contains_key(&fd) {
                    self.write_errno(mem, 9);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    enum AcceptResult {
                        Real(TcpStream, SocketAddr, i32, i32, i32),
                        Err(u32),
                        Synthetic(i32, i32),
                    }
                    let accept_res = match self.host_sockets.get_mut(&fd) {
                        Some(s) => {
                            if let Some((stream, peer)) = s.pending_accept.take() {
                                AcceptResult::Real(stream, peer, s.domain, s.sock_type, s.protocol)
                            } else if let HostSocketBacking::TcpListener(ref listener) = s.backing {
                                match listener.accept() {
                                    Ok((stream, peer)) => {
                                        AcceptResult::Real(stream, peer, s.domain, s.sock_type, s.protocol)
                                    }
                                    Err(e) => AcceptResult::Err(io_error_to_errno(&e)),
                                }
                            } else {
                                AcceptResult::Synthetic(s.domain, s.sock_type)
                            }
                        }
                        None => {
                            let entry = self.socket_fds[&fd];
                            AcceptResult::Synthetic(entry.0, entry.1)
                        }
                    };
                    match accept_res {
                        AcceptResult::Real(stream, peer, dom, stype, proto) => {
                            let new_fd = self.alloc_guest_fd();
                            let mut child = GuestSocketState::new(dom, stype, proto);
                            child.connected = true;
                            child.backing = HostSocketBacking::TcpStream(stream);
                            self.host_sockets.insert(new_fd, child);
                            self.socket_fds.insert(new_fd, (dom, stype, true));
                            if addr_ptr.as_u32() != 0 {
                                write_guest_sockaddr(mem, addr_ptr, addrlen_ptr, peer)?;
                            }
                            cpu.set_reg(Reg::R0, new_fd);
                        }
                        AcceptResult::Err(err) => {
                            self.write_errno(mem, err);
                            cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                        }
                        AcceptResult::Synthetic(dom, stype) => {
                            let new_fd = self.alloc_guest_fd();
                            let mut child = GuestSocketState::new(dom, stype, 0);
                            child.connected = true;
                            self.host_sockets.insert(new_fd, child);
                            self.socket_fds.insert(new_fd, (dom, stype, true));
                            cpu.set_reg(Reg::R0, new_fd);
                        }
                    }
                }
            }
            BionicFuncId::SocketSend | BionicFuncId::SocketSendto => {
                // send(sockfd, buf, len, flags) / sendto(sockfd, buf, len, flags, dest_addr, addrlen)
                let fd = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let len = cpu.reg(Reg::R2) as usize;
                let dest = if func_id == BionicFuncId::SocketSendto {
                    let dest_ptr = GuestAddr::new(mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0));
                    let dest_len = mem.read_u32(GuestAddr::new(cpu.sp()).add(4)).unwrap_or(0);
                    read_guest_sockaddr(mem, dest_ptr, dest_len)?
                } else {
                    None
                };
                let mut payload = vec![0u8; len];
                if len > 0 && buf_ptr.as_u32() != 0 {
                    mem.read_bytes(buf_ptr, &mut payload)?;
                }
                let sent = self.socket_send_bytes(fd, &payload, dest, mem);
                cpu.set_reg(Reg::R0, sent as u32);
            }
            BionicFuncId::SocketRecv | BionicFuncId::SocketRecvfrom => {
                // recv(sockfd, buf, len, flags) / recvfrom(..., src_addr, addrlen_ptr)
                let fd = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let len = cpu.reg(Reg::R2) as usize;
                let (src_addr_ptr, src_len_ptr) = if func_id == BionicFuncId::SocketRecvfrom {
                    (
                        GuestAddr::new(mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0)),
                        GuestAddr::new(mem.read_u32(GuestAddr::new(cpu.sp()).add(4)).unwrap_or(0)),
                    )
                } else {
                    (GuestAddr::new(0), GuestAddr::new(0))
                };
                let (ret, data, peer_opt) = self.socket_recv_bytes(fd, len, mem)?;
                if ret > 0 && !data.is_empty() && buf_ptr.as_u32() != 0 {
                    mem.write_bytes(buf_ptr, &data)?;
                }
                if ret >= 0 && src_addr_ptr.as_u32() != 0
                    && let Some(peer) = peer_opt
                {
                    write_guest_sockaddr(mem, src_addr_ptr, src_len_ptr, peer)?;
                }
                cpu.set_reg(Reg::R0, ret as u32);
            }
            BionicFuncId::SocketShutdown => {
                // shutdown(sockfd, how) -> 0 or -1
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let how = cpu.reg(Reg::R1);
                let shutdown_how = match how {
                    0 => Some(std::net::Shutdown::Read),
                    1 => Some(std::net::Shutdown::Write),
                    _ => Some(std::net::Shutdown::Both),
                };
                if let Some(s) = self.host_sockets.get_mut(&fd) {
                    if let HostSocketBacking::TcpStream(ref stream) = s.backing
                        && let Some(sh) = shutdown_how
                    {
                        let _ = stream.shutdown(sh);
                    }
                    s.connected = false;
                }
                if let Some(entry) = self.socket_fds.get_mut(&fd) {
                    entry.2 = false;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 9);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SocketClose => {
                // close(fd) -> 0 or -1
                let fd = cpu.reg(Reg::R0);
                if self.close_guest_fd(fd) {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 9);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF); // EBADF
                }
            }
            BionicFuncId::SocketGetSockname | BionicFuncId::SocketGetPeername => {
                // getsockname / getpeername(sockfd, addr, addrlen) -> 0 or -1
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let addr_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let addrlen_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if (self.host_sockets.contains_key(&fd) || self.socket_fds.contains_key(&fd)) && addr_ptr.as_u32() != 0 {
                    let real_addr = self.host_sockets.get(&fd).and_then(|s| {
                        if func_id == BionicFuncId::SocketGetSockname {
                            s.local_addr()
                        } else {
                            s.peer_addr()
                        }
                    });
                    if let Some(sa) = real_addr {
                        write_guest_sockaddr(mem, addr_ptr, addrlen_ptr, sa)?;
                    } else {
                        mem.write_u16(addr_ptr, AF_INET as u16)?;
                        mem.write_u16(addr_ptr.add(2), 0)?;
                        mem.write_u32(addr_ptr.add(4), 0x0100_007F)?; // 127.0.0.1
                        if addrlen_ptr.as_u32() != 0 {
                            mem.write_u32(addrlen_ptr, 16)?;
                        }
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 9);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SocketSetsockopt => {
                // setsockopt(sockfd, level, optname, optval, optlen) -> 0 or -1
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let level = cpu.reg(Reg::R1);
                let optname = cpu.reg(Reg::R2);
                let optval_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                let optlen = mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0);
                if let Some(sock) = self.host_sockets.get_mut(&fd) {
                    // Linux ARM32 SOL_SOCKET = 1, SO_RCVTIMEO = 20, SO_SNDTIMEO = 21
                    if level == 1 && (optname == 20 || optname == 21) && optval_ptr.as_u32() != 0 && optlen >= 8 {
                        let sec = mem.read_u32(optval_ptr)? as u64;
                        let usec = mem.read_u32(optval_ptr.add(4))? as u64;
                        let ms = sec.saturating_mul(1000).saturating_add(usec / 1000);
                        let dur = (ms > 0).then(|| Duration::from_millis(ms));
                        if optname == 20 {
                            sock.rcv_timeout_ms = dur.map(|_| ms);
                            if let HostSocketBacking::TcpStream(ref st) = sock.backing {
                                let _ = st.set_read_timeout(dur);
                            } else if let HostSocketBacking::UdpSocket(ref u) = sock.backing {
                                let _ = u.set_read_timeout(dur);
                            }
                        } else {
                            sock.snd_timeout_ms = dur.map(|_| ms);
                            if let HostSocketBacking::TcpStream(ref st) = sock.backing {
                                let _ = st.set_write_timeout(dur);
                            } else if let HostSocketBacking::UdpSocket(ref u) = sock.backing {
                                let _ = u.set_write_timeout(dur);
                            }
                        }
                    } else if level == 6 && optname == 1 && optval_ptr.as_u32() != 0 && optlen >= 4 {
                        // IPPROTO_TCP (6) + TCP_NODELAY (1)
                        let nodelay = mem.read_u32(optval_ptr)? != 0;
                        if let HostSocketBacking::TcpStream(ref st) = sock.backing {
                            let _ = st.set_nodelay(nodelay);
                        }
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else if self.socket_fds.contains_key(&fd) {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 9);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::SocketGetsockopt => {
                // getsockopt(sockfd, level, optname, optval, optlen) -> 0 or -1
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let level = cpu.reg(Reg::R1);
                let optname = cpu.reg(Reg::R2);
                let optval_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                let optlen_ptr = GuestAddr::new(mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0));
                if let Some(sock) = self.host_sockets.get_mut(&fd) {
                    let val = if level == 1 && optname == 4 {
                        // SO_ERROR (4)
                        std::mem::take(&mut sock.so_error)
                    } else if level == 1 && optname == 3 {
                        // SO_TYPE (3)
                        sock.sock_type as u32
                    } else {
                        0
                    };
                    if optval_ptr.as_u32() != 0 {
                        mem.write_u32(optval_ptr, val)?;
                    }
                    if optlen_ptr.as_u32() != 0 {
                        mem.write_u32(optlen_ptr, 4)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else if self.socket_fds.contains_key(&fd) {
                    if optval_ptr.as_u32() != 0 {
                        mem.write_u32(optval_ptr, 0)?;
                    }
                    if optlen_ptr.as_u32() != 0 {
                        mem.write_u32(optlen_ptr, 4)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 9);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Htons => {
                let val = cpu.reg(Reg::R0) as u16;
                cpu.set_reg(Reg::R0, val.to_be() as u32);
            }
            BionicFuncId::Htonl => {
                let val = cpu.reg(Reg::R0);
                cpu.set_reg(Reg::R0, val.to_be());
            }
            BionicFuncId::Ntohs => {
                let val = cpu.reg(Reg::R0) as u16;
                cpu.set_reg(Reg::R0, u16::from_be(val) as u32);
            }
            BionicFuncId::Ntohl => {
                let val = cpu.reg(Reg::R0);
                cpu.set_reg(Reg::R0, u32::from_be(val));
            }
            BionicFuncId::InetAton => {
                // inet_aton(cp, inp) -> 1 on success, 0 on failure
                let cp_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let inp_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if cp_ptr.as_u32() != 0 {
                    let s = Self::read_c_string(mem, cp_ptr)?;
                    let parts: Vec<&str> = s.trim().split('.').collect();
                    if parts.len() == 4 {
                        let octets: Vec<u8> = parts.iter()
                            .filter_map(|p| p.parse::<u8>().ok())
                            .collect();
                        if octets.len() == 4 {
                            let addr = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
                            if inp_ptr.as_u32() != 0 {
                                mem.write_u32(inp_ptr, addr)?;
                            }
                            cpu.set_reg(Reg::R0, 1);
                        } else {
                            cpu.set_reg(Reg::R0, 0);
                        }
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::InetNtoa => {
                // inet_ntoa(in) -> *const c_char (static buffer)
                // Input: u32 in network byte order in R0
                let addr_be = cpu.reg(Reg::R0);
                let b = addr_be.to_be_bytes();
                let s = format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
                let bytes = s.as_bytes();
                mem.write_bytes(self.inet_ntoa_addr, bytes)?;
                mem.write_u8(self.inet_ntoa_addr.add(bytes.len() as u32), 0)?;
                cpu.set_reg(Reg::R0, self.inet_ntoa_addr.as_u32());
            }
            // ── Stage 59: pipe / read / write ─────────────────────────────
            BionicFuncId::Pipe => {
                // pipe(int pipefd[2]) -> 0; stores read_fd and write_fd at pipefd[0] and pipefd[1]
                let arr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let read_fd = self.alloc_guest_fd();
                self.pipe_fds.insert(read_fd, (0, Vec::new()));
                let write_fd = self.alloc_guest_fd();
                self.pipe_fds.insert(read_fd, (write_fd, Vec::new()));
                if arr_ptr.as_u32() != 0 {
                    mem.write_u32(arr_ptr, read_fd)?;
                    mem.write_u32(arr_ptr.add(4), write_fd)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }

            BionicFuncId::Read => {
                // read(fd, buf, count) -> bytes read
                let raw_fd = cpu.reg(Reg::R0);
                let fd = self.resolve_fd(raw_fd);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;
                if self.host_sockets.contains_key(&fd) || self.socket_fds.contains_key(&fd) {
                    let (ret, data, _) = self.socket_recv_bytes(fd, count, mem)?;
                    if ret > 0 && !data.is_empty() && buf_ptr.as_u32() != 0 {
                        mem.write_bytes(buf_ptr, &data)?;
                    }
                    cpu.set_reg(Reg::R0, ret as u32);
                } else if let Some((_write_fd, buf)) = self.pipe_fds.get_mut(&fd) {
                    let n = count.min(buf.len());
                    let data: Vec<u8> = buf.drain(..n).collect();
                    for (i, b) in data.iter().enumerate() {
                        mem.write_u8(buf_ptr.add(i as u32), *b)?;
                    }
                    cpu.set_reg(Reg::R0, n as u32);
                } else if let Some((_clk, _isec, _insec, _vsec, _vnsec, expirations)) = self.timerfd_table.get_mut(&fd) {
                    if count >= 8 {
                        let exp = if *expirations > 0 { *expirations } else { 1 };
                        *expirations = 0;
                        mem.write_u32(buf_ptr, (exp & 0xFFFF_FFFF) as u32)?;
                        mem.write_u32(buf_ptr.add(4), (exp >> 32) as u32)?;
                        cpu.set_reg(Reg::R0, 8);
                    } else {
                        cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                    }
                } else if let Some((counter, flags)) = self.eventfd_table.get_mut(&fd) {
                    if count >= 8 {
                        let val = if *flags & 1 != 0 {
                            if *counter > 0 {
                                *counter -= 1;
                                1u64
                            } else {
                                0u64
                            }
                        } else {
                            let c = *counter;
                            *counter = 0;
                            c
                        };
                        mem.write_u32(buf_ptr, (val & 0xFFFF_FFFF) as u32)?;
                        mem.write_u32(buf_ptr.add(4), (val >> 32) as u32)?;
                        cpu.set_reg(Reg::R0, 8);
                    } else {
                        cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                    }
                } else if let Some(inotify) = self.inotify_instances.get_mut(&fd) {
                    if inotify.events.is_empty() {
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        let mut bytes_written = 0usize;
                        while let Some(ev) = inotify.events.front() {
                            let name_bytes = if ev.name.is_empty() {
                                Vec::new()
                            } else {
                                let mut b = ev.name.as_bytes().to_vec();
                                b.push(0);
                                while b.len() % 4 != 0 {
                                    b.push(0);
                                }
                                b
                            };
                            let ev_size = 16 + name_bytes.len();
                            if bytes_written + ev_size > count {
                                break;
                            }
                            let ev = inotify.events.pop_front().unwrap();
                            let cur_ptr = buf_ptr.add(bytes_written as u32);
                            mem.write_u32(cur_ptr, ev.wd as u32)?;
                            mem.write_u32(cur_ptr.add(4), ev.mask)?;
                            mem.write_u32(cur_ptr.add(8), ev.cookie)?;
                            mem.write_u32(cur_ptr.add(12), name_bytes.len() as u32)?;
                            if !name_bytes.is_empty() {
                                mem.write_bytes(cur_ptr.add(16), &name_bytes)?;
                            }
                            bytes_written += ev_size;
                        }
                        cpu.set_reg(Reg::R0, bytes_written as u32);
                    }
                } else if let Some(_sig_mask) = self.signalfd_table.get_mut(&fd) {
                    if count >= 128 {
                        for i in 0..128 {
                            mem.write_u8(buf_ptr.add(i as u32), 0)?;
                        }
                        cpu.set_reg(Reg::R0, 128);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                } else {
                    let mut tmp = vec![0u8; count];
                    match self.vfs.read(fd, &mut tmp) {
                        Ok(n) => {
                            for i in 0..n {
                                mem.write_u8(buf_ptr.add(i as u32), tmp[i])?;
                            }
                            cpu.set_reg(Reg::R0, n as u32);
                        }
                        Err(_) => {
                            cpu.set_reg(Reg::R0, 0);
                        }
                    }
                }
            }

            BionicFuncId::Write => {
                // write(fd, buf, count) -> bytes written
                let raw_fd = cpu.reg(Reg::R0);
                let fd = self.resolve_fd(raw_fd);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;
                if self.host_sockets.contains_key(&fd) || self.socket_fds.contains_key(&fd) {
                    let mut payload = vec![0u8; count];
                    if count > 0 && buf_ptr.as_u32() != 0 {
                        mem.read_bytes(buf_ptr, &mut payload)?;
                    }
                    let sent = self.socket_send_bytes(fd, &payload, None, mem);
                    cpu.set_reg(Reg::R0, sent as u32);
                } else {
                    let read_fd_opt = self.pipe_fds.iter()
                        .find(|(_, (w, _))| *w == fd)
                        .map(|(r, _)| *r);
                    if let Some(read_fd) = read_fd_opt {
                        let mut data = Vec::with_capacity(count);
                        for i in 0..count {
                            data.push(mem.read_u8(buf_ptr.add(i as u32))?);
                        }
                        if let Some((_, buf)) = self.pipe_fds.get_mut(&read_fd) {
                            buf.extend_from_slice(&data);
                        }
                        cpu.set_reg(Reg::R0, count as u32);
                    } else if let Some((counter, _flags)) = self.eventfd_table.get_mut(&fd) {
                        if count >= 8 {
                            let low = mem.read_u32(buf_ptr)? as u64;
                            let high = mem.read_u32(buf_ptr.add(4))? as u64;
                            let val = (high << 32) | low;
                            *counter = (*counter).saturating_add(val);
                            cpu.set_reg(Reg::R0, 8);
                        } else {
                            cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                        }
                    } else if fd == 1 || fd == 2 {
                        let read_len = count.min(4096);
                        if read_len > 0 && buf_ptr.as_u32() != 0 {
                            let mut buf = vec![0u8; read_len];
                            if mem.read_bytes(buf_ptr, &mut buf).is_ok() {
                                Self::log_guest_stdio(fd == 2, &String::from_utf8_lossy(&buf));
                            }
                        }
                        cpu.set_reg(Reg::R0, count as u32);
                    } else {
                        let mut data = Vec::with_capacity(count);
                        for i in 0..count {
                            data.push(mem.read_u8(buf_ptr.add(i as u32))?);
                        }
                        match self.vfs.write(fd, &data) {
                            Ok(n) => cpu.set_reg(Reg::R0, n as u32),
                            Err(_) => cpu.set_reg(Reg::R0, count as u32),
                        }
                    }
                }
            }

            // ── Stage 59: Extended allocator ──────────────────────────────
            BionicFuncId::MallocUsableSize => {
                let ptr = cpu.reg(Reg::R0);
                let sz = self.heap_allocations.get(&ptr).copied().unwrap_or(0);
                cpu.set_reg(Reg::R0, sz);
            }

            BionicFuncId::Memalign => {
                // memalign(alignment, size) -> aligned pointer from heap
                let alignment = cpu.reg(Reg::R0);
                let size      = cpu.reg(Reg::R1);
                let ptr = self.alloc_guest_memory(size, alignment, mem);
                if ptr.as_u32() == 0 {
                    self.write_errno(mem, 12);
                }
                cpu.set_reg(Reg::R0, ptr.as_u32());
            }

            BionicFuncId::PosixMemalign => {
                // posix_memalign(memptr**, alignment, size) -> 0 on success
                let memptr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let alignment  = cpu.reg(Reg::R1);
                let size       = cpu.reg(Reg::R2);
                let ptr = self.alloc_guest_memory(size, alignment, mem);
                if ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 12); // ENOMEM
                } else {
                    if memptr_ptr.as_u32() != 0 {
                        mem.write_u32(memptr_ptr, ptr.as_u32())?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                }
            }

            // ── Stage 59: pthread_barrier_* ───────────────────────────────
            BionicFuncId::PthreadBarrierInit => {
                // pthread_barrier_init(barrier*, attr*, count) -> 0
                // Store count at barrier+0, current at barrier+4 (= count for fresh barrier)
                let barrier_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let count = cpu.reg(Reg::R2);
                if barrier_ptr.as_u32() != 0 {
                    mem.write_u32(barrier_ptr, count)?;
                    mem.write_u32(barrier_ptr.add(4), count)?;
                }
                cpu.set_reg(Reg::R0, 0);
            }

            BionicFuncId::PthreadBarrierWait => {
                // pthread_barrier_wait(barrier*) -> 0 (or PTHREAD_BARRIER_SERIAL_THREAD = -1)
                // In a single-threaded stub: just decrement counter, return SERIAL when it hits 0.
                let barrier_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if barrier_ptr.as_u32() != 0 {
                    let count   = mem.read_u32(barrier_ptr)?;
                    let current = mem.read_u32(barrier_ptr.add(4))?;
                    let next = current.saturating_sub(1);
                    if next == 0 {
                        // Reset barrier
                        mem.write_u32(barrier_ptr.add(4), count)?;
                        cpu.set_reg(Reg::R0, u32::MAX); // PTHREAD_BARRIER_SERIAL_THREAD (-1 as u32)
                    } else {
                        mem.write_u32(barrier_ptr.add(4), next)?;
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                }
            }

            BionicFuncId::PthreadBarrierDestroy => {
                // pthread_barrier_destroy(barrier*) -> 0
                cpu.set_reg(Reg::R0, 0);
            }

            // ── Stage 59: clock_nanosleep ─────────────────────────────────
            BionicFuncId::ClockNanosleep => {
                // clock_nanosleep(clockid, flags, *req, *rem) -> 0
                // Stub: immediately return success (no actual sleep in DBT context)
                cpu.set_reg(Reg::R0, 0);
            }
            // ── Stage 60: FD duplication ──────────────────────────────────
            BionicFuncId::Dup => {
                // dup(oldfd) -> newfd (clone of oldfd)
                let old_fd = cpu.reg(Reg::R0);
                let new_fd = self.duplicate_guest_fd(old_fd, None);
                cpu.set_reg(Reg::R0, new_fd);
            }

            BionicFuncId::Dup2 => {
                // dup2(oldfd, newfd) -> newfd
                let old_fd = cpu.reg(Reg::R0);
                let new_fd = cpu.reg(Reg::R1);
                let res_fd = self.duplicate_guest_fd(old_fd, Some(new_fd));
                cpu.set_reg(Reg::R0, res_fd);
            }

            // ── Stage 60: fcntl ───────────────────────────────────────────
            BionicFuncId::Fcntl => {
                // fcntl(fd, cmd, arg)
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let cmd = cpu.reg(Reg::R1);
                let arg = cpu.reg(Reg::R2);
                let ret = match cmd {
                    1 | 2 => 0, // F_GETFD / F_SETFD
                    3 => {
                        // F_GETFL -> preserve O_NONBLOCK when active
                        let nonblock = self
                            .host_sockets
                            .get(&fd)
                            .is_some_and(|s| s.nonblocking);
                        if nonblock { 2 | (SOCK_NONBLOCK as u32) } else { 2 }
                    }
                    4 => {
                        // F_SETFL -> apply O_NONBLOCK to real host socket
                        let want_nonblocking = (arg & (SOCK_NONBLOCK as u32)) != 0;
                        if let Some(s) = self.host_sockets.get_mut(&fd) {
                            s.nonblocking = want_nonblocking;
                            s.apply_nonblocking();
                        }
                        0
                    }
                    _ => 0,
                };
                cpu.set_reg(Reg::R0, ret);
            }

            // ── Stage 60: select / poll ────────────────────────────────────
            BionicFuncId::Select => {
                let nfds = cpu.reg(Reg::R0);
                let readfds = GuestAddr::new(cpu.reg(Reg::R1));
                let writefds = GuestAddr::new(cpu.reg(Reg::R2));
                let exceptfds = GuestAddr::new(cpu.reg(Reg::R3));
                let tmo_ptr = if nfds > 0 {
                    mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0)
                } else {
                    0
                };
                let timeout_ms = if tmo_ptr != 0 {
                    let sec = mem.read_u32(GuestAddr::new(tmo_ptr)).unwrap_or(0) as u64;
                    let usec = mem.read_u32(GuestAddr::new(tmo_ptr + 4)).unwrap_or(0) as u64;
                    (sec.saturating_mul(1000)).saturating_add(usec / 1000).min(5000) as i32
                } else {
                    0
                };
                let count = self.run_select_poll(nfds, readfds, writefds, exceptfds, timeout_ms, mem)?;
                cpu.set_reg(Reg::R0, count);
            }

            BionicFuncId::Poll => {
                let fds_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let nfds = cpu.reg(Reg::R1);
                let timeout_ms = cpu.reg(Reg::R2) as i32;
                let count = self.run_poll_fds(fds_ptr, nfds, timeout_ms, mem)?;
                cpu.set_reg(Reg::R0, count);
            }

            // ── Stage 60: name/address resolution ─────────────────────────
            BionicFuncId::Getaddrinfo => {
                let node_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let serv_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let hints_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let res_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                if res_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 3); // EAI_BADFLAGS
                } else if node_ptr.as_u32() == 0 && serv_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 11); // EAI_AGAIN
                } else {
                    let node_str = if node_ptr.as_u32() != 0 {
                        Some(Self::read_c_string(mem, node_ptr)?)
                    } else {
                        None
                    };
                    let serv_str = if serv_ptr.as_u32() != 0 {
                        Some(Self::read_c_string(mem, serv_ptr)?)
                    } else {
                        None
                    };
                    let ai_flags = if hints_ptr.as_u32() != 0 {
                        mem.read_u32(hints_ptr).unwrap_or(0) as i32
                    } else {
                        0
                    };
                    let hints_family = if hints_ptr.as_u32() != 0 {
                        mem.read_u32(hints_ptr.add(4)).unwrap_or(0) as i32
                    } else {
                        0
                    };
                    let socktype = if hints_ptr.as_u32() != 0 {
                        let st = mem.read_u32(hints_ptr.add(8)).unwrap_or(0);
                        if st == 0 { SOCK_STREAM as u32 } else { st }
                    } else {
                        SOCK_STREAM as u32
                    };
                    let protocol = if hints_ptr.as_u32() != 0 {
                        let p = mem.read_u32(hints_ptr.add(12)).unwrap_or(0);
                        if p == 0 {
                            if socktype == SOCK_DGRAM as u32 { 17 } else { 6 }
                        } else {
                            p
                        }
                    } else if socktype == SOCK_DGRAM as u32 {
                        17
                    } else {
                        6
                    };

                    match resolve_addrinfo_targets(node_str.as_deref(), serv_str.as_deref(), hints_family, ai_flags) {
                        Ok(addrs) => {
                            let mut head = 0u32;
                            let mut tail = 0u32;
                            for sa in addrs.into_iter().take(8) {
                                let (fam, slen, total) = match sa {
                                    SocketAddr::V4(_) => (AF_INET as u32, 16u32, 48u32),
                                    SocketAddr::V6(_) => (AF_INET6 as u32, 28u32, 64u32),
                                };
                                let node_addr = self.alloc_guest_memory(total, 4, mem);
                                if node_addr.as_u32() == 0 {
                                    break;
                                }
                                let sa_addr = node_addr.add(32);
                                mem.write_u32(node_addr, 0)?; // ai_flags
                                mem.write_u32(node_addr.add(4), fam)?;
                                mem.write_u32(node_addr.add(8), socktype)?;
                                mem.write_u32(node_addr.add(12), protocol)?;
                                mem.write_u32(node_addr.add(16), slen)?;
                                mem.write_u32(node_addr.add(20), sa_addr.as_u32())?;
                                mem.write_u32(node_addr.add(24), 0)?; // ai_canonname
                                mem.write_u32(node_addr.add(28), 0)?; // ai_next

                                match sa {
                                    SocketAddr::V4(v4) => {
                                        mem.write_u16(sa_addr, AF_INET as u16)?;
                                        mem.write_u16(sa_addr.add(2), v4.port().to_be())?;
                                        mem.write_bytes(sa_addr.add(4), &v4.ip().octets())?;
                                        mem.write_bytes(sa_addr.add(8), &[0u8; 8])?;
                                    }
                                    SocketAddr::V6(v6) => {
                                        mem.write_u16(sa_addr, AF_INET6 as u16)?;
                                        mem.write_u16(sa_addr.add(2), v6.port().to_be())?;
                                        mem.write_u32(sa_addr.add(4), v6.flowinfo().to_be())?;
                                        mem.write_bytes(sa_addr.add(8), &v6.ip().octets())?;
                                        mem.write_u32(sa_addr.add(24), v6.scope_id())?;
                                    }
                                }

                                if head == 0 {
                                    head = node_addr.as_u32();
                                    tail = node_addr.as_u32();
                                } else {
                                    mem.write_u32(GuestAddr::new(tail).add(28), node_addr.as_u32())?;
                                    tail = node_addr.as_u32();
                                }
                            }
                            if head != 0 {
                                mem.write_u32(res_ptr, head)?;
                                cpu.set_reg(Reg::R0, 0);
                            } else {
                                cpu.set_reg(Reg::R0, 6); // EAI_MEMORY
                            }
                        }
                        Err(eai) => {
                            mem.write_u32(res_ptr, 0)?;
                            cpu.set_reg(Reg::R0, eai);
                        }
                    }
                }
            }

            BionicFuncId::Freeaddrinfo => {
                let mut cur = cpu.reg(Reg::R0);
                for _ in 0..64 {
                    if cur == 0 {
                        break;
                    }
                    let next = mem.read_u32(GuestAddr::new(cur).add(28)).unwrap_or(0);
                    self.free_guest_memory(cur);
                    cur = next;
                }
                cpu.set_reg(Reg::R0, 0);
            }

            BionicFuncId::Getnameinfo => {
                // getnameinfo(sa, salen, host, hostlen, serv, servlen, flags)
                let sa_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let salen = cpu.reg(Reg::R1);
                let host_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let hostlen = cpu.reg(Reg::R3);
                let serv_ptr = GuestAddr::new(mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0));
                let servlen = mem.read_u32(GuestAddr::new(cpu.sp()).add(4)).unwrap_or(0);

                match read_guest_sockaddr(mem, sa_ptr, salen)? {
                    Some(sa) => {
                        let ip_str = sa.ip().to_string();
                        if host_ptr.as_u32() != 0 && hostlen > 0 {
                            let bytes = ip_str.as_bytes();
                            let n = bytes.len().min((hostlen as usize).saturating_sub(1));
                            mem.write_bytes(host_ptr, &bytes[..n])?;
                            mem.write_u8(host_ptr.add(n as u32), 0)?;
                        }
                        let port_str = sa.port().to_string();
                        if serv_ptr.as_u32() != 0 && servlen > 0 {
                            let bytes = port_str.as_bytes();
                            let n = bytes.len().min((servlen as usize).saturating_sub(1));
                            mem.write_bytes(serv_ptr, &bytes[..n])?;
                            mem.write_u8(serv_ptr.add(n as u32), 0)?;
                        }
                        cpu.set_reg(Reg::R0, 0);
                    }
                    None => cpu.set_reg(Reg::R0, 11), // EAI_AGAIN
                }
            }

            BionicFuncId::Gethostbyname => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if name_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let host = Self::read_c_string(mem, name_ptr)?;
                    let ipv4 = if let Ok(v4) = host.parse::<Ipv4Addr>() {
                        Some(v4.octets())
                    } else if host.eq_ignore_ascii_case("localhost") {
                        Some([127, 0, 0, 1])
                    } else {
                        (host.as_str(), 0u16)
                            .to_socket_addrs()
                            .ok()
                            .and_then(|mut it| {
                                it.find_map(|sa| match sa.ip() {
                                    IpAddr::V4(v4) => Some(v4.octets()),
                                    _ => None,
                                })
                            })
                    };
                    if let Some(octets) = ipv4 {
                        let ptr = self.write_guest_hostent(mem, &host, octets)?;
                        cpu.set_reg(Reg::R0, ptr);
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }

            BionicFuncId::GethostbynameR => {
                // gethostbyname_r(name, ret, buf, buflen, result, h_errnop)
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let ret_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let buflen = cpu.reg(Reg::R3) as usize;
                let sp = GuestAddr::new(cpu.sp());
                let result_ptr = GuestAddr::new(mem.read_u32(sp).unwrap_or(0));
                let h_errnop = GuestAddr::new(mem.read_u32(sp.add(4)).unwrap_or(0));

                let mut resolved_ip = None;
                let mut host_str = String::new();
                if name_ptr.as_u32() != 0 {
                    host_str = Self::read_c_string(mem, name_ptr)?;
                    resolved_ip = if let Ok(v4) = host_str.parse::<Ipv4Addr>() {
                        Some(v4.octets())
                    } else if host_str.eq_ignore_ascii_case("localhost") {
                        Some([127, 0, 0, 1])
                    } else {
                        (host_str.as_str(), 0u16)
                            .to_socket_addrs()
                            .ok()
                            .and_then(|mut it| {
                                it.find_map(|sa| match sa.ip() {
                                    IpAddr::V4(v4) => Some(v4.octets()),
                                    _ => None,
                                })
                            })
                    };
                }

                if let Some(ip) = resolved_ip
                    && ret_ptr.as_u32() != 0
                    && buf_ptr.as_u32() != 0
                    && buflen >= 16 + host_str.len() + 1
                {
                    let list_ptr = buf_ptr;
                    let aliases_ptr = buf_ptr.add(8);
                    let ip_ptr = buf_ptr.add(12);
                    let name_out = buf_ptr.add(16);
                    mem.write_u32(list_ptr, ip_ptr.as_u32())?;
                    mem.write_u32(list_ptr.add(4), 0)?;
                    mem.write_u32(aliases_ptr, 0)?;
                    mem.write_bytes(ip_ptr, &ip)?;
                    mem.write_bytes(name_out, host_str.as_bytes())?;
                    mem.write_u8(name_out.add(host_str.len() as u32), 0)?;

                    mem.write_u32(ret_ptr, name_out.as_u32())?;
                    mem.write_u32(ret_ptr.add(4), aliases_ptr.as_u32())?;
                    mem.write_u32(ret_ptr.add(8), AF_INET as u32)?;
                    mem.write_u32(ret_ptr.add(12), 4)?;
                    mem.write_u32(ret_ptr.add(16), list_ptr.as_u32())?;
                    if result_ptr.as_u32() != 0 {
                        mem.write_u32(result_ptr, ret_ptr.as_u32())?;
                    }
                    if h_errnop.as_u32() != 0 {
                        mem.write_u32(h_errnop, 0)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    if result_ptr.as_u32() != 0 {
                        mem.write_u32(result_ptr, 0)?;
                    }
                    if h_errnop.as_u32() != 0 {
                        mem.write_u32(h_errnop, 1)?; // HOST_NOT_FOUND
                    }
                    cpu.set_reg(Reg::R0, 2); // ENOENT
                }
            }

            // ── Stage 60: network interface enumeration ────────────────────
            BionicFuncId::Getifaddrs => {
                // getifaddrs(ifap) -> -1 (ENOTSUP stub — no interfaces in DBT context)
                let ifap_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if ifap_ptr.as_u32() != 0 {
                    mem.write_u32(ifap_ptr, 0)?; // *ifap = NULL
                }
                cpu.set_reg(Reg::R0, u32::MAX); // -1 ENOTSUP
            }

            BionicFuncId::Freeifaddrs => {
                // freeifaddrs(ifa) -> void (no-op)
                cpu.set_reg(Reg::R0, 0);
            }

            // ── Stage 60: process group / session ─────────────────────────
            BionicFuncId::Setsid => {
                // setsid() -> pid (stub: return guest pid)
                cpu.set_reg(Reg::R0, self.pid);
            }

            BionicFuncId::Getpgrp => {
                // getpgrp() -> pid
                cpu.set_reg(Reg::R0, self.pid);
            }

            BionicFuncId::Setpgid => {
                // setpgid(pid, pgid) -> 0
                cpu.set_reg(Reg::R0, 0);
            }
            // ── Stage 61: POSIX File System & Directory APIs ─────────────
            BionicFuncId::Open => {
                // open(path, flags, mode) -> fd or -1
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let flags = cpu.reg(Reg::R1);
                if path_ptr.as_u32() != 0 {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    match self.vfs.open(&path, flags) {
                        Ok(fd) => cpu.set_reg(Reg::R0, fd),
                        Err(_) => cpu.set_reg(Reg::R0, u32::MAX),
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }

            BionicFuncId::Openat => {
                // openat(dirfd, path, flags, mode) -> fd or -1
                let dirfd = cpu.reg(Reg::R0) as i32;
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let flags = cpu.reg(Reg::R2);
                if path_ptr.as_u32() != 0 {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    match self.vfs.openat(dirfd, &path, flags) {
                        Ok(fd) => cpu.set_reg(Reg::R0, fd),
                        Err(_) => cpu.set_reg(Reg::R0, u32::MAX),
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }

            BionicFuncId::Lseek => {
                // lseek(fd, offset, whence) -> new offset or -1
                let fd = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32 as i64;
                let whence = cpu.reg(Reg::R2) as i32;
                match self.vfs.seek(fd, offset, whence) {
                    Ok(new_pos) => cpu.set_reg(Reg::R0, new_pos as u32),
                    Err(_) => cpu.set_reg(Reg::R0, u32::MAX),
                }
            }

            BionicFuncId::Lseek64 => {
                // lseek64(fd, offset64, whence) -> new offset64 or -1
                let fd = cpu.reg(Reg::R0);
                let (offset, whence) = if cpu.reg(Reg::R3) <= 2 {
                    let lo = cpu.reg(Reg::R1) as u64;
                    let hi = cpu.reg(Reg::R2) as u64;
                    ((lo | (hi << 32)) as i64, cpu.reg(Reg::R3) as i32)
                } else {
                    let lo = cpu.reg(Reg::R2) as u64;
                    let hi = cpu.reg(Reg::R3) as u64;
                    let sp = GuestAddr::new(cpu.sp());
                    let w = mem.read_u32(sp).unwrap_or(0) as i32;
                    ((lo | (hi << 32)) as i64, w)
                };
                match self.vfs.seek(fd, offset, whence) {
                    Ok(new_pos) => {
                        cpu.set_reg(Reg::R0, new_pos as u32);
                        cpu.set_reg(Reg::R1, (new_pos >> 32) as u32);
                    }
                    Err(_) => {
                        cpu.set_reg(Reg::R0, u32::MAX);
                        cpu.set_reg(Reg::R1, u32::MAX);
                    }
                }
            }

            BionicFuncId::Stat | BionicFuncId::Stat64 | BionicFuncId::Lstat | BionicFuncId::Lstat64 => {
                // stat/stat64/lstat/lstat64(path, buf) -> 0 or -1
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let buf_ptr  = GuestAddr::new(cpu.reg(Reg::R1));
                if path_ptr.as_u32() != 0 && buf_ptr.as_u32() != 0 {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    match self.vfs.stat64(&path) {
                        Ok(st) => {
                            st.write_to_memory(mem, buf_ptr)?;
                            cpu.set_reg(Reg::R0, 0);
                        }
                        Err(_) => {
                            cpu.set_reg(Reg::R0, u32::MAX);
                        }
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }

            BionicFuncId::Fstat | BionicFuncId::Fstat64 => {
                // fstat/fstat64(fd, buf) -> 0 or -1
                let fd = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if buf_ptr.as_u32() != 0 {
                    match self.vfs.fstat64(fd) {
                        Ok(st) => {
                            st.write_to_memory(mem, buf_ptr)?;
                            cpu.set_reg(Reg::R0, 0);
                        }
                        Err(_) => {
                            cpu.set_reg(Reg::R0, u32::MAX);
                        }
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }

            BionicFuncId::Fstatat => {
                // fstatat(dirfd, path, buf, flags) -> 0 or -1
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let buf_ptr  = GuestAddr::new(cpu.reg(Reg::R2));
                if path_ptr.as_u32() != 0 && buf_ptr.as_u32() != 0 {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    match self.vfs.stat64(&path) {
                        Ok(st) => {
                            st.write_to_memory(mem, buf_ptr)?;
                            cpu.set_reg(Reg::R0, 0);
                        }
                        Err(_) => {
                            cpu.set_reg(Reg::R0, u32::MAX);
                        }
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }

            BionicFuncId::Access => {
                // access(path, mode) -> 0 or -1
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if path_ptr.as_u32() != 0 {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    let resolved = self.vfs.resolve_path(&path);
                    let exists = if self.vfs.host_data_path(&resolved).is_some() {
                        self.vfs.exists(&path)
                    } else {
                        self.vfs.get_file(&path).is_some()
                            || path.starts_with("/proc")
                            || path.starts_with("/sys")
                            || path.starts_with("/system")
                            || path.starts_with("/data")
                    };
                    cpu.set_reg(Reg::R0, if exists { 0 } else { u32::MAX });
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }

            BionicFuncId::Faccessat => {
                // faccessat(dirfd, path, mode, flags) -> 0 or -1
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if path_ptr.as_u32() != 0 {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    let resolved = self.vfs.resolve_path(&path);
                    let exists = if self.vfs.host_data_path(&resolved).is_some() {
                        self.vfs.exists(&path)
                    } else {
                        self.vfs.get_file(&path).is_some()
                            || path.starts_with("/proc")
                            || path.starts_with("/sys")
                            || path.starts_with("/system")
                            || path.starts_with("/data")
                    };
                    cpu.set_reg(Reg::R0, if exists { 0 } else { u32::MAX });
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }

            BionicFuncId::Mkdir | BionicFuncId::Mkdirat => {
                // mkdir(path, mode) / mkdirat(dirfd, path, mode) -> 0 or -1
                let (dirfd, path_ptr) = if func_id == BionicFuncId::Mkdir {
                    (0, GuestAddr::new(cpu.reg(Reg::R0)))
                } else {
                    (cpu.reg(Reg::R0) as i32, GuestAddr::new(cpu.reg(Reg::R1)))
                };
                if path_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let mut path = Self::read_c_string(mem, path_ptr)?;
                    if func_id == BionicFuncId::Mkdirat {
                        path = self.vfs.resolve_at_path(dirfd, &path);
                    }
                    let resolved = self.vfs.resolve_path(&path);
                    if self.vfs.host_data_path(&resolved).is_some() {
                        match self.vfs.mkdir_app_dir(&path) {
                            Ok(()) => cpu.set_reg(Reg::R0, 0),
                            Err(errno) => {
                                self.write_errno(mem, (-errno) as u32);
                                cpu.set_reg(Reg::R0, u32::MAX);
                            }
                        }
                    } else {
                        // System directories are virtual and need no host entry.
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }

            BionicFuncId::Unlink | BionicFuncId::Unlinkat => {
                // unlink(path) / unlinkat(dirfd, path, flags) -> 0 or -1
                let (dirfd, path_ptr) = if func_id == BionicFuncId::Unlink {
                    (0, GuestAddr::new(cpu.reg(Reg::R0)))
                } else {
                    (cpu.reg(Reg::R0) as i32, GuestAddr::new(cpu.reg(Reg::R1)))
                };
                if path_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let mut path = Self::read_c_string(mem, path_ptr)?;
                    if func_id == BionicFuncId::Unlinkat {
                        path = self.vfs.resolve_at_path(dirfd, &path);
                    }
                    let resolved = self.vfs.resolve_path(&path);
                    if self.vfs.host_data_path(&resolved).is_some() {
                        match self.vfs.unlink_app_file(&path) {
                            Ok(()) => cpu.set_reg(Reg::R0, 0),
                            Err(errno) => {
                                self.write_errno(mem, (-errno) as u32);
                                cpu.set_reg(Reg::R0, u32::MAX);
                            }
                        }
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }

            BionicFuncId::Getcwd => {
                // getcwd(buf, size) -> buf or NULL
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let size = cpu.reg(Reg::R1) as usize;
                if buf_ptr.as_u32() != 0 && size > self.cwd.len() {
                    let bytes = self.cwd.as_bytes();
                    for (i, b) in bytes.iter().enumerate() {
                        mem.write_u8(buf_ptr.add(i as u32), *b)?;
                    }
                    mem.write_u8(buf_ptr.add(bytes.len() as u32), 0)?;
                    cpu.set_reg(Reg::R0, buf_ptr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }

            BionicFuncId::Chdir => {
                // chdir(path) -> 0 or -1
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if path_ptr.as_u32() != 0 {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    self.cwd = path;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }

            BionicFuncId::Readlink | BionicFuncId::Readlinkat => {
                // readlink(path, buf, bufsiz) / readlinkat(dirfd, path, buf, bufsiz) -> count or -1
                let (path_ptr, buf_ptr, bufsiz) = if func_id == BionicFuncId::Readlinkat {
                    (GuestAddr::new(cpu.reg(Reg::R1)), GuestAddr::new(cpu.reg(Reg::R2)), cpu.reg(Reg::R3) as usize)
                } else {
                    (GuestAddr::new(cpu.reg(Reg::R0)), GuestAddr::new(cpu.reg(Reg::R1)), cpu.reg(Reg::R2) as usize)
                };
                if path_ptr.as_u32() != 0 && buf_ptr.as_u32() != 0 {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    if path == "/proc/self/exe" {
                        let target = b"/system/bin/app_process32";
                        let len = target.len().min(bufsiz);
                        for i in 0..len {
                            mem.write_u8(buf_ptr.add(i as u32), target[i])?;
                        }
                        cpu.set_reg(Reg::R0, len as u32);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }

            BionicFuncId::Rename | BionicFuncId::Renameat => {
                let (old, new) = if func_id == BionicFuncId::Rename {
                    (cpu.reg(Reg::R0), cpu.reg(Reg::R1))
                } else {
                    (cpu.reg(Reg::R1), cpu.reg(Reg::R3))
                };
                if old == 0 || new == 0 {
                    // Retain the existing fallback for unsupported calls.
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let mut from = Self::read_c_string(mem, GuestAddr::new(old))?;
                    let mut to = Self::read_c_string(mem, GuestAddr::new(new))?;
                    if func_id == BionicFuncId::Renameat {
                        from = self.vfs.resolve_at_path(cpu.reg(Reg::R0) as i32, &from);
                        to = self.vfs.resolve_at_path(cpu.reg(Reg::R2) as i32, &to);
                    }
                    match self.vfs.rename_app_file(&from, &to) {
                        Ok(()) => cpu.set_reg(Reg::R0, 0),
                        Err(errno) => {
                            self.write_errno(mem, (-errno) as u32);
                            cpu.set_reg(Reg::R0, u32::MAX);
                        }
                    }
                }
            }

            BionicFuncId::Ftruncate | BionicFuncId::Ftruncate64 => {
                let fd = cpu.reg(Reg::R0);
                let len = cpu.reg(Reg::R1) as usize;
                if let Some(region) = self.vfs.ashmem_regions.get_mut(&fd) {
                    region.size = len;
                    if let Ok(mut lock) = region.data.lock() {
                        lock.resize(len, 0);
                    }
                    region.is_initialized = true;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    match self.vfs.ftruncate(fd, len) {
                        Ok(()) => cpu.set_reg(Reg::R0, 0),
                        Err(errno) => {
                            self.write_errno(mem, (-errno) as u32);
                            cpu.set_reg(Reg::R0, u32::MAX);
                        }
                    }
                }
            }
            // ── Stage 62: Extended libm (Single-precision f32) ───────────
            BionicFuncId::Atanf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.atan(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Asinf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.asin(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Acosf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.acos(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Sinhf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.sinh(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Coshf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.cosh(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Tanhf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.tanh(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Log10f => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.log10(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Log2f => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.log2(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Exp2f => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.exp2(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Fmodf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let y = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R1)), true);
                let res = cpu.sanitize_f32(if y == 0.0 { f32::NAN } else { x % y }, false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Roundf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.round(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Truncf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.trunc(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Hypotf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let y = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R1)), true);
                let res = cpu.sanitize_f32(x.hypot(y), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Copysignf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let y = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R1)), true);
                let res = cpu.sanitize_f32(x.copysign(y), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Cbrtf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.cbrt(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Ldexpf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let exp = cpu.reg(Reg::R1) as i32;
                let res = cpu.sanitize_f32(x * 2.0_f32.powi(exp), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }

            // ── Stage 62: Extended libm (Double-precision f64) ───────────
            BionicFuncId::Atan => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.atan(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Asin => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.asin(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Acos => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.acos(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Sinh => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.sinh(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Cosh => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.cosh(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Tanh => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.tanh(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Log10 => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.log10(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Log2 => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.log2(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Exp2 => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.exp2(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Fmod => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let y_bits = (cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let y = cpu.sanitize_f64(f64::from_bits(y_bits), true);
                let res = cpu.sanitize_f64(if y == 0.0 { f64::NAN } else { x % y }, false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Round => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.round(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Trunc => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.trunc(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Hypot => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let y_bits = (cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let y = cpu.sanitize_f64(f64::from_bits(y_bits), true);
                let res = cpu.sanitize_f64(x.hypot(y), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Copysign => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let y_bits = (cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let y = cpu.sanitize_f64(f64::from_bits(y_bits), true);
                let res = cpu.sanitize_f64(x.copysign(y), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Cbrt => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.cbrt(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Ldexp => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let exp = cpu.reg(Reg::R2) as i32;
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x * 2.0_f64.powi(exp), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }





            // ── Stage 63: Directory enumeration ─────────────────────────────
            BionicFuncId::Opendir => {
                // opendir(const char *name) -> DIR* (guest handle, 0 on error)
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let path = Self::read_c_string(mem, path_ptr).unwrap_or_default();
                // Check if VFS has any entry with this prefix
                let norm = if path.ends_with('/') { path.clone() } else { format!("{}/", path) };
                let exists = self.vfs.list_dir(&norm).is_some()
                    || self.vfs.list_dir(&path).is_some()
                    || path == "/" || path == "/proc" || path == "/sys" || path == "/data";
                if exists {
                    let handle = self.next_dir_handle;
                    self.next_dir_handle += 1;
                    let dir_path = if path.ends_with('/') { path } else { format!("{}/", path) };
                    self.dir_handles.insert(handle, (dir_path, 0));
                    cpu.set_reg(Reg::R0, handle);
                } else {
                    cpu.set_reg(Reg::R0, 0); // NULL = error
                }
            }
            BionicFuncId::Closedir => {
                // closedir(DIR *dirp) -> int (0 ok, -1 err)
                let handle = cpu.reg(Reg::R0);
                if self.dir_handles.remove(&handle).is_some() {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX); // -1
                }
            }
            BionicFuncId::Readdir | BionicFuncId::Readdir64 => {
                // readdir(DIR *dirp) -> struct dirent* (0 at end)
                // We write a 280-byte dirent into a fixed scratch area and return its address.
                // Layout (ARM32 dirent64): ino(8), off(8), reclen(2), type(1), name[256]
                let handle = cpu.reg(Reg::R0);
                if let Some((dir_path, idx)) = self.dir_handles.get_mut(&handle) {
                    let entries = self.vfs.list_dir(dir_path).unwrap_or_default();
                    if *idx < entries.len() {
                        let name = entries[*idx].clone();
                        *idx += 1;
                        // Write dirent into static scratch area: stub_base + 0x1800
                        let dirent_addr = self.stub_base.add(0x1800);
                        // ino = idx as u64
                        let ino: u64 = *idx as u64;
                        mem.write_u32(dirent_addr,               ino as u32)?;
                        mem.write_u32(dirent_addr.add(4),        (ino >> 32) as u32)?;
                        // off = 0
                        mem.write_u32(dirent_addr.add(8),        0)?;
                        mem.write_u32(dirent_addr.add(12),       0)?;
                        // reclen = 280
                        mem.write_u16(dirent_addr.add(16),       280u16)?;
                        // type = 8 (DT_REG) or 4 (DT_DIR) — assume DT_REG for simplicity
                        mem.write_u8(dirent_addr.add(18),        8u8)?;
                        // name (null-terminated)
                        let name_addr = dirent_addr.add(19);
                        let nb = name.as_bytes();
                        let len = nb.len().min(255);
                        for i in 0..len {
                            mem.write_u8(name_addr.add(i as u32), nb[i])?;
                        }
                        mem.write_u8(name_addr.add(len as u32), 0)?;
                        cpu.set_reg(Reg::R0, dirent_addr.as_u32());
                    } else {
                        cpu.set_reg(Reg::R0, 0); // end of directory
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Fdopendir => {
                // fdopendir(int fd) -> DIR*  — we synthesise a path from VFS fd
                let guest_fd = cpu.reg(Reg::R0);
                let path = self.vfs.fd_path(guest_fd).unwrap_or_default();
                if !path.is_empty() {
                    let handle = self.next_dir_handle;
                    self.next_dir_handle += 1;
                    let dir_path = if path.ends_with('/') { path } else { format!("{}/", path) };
                    self.dir_handles.insert(handle, (dir_path, 0));
                    cpu.set_reg(Reg::R0, handle);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Dirfd => {
                // dirfd(DIR *dirp) -> int fd  — return -1 (not backed by real fd)
                cpu.set_reg(Reg::R0, u32::MAX);
            }
            BionicFuncId::Rewinddir => {
                // rewinddir(DIR *dirp) — reset index to 0
                let handle = cpu.reg(Reg::R0);
                if let Some((_, idx)) = self.dir_handles.get_mut(&handle) {
                    *idx = 0;
                }
            }
            BionicFuncId::Telldir => {
                // telldir(DIR *dirp) -> long  — return current index
                let handle = cpu.reg(Reg::R0);
                let pos = self.dir_handles.get(&handle).map(|(_, i)| *i as u32).unwrap_or(0);
                cpu.set_reg(Reg::R0, pos);
            }
            BionicFuncId::Seekdir => {
                // seekdir(DIR *dirp, long loc)
                let handle = cpu.reg(Reg::R0);
                let loc = cpu.reg(Reg::R1) as usize;
                if let Some((_, idx)) = self.dir_handles.get_mut(&handle) {
                    *idx = loc;
                }
            }
            // ── Stage 64: String & Printf family ────────────────────────────

            // printf(fmt, ...) / vprintf(fmt, va_list)
            BionicFuncId::Printf | BionicFuncId::Vprintf => {
                let fmt_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let fmt = Self::read_c_string(mem, fmt_ptr).unwrap_or_default();
                let formatted = if func_id == BionicFuncId::Printf {
                    let args = [cpu.reg(Reg::R1), cpu.reg(Reg::R2), cpu.reg(Reg::R3)];
                    let sp = GuestAddr::new(cpu.reg(Reg::SP));
                    format_c_string_args(&fmt, &args, sp, mem).unwrap_or(fmt)
                } else {
                    let ap = GuestAddr::new(cpu.reg(Reg::R1));
                    format_c_string_args(&fmt, &[], ap, mem).unwrap_or(fmt)
                };
                let len = formatted.len() as u32;
                Self::log_guest_stdio(false, &formatted);
                self.logs.push(LogMessage {
                    priority: 3,
                    tag: "stdout".to_string(),
                    text: formatted,
                });
                cpu.set_reg(Reg::R0, len);
            }

            // fprintf(FILE* stream, fmt, ...) / vfprintf(FILE* stream, fmt, va_list)
            BionicFuncId::Fprintf | BionicFuncId::Vfprintf => {
                let stream = cpu.reg(Reg::R0);
                let fmt_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let fmt = Self::read_c_string(mem, fmt_ptr).unwrap_or_default();
                let formatted = if func_id == BionicFuncId::Fprintf {
                    let args = [cpu.reg(Reg::R2), cpu.reg(Reg::R3)];
                    let sp = GuestAddr::new(cpu.reg(Reg::SP));
                    format_c_string_args(&fmt, &args, sp, mem).unwrap_or(fmt)
                } else {
                    let ap = GuestAddr::new(cpu.reg(Reg::R2));
                    format_c_string_args(&fmt, &[], ap, mem).unwrap_or(fmt)
                };
                let len = formatted.len() as u32;
                if let Some(file) = self.host_file_streams.get_mut(&stream) {
                    use std::io::Write;
                    let _ = file.write_all(formatted.as_bytes());
                } else {
                    let is_err = stream == self.stub_base.add(0x4100).as_u32();
                    Self::log_guest_stdio(is_err, &formatted);
                    self.logs.push(LogMessage {
                        priority: 3,
                        tag: if is_err { "stderr" } else { "stdout" }.to_string(),
                        text: formatted,
                    });
                }
                cpu.set_reg(Reg::R0, len);
            }

            // sscanf(str, fmt, ...) / vsscanf(str, fmt, va_list)
            BionicFuncId::Sscanf | BionicFuncId::Vsscanf => {
                let str_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let fmt_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if str_ptr.as_u32() == 0 || fmt_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    let input = Self::read_c_string_bytes(mem, str_ptr)?;
                    let fmt = Self::read_c_string_bytes(mem, fmt_ptr)?;
                    let r2 = cpu.reg(Reg::R2);
                    let r3 = cpu.reg(Reg::R3);
                    let sp = GuestAddr::new(cpu.reg(Reg::SP));
                    let matched = if func_id == BionicFuncId::Sscanf {
                        let args = [r2, r3];
                        scanf_c_bytes_args(&input, &fmt, &args, sp, mem)?.0
                    } else {
                        scanf_c_bytes_args(&input, &fmt, &[], GuestAddr::new(r2), mem)?.0
                    };
                    cpu.set_reg(Reg::R0, matched as u32);
                }
            }

            // fscanf(FILE* stream, fmt, ...)
            BionicFuncId::Fscanf => {
                let stream = cpu.reg(Reg::R0);
                let fmt_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if fmt_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    let fmt = Self::read_c_string_bytes(mem, fmt_ptr)?;
                    let args = [cpu.reg(Reg::R2), cpu.reg(Reg::R3)];
                    let sp = GuestAddr::new(cpu.reg(Reg::SP));
                    let matched = self.scanf_stream(stream, &fmt, &args, sp, mem)?;
                    cpu.set_reg(Reg::R0, matched as u32);
                }
            }

            // vsprintf(buf, fmt, va_list)
            BionicFuncId::Vsprintf => {
                let buf_ptr  = GuestAddr::new(cpu.reg(Reg::R0));
                let fmt_ptr  = GuestAddr::new(cpu.reg(Reg::R1));
                let ap       = GuestAddr::new(cpu.reg(Reg::R2));
                let fmt = Self::read_c_string(mem, fmt_ptr)?;
                let formatted = format_c_string_args(&fmt, &[], ap, mem)?;
                let bytes = formatted.as_bytes();
                if buf_ptr.as_u32() != 0 {
                    mem.write_bytes(buf_ptr, bytes)?;
                    mem.write_u8(buf_ptr.add(bytes.len() as u32), 0)?;
                }
                cpu.set_reg(Reg::R0, bytes.len() as u32);
            }

            // vsnprintf(buf, size, fmt, va_list)
            BionicFuncId::Vsnprintf => {
                let buf_ptr  = GuestAddr::new(cpu.reg(Reg::R0));
                let size     = cpu.reg(Reg::R1) as usize;
                let fmt_ptr  = GuestAddr::new(cpu.reg(Reg::R2));
                let ap       = GuestAddr::new(cpu.reg(Reg::R3));
                let fmt = Self::read_c_string(mem, fmt_ptr)?;
                let formatted = format_c_string_args(&fmt, &[], ap, mem)?;
                let bytes = formatted.as_bytes();
                if size > 0 && buf_ptr.as_u32() != 0 {
                    let to_write = bytes.len().min(size - 1);
                    mem.write_bytes(buf_ptr, &bytes[..to_write])?;
                    mem.write_u8(buf_ptr.add(to_write as u32), 0)?;
                }
                cpu.set_reg(Reg::R0, bytes.len() as u32);
            }

            // asprintf(char** strp, fmt, ...) / vasprintf(char** strp, fmt, va_list)
            BionicFuncId::Asprintf | BionicFuncId::Vasprintf => {
                let strp_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let fmt_ptr  = GuestAddr::new(cpu.reg(Reg::R1));
                let fmt = Self::read_c_string(mem, fmt_ptr)?;
                let formatted = if func_id == BionicFuncId::Asprintf {
                    let args = [cpu.reg(Reg::R2), cpu.reg(Reg::R3)];
                    let sp = GuestAddr::new(cpu.reg(Reg::SP));
                    format_c_string_args(&fmt, &args, sp, mem)?
                } else {
                    let ap = GuestAddr::new(cpu.reg(Reg::R2));
                    format_c_string_args(&fmt, &[], ap, mem)?
                };
                let bytes = formatted.as_bytes();
                let buf = self.heap_alloc(bytes.len() as u32 + 1);
                if buf.as_u32() != 0 {
                    mem.write_bytes(buf, bytes)?;
                    mem.write_u8(buf.add(bytes.len() as u32), 0)?;
                    if strp_ptr.as_u32() != 0 {
                        mem.write_u32(strp_ptr, buf.as_u32())?;
                    }
                    cpu.set_reg(Reg::R0, bytes.len() as u32);
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX); // -1 on error
                }
            }

            // strtof(str, endptr) → parse f32
            BionicFuncId::Strtof => {
                let s_ptr    = GuestAddr::new(cpu.reg(Reg::R0));
                let endptr   = GuestAddr::new(cpu.reg(Reg::R1));
                let s = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let s_trim = s.trim_start();
                let (val, consumed) = parse_f64_prefix(s_trim);
                if endptr.as_u32() != 0 {
                    let end_addr = if consumed > 0 {
                        let spaces = (s.len() - s_trim.len()) as u32;
                        s_ptr.add(spaces + consumed as u32)
                    } else {
                        s_ptr
                    };
                    mem.write_u32(endptr, end_addr.as_u32())?;
                }
                let vf = val as f32;
                cpu.set_reg(Reg::R0, vf.to_bits());
                cpu.set_s_reg(0, vf);
            }

            // strtod(str, endptr) → parse f64
            BionicFuncId::Strtod | BionicFuncId::Strtold => {
                let s_ptr    = GuestAddr::new(cpu.reg(Reg::R0));
                let endptr   = GuestAddr::new(cpu.reg(Reg::R1));
                let s = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let s_trim = s.trim_start();
                let (val, consumed) = parse_f64_prefix(s_trim);
                if endptr.as_u32() != 0 {
                    let end_addr = if consumed > 0 {
                        let spaces = (s.len() - s_trim.len()) as u32;
                        s_ptr.add(spaces + consumed as u32)
                    } else {
                        s_ptr
                    };
                    mem.write_u32(endptr, end_addr.as_u32())?;
                }
                let bits = val.to_bits();
                cpu.set_reg(Reg::R0, bits as u32);
                cpu.set_reg(Reg::R1, (bits >> 32) as u32);
                cpu.set_d_reg(0, val);
            }

            // strdup(s) → heap-allocate copy
            BionicFuncId::Strdup => {
                let s_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let s = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let bytes = s.as_bytes();
                let buf = self.heap_alloc(bytes.len() as u32 + 1);
                if buf.as_u32() != 0 {
                    for (i, &b) in bytes.iter().enumerate() {
                        mem.write_u8(buf.add(i as u32), b)?;
                    }
                    mem.write_u8(buf.add(bytes.len() as u32), 0)?;
                }
                cpu.set_reg(Reg::R0, buf.as_u32());
            }

            // strndup(s, n) → heap-allocate up to n bytes
            BionicFuncId::Strndup => {
                let s_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let n     = cpu.reg(Reg::R1) as usize;
                let s = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let bytes = s.as_bytes();
                let len = bytes.len().min(n);
                let buf = self.heap_alloc(len as u32 + 1);
                if buf.as_u32() != 0 {
                    for i in 0..len {
                        mem.write_u8(buf.add(i as u32), bytes[i])?;
                    }
                    mem.write_u8(buf.add(len as u32), 0)?;
                }
                cpu.set_reg(Reg::R0, buf.as_u32());
            }

            // strtok(str, delim) / strtok_r(str, delim, saveptr)
            BionicFuncId::Strtok => {
                let str_ptr   = GuestAddr::new(cpu.reg(Reg::R0));
                let delim_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let delim = Self::read_c_string(mem, delim_ptr).unwrap_or_default();
                let cur = if str_ptr.as_u32() != 0 {
                    str_ptr
                } else if let Some(saved) = self.strtok_saved {
                    saved
                } else {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                };
                // Skip leading delimiters
                let s = Self::read_c_string(mem, cur).unwrap_or_default();
                let s_after_lead = s.trim_start_matches(|c: char| delim.contains(c));
                if s_after_lead.is_empty() {
                    self.strtok_saved = None;
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                }
                let lead_skip = (s.len() - s_after_lead.len()) as u32;
                let token_start = cur.add(lead_skip);
                let token_len = s_after_lead.find(|c: char| delim.contains(c)).unwrap_or(s_after_lead.len());
                if token_len < s_after_lead.len() {
                    mem.write_u8(token_start.add(token_len as u32), 0)?;
                    self.strtok_saved = Some(token_start.add(token_len as u32 + 1));
                } else {
                    self.strtok_saved = None;
                }
                cpu.set_reg(Reg::R0, token_start.as_u32());
            }

            BionicFuncId::StrtokR => {
                let str_ptr    = GuestAddr::new(cpu.reg(Reg::R0));
                let delim_ptr  = GuestAddr::new(cpu.reg(Reg::R1));
                let saveptr    = GuestAddr::new(cpu.reg(Reg::R2));
                let delim = Self::read_c_string(mem, delim_ptr).unwrap_or_default();
                let saved_val = if saveptr.as_u32() != 0 { mem.read_u32(saveptr).unwrap_or(0) } else { 0 };
                let cur = if str_ptr.as_u32() != 0 {
                    str_ptr
                } else if saved_val != 0 {
                    GuestAddr::new(saved_val)
                } else {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                };
                let s = Self::read_c_string(mem, cur).unwrap_or_default();
                let s_after_lead = s.trim_start_matches(|c: char| delim.contains(c));
                if s_after_lead.is_empty() {
                    if saveptr.as_u32() != 0 {
                        mem.write_u32(saveptr, 0)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                }
                let lead_skip = (s.len() - s_after_lead.len()) as u32;
                let token_start = cur.add(lead_skip);
                let token_len = s_after_lead.find(|c: char| delim.contains(c)).unwrap_or(s_after_lead.len());
                if token_len < s_after_lead.len() {
                    mem.write_u8(token_start.add(token_len as u32), 0)?;
                    if saveptr.as_u32() != 0 {
                        mem.write_u32(saveptr, token_start.add(token_len as u32 + 1).as_u32())?;
                    }
                } else {
                    if saveptr.as_u32() != 0 {
                        mem.write_u32(saveptr, 0)?;
                    }
                }
                cpu.set_reg(Reg::R0, token_start.as_u32());
            }

            // strpbrk(s, accept) → pointer to first char in s that is in accept, or NULL
            BionicFuncId::Strpbrk => {
                let s_ptr      = GuestAddr::new(cpu.reg(Reg::R0));
                let accept_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let s      = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let accept = Self::read_c_string(mem, accept_ptr).unwrap_or_default();
                if let Some(pos) = s.find(|c: char| accept.contains(c)) {
                    cpu.set_reg(Reg::R0, s_ptr.add(pos as u32).as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }

            // strcspn(s, reject) → length of prefix not containing any char in reject
            BionicFuncId::Strcspn => {
                let s_ptr      = GuestAddr::new(cpu.reg(Reg::R0));
                let reject_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let s      = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let reject = Self::read_c_string(mem, reject_ptr).unwrap_or_default();
                let span = s.find(|c: char| reject.contains(c)).unwrap_or(s.len());
                cpu.set_reg(Reg::R0, span as u32);
            }

            // strspn(s, accept) → length of prefix containing only chars in accept
            BionicFuncId::Strspn => {
                let s_ptr      = GuestAddr::new(cpu.reg(Reg::R0));
                let accept_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let s      = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let accept = Self::read_c_string(mem, accept_ptr).unwrap_or_default();
                let span = s.find(|c: char| !accept.contains(c)).unwrap_or(s.len());
                cpu.set_reg(Reg::R0, span as u32);
            }

            // memmem(haystack, haystacklen, needle, needlelen) → pointer or NULL
            BionicFuncId::Memmem => {
                let hay_ptr  = GuestAddr::new(cpu.reg(Reg::R0));
                let hay_len  = cpu.reg(Reg::R1) as usize;
                let ndl_ptr  = GuestAddr::new(cpu.reg(Reg::R2));
                let ndl_len  = cpu.reg(Reg::R3) as usize;
                if ndl_len == 0 {
                    cpu.set_reg(Reg::R0, hay_ptr.as_u32());
                } else if hay_len < ndl_len {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let mut hay = vec![0u8; hay_len];
                    for i in 0..hay_len {
                        hay[i] = mem.read_u8(hay_ptr.add(i as u32)).unwrap_or(0);
                    }
                    let mut ndl = vec![0u8; ndl_len];
                    for i in 0..ndl_len {
                        ndl[i] = mem.read_u8(ndl_ptr.add(i as u32)).unwrap_or(0);
                    }
                    if let Some(pos) = hay.windows(ndl_len).position(|w| w == ndl.as_slice()) {
                        cpu.set_reg(Reg::R0, hay_ptr.add(pos as u32).as_u32());
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }
            // ── Stage 65: Character Classification & Locale / Wide-Char ────
            BionicFuncId::Isalnum => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_alphanumeric() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Isalpha => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_alphabetic() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Isblank => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { let b = c as u8; b == b' ' || b == b'\t' } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Iscntrl => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_control() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Isdigit => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_digit() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Isgraph => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_graphic() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Islower => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_lowercase() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Isprint => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { let b = c as u8; b.is_ascii_graphic() || b == b' ' } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Ispunct => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_punctuation() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Isspace => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_whitespace() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Isupper => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_uppercase() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Isxdigit => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = if (0..=255).contains(&c) { (c as u8).is_ascii_hexdigit() } else { false };
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Tolower => {
                let c = cpu.reg(Reg::R0) as i32;
                let res = if (0..=255).contains(&c) { (c as u8).to_ascii_lowercase() as u32 } else { c as u32 };
                cpu.set_reg(Reg::R0, res);
            }
            BionicFuncId::Toupper => {
                let c = cpu.reg(Reg::R0) as i32;
                let res = if (0..=255).contains(&c) { (c as u8).to_ascii_uppercase() as u32 } else { c as u32 };
                cpu.set_reg(Reg::R0, res);
            }
            BionicFuncId::Isascii => {
                let c = cpu.reg(Reg::R0) as i32;
                let ok = (0..=127).contains(&c);
                cpu.set_reg(Reg::R0, if ok { 1 } else { 0 });
            }
            BionicFuncId::Toascii => {
                let c = cpu.reg(Reg::R0);
                cpu.set_reg(Reg::R0, c & 0x7F);
            }
            BionicFuncId::Setlocale => {
                let locale_addr = self.stub_base.add(0x3D00);
                cpu.set_reg(Reg::R0, locale_addr.as_u32());
            }
            BionicFuncId::Localeconv => {
                let lconv_addr = self.stub_base.add(0x3D40);
                cpu.set_reg(Reg::R0, lconv_addr.as_u32());
            }
            BionicFuncId::Mbstowcs => {
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_ptr  = GuestAddr::new(cpu.reg(Reg::R1));
                let n        = cpu.reg(Reg::R2) as usize;
                let s = Self::read_c_string(mem, src_ptr).unwrap_or_default();
                let chars: Vec<u32> = s.chars().map(|c| c as u32).collect();
                if dest_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, chars.len() as u32);
                } else {
                    let to_write = chars.len().min(n);
                    for i in 0..to_write {
                        mem.write_u32(dest_ptr.add((i * 4) as u32), chars[i])?;
                    }
                    if to_write < n {
                        mem.write_u32(dest_ptr.add((to_write * 4) as u32), 0)?;
                    }
                    cpu.set_reg(Reg::R0, to_write as u32);
                }
            }
            BionicFuncId::Wcstombs => {
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_ptr  = GuestAddr::new(cpu.reg(Reg::R1));
                let n        = cpu.reg(Reg::R2) as usize;
                let mut wchars = Vec::new();
                let mut i = 0u32;
                loop {
                    let wc = mem.read_u32(src_ptr.add(i * 4)).unwrap_or(0);
                    if wc == 0 { break; }
                    wchars.push(wc);
                    i += 1;
                }
                let mut bytes = Vec::new();
                for wc in wchars {
                    if let Some(ch) = char::from_u32(wc) {
                        let mut buf = [0u8; 4];
                        bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    } else {
                        bytes.push(b'?');
                    }
                }
                if dest_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, bytes.len() as u32);
                } else {
                    let to_write = bytes.len().min(n);
                    for j in 0..to_write {
                        mem.write_u8(dest_ptr.add(j as u32), bytes[j])?;
                    }
                    if to_write < n {
                        mem.write_u8(dest_ptr.add(to_write as u32), 0)?;
                    }
                    cpu.set_reg(Reg::R0, to_write as u32);
                }
            }
            BionicFuncId::Mbtowc => {
                let pwc_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let s_ptr   = GuestAddr::new(cpu.reg(Reg::R1));
                let n       = cpu.reg(Reg::R2) as usize;
                if s_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else if n == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let b = mem.read_u8(s_ptr)?;
                    if b == 0 {
                        if pwc_ptr.as_u32() != 0 {
                            mem.write_u32(pwc_ptr, 0)?;
                        }
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        if pwc_ptr.as_u32() != 0 {
                            mem.write_u32(pwc_ptr, b as u32)?;
                        }
                        cpu.set_reg(Reg::R0, 1);
                    }
                }
            }
            BionicFuncId::Wctomb => {
                let s_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let wc    = cpu.reg(Reg::R1);
                if s_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else if wc == 0 {
                    mem.write_u8(s_ptr, 0)?;
                    cpu.set_reg(Reg::R0, 1);
                } else if let Some(ch) = char::from_u32(wc) {
                    let mut buf = [0u8; 4];
                    let enc = ch.encode_utf8(&mut buf).as_bytes();
                    for (i, &b) in enc.iter().enumerate() {
                        mem.write_u8(s_ptr.add(i as u32), b)?;
                    }
                    cpu.set_reg(Reg::R0, enc.len() as u32);
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::Wcslen => {
                let s_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let mut len = 0u32;
                loop {
                    let wc = mem.read_u32(s_ptr.add(len * 4)).unwrap_or(0);
                    if wc == 0 { break; }
                    len += 1;
                }
                cpu.set_reg(Reg::R0, len);
            }
            BionicFuncId::Wcscpy => {
                let dest_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let src_ptr  = GuestAddr::new(cpu.reg(Reg::R1));
                let mut i = 0u32;
                loop {
                    let wc = mem.read_u32(src_ptr.add(i * 4)).unwrap_or(0);
                    mem.write_u32(dest_ptr.add(i * 4), wc)?;
                    if wc == 0 { break; }
                    i += 1;
                }
                cpu.set_reg(Reg::R0, dest_ptr.as_u32());
            }
            BionicFuncId::Wcscmp => {
                let s1_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let s2_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mut i = 0u32;
                let res = loop {
                    let c1 = mem.read_u32(s1_ptr.add(i * 4)).unwrap_or(0);
                    let c2 = mem.read_u32(s2_ptr.add(i * 4)).unwrap_or(0);
                    if c1 != c2 || c1 == 0 {
                        break (c1 as i32) - (c2 as i32);
                    }
                    i += 1;
                };
                cpu.set_reg(Reg::R0, res as u32);
            }
            // ── Stage 66: Time & Date APIs ─────────────────────────────────
            BionicFuncId::Time => {
                let tloc = GuestAddr::new(cpu.reg(Reg::R0));
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as u32;
                if tloc.as_u32() != 0 {
                    mem.write_u32(tloc, now)?;
                }
                cpu.set_reg(Reg::R0, now);
            }
            BionicFuncId::Difftime => {
                let t1 = cpu.reg(Reg::R0) as i64;
                let t0 = cpu.reg(Reg::R1) as i64;
                let diff = (t1 - t0) as f64;
                let bits = diff.to_bits();
                cpu.set_reg(Reg::R0, bits as u32);
                cpu.set_reg(Reg::R1, (bits >> 32) as u32);
                cpu.set_d_reg(0, diff);
            }
            BionicFuncId::Clock => {
                let elapsed = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_micros() as u32;
                cpu.set_reg(Reg::R0, elapsed);
            }
            BionicFuncId::Times => {
                let buf = GuestAddr::new(cpu.reg(Reg::R0));
                let elapsed = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u32;
                if buf.as_u32() != 0 {
                    mem.write_u32(buf, elapsed / 2)?;
                    mem.write_u32(buf.add(4), elapsed / 4)?;
                    mem.write_u32(buf.add(8), 0)?;
                    mem.write_u32(buf.add(12), 0)?;
                }
                cpu.set_reg(Reg::R0, elapsed);
            }
            BionicFuncId::Gmtime | BionicFuncId::GmtimeR => {
                let time_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let out_ptr = if func_id == BionicFuncId::GmtimeR {
                    GuestAddr::new(cpu.reg(Reg::R1))
                } else {
                    self.stub_base.add(0xB80)
                };
                let secs = if time_ptr.as_u32() != 0 {
                    mem.read_u32(time_ptr).unwrap_or(0) as i64
                } else {
                    0
                };
                let (sec, min, hour, mday, mon, year, wday, yday) = secs_to_tm(secs);
                write_tm_struct(mem, out_ptr, sec, min, hour, mday, mon, year, wday, yday, 0)?;
                cpu.set_reg(Reg::R0, out_ptr.as_u32());
            }
            BionicFuncId::Localtime | BionicFuncId::LocaltimeR => {
                let time_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let out_ptr = if func_id == BionicFuncId::LocaltimeR {
                    GuestAddr::new(cpu.reg(Reg::R1))
                } else {
                    self.stub_base.add(0xBC0)
                };
                let secs = if time_ptr.as_u32() != 0 {
                    mem.read_u32(time_ptr).unwrap_or(0) as i64
                } else {
                    0
                };
                let (sec, min, hour, mday, mon, year, wday, yday) = secs_to_tm(secs);
                write_tm_struct(mem, out_ptr, sec, min, hour, mday, mon, year, wday, yday, 0)?;
                cpu.set_reg(Reg::R0, out_ptr.as_u32());
            }
            BionicFuncId::Mktime => {
                let tm_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if tm_ptr.as_u32() != 0 {
                    let sec  = mem.read_u32(tm_ptr)? as i32;
                    let min  = mem.read_u32(tm_ptr.add(4))? as i32;
                    let hour = mem.read_u32(tm_ptr.add(8))? as i32;
                    let mday = mem.read_u32(tm_ptr.add(12))? as i32;
                    let mon  = mem.read_u32(tm_ptr.add(16))? as i32;
                    let year = mem.read_u32(tm_ptr.add(20))? as i32;
                    let secs = tm_to_secs(year, mon, mday, hour, min, sec);
                    let (s, mi, h, md, mo, y, wd, yd) = secs_to_tm(secs);
                    write_tm_struct(mem, tm_ptr, s, mi, h, md, mo, y, wd, yd, 0)?;
                    cpu.set_reg(Reg::R0, secs as u32);
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::Asctime | BionicFuncId::AsctimeR => {
                let tm_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let out_ptr = if func_id == BionicFuncId::AsctimeR {
                    GuestAddr::new(cpu.reg(Reg::R1))
                } else {
                    self.stub_base.add(0xC00)
                };
                if tm_ptr.as_u32() != 0 && out_ptr.as_u32() != 0 {
                    let sec  = mem.read_u32(tm_ptr).unwrap_or(0);
                    let min  = mem.read_u32(tm_ptr.add(4)).unwrap_or(0);
                    let hour = mem.read_u32(tm_ptr.add(8)).unwrap_or(0);
                    let mday = mem.read_u32(tm_ptr.add(12)).unwrap_or(1);
                    let mon  = mem.read_u32(tm_ptr.add(16)).unwrap_or(0);
                    let year = mem.read_u32(tm_ptr.add(20)).unwrap_or(70) + 1900;
                    let wday = mem.read_u32(tm_ptr.add(24)).unwrap_or(0);
                    let days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
                    let mons = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
                    let day_str = days.get(wday as usize % 7).unwrap_or(&"Sun");
                    let mon_str = mons.get(mon as usize % 12).unwrap_or(&"Jan");
                    let s = format!("{} {} {:2} {:02}:{:02}:{:02} {}\n", day_str, mon_str, mday, hour, min, sec, year);
                    let bytes = s.as_bytes();
                    for (i, &b) in bytes.iter().enumerate() {
                        mem.write_u8(out_ptr.add(i as u32), b)?;
                    }
                    mem.write_u8(out_ptr.add(bytes.len() as u32), 0)?;
                    cpu.set_reg(Reg::R0, out_ptr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Ctime | BionicFuncId::CtimeR => {
                let time_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let out_ptr = if func_id == BionicFuncId::CtimeR {
                    GuestAddr::new(cpu.reg(Reg::R1))
                } else {
                    self.stub_base.add(0xC00)
                };
                if time_ptr.as_u32() != 0 && out_ptr.as_u32() != 0 {
                    let secs = mem.read_u32(time_ptr).unwrap_or(0) as i64;
                    let (sec, min, hour, mday, mon, year_since_1900, wday, _) = secs_to_tm(secs);
                    let year = year_since_1900 + 1900;
                    let days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
                    let mons = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
                    let day_str = days.get(wday as usize % 7).unwrap_or(&"Sun");
                    let mon_str = mons.get(mon as usize % 12).unwrap_or(&"Jan");
                    let s = format!("{} {} {:2} {:02}:{:02}:{:02} {}\n", day_str, mon_str, mday, hour, min, sec, year);
                    let bytes = s.as_bytes();
                    for (i, &b) in bytes.iter().enumerate() {
                        mem.write_u8(out_ptr.add(i as u32), b)?;
                    }
                    mem.write_u8(out_ptr.add(bytes.len() as u32), 0)?;
                    cpu.set_reg(Reg::R0, out_ptr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Strftime => {
                let s_ptr   = GuestAddr::new(cpu.reg(Reg::R0));
                let max     = cpu.reg(Reg::R1) as usize;
                let fmt_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let tm_ptr  = GuestAddr::new(cpu.reg(Reg::R3));
                let fmt = Self::read_c_string(mem, fmt_ptr).unwrap_or_default();
                if tm_ptr.as_u32() == 0 || s_ptr.as_u32() == 0 || max == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let sec  = mem.read_u32(tm_ptr).unwrap_or(0);
                    let min  = mem.read_u32(tm_ptr.add(4)).unwrap_or(0);
                    let hour = mem.read_u32(tm_ptr.add(8)).unwrap_or(0);
                    let mday = mem.read_u32(tm_ptr.add(12)).unwrap_or(1);
                    let mon  = mem.read_u32(tm_ptr.add(16)).unwrap_or(0);
                    let year = mem.read_u32(tm_ptr.add(20)).unwrap_or(70) + 1900;
                    let wday = mem.read_u32(tm_ptr.add(24)).unwrap_or(0);
                    let yday = mem.read_u32(tm_ptr.add(28)).unwrap_or(0);
                    let days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
                    let mons = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
                    let day_str = days.get(wday as usize % 7).unwrap_or(&"Sun");
                    let mon_str = mons.get(mon as usize % 12).unwrap_or(&"Jan");

                    let mut out = String::new();
                    let mut chars = fmt.chars().peekable();
                    while let Some(c) = chars.next() {
                        if c == '%' {
                            match chars.next() {
                                Some('Y') => out.push_str(&format!("{:04}", year)),
                                Some('y') => out.push_str(&format!("{:02}", year % 100)),
                                Some('m') => out.push_str(&format!("{:02}", mon + 1)),
                                Some('d') => out.push_str(&format!("{:02}", mday)),
                                Some('e') => out.push_str(&format!("{:2}", mday)),
                                Some('H') => out.push_str(&format!("{:02}", hour)),
                                Some('M') => out.push_str(&format!("{:02}", min)),
                                Some('S') => out.push_str(&format!("{:02}", sec)),
                                Some('F') => out.push_str(&format!("{:04}-{:02}-{:02}", year, mon + 1, mday)),
                                Some('T') => out.push_str(&format!("{:02}:{:02}:{:02}", hour, min, sec)),
                                Some('R') => out.push_str(&format!("{:02}:{:02}", hour, min)),
                                Some('a') => out.push_str(day_str),
                                Some('b') | Some('h') => out.push_str(mon_str),
                                Some('j') => out.push_str(&format!("{:03}", yday + 1)),
                                Some('w') => out.push_str(&format!("{}", wday)),
                                Some('u') => out.push_str(&format!("{}", if wday == 0 { 7 } else { wday })),
                                Some('%') => out.push('%'),
                                Some(other) => { out.push('%'); out.push(other); }
                                None => out.push('%'),
                            }
                        } else {
                            out.push(c);
                        }
                    }

                    let bytes = out.as_bytes();
                    if bytes.len() < max {
                        for (i, &b) in bytes.iter().enumerate() {
                            mem.write_u8(s_ptr.add(i as u32), b)?;
                        }
                        mem.write_u8(s_ptr.add(bytes.len() as u32), 0)?;
                        cpu.set_reg(Reg::R0, bytes.len() as u32);
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }
            BionicFuncId::Strptime => {
                let s_ptr   = GuestAddr::new(cpu.reg(Reg::R0));
                let fmt_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let tm_ptr  = GuestAddr::new(cpu.reg(Reg::R2));
                let s = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let fmt = Self::read_c_string(mem, fmt_ptr).unwrap_or_default();
                let consumed = parse_strptime_simple(&s, &fmt, mem, tm_ptr);
                if consumed > 0 {
                    cpu.set_reg(Reg::R0, s_ptr.add(consumed as u32).as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            // ── Stage 67: Memory-Mapped I/O APIs ───────────────────────────
            BionicFuncId::Mmap | BionicFuncId::Mmap64 => {
                let req_addr = cpu.reg(Reg::R0);
                let len      = cpu.reg(Reg::R1) as usize;
                let prot     = cpu.reg(Reg::R2);
                let _flags   = cpu.reg(Reg::R3);
                let sp       = GuestAddr::new(cpu.reg(Reg::SP));
                let fd       = if sp.as_u32() >= 0x1000 { mem.read_u32(sp).unwrap_or(u32::MAX) } else { u32::MAX };

                if len == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX); // MAP_FAILED
                } else if let Some(aligned_len) = len.checked_add(0xFFF).map(|v| v & !0xFFF) {
                    let map_addr = if req_addr != 0 {
                        Some(GuestAddr::new(req_addr))
                    } else if let Ok(len_u32) = u32::try_from(aligned_len) {
                        self.alloc_mmap_bytes(len_u32, 0x1000, true)
                    } else {
                        None
                    };

                    if let Some(map_addr) = map_addr {
                        let _ = mem.commit_range(map_addr, aligned_len);
                        let _ = mem.mprotect(map_addr, aligned_len, prot);

                        if let Some(ashmem) = self.vfs.ashmem_regions.get(&fd) {
                            if let Ok(lock) = ashmem.data.lock() {
                                let copy_len = aligned_len.min(lock.len());
                                if copy_len > 0 {
                                    let _ = mem.write_bytes(map_addr, &lock[..copy_len]);
                                }
                            }
                        }

                        self.mmap_regions.insert(map_addr.as_u32(), aligned_len);
                        cpu.set_reg(Reg::R0, map_addr.as_u32());
                    } else {
                        self.write_errno(mem, 12); // ENOMEM
                        cpu.set_reg(Reg::R0, u32::MAX); // MAP_FAILED
                    }
                } else {
                    self.write_errno(mem, 12); // ENOMEM
                    cpu.set_reg(Reg::R0, u32::MAX); // MAP_FAILED
                }
            }
            BionicFuncId::Munmap => {
                let addr = cpu.reg(Reg::R0);
                let len = cpu.reg(Reg::R1) as usize;
                if addr != 0 && len > 0 {
                    let aligned_len = (len + 0xFFF) & !0xFFF;
                    let _ = mem.mprotect(GuestAddr::new(addr), aligned_len, walzer32_core::PROT_NONE);
                }
                self.mmap_regions.remove(&addr);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Madvise => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Msync => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Mremap => {
                let old_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let old_size = cpu.reg(Reg::R1) as usize;
                let new_size = cpu.reg(Reg::R2) as usize;
                if old_addr.as_u32() == 0 || new_size == 0 {
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else if new_size <= old_size {
                    self.mmap_regions.insert(old_addr.as_u32(), new_size);
                    cpu.set_reg(Reg::R0, old_addr.as_u32());
                } else if let Some(aligned_new) = new_size.checked_add(0xFFF).map(|v| v & !0xFFF) {
                    let new_addr = u32::try_from(aligned_new)
                        .ok()
                        .and_then(|n| self.alloc_mmap_bytes(n, 0x1000, true));
                    if let Some(new_addr) = new_addr {
                        let _ = mem.commit_range(new_addr, aligned_new);
                        let _ = mem.mprotect(new_addr, aligned_new, 0x3);
                        let copy_len = old_size.min(new_size);
                        let mut buf = vec![0u8; copy_len];
                        if mem.read_bytes(old_addr, &mut buf).is_ok() {
                            let _ = mem.write_bytes(new_addr, &buf);
                        }
                        self.mmap_regions.remove(&old_addr.as_u32());
                        self.mmap_regions.insert(new_addr.as_u32(), aligned_new);
                        cpu.set_reg(Reg::R0, new_addr.as_u32());
                    } else {
                        self.write_errno(mem, 12); // ENOMEM
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                } else {
                    self.write_errno(mem, 12); // ENOMEM
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::Mlock | BionicFuncId::Munlock | BionicFuncId::Mlockall | BionicFuncId::Munlockall => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Mincore => {
                let _addr    = GuestAddr::new(cpu.reg(Reg::R0));
                let length   = cpu.reg(Reg::R1) as usize;
                let vec_ptr  = GuestAddr::new(cpu.reg(Reg::R2));
                if vec_ptr.as_u32() != 0 {
                    let pages = (length + 4095) / 4096;
                    for i in 0..pages {
                        let _ = mem.write_u8(vec_ptr.add(i as u32), 1);
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }

            // Dynamic Linker inspection (Stage 68)
            BionicFuncId::Dladdr | BionicFuncId::Dladdr1 => {
                let query_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let info_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if func_id == BionicFuncId::Dladdr1 {
                    let extra_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                    if extra_ptr.as_u32() != 0 {
                        let _ = mem.write_u32(extra_ptr, 0);
                    }
                }

                if info_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else if let Some(lib) = self.dso_registry.find_by_pc(query_addr) {
                    let fname = lib.soname.as_deref().unwrap_or("libapp.so");
                    let fbase = lib.load_base.as_u32();

                    let mut best_sym: Option<(&str, GuestAddr)> = None;
                    for (sym_name, &sym_addr) in &lib.symbols {
                        if sym_addr <= query_addr {
                            match best_sym {
                                Some((_, best_addr)) if sym_addr > best_addr => {
                                    best_sym = Some((sym_name.as_str(), sym_addr));
                                }
                                None => {
                                    best_sym = Some((sym_name.as_str(), sym_addr));
                                }
                                _ => {}
                            }
                        }
                    }

                    let mut fname_bytes = fname.as_bytes().to_vec();
                    fname_bytes.push(0);
                    let fname_buf = self.stub_base.add(0xD00);
                    mem.write_bytes(fname_buf, &fname_bytes)?;

                    let (dli_sname, dli_saddr) = if let Some((sname, saddr)) = best_sym {
                        let mut sname_bytes = sname.as_bytes().to_vec();
                        sname_bytes.push(0);
                        let sname_buf = self.stub_base.add(0xE00);
                        mem.write_bytes(sname_buf, &sname_bytes)?;
                        (sname_buf.as_u32(), saddr.as_u32())
                    } else {
                        (0, 0)
                    };

                    mem.write_u32(info_ptr, fname_buf.as_u32())?;
                    mem.write_u32(info_ptr.add(4), fbase)?;
                    mem.write_u32(info_ptr.add(8), dli_sname)?;
                    mem.write_u32(info_ptr.add(12), dli_saddr)?;

                    cpu.set_reg(Reg::R0, 1);
                } else {
                    let mut found_sym: Option<(&str, GuestAddr)> = None;
                    for (name, &saddr) in &self.symbol_table {
                        if saddr == query_addr {
                            found_sym = Some((name.as_str(), saddr));
                            break;
                        }
                    }

                    if let Some((sname, saddr)) = found_sym {
                        let fname_buf = self.stub_base.add(0xD00);
                        mem.write_bytes(fname_buf, b"libc.so\0")?;

                        let sname_buf = self.stub_base.add(0xE00);
                        let mut sname_bytes = sname.as_bytes().to_vec();
                        sname_bytes.push(0);
                        mem.write_bytes(sname_buf, &sname_bytes)?;

                        mem.write_u32(info_ptr, fname_buf.as_u32())?;
                        mem.write_u32(info_ptr.add(4), self.stub_base.as_u32())?;
                        mem.write_u32(info_ptr.add(8), sname_buf.as_u32())?;
                        mem.write_u32(info_ptr.add(12), saddr.as_u32())?;

                        cpu.set_reg(Reg::R0, 1);
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }

            // Android Log & Assertion Extensions (Stage 68)
            BionicFuncId::AndroidLogAssert => {
                let cond_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let tag_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let fmt_addr = GuestAddr::new(cpu.reg(Reg::R2));

                let cond = if cond_addr.as_u32() != 0 {
                    Self::read_c_string(mem, cond_addr).unwrap_or_default()
                } else {
                    String::new()
                };
                let tag = if tag_addr.as_u32() != 0 {
                    Self::read_c_string(mem, tag_addr).unwrap_or_else(|_| "assertion".to_string())
                } else {
                    "assertion".to_string()
                };
                let fmt = if fmt_addr.as_u32() != 0 {
                    Self::read_c_string(mem, fmt_addr).unwrap_or_default()
                } else {
                    String::new()
                };

                let text = if !cond.is_empty() && !fmt.is_empty() {
                    format!("{}: {}", cond, fmt)
                } else if !cond.is_empty() {
                    format!("assertion \"{}\" failed", cond)
                } else {
                    fmt
                };

                self.logs.push(LogMessage {
                    priority: 7, // ANDROID_LOG_FATAL
                    tag,
                    text,
                });

                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AndroidLogBufPrint => {
                let _buf_id = cpu.reg(Reg::R0);
                let prio = cpu.reg(Reg::R1);
                let tag_addr = GuestAddr::new(cpu.reg(Reg::R2));
                let fmt_addr = GuestAddr::new(cpu.reg(Reg::R3));

                let tag = Self::read_c_string(mem, tag_addr).unwrap_or_default();
                let fmt = Self::read_c_string(mem, fmt_addr).unwrap_or_default();

                self.logs.push(LogMessage {
                    priority: prio,
                    tag,
                    text: fmt,
                });

                cpu.set_reg(Reg::R0, 1);
            }
            BionicFuncId::AndroidLogBufWrite => {
                let _buf_id = cpu.reg(Reg::R0);
                let prio = cpu.reg(Reg::R1);
                let tag_addr = GuestAddr::new(cpu.reg(Reg::R2));
                let text_addr = GuestAddr::new(cpu.reg(Reg::R3));

                let tag = Self::read_c_string(mem, tag_addr).unwrap_or_default();
                let text = Self::read_c_string(mem, text_addr).unwrap_or_default();

                #[cfg(target_os = "android")]
                {
                    if let (Ok(c_tag), Ok(c_text)) = (std::ffi::CString::new(tag.as_bytes()), std::ffi::CString::new(text.as_bytes())) {
                        unsafe {
                            __android_log_print(prio as i32, c_tag.as_ptr(), b"%s\0".as_ptr() as *const _, c_text.as_ptr());
                        }
                    }
                }
                #[cfg(not(target_os = "android"))]
                {
                    eprintln!("[GuestLog] [{}] {}", tag, text);
                }

                self.logs.push(LogMessage {
                    priority: prio,
                    tag,
                    text,
                });

                cpu.set_reg(Reg::R0, 1);
            }
            BionicFuncId::AndroidLogVprint => {
                let prio = cpu.reg(Reg::R0);
                let tag_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let fmt_addr = GuestAddr::new(cpu.reg(Reg::R2));
                let _ap = cpu.reg(Reg::R3);

                let tag = Self::read_c_string(mem, tag_addr).unwrap_or_default();
                let fmt = Self::read_c_string(mem, fmt_addr).unwrap_or_default();

                self.logs.push(LogMessage {
                    priority: prio,
                    tag,
                    text: fmt,
                });

                cpu.set_reg(Reg::R0, 1);
            }
            BionicFuncId::AndroidLogIsLoggable => {
                let prio = cpu.reg(Reg::R0);
                let _tag_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let def_prio = cpu.reg(Reg::R2);

                let is_loggable = if prio >= def_prio { 1 } else { 0 };
                cpu.set_reg(Reg::R0, is_loggable);
            }
            BionicFuncId::Assert => {
                let file_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let line = cpu.reg(Reg::R1);
                let msg_addr = GuestAddr::new(cpu.reg(Reg::R2));

                let file = Self::read_c_string(mem, file_addr).unwrap_or_default();
                let msg = Self::read_c_string(mem, msg_addr).unwrap_or_default();

                let full_msg = format!("{}:{}: assertion failed: {}", file, line, msg);
                #[cfg(target_os = "android")]
                unsafe {
                    let tag = b"Walzer32Assert\0".as_ptr() as *const std::os::raw::c_char;
                    if let Ok(c_msg) = std::ffi::CString::new(full_msg.as_bytes()) {
                        __android_log_print(6, tag, b"%s\0".as_ptr() as *const _, c_msg.as_ptr());
                    }
                }
                #[cfg(not(target_os = "android"))]
                eprintln!("[Walzer32Assert] {}", full_msg);

                self.logs.push(LogMessage {
                    priority: 7, // ANDROID_LOG_FATAL
                    tag: "assert".to_string(),
                    text: full_msg,
                });

                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Assert2 => {
                let file_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let line = cpu.reg(Reg::R1);
                let func_addr = GuestAddr::new(cpu.reg(Reg::R2));
                let msg_addr = GuestAddr::new(cpu.reg(Reg::R3));

                let file = Self::read_c_string(mem, file_addr).unwrap_or_default();
                let func = Self::read_c_string(mem, func_addr).unwrap_or_default();
                let msg = Self::read_c_string(mem, msg_addr).unwrap_or_default();

                let full_msg = format!("{}:{}: {}: assertion failed: {}", file, line, func, msg);
                #[cfg(target_os = "android")]
                unsafe {
                    let tag = b"Walzer32Assert\0".as_ptr() as *const std::os::raw::c_char;
                    if let Ok(c_msg) = std::ffi::CString::new(full_msg.as_bytes()) {
                        __android_log_print(6, tag, b"%s\0".as_ptr() as *const _, c_msg.as_ptr());
                    }
                }
                #[cfg(not(target_os = "android"))]
                eprintln!("[Walzer32Assert] {}", full_msg);

                self.logs.push(LogMessage {
                    priority: 7, // ANDROID_LOG_FATAL
                    tag: "assert".to_string(),
                    text: full_msg,
                });

                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Errno => {
                cpu.set_reg(Reg::R0, self.stub_base.add(0x3820).as_u32());
            }
            BionicFuncId::Fwrite => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let size = cpu.reg(Reg::R1) as usize;
                let nmemb = cpu.reg(Reg::R2) as usize;
                let stream = cpu.reg(Reg::R3);
                let total_opt = size.checked_mul(nmemb);
                if ptr.as_u32() == 0 || size == 0 || nmemb == 0 || total_opt.is_none() {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let total = total_opt.unwrap();
                    if let Some(file) = self.host_file_streams.get_mut(&stream) {
                        use std::io::Write;
                        let mut buf = vec![0u8; total];
                        if mem.read_bytes(ptr, &mut buf).is_ok() {
                            let mut written = 0usize;
                            while written < total {
                                match file.write(&buf[written..]) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => written += n,
                                }
                            }
                            cpu.set_reg(Reg::R0, (written / size) as u32);
                        } else {
                            cpu.set_reg(Reg::R0, 0);
                        }
                    } else if self.vfs_file_streams.contains_key(&stream) {
                        // Read-only VFS stream cannot be written
                        cpu.set_reg(Reg::R0, 0);
                    } else if stream == self.stub_base.add(0x4100).as_u32()
                        || stream == self.stub_base.add(0x4080).as_u32()
                    {
                        let mut buf = vec![0u8; total.min(4096)];
                        let _ = mem.read_bytes(ptr, &mut buf);
                        let text = String::from_utf8_lossy(&buf);
                        Self::log_guest_stdio(stream == self.stub_base.add(0x4100).as_u32(), &text);
                        cpu.set_reg(Reg::R0, nmemb as u32);
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }
            BionicFuncId::Fopen => {
                let path_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let mode_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let path = Self::read_c_string(mem, path_addr).unwrap_or_default();
                let mode = Self::read_c_string(mem, mode_addr).unwrap_or_else(|_| "r".to_string());
                let is_readonly = !mode.contains('+') && !mode.contains('w') && !mode.contains('a');
                if path.starts_with("/dev/") || path.ends_with(".log") || path.is_empty() {
                    cpu.set_reg(Reg::R0, self.stub_base.add(0x4080).as_u32());
                } else if path == "/proc/self/maps" || (is_readonly && self.vfs.get_file(&path).is_some()) {
                    let content = self.vfs.get_file(&path).unwrap_or_else(||
                        std::sync::Arc::new(self.vfs.generate_proc_maps(&[]).into_bytes())
                    );
                    let handle = self.alloc_stdio_stream(mem, &mode)?;
                    if handle != 0 {
                        self.vfs_file_streams.insert(handle, (content, 0));
                    }
                    cpu.set_reg(Reg::R0, handle);
                } else {
                    let mut opts = std::fs::OpenOptions::new();
                    if mode.contains('+') {
                        opts.read(true).write(true);
                    } else if mode.contains('w') {
                        opts.write(true).create(true).truncate(true);
                    } else if mode.contains('a') {
                        opts.append(true).create(true);
                    } else {
                        opts.read(true);
                    }
                    match opts.open(self.vfs.host_open_path(&path)) {
                        Ok(f) => {
                            let handle = self.alloc_stdio_stream(mem, &mode)?;
                            if handle != 0 {
                                self.host_file_streams.insert(handle, f);
                            }
                            eprintln!("Walzer32 Bionic: fopen('{}', '{}') -> 0x{:08x}", path, mode, handle);
                            cpu.set_reg(Reg::R0, handle);
                        }
                        Err(e) => {
                            eprintln!("Walzer32 Bionic: fopen('{}', '{}') failed: {}", path, mode, e);
                            cpu.set_reg(Reg::R0, 0);
                        }
                    }
                }
            }
            BionicFuncId::Fclose => {
                let stream = cpu.reg(Reg::R0);
                let closed_host = self.host_file_streams.remove(&stream).is_some();
                let closed_vfs = self.vfs_file_streams.remove(&stream).is_some();
                if closed_host || closed_vfs {
                    self.free_guest_memory(stream);
                }
                let is_std = stream == self.stub_base.add(0x4080).as_u32()
                    || stream == self.stub_base.add(0x4100).as_u32();
                cpu.set_reg(
                    Reg::R0,
                    if closed_host || closed_vfs || is_std { 0 } else { u32::MAX },
                );
            }
            BionicFuncId::Fflush | BionicFuncId::Clearerr => {
                let stream = cpu.reg(Reg::R0);
                if let Some(file) = self.host_file_streams.get_mut(&stream) {
                    use std::io::Write;
                    let _ = file.flush();
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Fread => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let size = cpu.reg(Reg::R1) as usize;
                let nmemb = cpu.reg(Reg::R2) as usize;
                let stream = cpu.reg(Reg::R3);
                let total_opt = size.checked_mul(nmemb);
                if ptr.as_u32() == 0 || size == 0 || nmemb == 0 || total_opt.is_none() {
                    cpu.set_reg(Reg::R0, 0);
                } else if let Some((bytes, pos)) = self.vfs_file_streams.get_mut(&stream) {
                    let total = total_opt.unwrap();
                    let avail = bytes.len().saturating_sub(*pos);
                    let to_read = total.min(avail);
                    if to_read > 0 && mem.write_bytes(ptr, &bytes[*pos..*pos + to_read]).is_ok() {
                        *pos += to_read;
                        cpu.set_reg(Reg::R0, (to_read / size) as u32);
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else if let Some(file) = self.host_file_streams.get_mut(&stream) {
                    use std::io::Read;
                    let total = total_opt.unwrap();
                    let mut buf = vec![0u8; total];
                    match file.read(&mut buf) {
                        Ok(bytes_read) => {
                            if mem.write_bytes(ptr, &buf[..bytes_read]).is_ok() {
                                cpu.set_reg(Reg::R0, (bytes_read / size) as u32);
                            } else {
                                cpu.set_reg(Reg::R0, 0);
                            }
                        }
                        Err(_) => {
                            cpu.set_reg(Reg::R0, 0);
                        }
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Fseek => {
                let stream = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32 as i64;
                let whence = cpu.reg(Reg::R2) as i32;
                if let Some((bytes, pos)) = self.vfs_file_streams.get_mut(&stream) {
                    let new_pos = match whence {
                        0 => Some(offset),
                        1 => (*pos as i64).checked_add(offset),
                        2 => (bytes.len() as i64).checked_add(offset),
                        _ => None,
                    };
                    if let Some(p) = new_pos.filter(|&p| p >= 0) {
                        *pos = p as usize;
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                    }
                } else if let Some(file) = self.host_file_streams.get_mut(&stream) {
                    use std::io::{Seek, SeekFrom};
                    let seek_from = match whence {
                        0 => (offset >= 0).then_some(SeekFrom::Start(offset as u64)),
                        1 => Some(SeekFrom::Current(offset)),
                        2 => Some(SeekFrom::End(offset)),
                        _ => None,
                    };
                    match seek_from.and_then(|sf| file.seek(sf).ok()) {
                        Some(_) => cpu.set_reg(Reg::R0, 0),
                        None => cpu.set_reg(Reg::R0, u32::MAX),
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::Ftell => {
                let stream = cpu.reg(Reg::R0);
                if let Some((_, pos)) = self.vfs_file_streams.get(&stream) {
                    cpu.set_reg(Reg::R0, *pos as u32);
                } else if let Some(file) = self.host_file_streams.get_mut(&stream) {
                    use std::io::Seek;
                    match file.stream_position() {
                        Ok(pos) => cpu.set_reg(Reg::R0, pos as u32),
                        Err(_) => cpu.set_reg(Reg::R0, u32::MAX),
                    }
                } else {
                    cpu.set_reg(Reg::R0, u32::MAX);
                }
            }
            BionicFuncId::Fgetc => {
                let stream = cpu.reg(Reg::R0);
                let val = self.read_stream_byte(stream).map_or(0xFFFF_FFFF, |b| b as u32);
                cpu.set_reg(Reg::R0, val);
            }
            BionicFuncId::Fgets => {
                let s_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let size = cpu.reg(Reg::R1) as i32;
                let stream = cpu.reg(Reg::R2);
                if s_addr.as_u32() == 0 || size <= 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else if size == 1 {
                    mem.write_u8(s_addr, 0)?;
                    cpu.set_reg(Reg::R0, s_addr.as_u32());
                } else {
                    let max_bytes = (size - 1) as usize;
                    let mut buf = Vec::with_capacity(max_bytes.min(256));
                    while buf.len() < max_bytes {
                        let Some(b) = self.read_stream_byte(stream) else {
                            break;
                        };
                        buf.push(b);
                        if b == b'\n' {
                            break;
                        }
                    }
                    if buf.is_empty() {
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        mem.write_bytes(s_addr, &buf)?;
                        mem.write_u8(s_addr.add(buf.len() as u32), 0)?;
                        cpu.set_reg(Reg::R0, s_addr.as_u32());
                    }
                }
            }
            BionicFuncId::Fputc => {
                let c = cpu.reg(Reg::R0) as u8;
                cpu.set_reg(Reg::R0, c as u32);
            }
            BionicFuncId::Fputs => {
                let str_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let stream = cpu.reg(Reg::R1);
                if str_addr.as_u32() != 0 {
                    if let Ok(s) = Self::read_c_string(mem, str_addr) {
                        Self::log_guest_stdio(stream == self.stub_base.add(0x4100).as_u32(), &s);
                    }
                }
                cpu.set_reg(Reg::R0, 1);
            }
            BionicFuncId::Puts => {
                let str_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let s = Self::read_c_string(mem, str_addr).unwrap_or_default();
                Self::log_guest_stdio(false, &s);
                cpu.set_reg(Reg::R0, 1);
            }
            BionicFuncId::Valloc => {
                let size = cpu.reg(Reg::R0);
                let ptr = self.alloc_guest_memory(size, 4096, mem);
                cpu.set_reg(Reg::R0, ptr.as_u32());
            }
            BionicFuncId::Memchr => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let val = (cpu.reg(Reg::R1) & 0xFF) as u8;
                let n = cpu.reg(Reg::R2) as usize;
                let mut found_addr = 0u32;
                for i in 0..n {
                    if mem.read_u8(ptr.add(i as u32))? == val {
                        found_addr = ptr.add(i as u32).as_u32();
                        break;
                    }
                }
                cpu.set_reg(Reg::R0, found_addr);
            }
            BionicFuncId::Mkstemp => {
                let tmpl_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if tmpl_ptr.as_u32() == 0 {
                    self.write_errno(mem, 22);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    let mut tmpl = Self::read_c_string(mem, tmpl_ptr)?;
                    if let Some(pos) = tmpl.rfind("XXXXXX") {
                        self.rng_seed = self.rng_seed.wrapping_mul(1664525).wrapping_add(1013904223);
                        let suffix = format!("{:06x}", self.rng_seed & 0x00FF_FFFF);
                        tmpl.replace_range(pos..pos + 6, &suffix);
                        mem.write_bytes(tmpl_ptr, tmpl.as_bytes())?;
                        mem.write_u8(tmpl_ptr.add(tmpl.len() as u32), 0)?;
                    }
                    self.vfs.register_file(&tmpl, Vec::new());
                    let fd = self.vfs.open(&tmpl, 2).unwrap_or_else(|_| self.alloc_guest_fd());
                    cpu.set_reg(Reg::R0, fd);
                }
            }
            BionicFuncId::Sleep => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Arc4random => {
                let val = (self.rng_seed.wrapping_mul(1103515245).wrapping_add(12345)) ^ 0x5A5A5A5A;
                self.rng_seed = self.rng_seed.wrapping_add(1);
                cpu.set_reg(Reg::R0, val);
            }
            BionicFuncId::Lrand48 => {
                let val = (self.rng_seed.wrapping_mul(214013).wrapping_add(2531011)) & 0x7FFF_FFFF;
                self.rng_seed = self.rng_seed.wrapping_add(1);
                cpu.set_reg(Reg::R0, val);
            }
            BionicFuncId::Srand48 => {}
            BionicFuncId::Strcasecmp => {
                let s1_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let s2_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let s1 = Self::read_c_string(mem, s1_addr).unwrap_or_default();
                let s2 = Self::read_c_string(mem, s2_addr).unwrap_or_default();
                let res = s1.to_ascii_lowercase().cmp(&s2.to_ascii_lowercase()) as i32;
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::Strncasecmp => {
                let s1_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let s2_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;
                let s1 = Self::read_c_string(mem, s1_addr).unwrap_or_default();
                let s2 = Self::read_c_string(mem, s2_addr).unwrap_or_default();
                let s1_sub: String = s1.chars().take(n).collect();
                let s2_sub: String = s2.chars().take(n).collect();
                let res = s1_sub.to_ascii_lowercase().cmp(&s2_sub.to_ascii_lowercase()) as i32;
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::Bcopy => {
                let src = GuestAddr::new(cpu.reg(Reg::R0));
                let dst = GuestAddr::new(cpu.reg(Reg::R1));
                let n = cpu.reg(Reg::R2) as usize;
                let mut buf = vec![0u8; n];
                mem.read_bytes(src, &mut buf)?;
                mem.write_bytes(dst, &buf)?;
            }
            BionicFuncId::ObjcInitCxxException => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::CxaAllocateException => {
                let size = cpu.reg(Reg::R0);
                let ptr = self.alloc_guest_memory(size + 64, 8, mem);
                cpu.set_reg(Reg::R0, ptr.as_u32());
            }
            BionicFuncId::GxxPersonalityV0 => {
                cpu.set_reg(Reg::R0, 8);
            }
            BionicFuncId::CxaCallUnexpected => {
                eprintln!("[Walzer32] __cxa_call_unexpected called");
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Crc32 => {
                let crc = cpu.reg(Reg::R0);
                let buf_ptr = cpu.reg(Reg::R1);
                let len = cpu.reg(Reg::R2) as usize;
                if buf_ptr == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else if len == 0 {
                    cpu.set_reg(Reg::R0, crc);
                } else {
                    let mut data = vec![0u8; len.min(64 * 1024 * 1024)];
                    mem.read_bytes(GuestAddr::new(buf_ptr), &mut data)?;
                    cpu.set_reg(Reg::R0, crate::bionic_zlib::crc32_update(crc, &data));
                }
            }
            BionicFuncId::Adler32 => {
                let adler = cpu.reg(Reg::R0);
                let buf_ptr = cpu.reg(Reg::R1);
                let len = cpu.reg(Reg::R2) as usize;
                if buf_ptr == 0 {
                    cpu.set_reg(Reg::R0, 1);
                } else if len == 0 {
                    cpu.set_reg(Reg::R0, adler);
                } else {
                    let mut data = vec![0u8; len.min(64 * 1024 * 1024)];
                    mem.read_bytes(GuestAddr::new(buf_ptr), &mut data)?;
                    cpu.set_reg(Reg::R0, crate::bionic_zlib::adler32_update(adler, &data));
                }
            }
            BionicFuncId::Uncompress => {
                let dest_ptr = cpu.reg(Reg::R0);
                let dest_len_ptr = cpu.reg(Reg::R1);
                let src_ptr = cpu.reg(Reg::R2);
                let src_len = cpu.reg(Reg::R3) as usize;
                if dest_ptr == 0 || dest_len_ptr == 0 || (src_ptr == 0 && src_len > 0) {
                    cpu.set_reg(Reg::R0, crate::bionic_zlib::Z_STREAM_ERROR as u32);
                } else {
                    let max_out = mem.read_u32(GuestAddr::new(dest_len_ptr))? as usize;
                    let mut src = vec![0u8; src_len.min(64 * 1024 * 1024)];
                    if !src.is_empty() {
                        mem.read_bytes(GuestAddr::new(src_ptr), &mut src)?;
                    }
                    match crate::bionic_zlib::zlib_uncompress(&src, max_out) {
                        Ok(out) => {
                            if !out.is_empty() {
                                mem.write_bytes(GuestAddr::new(dest_ptr), &out)?;
                            }
                            mem.write_u32(GuestAddr::new(dest_len_ptr), out.len() as u32)?;
                            cpu.set_reg(Reg::R0, crate::bionic_zlib::Z_OK as u32);
                        }
                        Err(code) => {
                            cpu.set_reg(Reg::R0, code as u32);
                        }
                    }
                }
            }
            BionicFuncId::Compress | BionicFuncId::Compress2 => {
                let dest_ptr = cpu.reg(Reg::R0);
                let dest_len_ptr = cpu.reg(Reg::R1);
                let src_ptr = cpu.reg(Reg::R2);
                let src_len = cpu.reg(Reg::R3) as usize;
                let level = if matches!(func_id, BionicFuncId::Compress2) {
                    mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(6) as i32
                } else {
                    6
                };
                if dest_ptr == 0 || dest_len_ptr == 0 || (src_ptr == 0 && src_len > 0) {
                    cpu.set_reg(Reg::R0, crate::bionic_zlib::Z_STREAM_ERROR as u32);
                } else {
                    let max_out = mem.read_u32(GuestAddr::new(dest_len_ptr))? as usize;
                    let mut src = vec![0u8; src_len.min(64 * 1024 * 1024)];
                    if !src.is_empty() {
                        mem.read_bytes(GuestAddr::new(src_ptr), &mut src)?;
                    }
                    let compressed = crate::bionic_zlib::zlib_compress(&src, level);
                    if compressed.len() > max_out {
                        cpu.set_reg(Reg::R0, crate::bionic_zlib::Z_BUF_ERROR as u32);
                    } else {
                        if !compressed.is_empty() {
                            mem.write_bytes(GuestAddr::new(dest_ptr), &compressed)?;
                        }
                        mem.write_u32(GuestAddr::new(dest_len_ptr), compressed.len() as u32)?;
                        cpu.set_reg(Reg::R0, crate::bionic_zlib::Z_OK as u32);
                    }
                }
            }
            BionicFuncId::CompressBound => {
                let src_len = cpu.reg(Reg::R0);
                cpu.set_reg(Reg::R0, crate::bionic_zlib::compress_bound(src_len));
            }
            BionicFuncId::InflateInit | BionicFuncId::InflateInit2 => {
                let strm_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let window_bits = if matches!(func_id, BionicFuncId::InflateInit2) {
                    cpu.reg(Reg::R1) as i32
                } else {
                    15
                };
                if strm_addr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, crate::bionic_zlib::Z_STREAM_ERROR as u32);
                } else {
                    match crate::bionic_zlib::ZlibInflateStream::new(window_bits) {
                        Ok(stream) => {
                            crate::bionic_zlib::init_guest_zstream_fields(mem, strm_addr)?;
                            self.zlib_inflate_streams.insert(strm_addr.as_u32(), stream);
                            cpu.set_reg(Reg::R0, crate::bionic_zlib::Z_OK as u32);
                        }
                        Err(code) => {
                            cpu.set_reg(Reg::R0, code as u32);
                        }
                    }
                }
            }
            BionicFuncId::Inflate => {
                let strm_ptr = cpu.reg(Reg::R0);
                let flush = cpu.reg(Reg::R1) as i32;
                let res_code = Self::step_zstream_guest(strm_ptr, mem, |in_buf, out_buf| {
                    if let Some(stream) = self.zlib_inflate_streams.get_mut(&strm_ptr) {
                        let (st, cons, writ) = stream.step(in_buf, out_buf, flush);
                        (st, cons, writ, stream.adler)
                    } else {
                        (crate::bionic_zlib::Z_STREAM_ERROR, 0, 0, 1)
                    }
                })?;
                cpu.set_reg(Reg::R0, res_code as u32);
            }
            BionicFuncId::InflateReset => {
                let strm_ptr = cpu.reg(Reg::R0);
                let code = if let Some(stream) = self.zlib_inflate_streams.get_mut(&strm_ptr) {
                    let st = stream.reset();
                    if st == crate::bionic_zlib::Z_OK {
                        crate::bionic_zlib::init_guest_zstream_fields(mem, GuestAddr::new(strm_ptr))?;
                    }
                    st
                } else {
                    crate::bionic_zlib::Z_STREAM_ERROR
                };
                cpu.set_reg(Reg::R0, code as u32);
            }
            BionicFuncId::InflateEnd => {
                let strm_ptr = cpu.reg(Reg::R0);
                let code = if self.zlib_inflate_streams.remove(&strm_ptr).is_some() {
                    let _ = mem.write_u32(
                        GuestAddr::new(strm_ptr).add(crate::bionic_zlib::zstream_off::STATE),
                        0,
                    );
                    crate::bionic_zlib::Z_OK
                } else {
                    crate::bionic_zlib::Z_STREAM_ERROR
                };
                cpu.set_reg(Reg::R0, code as u32);
            }
            BionicFuncId::DeflateInit | BionicFuncId::DeflateInit2 => {
                let strm_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let level = cpu.reg(Reg::R1) as i32;
                let (window_bits, strategy) = if matches!(func_id, BionicFuncId::DeflateInit2) {
                    let wb = cpu.reg(Reg::R3) as i32;
                    let strat = mem.read_u32(GuestAddr::new(cpu.sp()).add(4)).unwrap_or(0) as i32;
                    (wb, strat)
                } else {
                    (15, 0)
                };
                if strm_addr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, crate::bionic_zlib::Z_STREAM_ERROR as u32);
                } else {
                    match crate::bionic_zlib::ZlibDeflateStream::new(level, window_bits, strategy) {
                        Ok(stream) => {
                            crate::bionic_zlib::init_guest_zstream_fields(mem, strm_addr)?;
                            self.zlib_deflate_streams.insert(strm_addr.as_u32(), stream);
                            cpu.set_reg(Reg::R0, crate::bionic_zlib::Z_OK as u32);
                        }
                        Err(code) => {
                            cpu.set_reg(Reg::R0, code as u32);
                        }
                    }
                }
            }
            BionicFuncId::Deflate => {
                let strm_ptr = cpu.reg(Reg::R0);
                let flush = cpu.reg(Reg::R1) as i32;
                let res_code = Self::step_zstream_guest(strm_ptr, mem, |in_buf, out_buf| {
                    if let Some(stream) = self.zlib_deflate_streams.get_mut(&strm_ptr) {
                        let (st, cons, writ) = stream.step(in_buf, out_buf, flush);
                        (st, cons, writ, stream.adler)
                    } else {
                        (crate::bionic_zlib::Z_STREAM_ERROR, 0, 0, 1)
                    }
                })?;
                cpu.set_reg(Reg::R0, res_code as u32);
            }
            BionicFuncId::DeflateReset => {
                let strm_ptr = cpu.reg(Reg::R0);
                let code = if let Some(stream) = self.zlib_deflate_streams.get_mut(&strm_ptr) {
                    let st = stream.reset();
                    if st == crate::bionic_zlib::Z_OK {
                        crate::bionic_zlib::init_guest_zstream_fields(mem, GuestAddr::new(strm_ptr))?;
                    }
                    st
                } else {
                    crate::bionic_zlib::Z_STREAM_ERROR
                };
                cpu.set_reg(Reg::R0, code as u32);
            }
            BionicFuncId::DeflateEnd => {
                let strm_ptr = cpu.reg(Reg::R0);
                let code = if self.zlib_deflate_streams.remove(&strm_ptr).is_some() {
                    let _ = mem.write_u32(
                        GuestAddr::new(strm_ptr).add(crate::bionic_zlib::zstream_off::STATE),
                        0,
                    );
                    crate::bionic_zlib::Z_OK
                } else {
                    crate::bionic_zlib::Z_STREAM_ERROR
                };
                cpu.set_reg(Reg::R0, code as u32);
            }
            BionicFuncId::ExitStub => {
                let retval = cpu.reg(Reg::R0);
                self.pending_blocking_op = Some(BlockingBionicOp::ExitThread { retval });
                cpu.set_reg(Reg::R0, retval);
            }
            BionicFuncId::Rmdir => {
                // rmdir(path) -> 0 or -1. Only empty directories in the app data tree exist.
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if path_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let path = Self::read_c_string(mem, path_ptr)?;
                    let resolved = self.vfs.resolve_path(&path);
                    if self.vfs.host_data_path(&resolved).is_some() {
                        match self.vfs.rmdir_app_dir(&path) {
                            Ok(()) => cpu.set_reg(Reg::R0, 0),
                            Err(errno) => {
                                self.write_errno(mem, (-errno) as u32);
                                cpu.set_reg(Reg::R0, u32::MAX);
                            }
                        }
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }
            BionicFuncId::Utime | BionicFuncId::PthreadSetschedparam => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Fpclassifyd | BionicFuncId::Fpclassifyf => {
                let class = if matches!(func_id, BionicFuncId::Fpclassifyd) {
                    let x = f64::from_bits((cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32));
                    if x.is_nan() { 0x02 } else if x.is_infinite() { 0x01 } else if x == 0.0 { 0x10 } else if x.is_subnormal() { 0x08 } else { 0x04 }
                } else {
                    let x = f32::from_bits(cpu.reg(Reg::R0));
                    if x.is_nan() { 0x02 } else if x.is_infinite() { 0x01 } else if x == 0.0 { 0x10 } else if x.is_subnormal() { 0x08 } else { 0x04 }
                };
                cpu.set_reg(Reg::R0, class);
            }
            BionicFuncId::Isinf => {
                let x = f64::from_bits((cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32));
                let res: i32 = if x.is_infinite() { if x.is_sign_positive() { 1 } else { -1 } } else { 0 };
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::Isinff => {
                let x = f32::from_bits(cpu.reg(Reg::R0));
                let res: i32 = if x.is_infinite() { if x.is_sign_positive() { 1 } else { -1 } } else { 0 };
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::Isnan => {
                let x = f64::from_bits((cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32));
                cpu.set_reg(Reg::R0, u32::from(x.is_nan()));
            }
            BionicFuncId::Isnanf => {
                let x = f32::from_bits(cpu.reg(Reg::R0));
                cpu.set_reg(Reg::R0, u32::from(x.is_nan()));
            }
            BionicFuncId::Rint => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let x = cpu.sanitize_f64(f64::from_bits(x_bits), true);
                let res = cpu.sanitize_f64(x.round_ties_even(), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Rintf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let res = cpu.sanitize_f32(x.round_ties_even(), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Fmaxf => {
                let x = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R0)), true);
                let y = cpu.sanitize_f32(f32::from_bits(cpu.reg(Reg::R1)), true);
                let res = cpu.sanitize_f32(x.max(y), false);
                cpu.set_reg(Reg::R0, res.to_bits());
                cpu.set_s_reg(0, res);
            }
            BionicFuncId::Fmax => {
                let x = cpu.sanitize_f64(f64::from_bits((cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32)), true);
                let y = cpu.sanitize_f64(f64::from_bits((cpu.reg(Reg::R2) as u64) | ((cpu.reg(Reg::R3) as u64) << 32)), true);
                let res = cpu.sanitize_f64(x.max(y), false);
                let res_bits = res.to_bits();
                cpu.set_reg(Reg::R0, res_bits as u32);
                cpu.set_reg(Reg::R1, (res_bits >> 32) as u32);
                cpu.set_d_reg(0, res);
            }
            BionicFuncId::Frexp => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let exp_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let x = f64::from_bits(x_bits);
                let (mantissa, exp) = if x == 0.0 || !x.is_finite() {
                    (x, 0i32)
                } else {
                    let (scaled, shift) = if x.is_subnormal() {
                        (x * ((1u64 << 54) as f64), 54i32)
                    } else {
                        (x, 0i32)
                    };
                    let s_bits = scaled.to_bits();
                    let e_bits = ((s_bits >> 52) & 0x7FF) as i32;
                    let m_bits = (s_bits & 0x800F_FFFF_FFFF_FFFF) | (1022u64 << 52);
                    (f64::from_bits(m_bits), e_bits - 1022 - shift)
                };
                if exp_ptr.as_u32() != 0 {
                    mem.write_u32(exp_ptr, exp as u32)?;
                }
                let m_clean = cpu.sanitize_f64(mantissa, false);
                let m_bits = m_clean.to_bits();
                cpu.set_reg(Reg::R0, m_bits as u32);
                cpu.set_reg(Reg::R1, (m_bits >> 32) as u32);
                cpu.set_d_reg(0, m_clean);
            }
            BionicFuncId::Modf => {
                let x_bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let iptr = GuestAddr::new(cpu.reg(Reg::R2));
                let x = f64::from_bits(x_bits);
                let (int_part, frac_part) = if x.is_nan() {
                    (x, x)
                } else if x.is_infinite() {
                    (x, 0.0_f64.copysign(x))
                } else {
                    let t = x.trunc();
                    (t, (x - t).copysign(x))
                };
                if iptr.as_u32() != 0 {
                    let ib = int_part.to_bits();
                    mem.write_u32(iptr, ib as u32)?;
                    mem.write_u32(iptr.add(4), (ib >> 32) as u32)?;
                }
                let f_clean = cpu.sanitize_f64(frac_part, false);
                let f_bits = f_clean.to_bits();
                cpu.set_reg(Reg::R0, f_bits as u32);
                cpu.set_reg(Reg::R1, (f_bits >> 32) as u32);
                cpu.set_d_reg(0, f_clean);
            }
            BionicFuncId::WideCharStub => {
                cpu.set_reg(Reg::R0, cpu.reg(Reg::R0));
            }
            BionicFuncId::BsdSignal => {
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::Fdopen => {
                cpu.set_reg(Reg::R0, self.stub_base.add(0x4080).as_u32());
            }
            BionicFuncId::Gethostname => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let len = cpu.reg(Reg::R1) as usize;
                let host = b"walzer32-device";
                if name_ptr.as_u32() == 0 || len == 0 {
                    self.write_errno(mem, 22);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else if len <= host.len() {
                    mem.write_bytes(name_ptr, &host[..len - 1])?;
                    mem.write_u8(name_ptr.add((len - 1) as u32), 0)?;
                    self.write_errno(mem, 36); // ENAMETOOLONG
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    mem.write_bytes(name_ptr, host)?;
                    mem.write_u8(name_ptr.add(host.len() as u32), 0)?;
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Gethostbyaddr => {
                let addr_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let len = cpu.reg(Reg::R1);
                let addr_type = cpu.reg(Reg::R2) as i32;
                if addr_ptr.as_u32() != 0 && len == 4 && addr_type == AF_INET {
                    let mut ip = [0u8; 4];
                    mem.read_bytes(addr_ptr, &mut ip)?;
                    let ip_str = Ipv4Addr::from(ip).to_string();
                    let name = if ip == [127, 0, 0, 1] { "localhost" } else { ip_str.as_str() };
                    let hptr = self.write_guest_hostent(mem, name, ip)?;
                    cpu.set_reg(Reg::R0, hptr);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Gzopen => {
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let mut handle_out = 0u32;
                if path_ptr.as_u32() != 0 {
                    if let Ok(path) = Self::read_c_string(mem, path_ptr) {
                        if let Some(raw) = self.read_vfs_or_host_file(&path) {
                            if let Ok(gz) = crate::bionic_zlib::GzStream::from_raw_bytes(raw) {
                                let handle = self.next_gz_handle;
                                self.next_gz_handle = self.next_gz_handle.wrapping_add(0x10);
                                if self.next_gz_handle == 0 {
                                    self.next_gz_handle = 0x7A00_0000;
                                }
                                self.gz_streams.insert(handle, gz);
                                handle_out = handle;
                            }
                        }
                    }
                }
                cpu.set_reg(Reg::R0, handle_out);
            }
            BionicFuncId::Gzread => {
                let handle = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let len = cpu.reg(Reg::R2) as usize;
                let res = if buf_ptr.as_u32() == 0 {
                    -1i32
                } else if let Some(gz) = self.gz_streams.get_mut(&handle) {
                    let data = gz.read(len.min(64 * 1024 * 1024)).to_vec();
                    if !data.is_empty() {
                        mem.write_bytes(buf_ptr, &data)?;
                    }
                    data.len() as i32
                } else {
                    -1i32
                };
                cpu.set_reg(Reg::R0, res as u32);
            }
            BionicFuncId::Gzgets => {
                let handle = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let len = cpu.reg(Reg::R2) as i32;
                let out_ptr = if buf_ptr.as_u32() == 0 || len <= 0 {
                    0u32
                } else if let Some(gz) = self.gz_streams.get_mut(&handle) {
                    if gz.pos >= gz.data.len() {
                        gz.eof = true;
                        0u32
                    } else {
                        let max_chars = (len as usize).saturating_sub(1);
                        let rem = &gz.data[gz.pos..];
                        let take = rem
                            .iter()
                            .position(|&b| b == b'\n')
                            .map(|idx| (idx + 1).min(max_chars))
                            .unwrap_or_else(|| rem.len().min(max_chars));
                        let mut line = rem[..take].to_vec();
                        gz.pos += take;
                        line.push(0);
                        mem.write_bytes(buf_ptr, &line)?;
                        buf_ptr.as_u32()
                    }
                } else {
                    0u32
                };
                cpu.set_reg(Reg::R0, out_ptr);
            }
            BionicFuncId::Gzeof => {
                let handle = cpu.reg(Reg::R0);
                let is_eof = self
                    .gz_streams
                    .get(&handle)
                    .map(|g| g.eof || g.pos >= g.data.len())
                    .unwrap_or(true);
                cpu.set_reg(Reg::R0, u32::from(is_eof));
            }
            BionicFuncId::Gzseek => {
                let handle = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32 as isize;
                let whence = cpu.reg(Reg::R2) as i32;
                let out_pos = if let Some(gz) = self.gz_streams.get_mut(&handle) {
                    let base = match whence {
                        0 => 0isize,                 // SEEK_SET
                        1 => gz.pos as isize,        // SEEK_CUR
                        2 => gz.data.len() as isize, // SEEK_END
                        _ => -1isize,
                    };
                    if base < 0 {
                        -1i32
                    } else {
                        let target = base + offset;
                        if target < 0 {
                            -1i32
                        } else {
                            gz.pos = (target as usize).min(gz.data.len());
                            gz.eof = false;
                            gz.pos as i32
                        }
                    }
                } else {
                    -1i32
                };
                cpu.set_reg(Reg::R0, out_pos as u32);
            }
            BionicFuncId::Gztell => {
                let handle = cpu.reg(Reg::R0);
                let pos = self
                    .gz_streams
                    .get(&handle)
                    .map(|g| g.pos as i32)
                    .unwrap_or(-1);
                cpu.set_reg(Reg::R0, pos as u32);
            }
            BionicFuncId::Gzclose => {
                let handle = cpu.reg(Reg::R0);
                let code = if self.gz_streams.remove(&handle).is_some() {
                    crate::bionic_zlib::Z_OK
                } else {
                    crate::bionic_zlib::Z_STREAM_ERROR
                };
                cpu.set_reg(Reg::R0, code as u32);
            }
        }

        Ok(true)
    }

    fn errnum_to_str(errnum: u32) -> &'static str {
        match errnum {
            0 => "Success",
            1 => "Operation not permitted",
            2 => "No such file or directory",
            9 => "Bad file descriptor",
            11 => "Resource temporarily unavailable",
            12 => "Cannot allocate memory",
            13 => "Permission denied",
            14 => "Bad address",
            16 => "Device or resource busy",
            22 => "Invalid argument",
            _ => "Unknown error",
        }
    }

    pub fn set_thermal_status(&mut self, status: i32) {
        self.thermal_status = status;
    }

    pub fn set_thermal_headroom(&mut self, headroom: f32) {
        self.thermal_headroom = headroom;
    }

    pub fn drain_choreographer_callbacks(&mut self) -> Vec<ChoreographerFrameCallback> {
        std::mem::take(&mut self.choreo_callbacks)
    }

    pub fn set_vsync_period_ns(&mut self, period_ns: i64) {
        self.vsync_period_ns = period_ns;
    }

    pub fn push_sensor_event(&mut self, sensor_type: i32, values: [f32; 3], timestamp_ns: i64) -> usize {
        let mut delivered = 0;
        for queue in self.sensor_queues.values_mut() {
            if queue.enabled_sensors.contains(&sensor_type) {
                queue.events.push_back(RawSensorEvent {
                    sensor_type,
                    timestamp_ns,
                    values,
                });
                delivered += 1;
            }
        }
        delivered
    }

    pub fn trigger_inotify_event(&mut self, path: &str, mask: u32, cookie: u32, name: &str) -> usize {
        let mut triggered = 0;
        for instance in self.inotify_instances.values_mut() {
            for watch in instance.watches.values() {
                if watch.path == path && (watch.mask & mask) != 0 {
                    instance.events.push_back(InotifyEvent {
                        wd: watch.wd,
                        mask,
                        cookie,
                        name: name.to_string(),
                    });
                    triggered += 1;
                }
            }
        }
        triggered
    }

    pub fn register_asset(&mut self, name: &str, data: Vec<u8>) {
        self.asset_store.insert(name.to_string(), data);
    }

    fn lookup_user(uid: u32, default_name: Option<&str>) -> (String, u32, String, String) {
        match uid {
            0 => ("root".to_string(), 0, "/".to_string(), "/system/bin/sh".to_string()),
            1000 => ("system".to_string(), 1000, "/data/system".to_string(), "/system/bin/sh".to_string()),
            2000 => ("shell".to_string(), 2000, "/".to_string(), "/system/bin/sh".to_string()),
            u if u >= 10000 => (
                default_name.map(|s| s.to_string()).unwrap_or_else(|| format!("u0_a{}", u - 10000)),
                u,
                "/data/data/com.walzer32.app".to_string(),
                "/system/bin/sh".to_string(),
            ),
            u => (
                default_name.map(|s| s.to_string()).unwrap_or_else(|| format!("user_{}", u)),
                u,
                "/".to_string(),
                "/system/bin/sh".to_string(),
            ),
        }
    }

    fn lookup_user_by_name(name: &str) -> (String, u32, u32, String, String) {
        match name {
            "root" => ("root".to_string(), 0, 0, "/".to_string(), "/system/bin/sh".to_string()),
            "system" => ("system".to_string(), 1000, 1000, "/data/system".to_string(), "/system/bin/sh".to_string()),
            "shell" => ("shell".to_string(), 2000, 2000, "/".to_string(), "/system/bin/sh".to_string()),
            other if other.starts_with("u0_a") => {
                let id = other[4..].parse::<u32>().unwrap_or(100);
                let uid = 10000 + id;
                (other.to_string(), uid, uid, "/data/data/com.walzer32.app".to_string(), "/system/bin/sh".to_string())
            }
            other => (other.to_string(), 10000, 10000, "/data/data/com.walzer32.app".to_string(), "/system/bin/sh".to_string()),
        }
    }

    fn lookup_group(gid: u32) -> String {
        match gid {
            0 => "root".to_string(),
            1000 => "system".to_string(),
            2000 => "shell".to_string(),
            3003 => "inet".to_string(),
            3004 => "net_raw".to_string(),
            3005 => "net_admin".to_string(),
            g if g >= 10000 => format!("u0_a{}", g - 10000),
            g => format!("group_{}", g),
        }
    }

    fn lookup_group_by_name(name: &str) -> (String, u32) {
        match name {
            "root" => ("root".to_string(), 0),
            "system" => ("system".to_string(), 1000),
            "shell" => ("shell".to_string(), 2000),
            "inet" => ("inet".to_string(), 3003),
            "net_raw" => ("net_raw".to_string(), 3004),
            "net_admin" => ("net_admin".to_string(), 3005),
            other if other.starts_with("u0_a") => {
                let id = other[4..].parse::<u32>().unwrap_or(100);
                (other.to_string(), 10000 + id)
            }
            other => (other.to_string(), 10000),
        }
    }

    fn write_passwd(
        mem: &mut (impl Memory + ?Sized),
        pwd_addr: GuestAddr,
        buf_addr: GuestAddr,
        name: &str,
        uid: u32,
        gid: u32,
        dir: &str,
        shell: &str,
    ) -> Result<(), MemoryError> {
        let mut cur = buf_addr;

        let name_addr = cur;
        mem.write_bytes(cur, name.as_bytes())?;
        mem.write_u8(cur.add(name.len() as u32), 0)?;
        cur = cur.add((name.len() as u32 + 4) & !3);

        let pass_addr = cur;
        mem.write_bytes(cur, b"x\0")?;
        cur = cur.add(4);

        let gecos_addr = cur;
        mem.write_bytes(cur, name.as_bytes())?;
        mem.write_u8(cur.add(name.len() as u32), 0)?;
        cur = cur.add((name.len() as u32 + 4) & !3);

        let dir_addr = cur;
        mem.write_bytes(cur, dir.as_bytes())?;
        mem.write_u8(cur.add(dir.len() as u32), 0)?;
        cur = cur.add((dir.len() as u32 + 4) & !3);

        let shell_addr = cur;
        mem.write_bytes(cur, shell.as_bytes())?;
        mem.write_u8(cur.add(shell.len() as u32), 0)?;

        // struct passwd:
        // pw_name: offset 0
        // pw_passwd: offset 4
        // pw_uid: offset 8
        // pw_gid: offset 12
        // pw_gecos: offset 16
        // pw_dir: offset 20
        // pw_shell: offset 24
        mem.write_u32(pwd_addr, name_addr.as_u32())?;
        mem.write_u32(pwd_addr.add(4), pass_addr.as_u32())?;
        mem.write_u32(pwd_addr.add(8), uid)?;
        mem.write_u32(pwd_addr.add(12), gid)?;
        mem.write_u32(pwd_addr.add(16), gecos_addr.as_u32())?;
        mem.write_u32(pwd_addr.add(20), dir_addr.as_u32())?;
        mem.write_u32(pwd_addr.add(24), shell_addr.as_u32())?;

        Ok(())
    }

    fn write_group(
        mem: &mut (impl Memory + ?Sized),
        grp_addr: GuestAddr,
        buf_addr: GuestAddr,
        name: &str,
        gid: u32,
    ) -> Result<(), MemoryError> {
        let mut cur = buf_addr;

        let name_addr = cur;
        mem.write_bytes(cur, name.as_bytes())?;
        mem.write_u8(cur.add(name.len() as u32), 0)?;
        cur = cur.add((name.len() as u32 + 4) & !3);

        let pass_addr = cur;
        mem.write_bytes(cur, b"x\0")?;
        cur = cur.add(4);

        // Member list (char **): single NULL pointer
        let mem_list_addr = cur;
        mem.write_u32(cur, 0)?;

        // struct group:
        // gr_name: offset 0
        // gr_passwd: offset 4
        // gr_gid: offset 8
        // gr_mem: offset 12
        mem.write_u32(grp_addr, name_addr.as_u32())?;
        mem.write_u32(grp_addr.add(4), pass_addr.as_u32())?;
        mem.write_u32(grp_addr.add(8), gid)?;
        mem.write_u32(grp_addr.add(12), mem_list_addr.as_u32())?;

        Ok(())
    }

    fn version_compare(a: &str, b: &str) -> i32 {
        let a_bytes = a.as_bytes();
        let b_bytes = b.as_bytes();
        let mut i = 0;
        let mut j = 0;
        while i < a_bytes.len() && j < b_bytes.len() {
            if a_bytes[i].is_ascii_digit() && b_bytes[j].is_ascii_digit() {
                let mut num_a: u64 = 0;
                while i < a_bytes.len() && a_bytes[i].is_ascii_digit() {
                    num_a = num_a.saturating_mul(10).saturating_add((a_bytes[i] - b'0') as u64);
                    i += 1;
                }
                let mut num_b: u64 = 0;
                while j < b_bytes.len() && b_bytes[j].is_ascii_digit() {
                    num_b = num_b.saturating_mul(10).saturating_add((b_bytes[j] - b'0') as u64);
                    j += 1;
                }
                if num_a != num_b {
                    return if num_a < num_b { -1 } else { 1 };
                }
            } else {
                if a_bytes[i] != b_bytes[j] {
                    return if a_bytes[i] < b_bytes[j] { -1 } else { 1 };
                }
                i += 1;
                j += 1;
            }
        }
        match a_bytes.len().cmp(&b_bytes.len()) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }
    }

    fn read_c_string_bytes(mem: &(impl Memory + ?Sized), addr: GuestAddr) -> Result<Vec<u8>, MemoryError> {
        let mut bytes = Vec::new();
        let mut cur = addr;
        loop {
            let b = mem.read_u8(cur)?;
            if b == 0 {
                break;
            }
            bytes.push(b);
            cur = cur.add(1);
        }
        Ok(bytes)
    }

    fn read_c_string(mem: &(impl Memory + ?Sized), addr: GuestAddr) -> Result<String, MemoryError> {
        let bytes = Self::read_c_string_bytes(mem, addr)?;
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }

    fn read_stream_byte(&mut self, stream: u32) -> Option<u8> {
        if let Some((bytes, pos)) = self.vfs_file_streams.get_mut(&stream) {
            if *pos < bytes.len() {
                let b = bytes[*pos];
                *pos += 1;
                return Some(b);
            }
            return None;
        }
        if let Some(file) = self.host_file_streams.get_mut(&stream) {
            use std::io::Read;
            let mut buf = [0u8; 1];
            if let Ok(1) = file.read(&mut buf) {
                return Some(buf[0]);
            }
        }
        None
    }

    fn scanf_stream(
        &mut self,
        stream: u32,
        fmt: &[u8],
        reg_args: &[u32],
        extra_sp: GuestAddr,
        mem: &mut (impl Memory + ?Sized),
    ) -> Result<i32, MemoryError> {
        if let Some((bytes, pos)) = self.vfs_file_streams.get(&stream).cloned() {
            let end = bytes.len().min(pos + 65536);
            let (matched, consumed) = scanf_c_bytes_args(&bytes[pos..end], fmt, reg_args, extra_sp, mem)?;
            if let Some((_, cur_pos)) = self.vfs_file_streams.get_mut(&stream) {
                *cur_pos = pos + consumed;
            }
            return Ok(matched);
        }
        if let Some(file) = self.host_file_streams.get_mut(&stream) {
            use std::io::{Read, Seek, SeekFrom};
            let start_pos = file.stream_position().ok();
            let mut buf = Vec::new();
            let _ = Read::by_ref(file).take(65536).read_to_end(&mut buf);
            let (matched, consumed) = scanf_c_bytes_args(&buf, fmt, reg_args, extra_sp, mem)?;
            if let Some(sp_off) = start_pos {
                let _ = file.seek(SeekFrom::Start(sp_off + consumed as u64));
            } else if consumed < buf.len() {
                let back = -((buf.len() - consumed) as i64);
                let _ = file.seek(SeekFrom::Current(back));
            }
            return Ok(matched);
        }
        Ok(-1)
    }
}

fn next_c_va_u32(
    args: &[u32],
    extra_sp: GuestAddr,
    mem: &(impl Memory + ?Sized),
    idx: &mut usize,
) -> Result<u32, MemoryError> {
    let val = if *idx < args.len() {
        args[*idx]
    } else {
        let offset = (*idx - args.len()) as u32 * 4;
        mem.read_u32(extra_sp.add(offset))?
    };
    *idx += 1;
    Ok(val)
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum ScanfLength {
    Default,
    Char,
    Short,
    Long,
    LongLong,
    LongDouble,
}

fn parse_scanset(fmt: &[u8], start: usize) -> Option<([bool; 256], usize)> {
    let mut i = start;
    if i >= fmt.len() {
        return None;
    }
    let negate = if fmt[i] == b'^' {
        i += 1;
        true
    } else {
        false
    };
    let mut table = [false; 256];
    let first_idx = i;
    while i < fmt.len() {
        if fmt[i] == b']' && i > first_idx {
            if negate {
                for slot in table.iter_mut() {
                    *slot = !*slot;
                }
            }
            return Some((table, i + 1));
        }
        if i + 2 < fmt.len() && fmt[i + 1] == b'-' && fmt[i + 2] != b']' && fmt[i] <= fmt[i + 2] {
            for b in fmt[i]..=fmt[i + 2] {
                table[b as usize] = true;
            }
            i += 3;
        } else {
            table[fmt[i] as usize] = true;
            i += 1;
        }
    }
    None
}

fn write_scanf_int(
    mem: &mut (impl Memory + ?Sized),
    ptr: GuestAddr,
    len_mod: ScanfLength,
    val_u64: u64,
) -> Result<(), MemoryError> {
    if ptr.as_u32() == 0 {
        return Ok(());
    }
    match len_mod {
        ScanfLength::Char => mem.write_u8(ptr, val_u64 as u8),
        ScanfLength::Short => mem.write_bytes(ptr, &(val_u64 as u16).to_le_bytes()),
        ScanfLength::LongLong => mem.write_bytes(ptr, &val_u64.to_le_bytes()),
        ScanfLength::Default | ScanfLength::Long | ScanfLength::LongDouble => {
            mem.write_u32(ptr, val_u64 as u32)
        }
    }
}

fn scanf_c_bytes_args(
    input: &[u8],
    fmt: &[u8],
    reg_args: &[u32],
    extra_sp: GuestAddr,
    mem: &mut (impl Memory + ?Sized),
) -> Result<(i32, usize), MemoryError> {
    let mut ipos = 0usize;
    let mut fpos = 0usize;
    let mut arg_idx = 0usize;
    let mut assigned = 0i32;

    while fpos < fmt.len() {
        if fmt[fpos].is_ascii_whitespace() {
            while fpos < fmt.len() && fmt[fpos].is_ascii_whitespace() {
                fpos += 1;
            }
            while ipos < input.len() && input[ipos].is_ascii_whitespace() {
                ipos += 1;
            }
            continue;
        }
        if fmt[fpos] != b'%' {
            if ipos >= input.len() {
                return Ok((if assigned == 0 { -1 } else { assigned }, ipos));
            }
            if input[ipos] != fmt[fpos] {
                return Ok((assigned, ipos));
            }
            ipos += 1;
            fpos += 1;
            continue;
        }

        fpos += 1;
        if fpos >= fmt.len() {
            break;
        }
        if fmt[fpos] == b'%' {
            if ipos >= input.len() {
                return Ok((if assigned == 0 { -1 } else { assigned }, ipos));
            }
            if input[ipos] != b'%' {
                return Ok((assigned, ipos));
            }
            ipos += 1;
            fpos += 1;
            continue;
        }

        let suppress = if fmt[fpos] == b'*' {
            fpos += 1;
            true
        } else {
            false
        };

        let mut width: Option<usize> = None;
        while fpos < fmt.len() && fmt[fpos].is_ascii_digit() {
            let d = (fmt[fpos] - b'0') as usize;
            width = Some(width.unwrap_or(0).saturating_mul(10).saturating_add(d));
            fpos += 1;
        }

        let len_mod = if fpos + 1 < fmt.len() && &fmt[fpos..fpos + 2] == b"hh" {
            fpos += 2;
            ScanfLength::Char
        } else if fpos + 1 < fmt.len() && &fmt[fpos..fpos + 2] == b"ll" {
            fpos += 2;
            ScanfLength::LongLong
        } else if fpos < fmt.len() {
            match fmt[fpos] {
                b'h' => {
                    fpos += 1;
                    ScanfLength::Short
                }
                b'l' | b'z' | b't' => {
                    fpos += 1;
                    ScanfLength::Long
                }
                b'j' | b'q' => {
                    fpos += 1;
                    ScanfLength::LongLong
                }
                b'L' => {
                    fpos += 1;
                    ScanfLength::LongDouble
                }
                _ => ScanfLength::Default,
            }
        } else {
            ScanfLength::Default
        };

        if fpos >= fmt.len() {
            break;
        }
        let spec = fmt[fpos];
        fpos += 1;

        if spec != b'c' && spec != b'[' && spec != b'n' {
            while ipos < input.len() && input[ipos].is_ascii_whitespace() {
                ipos += 1;
            }
        }
        if spec != b'n' && ipos >= input.len() {
            return Ok((if assigned == 0 { -1 } else { assigned }, ipos));
        }

        match spec {
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'p' => {
                if width == Some(0) {
                    return Ok((assigned, ipos));
                }
                let base = match spec {
                    b'd' | b'u' => 10,
                    b'i' => 0,
                    b'o' => 8,
                    _ => 16,
                };
                let Some((mag, is_neg, overflow, consumed)) =
                    parse_c_int_bytes(&input[ipos..], base, width)
                else {
                    return Ok((assigned, ipos));
                };
                ipos += consumed;
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    let val_u64 = match (spec, len_mod) {
                        (b'd' | b'i', ScanfLength::LongLong) => {
                            c_int_to_i64(mag, is_neg, overflow) as u64
                        }
                        (b'd' | b'i', _) => c_int_to_i32(mag, is_neg, overflow) as i64 as u64,
                        (_, ScanfLength::LongLong) if spec != b'p' => {
                            c_int_to_u64(mag, is_neg, overflow)
                        }
                        _ => c_int_to_u32(mag, is_neg, overflow) as u64,
                    };
                    write_scanf_int(mem, ptr, if spec == b'p' { ScanfLength::Default } else { len_mod }, val_u64)?;
                    assigned += 1;
                }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                if width == Some(0) {
                    return Ok((assigned, ipos));
                }
                let max_end = width.map_or(input.len(), |w| input.len().min(ipos.saturating_add(w)));
                let slice = &input[ipos..max_end];
                let ascii_len = slice
                    .iter()
                    .take_while(|b| b.is_ascii() && !b.is_ascii_whitespace())
                    .count();
                let ascii_str = std::str::from_utf8(&slice[..ascii_len]).unwrap_or("");
                let (val, consumed) = parse_f64_prefix(ascii_str);
                if consumed == 0 {
                    return Ok((assigned, ipos));
                }
                ipos += consumed;
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    if ptr.as_u32() != 0 {
                        match len_mod {
                            ScanfLength::Long | ScanfLength::LongLong | ScanfLength::LongDouble => {
                                mem.write_bytes(ptr, &val.to_le_bytes())?;
                            }
                            _ => {
                                mem.write_u32(ptr, (val as f32).to_bits())?;
                            }
                        }
                    }
                    assigned += 1;
                }
            }
            b's' => {
                if width == Some(0) {
                    return Ok((assigned, ipos));
                }
                let max_end = width.map_or(input.len(), |w| input.len().min(ipos.saturating_add(w)));
                let start = ipos;
                while ipos < max_end && !input[ipos].is_ascii_whitespace() {
                    ipos += 1;
                }
                if ipos == start {
                    return Ok((assigned, ipos));
                }
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    if ptr.as_u32() != 0 {
                        mem.write_bytes(ptr, &input[start..ipos])?;
                        mem.write_u8(ptr.add((ipos - start) as u32), 0)?;
                    }
                    assigned += 1;
                }
            }
            b'c' => {
                let count = width.unwrap_or(1);
                if count == 0 {
                    return Ok((assigned, ipos));
                }
                if ipos.saturating_add(count) > input.len() {
                    return Ok((if assigned == 0 { -1 } else { assigned }, ipos));
                }
                let start = ipos;
                ipos += count;
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    if ptr.as_u32() != 0 {
                        mem.write_bytes(ptr, &input[start..ipos])?;
                    }
                    assigned += 1;
                }
            }
            b'[' => {
                let Some((table, next_fpos)) = parse_scanset(fmt, fpos) else {
                    return Ok((assigned, ipos));
                };
                fpos = next_fpos;
                if width == Some(0) {
                    return Ok((assigned, ipos));
                }
                let max_end = width.map_or(input.len(), |w| input.len().min(ipos.saturating_add(w)));
                let start = ipos;
                while ipos < max_end && table[input[ipos] as usize] {
                    ipos += 1;
                }
                if ipos == start {
                    return Ok((assigned, ipos));
                }
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    if ptr.as_u32() != 0 {
                        mem.write_bytes(ptr, &input[start..ipos])?;
                        mem.write_u8(ptr.add((ipos - start) as u32), 0)?;
                    }
                    assigned += 1;
                }
            }
            b'n' => {
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    write_scanf_int(mem, ptr, len_mod, ipos as u64)?;
                }
            }
            _ => return Ok((assigned, ipos)),
        }
    }

    Ok((assigned, ipos))
}

impl SymbolResolver for BionicBridge {
    fn resolve(&self, name: &str) -> Option<GuestAddr> {
        if let Some(&addr) = self.symbol_table.get(name) {
            return Some(addr);
        }
        self.dso_registry.resolve(name)
    }
}

fn format_c_string_args(
    fmt: &str,
    args: &[u32],
    extra_sp: GuestAddr,
    mem: &(impl Memory + ?Sized),
) -> Result<String, MemoryError> {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    let mut arg_idx = 0usize;

    let next_arg = |idx: &mut usize| -> Result<u32, MemoryError> {
        next_c_va_u32(args, extra_sp, mem, idx)
    };

    let next_arg64 = |idx: &mut usize| -> Result<u64, MemoryError> {
        let is_aligned = if *idx < args.len() {
            ((4 - args.len()) + *idx) % 2 == 0
        } else {
            let byte_off = (*idx - args.len()) as u32 * 4;
            extra_sp.as_u32().wrapping_add(byte_off) & 7 == 0
        };
        if !is_aligned {
            *idx += 1;
        }
        let lo = next_arg(idx)? as u64;
        let hi = next_arg(idx)? as u64;
        Ok(lo | (hi << 32))
    };

    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            out.push('%');
            continue;
        }

        // Parse optional flags.
        let mut left_align = false;
        let mut zero_pad = false;
        let mut alt_form = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        while let Some(&f) = chars.peek() {
            match f {
                '-' => left_align = true,
                '0' => zero_pad = true,
                '#' => alt_form = true,
                '+' => plus_sign = true,
                ' ' => space_sign = true,
                '\'' => {}
                _ => break,
            }
            chars.next();
        }
        if left_align {
            zero_pad = false;
        }

        // Parse optional width.
        let mut width: Option<usize> = None;
        if chars.peek() == Some(&'*') {
            chars.next();
            let w = next_arg(&mut arg_idx)? as i32;
            if w < 0 {
                left_align = true;
                zero_pad = false;
            }
            width = Some(w.unsigned_abs() as usize);
        } else {
            let mut w = 0usize;
            let mut has_w = false;
            while let Some(&d) = chars.peek() {
                if let Some(dig) = d.to_digit(10) {
                    has_w = true;
                    w = w.saturating_mul(10).saturating_add(dig as usize);
                    chars.next();
                } else {
                    break;
                }
            }
            if has_w {
                width = Some(w);
            }
        }

        // Parse optional precision.
        let mut precision: Option<usize> = None;
        if chars.peek() == Some(&'.') {
            chars.next();
            if chars.peek() == Some(&'*') {
                chars.next();
                let p = next_arg(&mut arg_idx)? as i32;
                if p >= 0 {
                    precision = Some(p as usize);
                }
            } else {
                let mut p = 0usize;
                while let Some(&d) = chars.peek() {
                    if let Some(dig) = d.to_digit(10) {
                        p = p.saturating_mul(10).saturating_add(dig as usize);
                        chars.next();
                    } else {
                        break;
                    }
                }
                precision = Some(p);
            }
        }

        // Parse optional length modifier (`ll` / `j` consume 64-bit variadics).
        let mut is_64 = false;
        let mut is_short = false;
        let mut is_char = false;
        match chars.peek() {
            Some('l') => {
                chars.next();
                if chars.peek() == Some(&'l') {
                    chars.next();
                    is_64 = true;
                }
            }
            Some('h') => {
                chars.next();
                if chars.peek() == Some(&'h') {
                    chars.next();
                    is_char = true;
                } else {
                    is_short = true;
                }
            }
            Some('j') | Some('q') => {
                chars.next();
                is_64 = true;
            }
            Some('z') | Some('t') | Some('L') => {
                chars.next();
            }
            _ => {}
        }

        let push_padded = |dst: &mut String, piece: &str| {
            let w = width.unwrap_or(0);
            if piece.len() >= w {
                dst.push_str(piece);
                return;
            }
            let pad_len = w - piece.len();
            if left_align {
                dst.push_str(piece);
                for _ in 0..pad_len {
                    dst.push(' ');
                }
            } else if zero_pad && (piece.starts_with('-') || piece.starts_with('+') || piece.starts_with(' ')) {
                let mut piece_chars = piece.chars();
                if let Some(sign_ch) = piece_chars.next() {
                    dst.push(sign_ch);
                    for _ in 0..pad_len {
                        dst.push('0');
                    }
                    dst.push_str(piece_chars.as_str());
                }
            } else {
                let pad_ch = if zero_pad { '0' } else { ' ' };
                for _ in 0..pad_len {
                    dst.push(pad_ch);
                }
                dst.push_str(piece);
            }
        };

        match chars.next() {
            Some('s') => {
                let addr_u32 = next_arg(&mut arg_idx)?;
                let raw = if addr_u32 == 0 {
                    "(null)".to_string()
                } else if let Some(max_bytes) = precision {
                    let mut bytes = Vec::with_capacity(max_bytes.min(256));
                    let base = GuestAddr::new(addr_u32);
                    for off in 0..max_bytes {
                        let b = mem.read_u8(base.add(off as u32))?;
                        if b == 0 {
                            break;
                        }
                        bytes.push(b);
                    }
                    String::from_utf8_lossy(&bytes).to_string()
                } else {
                    BionicBridge::read_c_string(mem, GuestAddr::new(addr_u32))?
                };
                let slice = if let Some(p) = precision {
                    raw.get(..p.min(raw.len())).unwrap_or(&raw)
                } else {
                    &raw
                };
                push_padded(&mut out, slice);
            }
            Some('d') | Some('i') => {
                let val: i64 = if is_64 {
                    next_arg64(&mut arg_idx)? as i64
                } else {
                    let raw = next_arg(&mut arg_idx)?;
                    if is_char {
                        raw as i8 as i64
                    } else if is_short {
                        raw as i16 as i64
                    } else {
                        raw as i32 as i64
                    }
                };
                let mut piece = if val >= 0 {
                    if plus_sign {
                        format!("+{}", val)
                    } else if space_sign {
                        format!(" {}", val)
                    } else {
                        val.to_string()
                    }
                } else {
                    val.to_string()
                };
                if let Some(p) = precision {
                    if p == 0 && val == 0 {
                        piece.clear();
                    }
                }
                push_padded(&mut out, &piece);
            }
            Some(spec @ ('u' | 'x' | 'X' | 'o')) => {
                let val: u64 = if is_64 {
                    next_arg64(&mut arg_idx)?
                } else {
                    let raw = next_arg(&mut arg_idx)?;
                    if is_char {
                        (raw & 0xFF) as u64
                    } else if is_short {
                        (raw & 0xFFFF) as u64
                    } else {
                        raw as u64
                    }
                };
                let mut piece = match spec {
                    'u' => val.to_string(),
                    'x' => {
                        if alt_form && val != 0 {
                            format!("0x{:x}", val)
                        } else {
                            format!("{:x}", val)
                        }
                    }
                    'X' => {
                        if alt_form && val != 0 {
                            format!("0X{:X}", val)
                        } else {
                            format!("{:X}", val)
                        }
                    }
                    'o' => {
                        if alt_form && val != 0 {
                            format!("0{:o}", val)
                        } else {
                            format!("{:o}", val)
                        }
                    }
                    _ => unreachable!(),
                };
                if let Some(p) = precision {
                    if p == 0 && val == 0 {
                        piece.clear();
                    }
                }
                push_padded(&mut out, &piece);
            }
            Some(spec @ ('f' | 'F' | 'e' | 'E' | 'g' | 'G')) => {
                let val = f64::from_bits(next_arg64(&mut arg_idx)?);
                let prec = precision.unwrap_or(6);
                let piece = match spec {
                    'f' | 'F' => format!("{:.prec$}", val, prec = prec),
                    'e' => format!("{:.prec$e}", val, prec = prec),
                    'E' => format!("{:.prec$E}", val, prec = prec),
                    'g' | 'G' => format!("{}", val),
                    _ => unreachable!(),
                };
                push_padded(&mut out, &piece);
            }
            Some('p') => {
                let val = next_arg(&mut arg_idx)?;
                let piece = if val == 0 {
                    "(nil)".to_string()
                } else {
                    format!("0x{:08x}", val)
                };
                push_padded(&mut out, &piece);
            }
            Some('c') => {
                let val = (next_arg(&mut arg_idx)? & 0xFF) as u8;
                out.push(val as char);
            }
            Some('n') => {
                let _ = next_arg(&mut arg_idx)?;
            }
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    Ok(out)
}

fn parse_c_int_bytes(
    bytes: &[u8],
    base: u32,
    max_bytes: Option<usize>,
) -> Option<(u64, bool, bool, usize)> {
    let limit = max_bytes.unwrap_or(bytes.len()).min(bytes.len());
    if limit == 0 || (base != 0 && !(2..=36).contains(&base)) {
        return None;
    }
    let mut i = 0usize;
    let is_neg = match bytes[i] {
        b'-' => {
            i += 1;
            true
        }
        b'+' => {
            i += 1;
            false
        }
        _ => false,
    };
    if i >= limit {
        return None;
    }
    let has_0x = (base == 0 || base == 16)
        && i + 2 < limit
        && bytes[i] == b'0'
        && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        && (bytes[i + 2] as char).is_digit(16);
    let radix = if has_0x {
        i += 2;
        16
    } else if base == 0 {
        if bytes[i] == b'0' {
            8
        } else {
            10
        }
    } else {
        base
    };

    let digit_start = i;
    let mut acc: u64 = 0;
    let mut overflow = false;
    while i < limit {
        let Some(d) = (bytes[i] as char).to_digit(radix) else {
            break;
        };
        if !overflow {
            match acc
                .checked_mul(radix as u64)
                .and_then(|v| v.checked_add(d as u64))
            {
                Some(next) => acc = next,
                None => {
                    acc = u64::MAX;
                    overflow = true;
                }
            }
        }
        i += 1;
    }
    if i == digit_start {
        return None;
    }
    Some((acc, is_neg, overflow, i))
}

fn c_int_to_i32(mag: u64, is_neg: bool, overflow: bool) -> i32 {
    if is_neg {
        if overflow || mag >= 0x8000_0000 {
            i32::MIN
        } else {
            -(mag as i32)
        }
    } else if overflow || mag >= 0x8000_0000 {
        i32::MAX
    } else {
        mag as i32
    }
}

fn c_int_to_u32(mag: u64, is_neg: bool, overflow: bool) -> u32 {
    if overflow || mag > u32::MAX as u64 {
        u32::MAX
    } else if is_neg {
        (mag as u32).wrapping_neg()
    } else {
        mag as u32
    }
}

fn c_int_to_i64(mag: u64, is_neg: bool, overflow: bool) -> i64 {
    if is_neg {
        if overflow || mag >= 0x8000_0000_0000_0000 {
            i64::MIN
        } else {
            (mag as i64).wrapping_neg()
        }
    } else if overflow || mag >= 0x8000_0000_0000_0000 {
        i64::MAX
    } else {
        mag as i64
    }
}

fn c_int_to_u64(mag: u64, is_neg: bool, overflow: bool) -> u64 {
    if overflow {
        u64::MAX
    } else if is_neg {
        mag.wrapping_neg()
    } else {
        mag
    }
}

fn eval_c_int_from_cstr(s: &str, base: u32, signed: bool, is_64: bool) -> (u32, Option<u32>, usize) {
    let trimmed = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let ws_len = s.len() - trimmed.len();
    let Some((mag, is_neg, overflow, consumed)) = parse_c_int_bytes(trimmed.as_bytes(), base, None) else {
        return (0, if is_64 { Some(0) } else { None }, 0);
    };
    let total_consumed = ws_len + consumed;
    match (signed, is_64) {
        (true, false) => (c_int_to_i32(mag, is_neg, overflow) as u32, None, total_consumed),
        (false, false) => (c_int_to_u32(mag, is_neg, overflow), None, total_consumed),
        (true, true) => {
            let v = c_int_to_i64(mag, is_neg, overflow) as u64;
            (v as u32, Some((v >> 32) as u32), total_consumed)
        }
        (false, true) => {
            let v = c_int_to_u64(mag, is_neg, overflow);
            (v as u32, Some((v >> 32) as u32), total_consumed)
        }
    }
}

fn parse_f64_prefix(s: &str) -> (f64, usize) {
    if s.is_empty() {
        return (0.0, 0);
    }
    let lower = s.to_ascii_lowercase();
    let (sign_str, rest) = if lower.starts_with('+') {
        ("+", &lower[1..])
    } else if lower.starts_with('-') {
        ("-", &lower[1..])
    } else {
        ("", lower.as_str())
    };

    if rest.starts_with("infinity") {
        let len = sign_str.len() + 8;
        let val = if sign_str == "-" { f64::NEG_INFINITY } else { f64::INFINITY };
        return (val, len);
    }
    if rest.starts_with("inf") {
        let len = sign_str.len() + 3;
        let val = if sign_str == "-" { f64::NEG_INFINITY } else { f64::INFINITY };
        return (val, len);
    }
    if rest.starts_with("nan") {
        let len = sign_str.len() + 3;
        return (f64::NAN, len);
    }

    let bytes = s.as_bytes();
    let mut end = 0;
    let mut has_exp = false;
    let mut has_dot = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'+' || b == b'-' {
            if i == 0 || (has_exp && (bytes[i - 1] == b'e' || bytes[i - 1] == b'E')) {
                end = i + 1;
            } else {
                break;
            }
        } else if b == b'.' {
            if !has_dot && !has_exp {
                has_dot = true;
                end = i + 1;
            } else {
                break;
            }
        } else if b == b'e' || b == b'E' {
            if !has_exp && i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.') {
                has_exp = true;
                end = i + 1;
            } else {
                break;
            }
        } else if b.is_ascii_digit() {
            end = i + 1;
        } else {
            break;
        }
    }

    while end > 0 {
        let slice = &s[..end];
        if slice.bytes().any(|b| b.is_ascii_digit()) {
            if let Ok(val) = slice.parse::<f64>() {
                return (val, end);
            }
            let norm = if slice.starts_with('.') {
                format!("0{}", slice)
            } else if slice.starts_with("+.") {
                format!("+0{}", &slice[1..])
            } else if slice.starts_with("-.") {
                format!("-0{}", &slice[1..])
            } else {
                slice.to_string()
            };
            if let Ok(val) = norm.parse::<f64>() {
                return (val, end);
            }
        }
        end -= 1;
    }
    (0.0, 0)
}

fn secs_to_tm(secs: i64) -> (i32, i32, i32, i32, i32, i32, i32, i32) {
    let s = secs.rem_euclid(86400) as i32;
    let sec = s % 60;
    let min = (s / 60) % 60;
    let hour = s / 3600;

    let mut days = secs.div_euclid(86400) as i32;
    let wday = (days + 4).rem_euclid(7);

    let mut year = 1970;
    loop {
        let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
        let days_in_year = if is_leap { 366 } else { 365 };
        if days >= days_in_year {
            days -= days_in_year;
            year += 1;
        } else if days < 0 {
            year -= 1;
            let prev_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            days += if prev_leap { 366 } else { 365 };
        } else {
            break;
        }
    }
    let yday = days;
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let month_days = [31, if is_leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut mon = 0;
    for &md in &month_days {
        if days < md {
            break;
        }
        days -= md;
        mon += 1;
    }
    let mday = days + 1;
    (sec, min, hour, mday, mon, year - 1900, wday, yday)
}

fn tm_to_secs(year_since_1900: i32, mon: i32, mday: i32, hour: i32, min: i32, sec: i32) -> i64 {
    let year = year_since_1900 + 1900;
    let mut days = 0i64;
    for y in 1970..year {
        let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        days += if is_leap { 366 } else { 365 };
    }
    for y in (year..1970).rev() {
        let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        days -= if is_leap { 366 } else { 365 };
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let month_days = [31, if is_leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for m in 0..(mon as usize).min(11) {
        days += month_days[m] as i64;
    }
    days += (mday - 1) as i64;
    days * 86400 + (hour as i64) * 3600 + (min as i64) * 60 + (sec as i64)
}

fn write_tm_struct(
    mem: &mut impl Memory,
    addr: GuestAddr,
    sec: i32,
    min: i32,
    hour: i32,
    mday: i32,
    mon: i32,
    year: i32,
    wday: i32,
    yday: i32,
    isdst: i32,
) -> Result<(), MemoryError> {
    mem.write_u32(addr, sec as u32)?;
    mem.write_u32(addr.add(4), min as u32)?;
    mem.write_u32(addr.add(8), hour as u32)?;
    mem.write_u32(addr.add(12), mday as u32)?;
    mem.write_u32(addr.add(16), mon as u32)?;
    mem.write_u32(addr.add(20), year as u32)?;
    mem.write_u32(addr.add(24), wday as u32)?;
    mem.write_u32(addr.add(28), yday as u32)?;
    mem.write_u32(addr.add(32), isdst as u32)?;
    mem.write_u32(addr.add(36), 0)?;
    mem.write_u32(addr.add(40), 0)?;
    Ok(())
}

fn parse_strptime_simple(s: &str, fmt: &str, mem: &mut impl Memory, tm_ptr: GuestAddr) -> usize {
    let mut s_idx = 0;
    let s_chars: Vec<char> = s.chars().collect();
    let fmt_chars: Vec<char> = fmt.chars().collect();
    let mut f_idx = 0;

    let mut year = 1970;
    let mut mon = 0;
    let mut mday = 1;
    let mut hour = 0;
    let mut min = 0;
    let mut sec = 0;

    while f_idx < fmt_chars.len() && s_idx < s_chars.len() {
        if fmt_chars[f_idx] == '%' && f_idx + 1 < fmt_chars.len() {
            f_idx += 1;
            let spec = fmt_chars[f_idx];
            f_idx += 1;
            let mut num_str = String::new();
            while s_idx < s_chars.len() && s_chars[s_idx].is_ascii_digit() {
                num_str.push(s_chars[s_idx]);
                s_idx += 1;
            }
            let val = num_str.parse::<i32>().unwrap_or(0);
            match spec {
                'Y' => year = val,
                'm' => mon = (val - 1).max(0),
                'd' => mday = val,
                'H' => hour = val,
                'M' => min = val,
                'S' => sec = val,
                _ => {}
            }
        } else {
            if s_chars[s_idx] == fmt_chars[f_idx] {
                s_idx += 1;
                f_idx += 1;
            } else {
                return 0;
            }
        }
    }

    if tm_ptr.as_u32() != 0 {
        let (s, mi, h, md, mo, y, wd, yd) = secs_to_tm(tm_to_secs(year - 1900, mon, mday, hour, min, sec));
        let _ = write_tm_struct(mem, tm_ptr, s, mi, h, md, mo, y, wd, yd, 0);
    }
    s_idx
}

#[cfg(test)]
mod tests {
    use super::*;
    use walzer32_core::FlatMemory;

    #[test]
    fn test_format_c_string_args_variadic_and_va_list() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000_0000), 0x4000);
        let write_cstr = |m: &mut FlatMemory, off: u32, s: &str| -> u32 {
            let addr = 0x1000_0000 + off;
            m.write_bytes(GuestAddr::new(addr), s.as_bytes()).unwrap();
            m.write_u8(GuestAddr::new(addr + s.len() as u32), 0).unwrap();
            addr
        };
        let cls = write_cstr(&mut mem, 0x100, "UIWindow");
        let sel = write_cstr(&mut mem, 0x120, "initWithFrame:");
        let m_sig = write_cstr(&mut mem, 0x140, "@12@0:4{_CGRect=ffff}8");
        let s_sig = write_cstr(&mut mem, 0x180, "@24@0:4{CGRect=ffff}8");

        // Stack slots for args beyond registers (`sp` / `va_list` test)
        let sp = GuestAddr::new(0x1000_1000);
        mem.write_u32(sp.add(0), sel).unwrap();
        mem.write_u32(sp.add(4), m_sig).unwrap();
        mem.write_u32(sp.add(8), s_sig).unwrap();

        let msg = format_c_string_args(
            "Calling [%s %c%s] with incorrect signature.  Method has %s, selector has %s",
            &[cls, b'-' as u32],
            sp,
            &mem,
        )
        .unwrap();
        assert_eq!(
            msg,
            "Calling [UIWindow -initWithFrame:] with incorrect signature.  Method has @12@0:4{_CGRect=ffff}8, selector has @24@0:4{CGRect=ffff}8"
        );

        // `va_list` (empty reg slice, all args at `ap`), plus flags/precision/null/%f/%lld
        let ap = GuestAddr::new(0x1000_2000);
        mem.write_u32(ap.add(0), 0).unwrap(); // NULL %s
        mem.write_u32(ap.add(4), 0x2a).unwrap(); // %08x
        let dbl_bits = (3.25f64).to_bits();
        mem.write_u32(ap.add(8), dbl_bits as u32).unwrap(); // aligned to 8-byte boundary (0x1000_2008)
        mem.write_u32(ap.add(12), (dbl_bits >> 32) as u32).unwrap();
        mem.write_u32(ap.add(16), sel).unwrap(); // %.4s
        let formatted_va = format_c_string_args("%s %08x %.2f %.4s", &[], ap, &mem).unwrap();
        assert_eq!(formatted_va, "(null) 0000002a 3.25 init");
    }

    #[test]
    fn test_eval_c_int_and_f64_prefix_edge_cases() {
        assert_eq!(eval_c_int_from_cstr("  -42px", 10, true, false), ((-42i32) as u32, None, 5));
        assert_eq!(eval_c_int_from_cstr("+abc", 10, true, false), (0, None, 0));
        assert_eq!(eval_c_int_from_cstr("-", 0, true, true), (0, Some(0), 0));
        assert_eq!(eval_c_int_from_cstr("0xz", 0, true, false), (0, None, 1));
        assert_eq!(eval_c_int_from_cstr("0xdeadbeef", 0, false, false), (0xdead_beef, None, 10));
        assert_eq!(
            eval_c_int_from_cstr("-5", 10, true, true),
            ((-5i64 as u64) as u32, Some(((-5i64 as u64) >> 32) as u32), 2)
        );
        assert_eq!(eval_c_int_from_cstr("1234567890123", 10, true, true), (
            (1234567890123u64) as u32,
            Some((1234567890123u64 >> 32) as u32),
            13,
        ));

        assert_eq!(parse_f64_prefix("."), (0.0, 0));
        assert_eq!(parse_f64_prefix("-."), (0.0, 0));
        assert_eq!(parse_f64_prefix("+.5"), (0.5, 3));
        assert_eq!(parse_f64_prefix("1.25px"), (1.25, 4));
    }

    #[test]
    fn test_scanf_c_bytes_args_formats() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000_0000), 0x8000);
        let base = 0x1000_2000u32;
        let out_x = base + 0x00;
        let out_y = base + 0x04;
        let out_w = base + 0x08;
        let out_h = base + 0x0c;
        let out_i = base + 0x10;
        let out_dbl = base + 0x18;
        let out_str = base + 0x40;
        let out_val = base + 0x60;
        let out_n = base + 0x80;
        let out_b = base + 0x84;

        let sp = GuestAddr::new(0x1000_3000);
        mem.write_u32(sp.add(0), out_w).unwrap();
        mem.write_u32(sp.add(4), out_h).unwrap();
        mem.write_u32(sp.add(8), out_i).unwrap();
        mem.write_u32(sp.add(12), out_dbl).unwrap();
        mem.write_u32(sp.add(16), out_str).unwrap();
        mem.write_u32(sp.add(20), out_val).unwrap();
        mem.write_u32(sp.add(24), out_n).unwrap();
        mem.write_u32(sp.add(28), out_b).unwrap();

        let input = b"  { { 12.5 , -3.25 } , { 320, 480 } } -42 0x10 6.5 key=val_99% -7";
        let fmt = b" { { %f , %f } , { %f , %f } } %d %*i %lf %3s=%[^%]%%%n%hhd";
        let (matched, consumed) =
            scanf_c_bytes_args(input, fmt, &[out_x, out_y], sp, &mut mem).unwrap();
        assert_eq!(matched, 9);
        assert_eq!(consumed, input.len());
        assert_eq!(f32::from_bits(mem.read_u32(GuestAddr::new(out_x)).unwrap()), 12.5);
        assert_eq!(f32::from_bits(mem.read_u32(GuestAddr::new(out_y)).unwrap()), -3.25);
        assert_eq!(f32::from_bits(mem.read_u32(GuestAddr::new(out_w)).unwrap()), 320.0);
        assert_eq!(f32::from_bits(mem.read_u32(GuestAddr::new(out_h)).unwrap()), 480.0);
        assert_eq!(mem.read_u32(GuestAddr::new(out_i)).unwrap() as i32, -42);
        let mut dbl_bytes = [0u8; 8];
        mem.read_bytes(GuestAddr::new(out_dbl), &mut dbl_bytes).unwrap();
        assert_eq!(f64::from_le_bytes(dbl_bytes), 6.5);
        assert_eq!(BionicBridge::read_c_string(&mem, GuestAddr::new(out_str)).unwrap(), "key");
        assert_eq!(BionicBridge::read_c_string(&mem, GuestAddr::new(out_val)).unwrap(), "val_99");
        assert_eq!(mem.read_u32(GuestAddr::new(out_n)).unwrap(), (input.len() - 3) as u32);
        assert_eq!(mem.read_u8(GuestAddr::new(out_b)).unwrap() as i8, -7);

        // EOF on empty input returns -1
        let (eof_ret, _) = scanf_c_bytes_args(b"   ", b"%d", &[out_i], sp, &mut mem).unwrap();
        assert_eq!(eof_ret, -1);
    }

    #[test]
    fn test_vfs_stream_fgetc_fgets_fscanf() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000_0000), 0x8000);
        let mut bridge = BionicBridge::new(GuestAddr::new(0x0900_0000), GuestAddr::new(0x2000_0000), 0x10000);
        let stream = 0x1234u32;
        bridge.vfs_file_streams.insert(
            stream,
            (std::sync::Arc::new(b"A\nhello world\n-17 2.5\n".to_vec()), 0),
        );
        assert_eq!(bridge.read_stream_byte(stream), Some(b'A'));
        assert_eq!(bridge.read_stream_byte(stream), Some(b'\n'));

        let fmt_addr = 0x1000_0100u32;
        let line_sp = GuestAddr::new(0x1000_3100);
        let i_ptr = 0x1000_0200u32;
        let f_ptr = 0x1000_0204u32;
        // Skip "hello world\n" via scanf_stream %*[^\n]\n then read int & float
        let matched = bridge
            .scanf_stream(stream, b"%*[^\n] %d %f", &[i_ptr, f_ptr], line_sp, &mut mem)
            .unwrap();
        assert_eq!(matched, 2);
        assert_eq!(mem.read_u32(GuestAddr::new(i_ptr)).unwrap() as i32, -17);
        assert_eq!(f32::from_bits(mem.read_u32(GuestAddr::new(f_ptr)).unwrap()), 2.5);
        let _ = fmt_addr;
    }

    #[test]
    fn small_heap_spills_share_a_page_and_honor_alignment() {
        let base = GuestAddr::new(0x2000_0000);
        let mut mem = FlatMemory::new(base, 4096);
        let mut bridge = BionicBridge::new(GuestAddr::new(0x0900_0000), base, 0);
        bridge.set_mmap_bounds(base, base.add(4096));
        let mut slots = std::collections::HashSet::new();
        for i in 0..256 {
            let alignment = if i < 16 { 256 } else { 8 };
            let p = bridge.alloc_guest_memory(13, alignment, &mut mem);
            assert!(p >= base && p < base.add(4096));
            assert_eq!(p.as_u32() % alignment, 0);
            assert!(slots.insert(p));
        }
        assert_eq!(bridge.alloc_guest_memory(13, 8, &mut mem).as_u32(), 0);
        bridge.free_guest_memory(base.as_u32());
        assert_eq!(bridge.alloc_guest_memory(13, 16, &mut mem), base);
        assert_eq!(bridge.alloc_guest_memory(u32::MAX, 8, &mut mem).as_u32(), 0);
    }

    #[test]
    fn test_mmap_bounds_and_shared_cursor() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000_0000), 0x8000);
        let mut bridge = BionicBridge::new(
            GuestAddr::new(0x0900_0000),
            GuestAddr::new(0x1000_4000),
            0x1000,
        );
        // Force heap_current to heap_limit so allocations spill into mmap
        bridge.heap_current = bridge.heap_limit;

        let shared = Arc::new(AtomicU32::new(0x2000_0000));
        bridge.set_mmap_bounds(GuestAddr::new(0x2000_0000), GuestAddr::new(0x2001_0000));
        bridge.set_shared_mmap(shared.clone());

        // Simulate engine SYS_mmap2 reserving [0x2000_0000, 0x2000_4000)
        shared.store(0x2000_4000, Ordering::SeqCst);

        let a = bridge.alloc_mmap_bytes(0x4000, 0x1000, true).unwrap();
        assert_eq!(a.as_u32(), 0x2000_4000);
        assert_eq!(shared.load(Ordering::SeqCst), 0x2000_8000);

        // Overflow request must fail cleanly without moving cursors
        assert_eq!(bridge.alloc_mmap_bytes(0x9000, 0x1000, true), None);
        assert_eq!(shared.load(Ordering::SeqCst), 0x2000_8000);
        assert_eq!(bridge.mmap_current.as_u32(), 0x2000_8000);

        // Exact fit up to mmap_limit succeeds
        let b = bridge.alloc_mmap_bytes(0x8000, 0x1000, true).unwrap();
        assert_eq!(b.as_u32(), 0x2000_8000);
        assert_eq!(bridge.mmap_current.as_u32(), 0x2001_0000);

        // Heap spill at limit returns 0 instead of overflowing past mmap_limit
        assert_eq!(bridge.alloc_guest_memory(64, 8, &mut mem).as_u32(), 0);
        assert!(!bridge.heap_allocations.contains_key(&0));
        assert!(!bridge.heap_block_sizes.contains_key(&0));
    }

    #[test]
    fn test_calloc_mul_overflow_returns_null() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000_0000), 0x8000);
        let mut bridge = BionicBridge::new(
            GuestAddr::new(0x0900_0000),
            GuestAddr::new(0x1000_4000),
            0x2000,
        );
        let mut cpu = walzer32_core::CpuState::new();
        cpu.set_reg(Reg::R0, 0x8000_0001);
        cpu.set_reg(Reg::R1, 4);
        assert!(bridge
            .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Calloc as u32), &mut cpu, &mut mem)
            .unwrap());
        assert_eq!(cpu.reg(Reg::R0), 0);

        // Verify Mmap past limit returns MAP_FAILED (u32::MAX) without advancing cursor
        bridge.set_mmap_bounds(GuestAddr::new(0x2000_0000), GuestAddr::new(0x2000_2000));
        cpu.set_reg(Reg::R0, 0);
        cpu.set_reg(Reg::R1, 0x4000);
        cpu.set_reg(Reg::R2, 0x3);
        cpu.set_reg(Reg::R3, 0x22);
        assert!(bridge
            .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Mmap as u32), &mut cpu, &mut mem)
            .unwrap());
        assert_eq!(cpu.reg(Reg::R0), u32::MAX);
        assert_eq!(bridge.mmap_current.as_u32(), 0x2000_0000);
    }
}
