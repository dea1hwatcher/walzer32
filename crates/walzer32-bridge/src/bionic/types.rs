use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;
use walzer32_core::{GuestAddr, Memory, MemoryError};
use walzer32_rt::FutexManager;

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
    pub sigev_value: i32,
    pub interval_sec: u32,
    pub interval_nsec: u32,
    pub value_sec: u32,
    pub value_nsec: u32,
    pub overrun_count: u32,
    pub deadline: Option<Instant>,
    pub armed: bool,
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
    pub pending_events: std::collections::VecDeque<u32>,
    pub active_events: Vec<u32>,
    /// Real OS wake descriptor (`eventfd` on Android) registered with `ALooper_addFd`.
    pub wake_fd: Option<i32>,
    /// Deduplication flag: set on first queued event, cleared once queue drains.
    pub wake_signaled: bool,
}

