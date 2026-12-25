#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __android_log_print(prio: std::os::raw::c_int, tag: *const std::os::raw::c_char, fmt: *const std::os::raw::c_char, ...) -> std::os::raw::c_int;
}
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use walzer32_core::{GuestAddr, Memory, MemoryError, Reg};
use walzer32_elf::{DsoRegistry, SymbolResolver};
use walzer32_rt::FutexManager;
use crate::bionic_net::*;
use crate::bionic_regex::{count_capture_groups, fnmatch_internal, regex_match_internal, CompiledRegex};
pub use walzer32_elf::{RTLD_DEFAULT, RTLD_NEXT};


mod format;
mod func_id;
mod svc_core_math;
mod svc_fs_stdio;
mod svc_ndk;
mod svc_posix_net;
mod symbols;
mod time_parse;
mod types;

pub use func_id::{BionicFuncId, BIONIC_SVC_MAGIC};
pub use types::*;
use format::*;
use time_parse::*;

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
    // Runtime Android NDK passthrough (ALooper / ASensor via libandroid.so)
    pub host_ndk: crate::android_ndk::HostNdkBridge,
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
    pub idle_signals: std::sync::Arc<walzer32_rt::signals::IdleSignalCoordinator>,
    pub properties: crate::property::PropertyStore,
    pub stack_chk_guard_addr: GuestAddr,
    pub stack_chk_failed: bool,
    pub atexit_handlers: Vec<(GuestAddr, u32, GuestAddr)>,
    pub pthread_keys: HashMap<u32, Option<GuestAddr>>,
    pub pthread_specific: HashMap<(u32, u32), u32>,
    pub next_key_id: u32,
    pub env_vars: HashMap<String, String>,
    pub env_addrs: HashMap<String, GuestAddr>,
    pub env_vec_addr: GuestAddr,
    pub env_vec_cap: usize,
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
            host_ndk: crate::android_ndk::HostNdkBridge::new(),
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
            idle_signals: std::sync::Arc::new(walzer32_rt::signals::IdleSignalCoordinator::new()),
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
            env_vec_addr: GuestAddr::new(0),
            env_vec_cap: 0,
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

    fn normalize_guest_path(path: &str) -> String {
        let mut parts: Vec<&str> = Vec::new();
        for seg in path.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    }

    /// Rebuilds the guest NULL-terminated `environ` vector (and ensures every entry
    /// in `env_vars` has a stable `"KEY=VALUE\0"` buffer within heap/mmap bounds).
    fn sync_guest_environ(&mut self, mem: &mut impl Memory) -> Result<bool, MemoryError> {
        let mut keys: Vec<String> = self.env_vars.keys().cloned().collect();
        keys.sort();
        for key in &keys {
            if !self.env_addrs.contains_key(key)
                && let Some(val) = self.env_vars.get(key)
            {
                let entry = format!("{}={}\0", key, val);
                let bytes = entry.as_bytes();
                let addr = self.alloc_guest_memory(bytes.len() as u32, 8, mem);
                if addr.as_u32() == 0 {
                    self.write_errno(mem, 12); // ENOMEM
                    return Ok(false);
                }
                mem.write_bytes(addr, bytes)?;
                self.env_addrs.insert(key.clone(), addr);
            }
        }
        let needed = keys.len() + 1;
        if needed > self.env_vec_cap || self.env_vec_addr.as_u32() == 0 {
            let new_cap = needed.max(16).next_power_of_two();
            let vec_addr = self.alloc_guest_memory((new_cap * 4) as u32, 4, mem);
            if vec_addr.as_u32() == 0 {
                self.write_errno(mem, 12); // ENOMEM
                return Ok(false);
            }
            self.env_vec_addr = vec_addr;
            self.env_vec_cap = new_cap;
        }
        for (idx, key) in keys.iter().enumerate() {
            let entry_addr = self.env_addrs.get(key).copied().unwrap_or(GuestAddr::new(0));
            mem.write_u32(self.env_vec_addr.add((idx as u32) * 4), entry_addr.as_u32())?;
        }
        mem.write_u32(self.env_vec_addr.add((keys.len() as u32) * 4), 0)?;
        mem.write_u32(self.stub_base.add(0x4900), self.env_vec_addr.as_u32())?;
        Ok(true)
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
        #[cfg(target_os = "android")]
        {
            use std::os::unix::io::AsRawFd;
            let mut host_pollfds: Vec<libc::pollfd> = Vec::with_capacity(entries.len());
            let mut all_host = true;
            for &(fd, events) in &entries {
                if (fd as i32) < 0 {
                    host_pollfds.push(libc::pollfd { fd: -1, events: 0, revents: 0 });
                    continue;
                }
                let canon = self.resolve_fd(fd);
                let raw_opt = self.host_sockets.get(&canon).and_then(|s| match &s.backing {
                    HostSocketBacking::TcpStream(t) => Some(t.as_raw_fd()),
                    HostSocketBacking::TcpListener(l) => Some(l.as_raw_fd()),
                    HostSocketBacking::UdpSocket(u) => Some(u.as_raw_fd()),
                    _ => None,
                });
                if let Some(rf) = raw_opt {
                    host_pollfds.push(libc::pollfd {
                        fd: rf,
                        events: events as i16,
                        revents: 0,
                    });
                } else {
                    all_host = false;
                    break;
                }
            }
            if all_host {
                let rc = unsafe {
                    libc::poll(
                        host_pollfds.as_mut_ptr(),
                        host_pollfds.len() as libc::nfds_t,
                        wait_cap.as_millis().min(i32::MAX as u128) as i32,
                    )
                };
                if rc >= 0 {
                    let mut ready = 0u32;
                    for (idx, pfd) in host_pollfds.iter().enumerate() {
                        let slot = fds_ptr.add((idx as u32) * 8);
                        mem.write_u16(slot.add(6), pfd.revents as u16)?;
                        if pfd.revents != 0 {
                            ready += 1;
                        }
                    }
                    return Ok(ready);
                }
            }
        }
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

        if let Some(handled) = self.handle_svc_ndk(func_id, cpu, mem)? {
            return Ok(handled);
        }
        if let Some(handled) = self.handle_svc_posix_net(func_id, cpu, mem)? {
            return Ok(handled);
        }
        if let Some(handled) = self.handle_svc_fs_stdio(func_id, cpu, mem)? {
            return Ok(handled);
        }
        if let Some(handled) = self.handle_svc_core_math(func_id, cpu, mem)? {
            return Ok(handled);
        }

        Ok(false)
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

        let dir_addr = cur;
        mem.write_bytes(cur, dir.as_bytes())?;
        mem.write_u8(cur.add(dir.len() as u32), 0)?;
        cur = cur.add((dir.len() as u32 + 4) & !3);

        let shell_addr = cur;
        mem.write_bytes(cur, shell.as_bytes())?;
        mem.write_u8(cur.add(shell.len() as u32), 0)?;

        // ARM32 Bionic LP32 struct passwd (24 bytes; pw_gecos is #defined to pw_passwd):
        // pw_name: offset 0
        // pw_passwd: offset 4
        // pw_uid: offset 8
        // pw_gid: offset 12
        // pw_dir: offset 16
        // pw_shell: offset 20
        mem.write_u32(pwd_addr, name_addr.as_u32())?;
        mem.write_u32(pwd_addr.add(4), pass_addr.as_u32())?;
        mem.write_u32(pwd_addr.add(8), uid)?;
        mem.write_u32(pwd_addr.add(12), gid)?;
        mem.write_u32(pwd_addr.add(16), dir_addr.as_u32())?;
        mem.write_u32(pwd_addr.add(20), shell_addr.as_u32())?;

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
        walzer32_core::read_guest_cstring_bytes(mem, addr, walzer32_core::DEFAULT_MAX_CSTRING_LEN)
    }

    fn read_c_string(mem: &(impl Memory + ?Sized), addr: GuestAddr) -> Result<String, MemoryError> {
        walzer32_core::read_guest_cstring(mem, addr, walzer32_core::DEFAULT_MAX_CSTRING_LEN)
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

impl SymbolResolver for BionicBridge {
    fn resolve(&self, name: &str) -> Option<GuestAddr> {
        if let Some(&addr) = self.symbol_table.get(name) {
            return Some(addr);
        }
        self.dso_registry.resolve(name)
    }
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

    #[test]
    fn test_aeabi_d2lz_boundaries() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000_0000), 0x8000);
        let mut bridge = BionicBridge::new(
            GuestAddr::new(0x0900_0000),
            GuestAddr::new(0x1000_4000),
            0x2000,
        );
        let call = |bridge: &mut BionicBridge, mem: &mut FlatMemory, d: f64| -> i64 {
            let mut cpu = walzer32_core::CpuState::new();
            let bits = d.to_bits();
            cpu.set_reg(Reg::R0, bits as u32);
            cpu.set_reg(Reg::R1, (bits >> 32) as u32);
            assert!(bridge
                .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::AeabiD2lz as u32), &mut cpu, mem)
                .unwrap());
            ((cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32)) as i64
        };
        assert_eq!(call(&mut bridge, &mut mem, 0.0), 0);
        assert_eq!(call(&mut bridge, &mut mem, -0.0), 0);
        assert_eq!(call(&mut bridge, &mut mem, f64::NAN), 0);
        assert_eq!(call(&mut bridge, &mut mem, 42.9), 42);
        assert_eq!(call(&mut bridge, &mut mem, -42.9), -42);
        assert_eq!(call(&mut bridge, &mut mem, 1e12 + 0.75), 1_000_000_000_000);
        assert_eq!(call(&mut bridge, &mut mem, -1e12 - 0.75), -1_000_000_000_000);
        assert_eq!(call(&mut bridge, &mut mem, 1e25), i64::MAX);
        assert_eq!(call(&mut bridge, &mut mem, f64::INFINITY), i64::MAX);
        assert_eq!(call(&mut bridge, &mut mem, -1e25), i64::MIN);
        assert_eq!(call(&mut bridge, &mut mem, f64::NEG_INFINITY), i64::MIN);
    }
}

impl BionicBridge {
    /// Enqueues an input event on `queue_handle` and wakes its attached looper
    /// at most once until the queue drains via `AInputQueue_getEvent`.
    /// Returns `true` when a wake notification was emitted, `false` when coalesced.
    pub fn enqueue_input_event(&mut self, queue_handle: u32, event: u32) -> bool {
        let (attached_looper, wake_fd, should_signal) = {
            let q = self.input_queues.entry(queue_handle).or_insert_with(|| InputQueueState {
                handle: queue_handle,
                ..InputQueueState::default()
            });
            q.pending_events.push_back(event);
            let should_signal = !q.wake_signaled;
            if should_signal {
                q.wake_signaled = true;
            }
            (q.attached_looper, q.wake_fd, should_signal)
        };
        if !should_signal {
            return false;
        }
        if attached_looper != 0 {
            if self.host_ndk.is_host_looper(attached_looper) {
                if let Some(fd) = wake_fd {
                    return crate::android_ndk::signal_wake_fd(fd);
                }
                return false;
            }
            for looper in self.loopers.values_mut() {
                if looper.handle == attached_looper {
                    looper.woken = true;
                    break;
                }
            }
        }
        true
    }
}

impl Drop for BionicBridge {
    fn drop(&mut self) {
        for q in self.input_queues.values_mut() {
            if let Some(fd) = q.wake_fd.take() {
                if q.attached_looper != 0 && self.host_ndk.is_host_looper(q.attached_looper) {
                    let _ = self.host_ndk.looper_remove_fd(q.attached_looper, fd);
                    let _ = self.host_ndk.looper_release(q.attached_looper);
                }
                crate::android_ndk::close_wake_fd(fd);
            }
        }
    }
}
