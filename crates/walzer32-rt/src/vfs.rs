use std::collections::HashMap;
use std::sync::Arc;
use walzer32_core::{GuestAddr, Memory, MemoryError};

/// Standard Linux errnos returned as negative numbers to guest syscalls
pub const ENOENT: i32 = -2;
pub const EIO: i32 = -5;
pub const EBADF: i32 = -9;
pub const EACCES: i32 = -13;
pub const EEXIST: i32 = -17;
pub const EINVAL: i32 = -22;
pub const ESPIPE: i32 = -29;

/// Translates a host `std::io::Error` into the matching negative Linux errno.
fn io_errno(err: &std::io::Error) -> i32 {
    match err.kind() {
        std::io::ErrorKind::NotFound => ENOENT,
        std::io::ErrorKind::PermissionDenied => EACCES,
        std::io::ErrorKind::AlreadyExists => EEXIST,
        _ => EIO,
    }
}

/// Standard file seek whence options
pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

/// Standard Linux file mode constants for stat64
pub const S_IFREG: u32 = 0o100000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IRUSR: u32 = 0o0400;
pub const S_IWUSR: u32 = 0o0200;
pub const S_IRGRP: u32 = 0o0040;
pub const S_IROTH: u32 = 0o0004;

/// Standard 32-bit ARM Linux `struct stat64`
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Stat64 {
    pub st_dev: u64,
    pub __pad0: u32,
    pub __st_ino: u32,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub __pad3: u32,
    pub st_size: i64,
    pub st_blksize: u32,
    pub st_blocks: u64,
    pub st_atime: u32,
    pub st_atime_nsec: u32,
    pub st_mtime: u32,
    pub st_mtime_nsec: u32,
    pub st_ctime: u32,
    pub st_ctime_nsec: u32,
    pub st_ino: u64,
}

impl Stat64 {
    /// Writes the stat64 structure directly to guest memory in ARM32 little-endian format
    pub fn write_to_memory(&self, mem: &mut dyn Memory, addr: GuestAddr) -> Result<(), MemoryError> {
        let mut bytes = [0u8; 104];
        let dev = self.st_dev.to_le_bytes();
        bytes[0..8].copy_from_slice(&dev);
        bytes[8..12].copy_from_slice(&self.__pad0.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.__st_ino.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.st_mode.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.st_nlink.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.st_uid.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.st_gid.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.st_rdev.to_le_bytes());
        bytes[40..44].copy_from_slice(&self.__pad3.to_le_bytes());
        bytes[44..52].copy_from_slice(&self.st_size.to_le_bytes());
        bytes[52..56].copy_from_slice(&self.st_blksize.to_le_bytes());
        bytes[56..64].copy_from_slice(&self.st_blocks.to_le_bytes());
        bytes[64..68].copy_from_slice(&self.st_atime.to_le_bytes());
        bytes[68..72].copy_from_slice(&self.st_atime_nsec.to_le_bytes());
        bytes[72..76].copy_from_slice(&self.st_mtime.to_le_bytes());
        bytes[76..80].copy_from_slice(&self.st_mtime_nsec.to_le_bytes());
        bytes[80..84].copy_from_slice(&self.st_ctime.to_le_bytes());
        bytes[84..88].copy_from_slice(&self.st_ctime_nsec.to_le_bytes());
        bytes[88..96].copy_from_slice(&self.st_ino.to_le_bytes());

        mem.write_bytes(addr, &bytes)?;
        Ok(())
    }
}

/// Helper function to read a null-terminated C string from guest memory
pub fn read_cstring_from_mem(
    mem: &dyn Memory,
    addr: GuestAddr,
    max_len: usize,
) -> Result<String, MemoryError> {
    let mut bytes = Vec::new();
    let mut offset = 0;
    while offset < max_len {
        let b = mem.read_u8(addr.add(offset as u32))?;
        if b == 0 {
            break;
        }
        bytes.push(b);
        offset += 1;
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// A 64KB sliding buffer cache window for read-only file descriptors to accelerate small reads
/// and eliminate millions of tiny FUSE / disk calls during archive indexing (e.g. Syberia, Unity asset bundles).
#[derive(Debug, Clone)]
pub struct ReadWindow {
    pub position: u64,
    pub size: u64,
    pub size_known: bool,
    window: Vec<u8>,
    window_offset: u64,
    window_length: usize,
    window_generation: u64,
}

impl Default for ReadWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReadWindow {
    pub const WINDOW_CAPACITY: usize = 64 * 1024; // 64 KB

    pub fn new() -> Self {
        Self {
            position: 0,
            size: 0,
            size_known: false,
            window: vec![0u8; Self::WINDOW_CAPACITY],
            window_offset: 0,
            window_length: 0,
            window_generation: 0,
        }
    }

    pub fn set_size(&mut self, size: u64) {
        self.size = size;
        self.size_known = true;
    }

    #[inline]
    pub fn holds(&self, generation: u64, length: usize) -> bool {
        self.window_length != 0
            && self.window_generation == generation
            && self.position >= self.window_offset
            && self.position + (length as u64) <= self.window_offset + (self.window_length as u64)
    }

    #[inline]
    pub fn copy_held(&mut self, out: &mut [u8]) {
        let start = (self.position - self.window_offset) as usize;
        let len = out.len();
        out.copy_from_slice(&self.window[start..start + len]);
        self.position += len as u64;
    }

    pub fn fill_from_slice(
        &mut self,
        source: &[u8],
        out: &mut [u8],
        generation: u64,
    ) -> usize {
        let pos = self.position as usize;
        if pos >= source.len() {
            return 0;
        }

        let available_in_src = source.len() - pos;
        if out.len() > Self::WINDOW_CAPACITY {
            let to_copy = available_in_src.min(out.len());
            out[..to_copy].copy_from_slice(&source[pos..pos + to_copy]);
            self.position += to_copy as u64;
            self.window_length = 0;
            self.window_generation = generation;
            return to_copy;
        }

        let window_chunk = available_in_src.min(Self::WINDOW_CAPACITY);
        self.window[..window_chunk].copy_from_slice(&source[pos..pos + window_chunk]);
        self.window_offset = self.position;
        self.window_length = window_chunk;
        self.window_generation = generation;

        let to_copy = out.len().min(window_chunk);
        out[..to_copy].copy_from_slice(&self.window[..to_copy]);
        self.position += to_copy as u64;
        to_copy
    }

    pub fn seek(&mut self, offset: i64, whence: i32) -> Option<u64> {
        let new_pos: i64 = match whence {
            0 => offset, // SEEK_SET
            1 => (self.position as i64).checked_add(offset)?, // SEEK_CUR
            2 => { // SEEK_END
                if !self.size_known {
                    return None;
                }
                (self.size as i64).checked_add(offset)?
            }
            _ => return None,
        };

        if new_pos < 0 {
            return None;
        }

        self.position = new_pos as u64;
        Some(self.position)
    }

    #[inline]
    pub fn drop_window(&mut self) {
        self.window_length = 0;
    }
}

#[derive(Debug)]
pub struct OpenFile {
    pub path: String,
    pub content: Arc<Vec<u8>>,
    pub cursor: usize,
    pub flags: u32,
    pub read_window: Option<ReadWindow>,
    /// Real host file backing descriptors inside the app data directory.
    /// Such files survive the process; everything else stays in memory.
    pub host_file: Option<std::fs::File>,
}

impl Clone for OpenFile {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            content: Arc::clone(&self.content),
            cursor: self.cursor,
            flags: self.flags,
            read_window: self.read_window.clone(),
            host_file: self.host_file.as_ref().and_then(|f| f.try_clone().ok()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AshmemRegion {
    pub fd: u32,
    pub name: String,
    pub size: usize,
    pub prot_mask: u32,
    pub is_initialized: bool,
    pub data: Arc<std::sync::Mutex<Vec<u8>>>,
}

/// Virtual File System for Android environment virtualization and Bionic path redirection
#[derive(Debug, Clone)]
pub struct VirtualFileSystem {
    /// Only this app's data tree is backed by the host filesystem.
    app_data_prefix: Option<String>,
    /// Optional host root for the app data tree. `None` means the guest path is
    /// already the real host path (Android); tests point it at a temporary directory.
    host_data_root: Option<std::path::PathBuf>,
    /// In-memory synthetic virtual files (e.g. /proc/cpuinfo, /system/build.prop)
    pub virtual_files: HashMap<String, Arc<Vec<u8>>>,
    /// Prefix redirection mapping (e.g. /system/lib/ -> /data/walzer32/system/lib/)
    pub redirects: Vec<(String, String)>,
    /// Open file descriptors (starting from fd 3)
    pub open_fds: HashMap<u32, OpenFile>,
    /// Open Ashmem / Memfd shared memory regions
    pub ashmem_regions: HashMap<u32, AshmemRegion>,
    pub vfs_generation: u64,
    next_fd: u32,
}

impl Default for VirtualFileSystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualFileSystem {
    /// Creates a new VirtualFileSystem initialized with standard ARMv7 Android files
    pub fn new() -> Self {
        let mut vfs = Self {
            app_data_prefix: None,
            host_data_root: None,
            virtual_files: HashMap::new(),
            redirects: Vec::new(),
            open_fds: HashMap::new(),
            ashmem_regions: HashMap::new(),
            vfs_generation: 0,
            next_fd: 3,
        };

        vfs.init_default_android_environment();
        vfs
    }

    #[inline]
    fn make_open_file(path: String, content: Arc<Vec<u8>>, flags: u32) -> OpenFile {
        let is_read_only = (flags & 3) == 0;
        let read_window = if is_read_only && !content.is_empty() {
            let mut w = ReadWindow::new();
            w.set_size(content.len() as u64);
            Some(w)
        } else {
            None
        };
        OpenFile {
            path,
            content,
            cursor: 0,
            flags,
            read_window,
            host_file: None,
        }
    }

    /// Initializes standard Android ARMv7-A system files:
    /// - /proc/cpuinfo (Qualcomm MSM8998 ARMv7-A with NEON, VFPv3, VFPv4, IDIVA, IDIVT)
    /// - /proc/version
    /// - /sys/devices/system/cpu/online
    /// - /sys/devices/system/cpu/present
    /// - /sys/devices/system/cpu/possible
    /// - /system/build.prop
    pub fn init_default_android_environment(&mut self) {
        let cpuinfo = "\
processor\t: 0
model name\t: ARMv7 Processor rev 4 (v7l)
BogoMIPS\t: 38.40
Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt
CPU implementer\t: 0x41
CPU architecture: 7
CPU variant\t: 0x0
CPU part\t: 0xc07
CPU revision\t: 4

processor\t: 1
model name\t: ARMv7 Processor rev 4 (v7l)
BogoMIPS\t: 38.40
Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt
CPU implementer\t: 0x41
CPU architecture: 7
CPU variant\t: 0x0
CPU part\t: 0xc07
CPU revision\t: 4

Hardware\t: Qualcomm Technologies, Inc MSM8998
Revision\t: 0000
Serial\t\t: 0000000000000000
";
        self.register_file("/proc/cpuinfo", cpuinfo.as_bytes().to_vec());

        let version = "Linux version 4.14.180-perf+ (android-build@google.com) (clang version 10.0.7) #1 SMP PREEMPT Thu Jan 1 00:00:00 UTC 2026\n";
        self.register_file("/proc/version", version.as_bytes().to_vec());

        self.register_file("/sys/devices/system/cpu/online", b"0-7\n".to_vec());
        self.register_file("/sys/devices/system/cpu/present", b"0-7\n".to_vec());
        self.register_file("/sys/devices/system/cpu/possible", b"0-7\n".to_vec());

        let build_prop = "\
ro.product.cpu.abi=armeabi-v7a
ro.product.cpu.abilist=armeabi-v7a,armeabi
ro.product.cpu.abilist32=armeabi-v7a,armeabi
ro.product.cpu.abilist64=
ro.build.version.sdk=24
ro.build.version.release=7.0
ro.product.model=SM-J500F
ro.product.brand=samsung
ro.product.manufacturer=samsung
ro.hardware=qcom
ro.board.platform=msm8916
ro.debuggable=0
ro.secure=1
";
        self.register_file("/system/build.prop", build_prop.as_bytes().to_vec());
    }

    /// Registers or overwrites a synthetic virtual file in the VFS
    pub fn register_file(&mut self, path: &str, content: Vec<u8>) {
        self.register_file_arc(path, Arc::new(content));
    }

    /// Registers or overwrites a synthetic virtual file using a shared Arc buffer
    pub fn register_file_arc(&mut self, path: &str, content: Arc<Vec<u8>>) {
        self.virtual_files.insert(path.to_string(), content);
    }

    /// Mounts an Android OBB expansion file using a shared Arc buffer to eliminate duplication
    pub fn mount_obb_arc(&mut self, package_name: &str, version: u32, content: Arc<Vec<u8>>) {
        let path1 = format!("/sdcard/Android/obb/{package_name}/main.{version}.{package_name}.obb");
        let path2 = format!("/storage/emulated/0/Android/obb/{package_name}/main.{version}.{package_name}.obb");
        let path3 = format!("/data/media/0/Android/obb/{package_name}/main.{version}.{package_name}.obb");
        self.virtual_files.insert(path1, Arc::clone(&content));
        self.virtual_files.insert(path2, Arc::clone(&content));
        self.virtual_files.insert(path3, content);
    }

    /// Mounts an Android patch OBB expansion file using a shared Arc buffer
    pub fn mount_patch_obb_arc(&mut self, package_name: &str, version: u32, content: Arc<Vec<u8>>) {
        let path1 = format!("/sdcard/Android/obb/{package_name}/patch.{version}.{package_name}.obb");
        let path2 = format!("/storage/emulated/0/Android/obb/{package_name}/patch.{version}.{package_name}.obb");
        let path3 = format!("/data/media/0/Android/obb/{package_name}/patch.{version}.{package_name}.obb");
        self.virtual_files.insert(path1, Arc::clone(&content));
        self.virtual_files.insert(path2, Arc::clone(&content));
        self.virtual_files.insert(path3, content);
    }

    /// Resolves an openat relative or absolute path against dirfd
    pub fn resolve_at_path(&self, dirfd: i32, path: &str) -> String {
        if path.starts_with('/') {
            return path.to_string();
        }
        if dirfd == -100 {
            // AT_FDCWD
            format!("/{}", path.trim_start_matches('/'))
        } else if let Some(base) = self.fd_path(dirfd as u32) {
            format!("{}/{}", base.trim_end_matches('/'), path.trim_start_matches('/'))
        } else {
            path.to_string()
        }
    }

    /// Opens a file relative to a directory file descriptor (POSIX openat)
    pub fn openat(&mut self, dirfd: i32, path: &str, flags: u32) -> Result<u32, i32> {
        let resolved = self.resolve_at_path(dirfd, path);
        self.open(&resolved, flags)
    }

    /// Mounts an Android OBB expansion file at the standard system paths:
    /// - /sdcard/Android/obb/{package_name}/main.{version}.{package_name}.obb
    /// - /storage/emulated/0/Android/obb/{package_name}/main.{version}.{package_name}.obb
    /// - /data/media/0/Android/obb/{package_name}/main.{version}.{package_name}.obb
    pub fn mount_obb(&mut self, package_name: &str, version: u32, content: Vec<u8>) {
        let arc = Arc::new(content);
        let path1 = format!("/sdcard/Android/obb/{package_name}/main.{version}.{package_name}.obb");
        let path2 = format!("/storage/emulated/0/Android/obb/{package_name}/main.{version}.{package_name}.obb");
        let path3 = format!("/data/media/0/Android/obb/{package_name}/main.{version}.{package_name}.obb");
        self.virtual_files.insert(path1, Arc::clone(&arc));
        self.virtual_files.insert(path2, Arc::clone(&arc));
        self.virtual_files.insert(path3, arc);
    }

    /// Mounts an Android patch OBB expansion file at the standard system paths:
    /// - /sdcard/Android/obb/{package_name}/patch.{version}.{package_name}.obb
    /// - /storage/emulated/0/Android/obb/{package_name}/patch.{version}.{package_name}.obb
    /// - /data/media/0/Android/obb/{package_name}/patch.{version}.{package_name}.obb
    pub fn mount_patch_obb(&mut self, package_name: &str, version: u32, content: Vec<u8>) {
        let arc = Arc::new(content);
        let path1 = format!("/sdcard/Android/obb/{package_name}/patch.{version}.{package_name}.obb");
        let path2 = format!("/storage/emulated/0/Android/obb/{package_name}/patch.{version}.{package_name}.obb");
        let path3 = format!("/data/media/0/Android/obb/{package_name}/patch.{version}.{package_name}.obb");
        self.virtual_files.insert(path1, Arc::clone(&arc));
        self.virtual_files.insert(path2, Arc::clone(&arc));
        self.virtual_files.insert(path3, arc);
    }

    /// Mounts a package's private app data directory in VFS (/data/data/{package_name}/)
    pub fn mount_app_data_dir(&mut self, package_name: &str) {
        let base_path = format!("/data/data/{package_name}");
        let user_path = format!("/data/user/0/{package_name}");
        self.app_data_prefix = Some(format!("{base_path}/"));
        self.add_redirect(&user_path, &base_path);
    }

    /// Overrides where the app data tree lives on the host (used by tests).
    pub fn set_host_data_root(&mut self, root: impl Into<std::path::PathBuf>) {
        self.host_data_root = Some(root.into());
    }

    /// Maps a resolved guest path inside the app data directory to the real
    /// host path. Returns `None` outside the app tree or on path traversal.
    pub fn host_data_path(&self, resolved: &str) -> Option<std::path::PathBuf> {
        let prefix = self.app_data_prefix.as_deref()?;
        let tail = resolved.strip_prefix(prefix)?;
        let tail = tail.strip_suffix('/').unwrap_or(tail);
        if tail.is_empty() || tail.split('/').any(|c| matches!(c, "" | "." | "..")) {
            return None;
        }
        Some(match &self.host_data_root {
            Some(root) => root.join(tail),
            None => std::path::PathBuf::from(resolved),
        })
    }

    /// Host path used by stdio helpers: app data files follow the host mapping,
    /// every other path keeps the redirected guest path.
    pub fn host_open_path(&self, raw_path: &str) -> std::path::PathBuf {
        let resolved = self.resolve_path(raw_path);
        match self.host_data_path(&resolved) {
            Some(path) => path,
            None => std::path::PathBuf::from(resolved),
        }
    }

    /// True if the path exists in the overlay or on the host filesystem.
    pub fn exists(&self, raw_path: &str) -> bool {
        let resolved = self.resolve_path(raw_path);
        if self.virtual_files.contains_key(&resolved) {
            return true;
        }
        if let Some(host_path) = self.host_data_path(&resolved) {
            return host_path.exists();
        }
        std::path::Path::new(&resolved).exists()
    }

    /// Atomically renames a file inside the app data directory on the host filesystem.
    pub fn rename_app_file(&mut self, from: &str, to: &str) -> Result<(), i32> {
        let old = self.resolve_path(from);
        let new = self.resolve_path(to);
        let (Some(old_host), Some(new_host)) = (self.host_data_path(&old), self.host_data_path(&new)) else {
            return Err(EACCES);
        };
        match std::fs::rename(&old_host, &new_host) {
            Ok(()) => {
                for file in self.open_fds.values_mut() {
                    if file.path == old {
                        file.path.clone_from(&new);
                    } else if file.path == new {
                        // An outstanding descriptor still refers to the replaced file.
                        file.path.clear();
                    }
                }
                self.vfs_generation = self.vfs_generation.wrapping_add(1);
                Ok(())
            }
            Err(err) => {
                // Legacy in-memory overlay entries (e.g. registered by tests) still rename in memory.
                if let Some(content) = self.virtual_files.remove(&old) {
                    self.virtual_files.insert(new, content);
                    self.vfs_generation = self.vfs_generation.wrapping_add(1);
                    return Ok(());
                }
                Err(io_errno(&err))
            }
        }
    }

    /// Removes a file inside the app data directory from the host filesystem.
    pub fn unlink_app_file(&mut self, raw_path: &str) -> Result<(), i32> {
        let resolved = self.resolve_path(raw_path);
        let Some(host_path) = self.host_data_path(&resolved) else {
            return Err(EACCES);
        };
        self.virtual_files.remove(&resolved);
        match std::fs::remove_file(&host_path) {
            Ok(()) => {
                self.vfs_generation = self.vfs_generation.wrapping_add(1);
                Ok(())
            }
            Err(err) => Err(io_errno(&err)),
        }
    }

    /// Creates a directory inside the app data tree on the host filesystem.
    pub fn mkdir_app_dir(&mut self, raw_path: &str) -> Result<(), i32> {
        let resolved = self.resolve_path(raw_path);
        let Some(host_path) = self.host_data_path(&resolved) else {
            return Err(EACCES);
        };
        std::fs::create_dir_all(&host_path).map_err(|err| io_errno(&err))
    }

    /// Removes an empty directory inside the app data tree on the host filesystem.
    pub fn rmdir_app_dir(&mut self, raw_path: &str) -> Result<(), i32> {
        let resolved = self.resolve_path(raw_path);
        let Some(host_path) = self.host_data_path(&resolved) else {
            return Err(EACCES);
        };
        std::fs::remove_dir(&host_path).map_err(|err| io_errno(&err))
    }

    /// Adds a prefix path redirection rule (e.g. from "/system/lib/" to "/data/walzer32/system/lib/")
    pub fn add_redirect(&mut self, from: &str, to: &str) {
        self.redirects.push((from.to_string(), to.to_string()));
    }

    /// Resolves path using redirection rules
    pub fn resolve_path(&self, path: &str) -> String {
        for (from, to) in &self.redirects {
            if path.starts_with(from) {
                return format!("{}{}", to, &path[from.len()..]);
            }
        }
        path.to_string()
    }

    /// Looks up virtual file content by path after applying path redirections
    pub fn get_file(&self, raw_path: &str) -> Option<Arc<Vec<u8>>> {
        let resolved = self.resolve_path(raw_path);
        self.virtual_files.get(&resolved).cloned()
    }

    /// Generates a standardized 32-bit /proc/self/maps layout with 8-digit hexadecimal addresses.
    pub fn generate_proc_maps(&self, extra_modules: &[(u32, u32, &str)]) -> String {
        let mut text = String::with_capacity(4096);
        text.push_str("00100000-00180000 r-xp 00000000 00:00 0 /system/lib/libc.so\n");
        text.push_str("00180000-00200000 r-xp 00000000 00:00 0 /system/lib/libm.so\n");
        text.push_str("00200000-00280000 r-xp 00000000 00:00 0 /system/lib/libdl.so\n");

        for (base, end, path) in extra_modules {
            let line = format!("{:08x}-{:08x} r-xp 00000000 00:00 0 {}\n", base, end, path);
            text.push_str(&line);
        }

        text.push_str("12bc0000-12c00000 rw-p 00000000 00:00 0 [stack]\n");
        text.push_str("12c00000-12c40000 rw-p 00000000 00:00 0 [heap]\n");
        text
    }

    /// Opens a file by path, returning a guest file descriptor (>= 3) or -errno.
    /// Files inside the app data directory are backed by real host files so
    /// saves survive the process; everything else uses the in-memory overlay.
    pub fn open(&mut self, raw_path: &str, flags: u32) -> Result<u32, i32> {
        let resolved = self.resolve_path(raw_path);
        if let Some(host_path) = self.host_data_path(&resolved) {
            return self.open_host_file(resolved, host_path, flags);
        }

        // Special handling for 32-bit /proc/self/maps virtualization
        if resolved == "/proc/self/maps" {
            let content = if let Some(c) = self.virtual_files.get(&resolved).cloned() {
                c
            } else {
                Arc::new(self.generate_proc_maps(&[]).into_bytes())
            };
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.insert(fd, Self::make_open_file(resolved, content, flags));
            return Ok(fd);
        }

        // Special handling for Android /dev/ashmem anonymous shared memory device
        if resolved == "/dev/ashmem" {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.ashmem_regions.insert(
                fd,
                AshmemRegion {
                    fd,
                    name: "dev/ashmem".to_string(),
                    size: 0,
                    prot_mask: 0x7,
                    is_initialized: false,
                    data: Arc::new(std::sync::Mutex::new(Vec::new())),
                },
            );
            return Ok(fd);
        }

        let is_dir = self.list_dir(&resolved).is_some();
        if let Some(content) = self.virtual_files.get(&resolved).cloned() {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.insert(fd, Self::make_open_file(resolved, content, flags));
            Ok(fd)
        } else if is_dir {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.insert(fd, Self::make_open_file(resolved, Arc::new(Vec::new()), flags));
            Ok(fd)
        } else if let Ok(bytes) = std::fs::read(&resolved) {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.insert(fd, Self::make_open_file(resolved, Arc::new(bytes), flags));
            Ok(fd)
        } else {
            Err(ENOENT)
        }
    }

    /// Opens a real host file inside the app data directory.
    fn open_host_file(
        &mut self,
        resolved: String,
        host_path: std::path::PathBuf,
        flags: u32,
    ) -> Result<u32, i32> {
        const O_WRONLY: u32 = 1;
        const O_RDWR: u32 = 2;
        const O_CREAT: u32 = 0x40;
        const O_EXCL: u32 = 0x80;
        const O_TRUNC: u32 = 0x200;
        const O_APPEND: u32 = 0x400;

        let access = flags & 3;
        let mut opts = std::fs::OpenOptions::new();
        match access {
            O_WRONLY => {
                opts.write(true);
            }
            O_RDWR => {
                opts.read(true).write(true);
            }
            _ => {
                opts.read(true);
            }
        }
        if flags & O_CREAT != 0 {
            if flags & O_EXCL != 0 {
                opts.create_new(true);
            } else {
                opts.create(true);
            }
        }
        if flags & O_TRUNC != 0 && access != 0 {
            opts.truncate(true);
        }
        if flags & O_APPEND != 0 {
            opts.append(true);
        }
        // The app UID owns its data tree; create missing subdirectories on demand.
        if flags & O_CREAT != 0 {
            if let Some(parent) = host_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        match opts.open(&host_path) {
            Ok(file) => {
                let fd = self.next_fd;
                self.next_fd += 1;
                self.open_fds.insert(
                    fd,
                    OpenFile {
                        path: resolved,
                        content: Arc::new(Vec::new()),
                        cursor: 0,
                        flags,
                        read_window: None,
                        host_file: Some(file),
                    },
                );
                Ok(fd)
            }
            Err(err) => Err(io_errno(&err)),
        }
    }

    /// Truncates an open host-backed descriptor to `len` bytes. In-memory
    /// descriptors are handled by their own write path and are left untouched.
    pub fn ftruncate(&mut self, fd: u32, len: usize) -> Result<(), i32> {
        if let Some(file) = self.open_fds.get_mut(&fd) {
            if let Some(host) = file.host_file.as_mut() {
                host.set_len(len as u64).map_err(|err| io_errno(&err))?;
                if file.cursor > len {
                    file.cursor = len;
                }
            }
        }
        Ok(())
    }

    /// Creates a memory-backed anonymous file (memfd)
    pub fn create_memfd(&mut self, name: &str, _flags: u32) -> Result<u32, i32> {
        let fd = self.next_fd;
        self.next_fd += 1;
        self.ashmem_regions.insert(
            fd,
            AshmemRegion {
                fd,
                name: name.to_string(),
                size: 0,
                prot_mask: 0x7,
                is_initialized: true,
                data: Arc::new(std::sync::Mutex::new(Vec::new())),
            },
        );
        Ok(fd)
    }

    /// Closes an open guest file descriptor
    pub fn close(&mut self, fd: u32) -> Result<(), i32> {
        if self.open_fds.remove(&fd).is_some() || self.ashmem_regions.remove(&fd).is_some() {
            Ok(())
        } else {
            Err(EBADF)
        }
    }

    /// Reads bytes from an open guest file descriptor into a buffer
    pub fn read(&mut self, fd: u32, buf: &mut [u8]) -> Result<usize, i32> {
        if let Some(ashmem) = self.ashmem_regions.get(&fd) {
            if let Ok(lock) = ashmem.data.lock() {
                let available = lock.len().min(buf.len());
                buf[..available].copy_from_slice(&lock[..available]);
                return Ok(available);
            }
        }

        let current_gen = self.vfs_generation;
        let file = self.open_fds.get_mut(&fd).ok_or(EBADF)?;
        if let Some(host) = file.host_file.as_mut() {
            use std::io::{Read, Seek, SeekFrom};
            host.seek(SeekFrom::Start(file.cursor as u64)).map_err(|_| EIO)?;
            let n = host.read(buf).map_err(|_| EIO)?;
            file.cursor += n;
            return Ok(n);
        }
        if let Some(ref mut win) = file.read_window {
            if win.holds(current_gen, buf.len()) {
                win.copy_held(buf);
                file.cursor = win.position as usize;
                return Ok(buf.len());
            }
            let read_bytes = win.fill_from_slice(&file.content, buf, current_gen);
            file.cursor = win.position as usize;
            return Ok(read_bytes);
        }

        if file.cursor >= file.content.len() {
            return Ok(0); // EOF
        }

        let available = file.content.len() - file.cursor;
        let to_read = available.min(buf.len());
        buf[..to_read].copy_from_slice(&file.content[file.cursor..file.cursor + to_read]);
        file.cursor += to_read;
        Ok(to_read)
    }

    /// Writes bytes to an open guest file descriptor (e.g. ashmem / memfd / open file)
    pub fn write(&mut self, fd: u32, buf: &[u8]) -> Result<usize, i32> {
        self.vfs_generation = self.vfs_generation.wrapping_add(1);
        if let Some(ashmem) = self.ashmem_regions.get_mut(&fd) {
            if let Ok(mut lock) = ashmem.data.lock() {
                let count = buf.len();
                if lock.len() < count {
                    lock.resize(count, 0);
                }
                lock[..count].copy_from_slice(buf);
                return Ok(count);
            }
        }

        if let Some(file) = self.open_fds.get_mut(&fd) {
            if let Some(host) = file.host_file.as_mut() {
                use std::io::{Seek, SeekFrom, Write};
                let append = (file.flags & 0x400) != 0;
                if !append {
                    host.seek(SeekFrom::Start(file.cursor as u64)).map_err(|_| EIO)?;
                }
                let count = host.write(buf).map_err(|_| EIO)?;
                file.cursor = if append {
                    host.stream_position().map(|p| p as usize).unwrap_or(file.cursor + count)
                } else {
                    file.cursor + count
                };
                return Ok(count);
            }
            if let Some(ref mut win) = file.read_window {
                win.drop_window();
            }
            let count = buf.len();
            let path = file.path.clone();
            let content = Arc::make_mut(&mut file.content);
            if file.cursor + count > content.len() {
                content.resize(file.cursor + count, 0);
            }
            content[file.cursor..file.cursor + count].copy_from_slice(buf);
            file.cursor += count;
            let updated = Arc::clone(&file.content);
            if !path.is_empty() {
                self.virtual_files.insert(path, updated);
            }
            return Ok(count);
        }

        Err(EBADF)
    }

    /// Handles IOCTL commands (specifically Android ashmem ioctls)
    pub fn ioctl(
        &mut self,
        fd: u32,
        cmd: u32,
        arg: u32,
        mem: &mut dyn Memory,
    ) -> Result<u32, i32> {
        if let Some(ashmem) = self.ashmem_regions.get_mut(&fd) {
            match cmd {
                crate::syscall::ashmem_cmd::ASHMEM_SET_NAME => {
                    let name_addr = GuestAddr::new(arg);
                    if let Ok(name) = read_cstring_from_mem(mem, name_addr, 256) {
                        ashmem.name = name;
                        Ok(0)
                    } else {
                        Err(14) // -EFAULT
                    }
                }
                crate::syscall::ashmem_cmd::ASHMEM_GET_NAME => {
                    let name_addr = GuestAddr::new(arg);
                    let mut bytes = ashmem.name.as_bytes().to_vec();
                    bytes.push(0);
                    if mem.write_bytes(name_addr, &bytes).is_ok() {
                        Ok(0)
                    } else {
                        Err(14) // -EFAULT
                    }
                }
                crate::syscall::ashmem_cmd::ASHMEM_SET_SIZE
                | crate::syscall::ashmem_cmd::ASHMEM_SET_SIZE_64 => {
                    let size = arg as usize;
                    ashmem.size = size;
                    if let Ok(mut lock) = ashmem.data.lock() {
                        lock.resize(size, 0);
                    }
                    ashmem.is_initialized = true;
                    Ok(0)
                }
                crate::syscall::ashmem_cmd::ASHMEM_GET_SIZE => {
                    Ok(ashmem.size as u32)
                }
                crate::syscall::ashmem_cmd::ASHMEM_SET_PROT_MASK
                | crate::syscall::ashmem_cmd::ASHMEM_SET_PROT_MASK_64 => {
                    ashmem.prot_mask = arg;
                    Ok(0)
                }
                crate::syscall::ashmem_cmd::ASHMEM_GET_PROT_MASK => {
                    Ok(ashmem.prot_mask)
                }
                crate::syscall::ashmem_cmd::ASHMEM_IS_INITIALIZED => {
                    Ok(if ashmem.is_initialized { 1 } else { 0 })
                }
                _ => Err(22), // -EINVAL
            }
        } else {
            Err(EBADF)
        }
    }

    /// Adjusts file cursor using standard whence options (SEEK_SET, SEEK_CUR, SEEK_END)
    pub fn seek(&mut self, fd: u32, offset: i64, whence: i32) -> Result<u64, i32> {
        let file = self.open_fds.get_mut(&fd).ok_or(EBADF)?;
        if let Some(host) = file.host_file.as_ref() {
            let end = host.metadata().map(|m| m.len() as i64).unwrap_or(0);
            let base = match whence {
                SEEK_SET => 0,
                SEEK_CUR => file.cursor as i64,
                SEEK_END => end,
                _ => return Err(EINVAL),
            };
            let new_cursor = base.checked_add(offset).ok_or(EINVAL)?;
            if new_cursor < 0 {
                return Err(EINVAL);
            }
            file.cursor = new_cursor as usize;
            return Ok(new_cursor as u64);
        }
        if let Some(ref mut win) = file.read_window {
            if let Some(new_pos) = win.seek(offset, whence) {
                file.cursor = new_pos as usize;
                return Ok(new_pos);
            }
        }
        let new_cursor = match whence {
            SEEK_SET => offset,
            SEEK_CUR => (file.cursor as i64) + offset,
            SEEK_END => (file.content.len() as i64) + offset,
            _ => return Err(EINVAL),
        };

        if new_cursor < 0 {
            return Err(EINVAL);
        }

        file.cursor = new_cursor as usize;
        if let Some(ref mut win) = file.read_window {
            win.position = file.cursor as u64;
            win.drop_window();
        }
        Ok(file.cursor as u64)
    }

    /// Queries file metadata by path
    pub fn stat64(&self, raw_path: &str) -> Result<Stat64, i32> {
        let resolved = self.resolve_path(raw_path);
        if let Some(host_path) = self.host_data_path(&resolved) {
            let meta = std::fs::metadata(&host_path).map_err(|err| io_errno(&err))?;
            let mut st = Stat64::default();
            st.st_mode = if meta.is_dir() { S_IFDIR | 0o755 } else { S_IFREG | 0o644 };
            st.st_nlink = 1;
            st.st_size = meta.len() as i64;
            st.st_blksize = 4096;
            st.st_blocks = (meta.len() + 511) / 512;
            return Ok(st);
        }
        if let Some(content) = self.virtual_files.get(&resolved) {
            let mut st = Stat64::default();
            st.st_mode = S_IFREG | S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
            st.st_nlink = 1;
            st.st_size = content.len() as i64;
            st.st_blksize = 4096;
            st.st_blocks = ((content.len() + 511) / 512) as u64;
            Ok(st)
        } else if let Ok(meta) = std::fs::metadata(&resolved) {
            let mut st = Stat64::default();
            let mode = if meta.is_dir() { S_IFDIR | 0o755 } else { S_IFREG | 0o644 };
            st.st_mode = mode;
            st.st_nlink = 1;
            st.st_size = meta.len() as i64;
            st.st_blksize = 4096;
            st.st_blocks = ((meta.len() + 511) / 512) as u64;
            Ok(st)
        } else {
            Err(ENOENT)
        }
    }

    /// Queries file metadata by open descriptor
    pub fn fstat64(&self, fd: u32) -> Result<Stat64, i32> {
        let file = self.open_fds.get(&fd).ok_or(EBADF)?;
        let size = match file.host_file.as_ref() {
            Some(host) => host.metadata().map(|m| m.len()).unwrap_or(0),
            None => file.content.len() as u64,
        };
        let mut st = Stat64::default();
        st.st_mode = S_IFREG | S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
        st.st_nlink = 1;
        st.st_size = size as i64;
        st.st_blksize = 4096;
        st.st_blocks = (size + 511) / 512;
        Ok(st)
    }

    /// Lists the basenames of virtual files whose paths start with `dir_prefix`.
    /// `dir_prefix` must end with `/` (e.g. `/proc/`).
    /// Returns `None` if no virtual files live under that prefix.
    pub fn list_dir(&self, dir_prefix: &str) -> Option<Vec<String>> {
        let prefix = if dir_prefix.ends_with('/') {
            dir_prefix.to_string()
        } else {
            format!("{}/", dir_prefix)
        };

        let mut names: Vec<String> = self
            .virtual_files
            .keys()
            .filter_map(|path| {
                if path.starts_with(&prefix) {
                    // Take only the immediate child component (one level deep)
                    let rest = &path[prefix.len()..];
                    let component = rest.split('/').next().unwrap_or("");
                    if !component.is_empty() {
                        Some(component.to_string())
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .collect();

        // Dedup (multiple files under the same sub-dir produce duplicate dir names)
        names.sort();
        names.dedup();

        if names.is_empty() {
            None
        } else {
            Some(names)
        }
    }

    /// Returns the VFS path associated with an open file descriptor, if any.
    pub fn fd_path(&self, fd: u32) -> Option<String> {
        if let Some(file) = self.open_fds.get(&fd) {
            return Some(file.path.clone());
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vfs_proc_cpuinfo() {
        let mut vfs = VirtualFileSystem::new();
        let fd = vfs.open("/proc/cpuinfo", 0).expect("failed to open /proc/cpuinfo");
        assert!(fd >= 3);

        let mut buf = vec![0u8; 128];
        let n = vfs.read(fd, &mut buf).expect("read failed");
        assert!(n > 0);
        let s = String::from_utf8_lossy(&buf[..n]);
        assert!(s.contains("ARMv7 Processor"));

        // Seek to end
        let end_pos = vfs.seek(fd, 0, SEEK_END).expect("seek end");
        assert!(end_pos > 100);

        // Read at EOF returns 0
        let n_eof = vfs.read(fd, &mut buf).expect("read at eof");
        assert_eq!(n_eof, 0);

        vfs.close(fd).expect("close");
        assert_eq!(vfs.read(fd, &mut buf), Err(EBADF));
    }

    #[test]
    fn test_vfs_path_redirection() {
        let mut vfs = VirtualFileSystem::new();
        vfs.register_file("/opt/fake/libc.so", b"ARM32_LIBC".to_vec());
        vfs.add_redirect("/system/lib/", "/opt/fake/");

        let resolved = vfs.resolve_path("/system/lib/libc.so");
        assert_eq!(resolved, "/opt/fake/libc.so");

        let fd = vfs.open("/system/lib/libc.so", 0).expect("open redirected");
        let mut buf = vec![0u8; 32];
        let n = vfs.read(fd, &mut buf).expect("read redirected");
        assert_eq!(&buf[..n], b"ARM32_LIBC");
        vfs.close(fd).unwrap();
    }

    #[test]
    fn test_vfs_stat64() {
        let vfs = VirtualFileSystem::new();
        let st = vfs.stat64("/system/build.prop").expect("stat build.prop");
        assert!(st.st_size > 0);
        assert_eq!(st.st_mode & S_IFREG, S_IFREG);
    }

    #[test]
    fn test_vfs_proc_self_maps_32bit() {
        let mut vfs = VirtualFileSystem::new();
        let fd = vfs.open("/proc/self/maps", 0).expect("failed to open /proc/self/maps");
        assert!(fd >= 3);

        let mut buf = vec![0u8; 1024];
        let n = vfs.read(fd, &mut buf).expect("read /proc/self/maps");
        assert!(n > 0);
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.contains("[heap]"));
        assert!(text.contains("[stack]"));
        assert!(text.contains("/system/lib/libc.so"));

        // Verify every address in lines is exactly 8 hex digits (32-bit layout)
        for line in text.lines() {
            if let Some(dash) = line.find('-') {
                let start_hex = &line[..dash];
                assert_eq!(start_hex.len(), 8, "Address must be 8 hex digits (32-bit): {}", line);
            }
        }
        vfs.close(fd).unwrap();
    }

    #[test]
    fn test_vfs_read_window_sliding_cache() {
        let mut vfs = VirtualFileSystem::new();
        // Create 128KB dummy data (two 64KB windows)
        let mut data = Vec::with_capacity(128 * 1024);
        for i in 0..(128 * 1024) {
            data.push((i & 0xFF) as u8);
        }
        vfs.register_file("/data/test_window.bin", data.clone());

        let fd = vfs.open("/data/test_window.bin", 0).expect("open read-only file");
        let mut buf = vec![0u8; 16];

        // 1. Initial read fills window at pos 0..65536
        let n = vfs.read(fd, &mut buf).expect("read");
        assert_eq!(n, 16);
        assert_eq!(&buf[..], &data[0..16]);

        // 2. Subsequent small reads hit window cache directly
        let n2 = vfs.read(fd, &mut buf).expect("cached read");
        assert_eq!(n2, 16);
        assert_eq!(&buf[..], &data[16..32]);

        // 3. Seek inside current window
        let pos = vfs.seek(fd, 100, SEEK_SET).expect("seek");
        assert_eq!(pos, 100);
        let n3 = vfs.read(fd, &mut buf).expect("seeked read");
        assert_eq!(n3, 16);
        assert_eq!(&buf[..], &data[100..116]);

        // 4. Seek to second window (> 64KB)
        let pos2 = vfs.seek(fd, 70000, SEEK_SET).expect("seek to second window");
        assert_eq!(pos2, 70000);
        let n4 = vfs.read(fd, &mut buf).expect("second window read");
        assert_eq!(n4, 16);
        assert_eq!(&buf[..], &data[70000..70016]);

        vfs.close(fd).unwrap();
    }

    #[test]
    fn test_vfs_large_read_exceeding_64kb_window() {
        let mut vfs = VirtualFileSystem::new();
        let data: Vec<u8> = (0..(150 * 1024)).map(|i| ((i * 7) & 0xFF) as u8).collect();
        vfs.register_file("/data/large.bin", data.clone());

        let fd = vfs.open("/data/large.bin", 0).unwrap();
        let mut out = vec![0u8; data.len()];
        let n = vfs.read(fd, &mut out).unwrap();
        assert_eq!(n, data.len());
        assert_eq!(out, data);
        vfs.close(fd).unwrap();
    }

    #[test]
    fn test_app_data_files_are_host_backed_and_persist() {
        let root = std::env::temp_dir().join(format!("walzer32-vfs-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("files")).unwrap();
        let mut vfs = VirtualFileSystem::new();
        vfs.mount_app_data_dir("com.example.game");
        vfs.set_host_data_root(&root);

        // /data/user/0 is redirected to /data/data, which maps into the host tree.
        let tmp = "/data/user/0/com.example.game/files/save.tmp";
        let save = "/data/user/0/com.example.game/files/save.bin";
        let fd = vfs.open(tmp, 0x241).expect("create temp save"); // O_WRONLY|O_CREAT|O_TRUNC
        assert_eq!(vfs.write(fd, b"hello ").unwrap(), 6);
        assert_eq!(vfs.write(fd, b"world").unwrap(), 5);
        assert_eq!(vfs.fstat64(fd).unwrap().st_size, 11);
        vfs.close(fd).unwrap();
        assert_eq!(std::fs::read(root.join("files/save.tmp")).unwrap(), b"hello world");

        assert_eq!(vfs.rename_app_file(tmp, save), Ok(()));
        assert!(vfs.stat64(tmp).is_err());
        assert_eq!(vfs.stat64(save).unwrap().st_size, 11);
        assert!(vfs.exists(save));

        // A brand new VFS instance, as in a restarted process, sees the save.
        let mut next = VirtualFileSystem::new();
        next.mount_app_data_dir("com.example.game");
        next.set_host_data_root(&root);
        assert!(next.exists(save));
        let fd = next.open(save, 0).unwrap();
        let mut all = [0u8; 11];
        assert_eq!(next.read(fd, &mut all).unwrap(), 11);
        assert_eq!(&all, b"hello world");
        assert_eq!(next.seek(fd, 6, SEEK_SET).unwrap(), 6);
        let mut tail = [0u8; 5];
        assert_eq!(next.read(fd, &mut tail).unwrap(), 5);
        assert_eq!(&tail, b"world");
        assert_eq!(next.seek(fd, -3, SEEK_END).unwrap(), 8);
        assert_eq!(next.read(fd, &mut tail[..3]).unwrap(), 3);
        assert_eq!(&tail[..3], b"rld");
        next.close(fd).unwrap();

        // Truncate and unlink behave like POSIX calls on the real file.
        let fd = next.open(save, 0x241).unwrap();
        next.write(fd, b"xy").unwrap();
        next.ftruncate(fd, 2).unwrap();
        assert_eq!(next.fstat64(fd).unwrap().st_size, 2);
        next.close(fd).unwrap();
        assert_eq!(std::fs::read(root.join("files/save.bin")).unwrap(), b"xy");
        assert_eq!(next.unlink_app_file(save), Ok(()));
        assert!(!root.join("files/save.bin").exists());
        assert!(!next.exists(save));

        // Traversal and foreign packages never reach the host filesystem.
        assert!(vfs.open("/data/data/com.example.game/../other", 0x41).is_err());
        assert!(vfs.open("/data/data/com.other.app/files/x", 0x41).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
