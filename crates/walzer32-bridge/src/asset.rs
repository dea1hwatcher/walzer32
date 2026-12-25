use std::collections::HashMap;
use std::sync::Arc;
use walzer32_core::{GuestAddr, Memory, MemoryError, Reg};
use walzer32_elf::SymbolResolver;

pub const ASSET_SVC_MAGIC: u32 = 0xA50000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum AssetFuncId {
    AAssetManagerFromJava = 1,
    AAssetManagerOpen = 2,
    AAssetManagerOpenDir = 3,
    AAssetRead = 4,
    AAssetSeek = 5,
    AAssetSeek64 = 6,
    AAssetGetLength = 7,
    AAssetGetLength64 = 8,
    AAssetGetRemainingLength = 9,
    AAssetGetRemainingLength64 = 10,
    AAssetGetBuffer = 11,
    AAssetClose = 12,
    AAssetDirGetNextFileName = 13,
    AAssetDirRewind = 14,
    AAssetDirClose = 15,
    AAssetIsAllocated = 16,
}

impl AssetFuncId {
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(Self::AAssetManagerFromJava),
            2 => Some(Self::AAssetManagerOpen),
            3 => Some(Self::AAssetManagerOpenDir),
            4 => Some(Self::AAssetRead),
            5 => Some(Self::AAssetSeek),
            6 => Some(Self::AAssetSeek64),
            7 => Some(Self::AAssetGetLength),
            8 => Some(Self::AAssetGetLength64),
            9 => Some(Self::AAssetGetRemainingLength),
            10 => Some(Self::AAssetGetRemainingLength64),
            11 => Some(Self::AAssetGetBuffer),
            12 => Some(Self::AAssetClose),
            13 => Some(Self::AAssetDirGetNextFileName),
            14 => Some(Self::AAssetDirRewind),
            15 => Some(Self::AAssetDirClose),
            16 => Some(Self::AAssetIsAllocated),
            _ => None,
        }
    }
}

/// An open Android asset descriptor managed by AssetBridge
#[derive(Debug, Clone)]
pub struct OpenAsset {
    pub path: String,
    pub data: Arc<Vec<u8>>,
    pub cursor: usize,
    pub mode: u32,
    pub guest_buffer: Option<GuestAddr>,
}

/// An open directory iterator over APK assets
#[derive(Debug, Clone)]
pub struct OpenAssetDir {
    pub dir_path: String,
    pub file_names: Vec<String>,
    pub current_index: usize,
    pub name_buf_addr: GuestAddr,
}

/// Bridge for Android NDK AssetManager C API (`libandroid.so`)
pub struct AssetBridge {
    pub stub_base: GuestAddr,
    pub heap_current: GuestAddr,
    pub heap_limit: GuestAddr,
    symbol_table: HashMap<String, GuestAddr>,
    pub assets_map: HashMap<String, Arc<Vec<u8>>>,
    pub open_assets: HashMap<u32, OpenAsset>,
    pub open_dirs: HashMap<u32, OpenAssetDir>,
    next_asset_handle: u32,
    next_dir_handle: u32,
    pub stats_assets_opened: u64,
    pub stats_bytes_read: u64,
}

/// Normalizes an Android asset path by stripping leading `./`, `/`, and `assets/`.
pub(crate) fn normalize_asset_path(raw: &str) -> String {
    raw.trim_start_matches("./")
        .trim_start_matches('/')
        .trim_start_matches("assets/")
        .to_string()
}

/// Copies up to `count` bytes from `data[*cursor..]` into guest memory and advances `*cursor`.
pub(crate) fn aasset_read_slice(
    data: &[u8],
    cursor: &mut usize,
    buf_ptr: GuestAddr,
    count: usize,
    mem: &mut (impl Memory + ?Sized),
) -> Result<usize, MemoryError> {
    let available = data.len().saturating_sub(*cursor);
    let to_read = count.min(available);
    if to_read > 0 {
        mem.write_bytes(buf_ptr, &data[*cursor..*cursor + to_read])?;
        *cursor += to_read;
    }
    Ok(to_read)
}

/// Computes a POSIX seek (`SEEK_SET=0`, `SEEK_CUR=1`, `SEEK_END=2`) for an asset stream.
pub(crate) fn aasset_seek(
    len: usize,
    cursor: &mut usize,
    offset: i64,
    whence: i32,
    clamp_end: bool,
) -> Option<u64> {
    let new_pos: i64 = match whence {
        0 => offset,
        1 => (*cursor as i64).checked_add(offset)?,
        2 => (len as i64).checked_add(offset)?,
        _ => return None,
    };
    if new_pos < 0 {
        return None;
    }
    let next = if clamp_end {
        (new_pos as usize).min(len)
    } else {
        new_pos as usize
    };
    *cursor = next;
    Some(next as u64)
}

/// Collects sorted immediate child names under `raw_dir` from asset/VFS path keys.
pub(crate) fn collect_asset_dir_entries<'a>(
    keys: impl Iterator<Item = &'a str>,
    raw_dir: &str,
) -> (String, Vec<String>) {
    let normalized_dir = raw_dir
        .trim_start_matches('/')
        .trim_start_matches("assets/")
        .trim_end_matches('/')
        .to_string();
    let mut matched = Vec::new();
    for key in keys {
        let clean = key.trim_start_matches('/').trim_start_matches("assets/");
        let matches = if normalized_dir.is_empty() {
            true
        } else if let Some(rest) = clean.strip_prefix(&normalized_dir) {
            rest.starts_with('/')
        } else {
            false
        };
        if !matches || clean == normalized_dir {
            continue;
        }
        let relative = if normalized_dir.is_empty() {
            clean
        } else {
            clean[normalized_dir.len()..].trim_start_matches('/')
        };
        if relative.is_empty() {
            continue;
        }
        let child = relative.split('/').next().unwrap_or(relative).to_string();
        if !matched.contains(&child) {
            matched.push(child);
        }
    }
    matched.sort();
    (normalized_dir, matched)
}

/// Writes the next directory entry name into `name_buf` (NUL-terminated) and advances `*cursor`.
pub(crate) fn aasset_dir_next(
    file_names: &[String],
    cursor: &mut usize,
    name_buf: GuestAddr,
    mem: &mut (impl Memory + ?Sized),
) -> Result<u32, MemoryError> {
    if *cursor < file_names.len() && name_buf.as_u32() != 0 {
        let name = &file_names[*cursor];
        *cursor += 1;
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        mem.write_bytes(name_buf, &bytes)?;
        Ok(name_buf.as_u32())
    } else {
        Ok(0)
    }
}

impl AssetBridge {
    pub fn new(stub_base: GuestAddr, heap_start: GuestAddr, heap_size: u32) -> Self {
        let mut bridge = Self {
            stub_base,
            heap_current: heap_start,
            heap_limit: heap_start.add(heap_size),
            symbol_table: HashMap::new(),
            assets_map: HashMap::new(),
            open_assets: HashMap::new(),
            open_dirs: HashMap::new(),
            next_asset_handle: 0xA000_0001,
            next_dir_handle: 0xD000_0001,
            stats_assets_opened: 0,
            stats_bytes_read: 0,
        };

        bridge.register_known_symbols();
        bridge
    }

    /// Creates an AssetBridge with default 2MB heap starting at stub_base + 0x1000
    pub fn with_stub_base(stub_base: GuestAddr) -> Self {
        Self::new(stub_base, stub_base.add(0x1000), 0x20_0000)
    }

    fn register_known_symbols(&mut self) {
        let funcs = [
            ("AAssetManager_fromJava", AssetFuncId::AAssetManagerFromJava),
            ("AAssetManager_open", AssetFuncId::AAssetManagerOpen),
            ("AAssetManager_openDir", AssetFuncId::AAssetManagerOpenDir),
            ("AAsset_read", AssetFuncId::AAssetRead),
            ("AAsset_seek", AssetFuncId::AAssetSeek),
            ("AAsset_seek64", AssetFuncId::AAssetSeek64),
            ("AAsset_getLength", AssetFuncId::AAssetGetLength),
            ("AAsset_getLength64", AssetFuncId::AAssetGetLength64),
            ("AAsset_getRemainingLength", AssetFuncId::AAssetGetRemainingLength),
            ("AAsset_getRemainingLength64", AssetFuncId::AAssetGetRemainingLength64),
            ("AAsset_getBuffer", AssetFuncId::AAssetGetBuffer),
            ("AAsset_close", AssetFuncId::AAssetClose),
            ("AAssetDir_getNextFileName", AssetFuncId::AAssetDirGetNextFileName),
            ("AAssetDir_rewind", AssetFuncId::AAssetDirRewind),
            ("AAssetDir_close", AssetFuncId::AAssetDirClose),
            ("AAsset_isAllocated", AssetFuncId::AAssetIsAllocated),
        ];

        for (name, id) in funcs {
            let addr = self.stub_base.add((id as u32) * 8);
            self.symbol_table.insert(name.to_string(), addr);
        }
    }

    /// Initializes stub code into guest memory at stub_base
    pub fn install_stubs(&self, mem: &mut impl Memory) -> Result<(), MemoryError> {
        for &id in &[
            AssetFuncId::AAssetManagerFromJava,
            AssetFuncId::AAssetManagerOpen,
            AssetFuncId::AAssetManagerOpenDir,
            AssetFuncId::AAssetRead,
            AssetFuncId::AAssetSeek,
            AssetFuncId::AAssetSeek64,
            AssetFuncId::AAssetGetLength,
            AssetFuncId::AAssetGetLength64,
            AssetFuncId::AAssetGetRemainingLength,
            AssetFuncId::AAssetGetRemainingLength64,
            AssetFuncId::AAssetGetBuffer,
            AssetFuncId::AAssetClose,
            AssetFuncId::AAssetDirGetNextFileName,
            AssetFuncId::AAssetDirRewind,
            AssetFuncId::AAssetDirClose,
            AssetFuncId::AAssetIsAllocated,
        ] {
            let addr = self.stub_base.add((id as u32) * 8);
            let svc_code = 0xEF00_0000 | (ASSET_SVC_MAGIC | (id as u32));
            let bx_lr = 0xE12F_FF1E;

            mem.write_u32(addr, svc_code)?;
            mem.write_u32(addr.add(4), bx_lr)?;
        }
        Ok(())
    }

    /// Loads all assets contained in an APK archive into the bridge
    pub fn load_apk(&mut self, apk_bytes: &[u8]) -> Result<usize, walzer32_apk::ApkError> {
        let archive = walzer32_apk::ZipArchive::new(apk_bytes)?;
        let mut count = 0;
        for name in archive.file_names() {
            if name.starts_with("assets/") && !name.ends_with('/') {
                if let Ok(data) = archive.read_file(&name) {
                    let arc = Arc::new(data);
                    let stripped = name.trim_start_matches("assets/").to_string();
                    self.assets_map.insert(stripped, Arc::clone(&arc));
                    self.assets_map.insert(name, arc);
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Registers a custom in-memory asset
    pub fn register_asset(&mut self, path: &str, content: Vec<u8>) {
        let arc = Arc::new(content);
        let normalized = path.trim_start_matches('/').to_string();
        let stripped = normalized.trim_start_matches("assets/").to_string();
        self.assets_map.insert(stripped, Arc::clone(&arc));
        self.assets_map.insert(format!("assets/{normalized}"), arc);
    }

    /// Handles an AssetManager SVC invocation from 32-bit guest code
    pub fn handle_svc(
        &mut self,
        svc_imm: u32,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        if (svc_imm & 0xFF0000) != ASSET_SVC_MAGIC {
            return Ok(false);
        }

        let func_id_raw = svc_imm & 0xFFFF;
        let func_id = match AssetFuncId::from_u32(func_id_raw) {
            Some(id) => id,
            None => return Ok(false),
        };

        match func_id {
            AssetFuncId::AAssetManagerFromJava => {
                // Returns synthetic pointer to AAssetManager instance
                cpu.set_reg(Reg::R0, 0xA55E_0001);
            }
            AssetFuncId::AAssetManagerOpen => {
                let filename_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mode = cpu.reg(Reg::R2);
                if filename_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                }
                let filename = Self::read_c_string(mem, filename_ptr)?;
                let normalized = normalize_asset_path(&filename);

                let entry = self
                    .assets_map
                    .get(&normalized)
                    .or_else(|| self.assets_map.get(&filename))
                    .cloned();

                if let Some(data) = entry {
                    let handle = self.next_asset_handle;
                    self.next_asset_handle = self.next_asset_handle.wrapping_add(1);

                    self.open_assets.insert(
                        handle,
                        OpenAsset {
                            path: normalized,
                            data,
                            cursor: 0,
                            mode,
                            guest_buffer: None,
                        },
                    );
                    self.stats_assets_opened += 1;
                    cpu.set_reg(Reg::R0, handle);
                } else {
                    cpu.set_reg(Reg::R0, 0); // NULL (Asset not found)
                }
            }
            AssetFuncId::AAssetRead => {
                let handle = cpu.reg(Reg::R0);
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let count = cpu.reg(Reg::R2) as usize;

                if let Some(asset) = self.open_assets.get_mut(&handle) {
                    let read = aasset_read_slice(&asset.data, &mut asset.cursor, buf_ptr, count, mem)?;
                    self.stats_bytes_read += read as u64;
                    cpu.set_reg(Reg::R0, read as u32);
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32); // Error
                }
            }
            AssetFuncId::AAssetSeek | AssetFuncId::AAssetSeek64 => {
                let handle = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32 as i64;
                let whence = cpu.reg(Reg::R2) as i32;

                if let Some(asset) = self.open_assets.get_mut(&handle) {
                    match aasset_seek(asset.data.len(), &mut asset.cursor, offset, whence, true) {
                        Some(pos) => {
                            cpu.set_reg(Reg::R0, pos as u32);
                            if func_id == AssetFuncId::AAssetSeek64 {
                                cpu.set_reg(Reg::R1, (pos >> 32) as u32);
                            }
                        }
                        None => cpu.set_reg(Reg::R0, (-1i32) as u32),
                    }
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32);
                }
            }
            AssetFuncId::AAssetGetLength | AssetFuncId::AAssetGetLength64 => {
                let handle = cpu.reg(Reg::R0);
                if let Some(asset) = self.open_assets.get(&handle) {
                    cpu.set_reg(Reg::R0, asset.data.len() as u32);
                    if func_id == AssetFuncId::AAssetGetLength64 {
                        cpu.set_reg(Reg::R1, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32);
                }
            }
            AssetFuncId::AAssetGetRemainingLength | AssetFuncId::AAssetGetRemainingLength64 => {
                let handle = cpu.reg(Reg::R0);
                if let Some(asset) = self.open_assets.get(&handle) {
                    let remaining = asset.data.len().saturating_sub(asset.cursor);
                    cpu.set_reg(Reg::R0, remaining as u32);
                    if func_id == AssetFuncId::AAssetGetRemainingLength64 {
                        cpu.set_reg(Reg::R1, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32);
                }
            }
            AssetFuncId::AAssetGetBuffer => {
                let handle = cpu.reg(Reg::R0);
                if let Some(asset) = self.open_assets.get_mut(&handle) {
                    if asset.guest_buffer.is_none() {
                        let size = asset.data.len();
                        let align_size = (size + 7) & !7;
                        if self.heap_current.add(align_size as u32) <= self.heap_limit {
                            let ptr = self.heap_current;
                            self.heap_current = self.heap_current.add(align_size as u32);
                            mem.write_bytes(ptr, &asset.data)?;
                            asset.guest_buffer = Some(ptr);
                        }
                    }
                    let buf_addr = asset.guest_buffer.map(|p| p.as_u32()).unwrap_or(0);
                    cpu.set_reg(Reg::R0, buf_addr);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            AssetFuncId::AAssetClose => {
                let handle = cpu.reg(Reg::R0);
                self.open_assets.remove(&handle);
                cpu.set_reg(Reg::R0, 0);
            }
            AssetFuncId::AAssetManagerOpenDir => {
                let dir_name_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let dir_name = if dir_name_ptr.as_u32() != 0 {
                    Self::read_c_string(mem, dir_name_ptr)?
                } else {
                    String::new()
                };
                let (normalized_dir, matched_files) =
                    collect_asset_dir_entries(self.assets_map.keys().map(String::as_str), &dir_name);

                let handle = self.next_dir_handle;
                self.next_dir_handle = self.next_dir_handle.wrapping_add(1);

                // Allocate 256 bytes in heap for returned C filename strings
                if self.heap_current.add(256) > self.heap_limit {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                }
                let name_buf = self.heap_current;
                self.heap_current = self.heap_current.add(256);

                self.open_dirs.insert(
                    handle,
                    OpenAssetDir {
                        dir_path: normalized_dir,
                        file_names: matched_files,
                        current_index: 0,
                        name_buf_addr: name_buf,
                    },
                );

                cpu.set_reg(Reg::R0, handle);
            }
            AssetFuncId::AAssetDirGetNextFileName => {
                let handle = cpu.reg(Reg::R0);
                if let Some(dir) = self.open_dirs.get_mut(&handle) {
                    let ptr = aasset_dir_next(&dir.file_names, &mut dir.current_index, dir.name_buf_addr, mem)?;
                    cpu.set_reg(Reg::R0, ptr);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            AssetFuncId::AAssetDirRewind => {
                let handle = cpu.reg(Reg::R0);
                if let Some(dir) = self.open_dirs.get_mut(&handle) {
                    dir.current_index = 0;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            AssetFuncId::AAssetDirClose => {
                let handle = cpu.reg(Reg::R0);
                self.open_dirs.remove(&handle);
                cpu.set_reg(Reg::R0, 0);
            }
            AssetFuncId::AAssetIsAllocated => {
                let handle = cpu.reg(Reg::R0);
                let allocated = self
                    .open_assets
                    .get(&handle)
                    .map(|a| u32::from(a.guest_buffer.is_some()))
                    .unwrap_or(0);
                cpu.set_reg(Reg::R0, allocated);
            }
        }

        Ok(true)
    }

    fn read_c_string(mem: &impl Memory, addr: GuestAddr) -> Result<String, MemoryError> {
        walzer32_core::read_guest_cstring(mem, addr, walzer32_core::DEFAULT_MAX_CSTRING_LEN)
    }
}

impl SymbolResolver for AssetBridge {
    fn resolve(&self, name: &str) -> Option<GuestAddr> {
        self.symbol_table.get(name).copied()
    }
}
