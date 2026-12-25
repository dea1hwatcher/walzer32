use super::*;

impl BionicBridge {
    pub(super) fn handle_svc_ndk(
        &mut self,
        func_id: BionicFuncId,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<Option<bool>, MemoryError> {
        match func_id {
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
                        let clean_path = crate::asset::normalize_asset_path(&path);
                        let data_opt = self.asset_store.get(&path)
                            .or_else(|| self.asset_store.get(&clean_path))
                            .cloned()
                            .or_else(|| self.vfs.get_file(&path).map(|a| (*a).clone()))
                            .or_else(|| self.vfs.get_file(&clean_path).map(|a| (*a).clone()))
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

                let (_, store_files) = crate::asset::collect_asset_dir_entries(
                    self.asset_store.keys().map(String::as_str),
                    &dir_name,
                );
                let mut file_set: std::collections::BTreeSet<String> = store_files.into_iter().collect();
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
                let res_ptr = if let Some((files, cursor, name_buf)) = self.asset_dirs.get_mut(&dir_handle) {
                    crate::asset::aasset_dir_next(files, cursor, *name_buf, mem).unwrap_or(0)
                } else {
                    0
                };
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
                    let read = crate::asset::aasset_read_slice(data, cursor, buf, count, mem)?;
                    cpu.set_reg(Reg::R0, read as u32);
                } else {
                    cpu.set_reg(Reg::R0, (-1i32) as u32);
                }
            }
            BionicFuncId::AAssetSeek => {
                let asset_handle = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32 as i64;
                let whence = cpu.reg(Reg::R2) as i32;
                if let Some((data, cursor, _)) = self.asset_handles.get_mut(&asset_handle) {
                    let out = crate::asset::aasset_seek(data.len(), cursor, offset, whence, false)
                        .map(|p| p as u32)
                        .unwrap_or((-1i32) as u32);
                    cpu.set_reg(Reg::R0, out);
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
                    if let Some(pos_u64) = crate::asset::aasset_seek(data.len(), cursor, offset, whence, false) {
                        cpu.set_reg(Reg::R0, pos_u64 as u32);
                        cpu.set_reg(Reg::R1, (pos_u64 >> 32) as u32);
                    } else {
                        cpu.set_reg(Reg::R0, u32::MAX);
                        cpu.set_reg(Reg::R1, u32::MAX);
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
                if let Some(handle) = self.host_ndk.looper_for_thread() {
                    cpu.set_reg(Reg::R0, handle);
                    return Ok(Some(true));
                }
                let tid = self.current_thread_id;
                if let Some(looper) = self.loopers.get(&tid) {
                    cpu.set_reg(Reg::R0, looper.handle);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::ALooperPrepare => {
                let opts = cpu.reg(Reg::R0);
                if let Some(handle) = self.host_ndk.looper_prepare(opts as i32) {
                    cpu.set_reg(Reg::R0, handle);
                    return Ok(Some(true));
                }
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
                if self.host_ndk.looper_acquire(handle).is_some() {
                    return Ok(Some(true));
                }
                for looper in self.loopers.values_mut() {
                    if looper.handle == handle {
                        looper.refcount += 1;
                        break;
                    }
                }
            }
            BionicFuncId::ALooperRelease => {
                let handle = cpu.reg(Reg::R0);
                if self.host_ndk.looper_release(handle).is_some() {
                    return Ok(Some(true));
                }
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
                if self.host_ndk.looper_wake(handle).is_some() {
                    return Ok(Some(true));
                }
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

                if let Some(ret) = self.host_ndk.looper_add_fd(handle, fd, ident, events, callback, data) {
                    cpu.set_reg(Reg::R0, ret as u32);
                    return Ok(Some(true));
                }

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
                if let Some(ret) = self.host_ndk.looper_remove_fd(handle, fd) {
                    cpu.set_reg(Reg::R0, ret as u32);
                    return Ok(Some(true));
                }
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
                let poll_all = matches!(func_id, BionicFuncId::ALooperPollAll);
                if let Some(ret) = self.host_ndk.looper_poll(
                    poll_all,
                    timeout_millis,
                    out_fd_ptr,
                    out_events_ptr,
                    out_data_ptr,
                    mem,
                ) {
                    cpu.set_reg(Reg::R0, ret as u32);
                    return Ok(Some(true));
                }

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
            // Android Sensors NDK Subsystem (Stage 97)
            BionicFuncId::ASensorManagerGetInstance | BionicFuncId::ASensorManagerGetInstanceForPackage => {
                if let Some(h) = self.host_ndk.sensor_manager_get_instance() {
                    cpu.set_reg(Reg::R0, h);
                } else {
                    cpu.set_reg(Reg::R0, 0x7300_FFFF);
                }
            }
            BionicFuncId::ASensorManagerGetSensorList => {
                let list_out_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let table_addr = self.stub_base.add(0x3A00);
                if let Some(count) = self.host_ndk.sensor_get_list(list_out_ptr, table_addr, mem) {
                    cpu.set_reg(Reg::R0, count as u32);
                    return Ok(Some(true));
                }
                if list_out_ptr.as_u32() != 0 {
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
                if let Some(h) = self.host_ndk.sensor_get_default(sensor_type) {
                    cpu.set_reg(Reg::R0, h);
                    return Ok(Some(true));
                }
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
                if let Some(qid) = self.host_ndk.sensor_create_event_queue(looper, ident, callback, data) {
                    cpu.set_reg(Reg::R0, qid);
                    return Ok(Some(true));
                }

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
                if let Some(ret) = self.host_ndk.sensor_destroy_event_queue(qid) {
                    cpu.set_reg(Reg::R0, ret as u32);
                    return Ok(Some(true));
                }
                self.sensor_queues.remove(&qid);
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::ASensorEventQueueEnableSensor => {
                let qid = cpu.reg(Reg::R0);
                let sensor_handle = cpu.reg(Reg::R1);
                if let Some(ret) = self.host_ndk.sensor_enable(qid, sensor_handle) {
                    cpu.set_reg(Reg::R0, ret as u32);
                    return Ok(Some(true));
                }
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
                if let Some(ret) = self.host_ndk.sensor_disable(qid, sensor_handle) {
                    cpu.set_reg(Reg::R0, ret as u32);
                    return Ok(Some(true));
                }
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
                if let Some(ret) = self.host_ndk.sensor_set_event_rate(qid, sensor_handle, usec) {
                    cpu.set_reg(Reg::R0, ret as u32);
                    return Ok(Some(true));
                }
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
                if let Some(ret) = self.host_ndk.sensor_has_events(qid) {
                    cpu.set_reg(Reg::R0, ret as u32);
                    return Ok(Some(true));
                }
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
                if let Some(n) = self.host_ndk.sensor_get_events(qid, events_ptr, count, mem) {
                    cpu.set_reg(Reg::R0, n as u32);
                    return Ok(Some(true));
                }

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
                if self.host_ndk.available() {
                    if let Some(addr) = self.host_ndk.cached_sensor_string(sensor_handle, false) {
                        cpu.set_reg(Reg::R0, addr);
                        return Ok(Some(true));
                    }
                    if let Some(bytes) = self.host_ndk.sensor_fetch_string_bytes(sensor_handle, false) {
                        let addr = if bytes.is_empty() {
                            0
                        } else {
                            let a = self.alloc_guest_memory(bytes.len() as u32, 1, mem);
                            if a.as_u32() != 0 {
                                let _ = mem.write_bytes(a, &bytes);
                                self.host_ndk.cache_sensor_string(sensor_handle, false, a.as_u32());
                            }
                            a.as_u32()
                        };
                        cpu.set_reg(Reg::R0, addr);
                        return Ok(Some(true));
                    }
                }
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    cpu.set_reg(Reg::R0, self.sensors[idx].name_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::ASensorGetVendor => {
                let sensor_handle = cpu.reg(Reg::R0);
                if self.host_ndk.available() {
                    if let Some(addr) = self.host_ndk.cached_sensor_string(sensor_handle, true) {
                        cpu.set_reg(Reg::R0, addr);
                        return Ok(Some(true));
                    }
                    if let Some(bytes) = self.host_ndk.sensor_fetch_string_bytes(sensor_handle, true) {
                        let addr = if bytes.is_empty() {
                            0
                        } else {
                            let a = self.alloc_guest_memory(bytes.len() as u32, 1, mem);
                            if a.as_u32() != 0 {
                                let _ = mem.write_bytes(a, &bytes);
                                self.host_ndk.cache_sensor_string(sensor_handle, true, a.as_u32());
                            }
                            a.as_u32()
                        };
                        cpu.set_reg(Reg::R0, addr);
                        return Ok(Some(true));
                    }
                }
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    cpu.set_reg(Reg::R0, self.sensors[idx].vendor_addr.as_u32());
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::ASensorGetType => {
                let sensor_handle = cpu.reg(Reg::R0);
                if let Some(t) = self.host_ndk.sensor_get_type(sensor_handle) {
                    cpu.set_reg(Reg::R0, t as u32);
                    return Ok(Some(true));
                }
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    cpu.set_reg(Reg::R0, self.sensors[idx].sensor_type as u32);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::ASensorGetResolution => {
                let sensor_handle = cpu.reg(Reg::R0);
                if let Some(r) = self.host_ndk.sensor_get_resolution(sensor_handle) {
                    cpu.set_reg(Reg::R0, r.to_bits());
                    cpu.set_s_reg(0, r);
                    return Ok(Some(true));
                }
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
                if let Some(d) = self.host_ndk.sensor_get_min_delay(sensor_handle) {
                    cpu.set_reg(Reg::R0, d as u32);
                    return Ok(Some(true));
                }
                let idx = (sensor_handle & 0xFFFF) as usize;
                if idx < self.sensors.len() {
                    cpu.set_reg(Reg::R0, self.sensors[idx].min_delay_us as u32);
                } else {
                    cpu.set_reg(Reg::R0, 0);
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
                            return Ok(Some(true));
                        };
                        let Some(alloc_u32) = u32::try_from(byte_size).ok() else {
                            cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                            return Ok(Some(true));
                        };
                        let data_addr = self.alloc_guest_memory(alloc_u32, 16, mem);
                        if data_addr.as_u32() == 0 {
                            cpu.set_reg(Reg::R0, (-12i32) as u32); // -ENOMEM
                            return Ok(Some(true));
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

                // Detach from any previously attached looper before reattaching so
                // neither the host ALooper nor the dev-host looper keeps stale entries,
                // while preserving pending/active events across reattachment.
                if let Some(prev) = self.input_queues.get_mut(&queue_handle) {
                    let old_looper = prev.attached_looper;
                    if old_looper != 0 {
                        if self.host_ndk.is_host_looper(old_looper) {
                            if let Some(fd) = prev.wake_fd {
                                let _ = self.host_ndk.looper_remove_fd(old_looper, fd);
                            }
                            let _ = self.host_ndk.looper_release(old_looper);
                        } else {
                            let fake_fd = 0x1000 + (queue_handle as i32);
                            for looper in self.loopers.values_mut() {
                                if looper.handle == old_looper {
                                    looper.fds.remove(&fake_fd);
                                    break;
                                }
                            }
                        }
                        prev.attached_looper = 0;
                    }
                }

                let is_host = self.host_ndk.is_host_looper(looper_handle);
                let (wake_fd, has_pending, was_signaled) = {
                    let q = self.input_queues.entry(queue_handle).or_insert_with(|| InputQueueState {
                        handle: queue_handle,
                        attached_looper: looper_handle,
                        ident,
                        data,
                        callback,
                        pending_events: std::collections::VecDeque::new(),
                        active_events: Vec::new(),
                        wake_fd: None,
                        wake_signaled: false,
                    });
                    q.attached_looper = looper_handle;
                    q.ident = ident;
                    q.data = data;
                    q.callback = callback;
                    if is_host && q.wake_fd.is_none() {
                        q.wake_fd = crate::android_ndk::create_wake_fd();
                    }
                    (q.wake_fd, !q.pending_events.is_empty(), q.wake_signaled)
                };

                if is_host {
                    let mut attached_ok = false;
                    if let Some(fd) = wake_fd {
                        let _ = self.host_ndk.looper_acquire(looper_handle);
                        let ret = self.host_ndk.looper_add_fd(
                            looper_handle,
                            fd,
                            ident,
                            1, // ALOOPER_EVENT_INPUT
                            callback,
                            data,
                        );
                        if ret == Some(1) {
                            attached_ok = true;
                            if has_pending && !was_signaled {
                                if crate::android_ndk::signal_wake_fd(fd) {
                                    if let Some(q) = self.input_queues.get_mut(&queue_handle) {
                                        q.wake_signaled = true;
                                    }
                                }
                            }
                        } else {
                            let _ = self.host_ndk.looper_release(looper_handle);
                            crate::android_ndk::close_wake_fd(fd);
                            if let Some(q) = self.input_queues.get_mut(&queue_handle) {
                                q.wake_fd = None;
                            }
                        }
                    }
                    if !attached_ok {
                        if let Some(q) = self.input_queues.get_mut(&queue_handle) {
                            q.attached_looper = 0;
                        }
                    }
                } else {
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
                            if has_pending && !was_signaled {
                                looper.woken = true;
                                if let Some(q) = self.input_queues.get_mut(&queue_handle) {
                                    q.wake_signaled = true;
                                }
                            }
                            break;
                        }
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            BionicFuncId::AInputQueueDetachLooper => {
                let queue_handle = cpu.reg(Reg::R0);
                if let Some(q) = self.input_queues.get_mut(&queue_handle) {
                    let looper_handle = q.attached_looper;
                    if looper_handle != 0 {
                        if self.host_ndk.is_host_looper(looper_handle) {
                            if let Some(fd) = q.wake_fd {
                                let _ = self.host_ndk.looper_remove_fd(looper_handle, fd);
                            }
                            let _ = self.host_ndk.looper_release(looper_handle);
                        } else {
                            for looper in self.loopers.values_mut() {
                                if looper.handle == looper_handle {
                                    looper.fds.remove(&(0x1000 + (queue_handle as i32)));
                                    break;
                                }
                            }
                        }
                    }
                    q.attached_looper = 0;
                    if q.pending_events.is_empty() {
                        q.wake_signaled = false;
                        if let Some(fd) = q.wake_fd {
                            crate::android_ndk::drain_wake_fd(fd);
                        }
                    }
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
                    if let Some(ev) = q.pending_events.pop_front() {
                        q.active_events.push(ev);
                        if q.pending_events.is_empty() {
                            q.wake_signaled = false;
                            if let Some(fd) = q.wake_fd {
                                crate::android_ndk::drain_wake_fd(fd);
                            }
                        }
                        let _ = mem.write_u32(out_ptr, ev);
                        cpu.set_reg(Reg::R0, 0); // 0 = SUCCESS
                    } else {
                        q.wake_signaled = false;
                        if let Some(fd) = q.wake_fd {
                            crate::android_ndk::drain_wake_fd(fd);
                        }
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
            _ => return Ok(None),
        }
        Ok(Some(true))
    }
}
