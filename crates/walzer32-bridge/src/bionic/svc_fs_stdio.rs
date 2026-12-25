use super::*;

impl BionicBridge {
    pub(super) fn handle_svc_fs_stdio(
        &mut self,
        func_id: BionicFuncId,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<Option<bool>, MemoryError> {
        match func_id {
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
                    0x8912 => {
                        // SIOCGIFCONF: ARM32 struct ifconf { int ifc_len; void* ifc_buf; } (8 bytes)
                        // and struct ifreq (32 bytes: ifr_name[16] + sockaddr[16]).
                        if argp.as_u32() == 0 {
                            self.write_errno(mem, 14); // EFAULT
                            cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                        } else {
                            let offered_len = mem.read_u32(argp)? as i32;
                            let list_ptr = GuestAddr::new(mem.read_u32(argp.add(4))?);
                            const GUEST_IFREQ_SIZE: u32 = 32;
                            #[cfg(target_os = "android")]
                            let host_result: Option<Result<Vec<[u8; 32]>, u32>> = {
                                use std::os::unix::io::AsRawFd;
                                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                                self.host_sockets.get(&fd).and_then(|s| {
                                    let rf = match &s.backing {
                                        HostSocketBacking::TcpStream(t) => Some(t.as_raw_fd()),
                                        HostSocketBacking::UdpSocket(u) => Some(u.as_raw_fd()),
                                        HostSocketBacking::TcpListener(l) => Some(l.as_raw_fd()),
                                        _ => None,
                                    }?;
                                    unsafe {
                                        let mut ifrs = vec![std::mem::zeroed::<libc::ifreq>(); 64];
                                        let mut conf = libc::ifconf {
                                            ifc_len: (ifrs.len() * std::mem::size_of::<libc::ifreq>()) as i32,
                                            ifc_ifcu: libc::__c_anonymous_ifc_ifcu {
                                                ifcu_req: ifrs.as_mut_ptr(),
                                            },
                                        };
                                        if libc::ioctl(rf, 0x8912, &mut conf) != 0 {
                                            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(22) as u32;
                                            return Some(Err(err));
                                        }
                                        let count = (conf.ifc_len.max(0) as usize) / std::mem::size_of::<libc::ifreq>();
                                        let mut out = Vec::with_capacity(count);
                                        for ifr in ifrs.iter().take(count) {
                                            let mut raw = [0u8; 32];
                                            std::ptr::copy_nonoverlapping(
                                                ifr as *const libc::ifreq as *const u8,
                                                raw.as_mut_ptr(),
                                                32,
                                            );
                                            out.push(raw);
                                        }
                                        Some(Ok(out))
                                    }
                                })
                            };
                            #[cfg(not(target_os = "android"))]
                            let host_result: Option<Result<Vec<[u8; 32]>, u32>> = None;

                            let entries: Vec<[u8; 32]> = match host_result {
                                Some(Ok(v)) => v,
                                Some(Err(e)) => {
                                    self.write_errno(mem, e);
                                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                                    return Ok(Some(true));
                                }
                                None => {
                                    let mut lo = [0u8; 32];
                                    lo[0..2].copy_from_slice(b"lo");
                                    lo[16..18].copy_from_slice(&(AF_INET as u16).to_le_bytes());
                                    lo[20..24].copy_from_slice(&[127, 0, 0, 1]);
                                    vec![lo]
                                }
                            };
                            let count = if list_ptr.as_u32() != 0 {
                                let max_fit = (offered_len.max(0) as u32) / GUEST_IFREQ_SIZE;
                                let n = (entries.len() as u32).min(max_fit);
                                for (i, entry) in entries.iter().take(n as usize).enumerate() {
                                    mem.write_bytes(list_ptr.add((i as u32) * GUEST_IFREQ_SIZE), entry)?;
                                }
                                n
                            } else {
                                entries.len() as u32
                            };
                            mem.write_u32(argp, count * GUEST_IFREQ_SIZE)?;
                            cpu.set_reg(Reg::R0, 0);
                        }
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
            BionicFuncId::Realpath => {
                let path_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let resolved_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if path_ptr.as_u32() == 0 {
                    self.write_errno(mem, 22); // EINVAL
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let raw = Self::read_c_string(mem, path_ptr)?;
                    if raw.is_empty() {
                        self.write_errno(mem, 2); // ENOENT
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        let norm = Self::normalize_guest_path(&self.vfs.resolve_path(&raw));
                        let bytes = norm.as_bytes();
                        let dst = if resolved_ptr.as_u32() != 0 {
                            resolved_ptr
                        } else {
                            self.alloc_guest_memory((bytes.len() + 1) as u32, 4, mem)
                        };
                        if dst.as_u32() == 0 {
                            self.write_errno(mem, 12); // ENOMEM
                            cpu.set_reg(Reg::R0, 0);
                        } else {
                            mem.write_bytes(dst, bytes)?;
                            mem.write_u8(dst.add(bytes.len() as u32), 0)?;
                            cpu.set_reg(Reg::R0, dst.as_u32());
                        }
                    }
                }
            }
            BionicFuncId::Flock => {
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                if self.is_fd_in_use(fd) {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 9); // EBADF
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::Sendfile => {
                let out_fd = self.resolve_fd(cpu.reg(Reg::R0));
                let in_fd = self.resolve_fd(cpu.reg(Reg::R1));
                let offset_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let count = cpu.reg(Reg::R3) as usize;
                let saved_cursor = self.vfs.open_fds.get(&in_fd).map(|f| f.cursor);
                if offset_ptr.as_u32() != 0 {
                    let off = mem.read_u32(offset_ptr)? as usize;
                    if let Some(f) = self.vfs.open_fds.get_mut(&in_fd) {
                        f.cursor = off;
                    }
                }
                let mut total = 0usize;
                let mut err_no: Option<u32> = None;
                let mut chunk = vec![0u8; count.min(65536)];
                while total < count {
                    let want = (count - total).min(chunk.len());
                    match self.vfs.read(in_fd, &mut chunk[..want]) {
                        Ok(0) => break,
                        Ok(n) => {
                            let written = if self.host_sockets.contains_key(&out_fd) {
                                let w = self.socket_send_bytes(out_fd, &chunk[..n], None, mem);
                                if w < 0 {
                                    err_no = Some(11); // EAGAIN / errno already set by helper
                                    break;
                                }
                                w as usize
                            } else {
                                match self.vfs.write(out_fd, &chunk[..n]) {
                                    Ok(w) => w,
                                    Err(e) => {
                                        err_no = Some(e.unsigned_abs());
                                        break;
                                    }
                                }
                            };
                            total += written;
                            if written < n {
                                break;
                            }
                        }
                        Err(e) => {
                            err_no = Some(e.unsigned_abs());
                            break;
                        }
                    }
                }
                if offset_ptr.as_u32() != 0 {
                    let new_off = mem.read_u32(offset_ptr)? as usize + total;
                    mem.write_u32(offset_ptr, new_off as u32)?;
                    if let Some(cur) = saved_cursor
                        && let Some(f) = self.vfs.open_fds.get_mut(&in_fd)
                    {
                        f.cursor = cur;
                    }
                }
                if total == 0 && let Some(e) = err_no {
                    self.write_errno(mem, e);
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    cpu.set_reg(Reg::R0, total as u32);
                }
            }
            BionicFuncId::VsnprintfChk => {
                // __vsnprintf_chk(dst, maxlen, flag, dstlen, fmt, ap)
                let buf_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let maxlen = cpu.reg(Reg::R1) as usize;
                let dstlen = cpu.reg(Reg::R3) as usize;
                let sp = GuestAddr::new(cpu.reg(Reg::SP));
                let fmt_ptr = GuestAddr::new(mem.read_u32(sp)?);
                let ap = GuestAddr::new(mem.read_u32(sp.add(4))?);
                if maxlen > dstlen {
                    self.stack_chk_failed = true;
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    let fmt = Self::read_c_string(mem, fmt_ptr)?;
                    let formatted = format_c_string_args(&fmt, &[], ap, mem)?;
                    let bytes = formatted.as_bytes();
                    if maxlen > 0 && buf_ptr.as_u32() != 0 {
                        let to_write = bytes.len().min(maxlen - 1);
                        mem.write_bytes(buf_ptr, &bytes[..to_write])?;
                        mem.write_u8(buf_ptr.add(to_write as u32), 0)?;
                    }
                    cpu.set_reg(Reg::R0, bytes.len() as u32);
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
            BionicFuncId::Nanosleep => {
                let req_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let rem_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if req_ptr.as_u32() != 0 {
                    let tv_sec = mem.read_u32(req_ptr)?;
                    let tv_nsec = mem.read_u32(req_ptr.add(4))?;
                    if (tv_sec as i32) < 0 || tv_nsec >= 1_000_000_000 {
                        self.write_errno(mem, 22); // EINVAL
                        cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                        return Ok(Some(true));
                    }
                    let total_nanos = (tv_sec as u64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add(tv_nsec as u64);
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
            // ──── Stage 59: pipe / read / write ──────────────────────────────────────────────────────────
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
            // ──── Stage 59: clock_nanosleep ──────────────────────────────────────────────────────────────────
            BionicFuncId::ClockNanosleep => {
                // clock_nanosleep(clockid, flags, *req, *rem) -> 0
                // Stub: immediately return success (no actual sleep in DBT context)
                cpu.set_reg(Reg::R0, 0);
            }
            // ──── Stage 60: FD duplication ────────────────────────────────────────────────────────────────────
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
            // ──── Stage 60: fcntl ──────────────────────────────────────────────────────────────────────────────────────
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
            // ──── Stage 61: POSIX File System & Directory APIs ──────────────────────────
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
            // ──── Stage 63: Directory enumeration ──────────────────────────────────────────────────────────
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
                        // type = 8 (DT_REG) or 4 (DT_DIR) -- assume DT_REG for simplicity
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
                // fdopendir(int fd) -> DIR*  -- we synthesise a path from VFS fd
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
                // dirfd(DIR *dirp) -> int fd  -- return -1 (not backed by real fd)
                cpu.set_reg(Reg::R0, u32::MAX);
            }
            BionicFuncId::Rewinddir => {
                // rewinddir(DIR *dirp) -- reset index to 0
                let handle = cpu.reg(Reg::R0);
                if let Some((_, idx)) = self.dir_handles.get_mut(&handle) {
                    *idx = 0;
                }
            }
            BionicFuncId::Telldir => {
                // telldir(DIR *dirp) -> long  -- return current index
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
            // ──── Stage 64: String & Printf family ────────────────────────────────────────────────────────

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
            // ──── Stage 66: Time & Date APIs ──────────────────────────────────────────────────────────────────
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
            // ──── Stage 67: Memory-Mapped I/O APIs ──────────────────────────────────────────────────────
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
            BionicFuncId::Fdopen => {
                cpu.set_reg(Reg::R0, self.stub_base.add(0x4080).as_u32());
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
            _ => return Ok(None),
        }
        Ok(Some(true))
    }
}
