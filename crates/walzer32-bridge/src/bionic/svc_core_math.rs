use super::*;

impl BionicBridge {
    pub(super) fn handle_svc_core_math(
        &mut self,
        func_id: BionicFuncId,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<Option<bool>, MemoryError> {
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
                    return Ok(Some(true));
                };
                let ptr = self.alloc_guest_memory(total, 8, mem);
                if ptr.as_u32() == 0 {
                    self.write_errno(mem, 12); // ENOMEM
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(Some(true));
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
                            return Ok(Some(true));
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
                    return Ok(Some(true));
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
                    return Ok(Some(true));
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
            // ──── Math intrinsics (Single-precision f32) ──────────────────────────────────────────────────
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
            // ──── Math intrinsics (Double-precision f64) ──────────────────────────────────────────────────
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
            // ──── Dynamic Linking (libdl) ──────────────────────────────────────────────────────────────────────────────────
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
            BionicFuncId::Ualarm => {
                let value = cpu.reg(Reg::R0);
                let interval = cpu.reg(Reg::R1);
                let prev = self.itimers.get(&0).map(|&(_, _, _, v)| v).unwrap_or(0);
                self.itimers.insert(0, (0, interval, 0, value));
                cpu.set_reg(Reg::R0, prev);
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
            BionicFuncId::AeabiD2lz => {
                let bits = (cpu.reg(Reg::R0) as u64) | ((cpu.reg(Reg::R1) as u64) << 32);
                let d = f64::from_bits(bits);
                let val: i64 = if d.is_nan() {
                    0
                } else if d >= 9223372036854775807.0 {
                    i64::MAX
                } else if d <= -9223372036854775808.0 {
                    i64::MIN
                } else {
                    d as i64
                };
                cpu.set_reg(Reg::R0, val as u32);
                cpu.set_reg(Reg::R1, (val >> 32) as u32);
            }
            BionicFuncId::Div => {
                // AAPCS32 hidden sret pointer in r0 for 8-byte struct div_t { int quot; int rem; }.
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let numer = cpu.reg(Reg::R1) as i32;
                let denom = cpu.reg(Reg::R2) as i32;
                if out_ptr.as_u32() != 0 {
                    let (q, r) = match (numer.checked_div(denom), numer.checked_rem(denom)) {
                        (Some(q), Some(r)) => (q, r),
                        _ => (0, 0),
                    };
                    mem.write_u32(out_ptr, q as u32)?;
                    mem.write_u32(out_ptr.add(4), r as u32)?;
                }
                cpu.set_reg(Reg::R0, out_ptr.as_u32());
            }
            BionicFuncId::Unsetenv => {
                let name_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if name_ptr.as_u32() == 0 {
                    self.write_errno(mem, 22); // EINVAL
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    if name.is_empty() || name.contains('=') {
                        self.write_errno(mem, 22); // EINVAL
                        cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                    } else {
                        self.env_vars.remove(&name);
                        // Keep previously allocated string alive for dangling getenv() callers,
                        // while dropping it from the live `environ` vector.
                        self.env_addrs.remove(&name);
                        let ok = self.sync_guest_environ(mem)?;
                        cpu.set_reg(Reg::R0, if ok { 0 } else { 0xFFFF_FFFF });
                    }
                }
            }
            BionicFuncId::Strsep => {
                let stringp_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let delim_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let start_u32 = if stringp_ptr.as_u32() != 0 {
                    mem.read_u32(stringp_ptr)?
                } else {
                    0
                };
                if start_u32 == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let start = GuestAddr::new(start_u32);
                    let delim = if delim_ptr.as_u32() != 0 {
                        Self::read_c_string_bytes(mem, delim_ptr)?
                    } else {
                        Vec::new()
                    };
                    let mut idx = 0u32;
                    loop {
                        let b = mem.read_u8(start.add(idx))?;
                        if b == 0 {
                            mem.write_u32(stringp_ptr, 0)?;
                            break;
                        }
                        if delim.contains(&b) {
                            mem.write_u8(start.add(idx), 0)?;
                            mem.write_u32(stringp_ptr, start.add(idx + 1).as_u32())?;
                            break;
                        }
                        idx += 1;
                    }
                    cpu.set_reg(Reg::R0, start_u32);
                }
            }
            BionicFuncId::Strtoimax | BionicFuncId::Strtoumax => {
                let s_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let endptr_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let base = cpu.reg(Reg::R2);
                let s = if s_addr.as_u32() != 0 {
                    Self::read_c_string(mem, s_addr).unwrap_or_default()
                } else {
                    String::new()
                };
                let signed = func_id == BionicFuncId::Strtoimax;
                let (lo, hi, consumed) = eval_c_int_from_cstr(&s, base, signed, true);
                if endptr_addr.as_u32() != 0 && s_addr.as_u32() != 0 {
                    mem.write_u32(endptr_addr, s_addr.add(consumed as u32).as_u32())?;
                }
                cpu.set_reg(Reg::R0, lo);
                if let Some(hi_val) = hi {
                    cpu.set_reg(Reg::R1, hi_val);
                }
            }
            BionicFuncId::Getauxval => {
                let kind = cpu.reg(Reg::R0);
                let val = match kind {
                    6 => 4096,  // AT_PAGESZ
                    17 => 100,  // AT_CLKTCK
                    16 => 0,    // AT_HWCAP (conservative baseline)
                    _ => 0,
                };
                cpu.set_reg(Reg::R0, val);
            }
            BionicFuncId::Execv | BionicFuncId::Execve | BionicFuncId::Ptrace => {
                self.write_errno(mem, 38); // ENOSYS
                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
            }
            BionicFuncId::Waitpid => {
                self.write_errno(mem, 10); // ECHILD
                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
            }
            BionicFuncId::Strlcpy => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let src = GuestAddr::new(cpu.reg(Reg::R1));
                let size = cpu.reg(Reg::R2) as usize;
                let src_bytes = if src.as_u32() != 0 {
                    Self::read_c_string_bytes(mem, src)?
                } else {
                    Vec::new()
                };
                if size > 0 && dst.as_u32() != 0 {
                    let n = src_bytes.len().min(size - 1);
                    mem.write_bytes(dst, &src_bytes[..n])?;
                    mem.write_u8(dst.add(n as u32), 0)?;
                }
                cpu.set_reg(Reg::R0, src_bytes.len() as u32);
            }
            BionicFuncId::Strlcat => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let src = GuestAddr::new(cpu.reg(Reg::R1));
                let size = cpu.reg(Reg::R2) as usize;
                let src_bytes = if src.as_u32() != 0 {
                    Self::read_c_string_bytes(mem, src)?
                } else {
                    Vec::new()
                };
                let mut dlen = 0usize;
                if dst.as_u32() != 0 {
                    while dlen < size && mem.read_u8(dst.add(dlen as u32))? != 0 {
                        dlen += 1;
                    }
                }
                if dlen == size {
                    cpu.set_reg(Reg::R0, (size + src_bytes.len()) as u32);
                } else {
                    let n = src_bytes.len().min(size - dlen - 1);
                    mem.write_bytes(dst.add(dlen as u32), &src_bytes[..n])?;
                    mem.write_u8(dst.add((dlen + n) as u32), 0)?;
                    cpu.set_reg(Reg::R0, (dlen + src_bytes.len()) as u32);
                }
            }
            BionicFuncId::StrlenChk => {
                let s = GuestAddr::new(cpu.reg(Reg::R0));
                let s_len = cpu.reg(Reg::R1) as usize;
                let mut len = 0usize;
                while len < s_len && mem.read_u8(s.add(len as u32))? != 0 {
                    len += 1;
                }
                if len >= s_len {
                    self.stack_chk_failed = true;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, len as u32);
                }
            }
            BionicFuncId::StrcpyChk => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let src = GuestAddr::new(cpu.reg(Reg::R1));
                let dstlen = cpu.reg(Reg::R2) as usize;
                let src_bytes = Self::read_c_string_bytes(mem, src)?;
                if src_bytes.len() + 1 > dstlen {
                    self.stack_chk_failed = true;
                    cpu.set_reg(Reg::R0, dst.as_u32());
                } else {
                    mem.write_bytes(dst, &src_bytes)?;
                    mem.write_u8(dst.add(src_bytes.len() as u32), 0)?;
                    cpu.set_reg(Reg::R0, dst.as_u32());
                }
            }
            BionicFuncId::MemsetChk => {
                let dst = GuestAddr::new(cpu.reg(Reg::R0));
                let val = (cpu.reg(Reg::R1) & 0xFF) as u8;
                let count = cpu.reg(Reg::R2) as usize;
                let dstlen = cpu.reg(Reg::R3) as usize;
                if count > dstlen {
                    self.stack_chk_failed = true;
                    cpu.set_reg(Reg::R0, dst.as_u32());
                } else {
                    let buf = vec![val; count];
                    mem.write_bytes(dst, &buf)?;
                    cpu.set_reg(Reg::R0, dst.as_u32());
                }
            }
            BionicFuncId::StrchrChk | BionicFuncId::StrrchrChk => {
                let s_addr = GuestAddr::new(cpu.reg(Reg::R0));
                let c = (cpu.reg(Reg::R1) & 0xFF) as u8;
                let s_len = cpu.reg(Reg::R2) as usize;
                let mut found = 0u32;
                let mut saw_nul = false;
                for i in 0..s_len {
                    let b = mem.read_u8(s_addr.add(i as u32))?;
                    if b == c {
                        found = s_addr.add(i as u32).as_u32();
                        if func_id == BionicFuncId::StrchrChk {
                            saw_nul = true;
                            break;
                        }
                    }
                    if b == 0 {
                        saw_nul = true;
                        break;
                    }
                }
                if !saw_nul {
                    self.stack_chk_failed = true;
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    cpu.set_reg(Reg::R0, found);
                }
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
                    if name.is_empty() || name.contains('=') {
                        cpu.set_reg(Reg::R0, 0);
                    } else if let Some(val) = self.env_vars.get(&name).cloned() {
                        let entry_addr = if let Some(&cached) = self.env_addrs.get(&name) {
                            cached
                        } else {
                            let entry = format!("{}={}\0", name, val);
                            let bytes = entry.as_bytes();
                            let alloc_addr = self.alloc_guest_memory(bytes.len() as u32, 8, mem);
                            if alloc_addr.as_u32() == 0 {
                                self.write_errno(mem, 12); // ENOMEM
                                cpu.set_reg(Reg::R0, 0);
                                return Ok(Some(true));
                            }
                            mem.write_bytes(alloc_addr, bytes)?;
                            self.env_addrs.insert(name.clone(), alloc_addr);
                            let _ = self.sync_guest_environ(mem)?;
                            alloc_addr
                        };
                        // Return pointer to the value slice inside "KEY=VALUE\0".
                        cpu.set_reg(Reg::R0, entry_addr.add((name.len() + 1) as u32).as_u32());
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
                    self.write_errno(mem, 22); // EINVAL
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF); // -1
                } else {
                    let name = Self::read_c_string(mem, name_ptr)?;
                    let val = Self::read_c_string(mem, val_ptr)?;
                    if name.is_empty() || name.contains('=') {
                        self.write_errno(mem, 22); // EINVAL
                        cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                    } else if overwrite != 0 || !self.env_vars.contains_key(&name) {
                        let unchanged = self.env_vars.get(&name).is_some_and(|cur| cur == &val);
                        if !unchanged {
                            let entry = format!("{}={}\0", name, val);
                            let bytes = entry.as_bytes();
                            let alloc_addr = self.alloc_guest_memory(bytes.len() as u32, 8, mem);
                            if alloc_addr.as_u32() == 0 {
                                self.write_errno(mem, 12); // ENOMEM
                                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                                return Ok(Some(true));
                            }
                            mem.write_bytes(alloc_addr, bytes)?;
                            self.env_vars.insert(name.clone(), val);
                            self.env_addrs.insert(name, alloc_addr);
                            if !self.sync_guest_environ(mem)? {
                                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                                return Ok(Some(true));
                            }
                        }
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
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
            // ──── Stage 59: Extended allocator ────────────────────────────────────────────────────────────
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
            // ──── Stage 59: pthread_barrier_* ──────────────────────────────────────────────────────────────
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
            // ──── Stage 60: process group / session ──────────────────────────────────────────────────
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
            // ──── Stage 62: Extended libm (Single-precision f32) ──────────────────────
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
            // ──── Stage 62: Extended libm (Double-precision f64) ──────────────────────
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
            // strtof(str, endptr) в†’ parse f32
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
            // strtod(str, endptr) в†’ parse f64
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
            // strdup(s) в†’ heap-allocate copy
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
            // strndup(s, n) в†’ heap-allocate up to n bytes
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
                    return Ok(Some(true));
                };
                // Skip leading delimiters
                let s = Self::read_c_string(mem, cur).unwrap_or_default();
                let s_after_lead = s.trim_start_matches(|c: char| delim.contains(c));
                if s_after_lead.is_empty() {
                    self.strtok_saved = None;
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(Some(true));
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
                    return Ok(Some(true));
                };
                let s = Self::read_c_string(mem, cur).unwrap_or_default();
                let s_after_lead = s.trim_start_matches(|c: char| delim.contains(c));
                if s_after_lead.is_empty() {
                    if saveptr.as_u32() != 0 {
                        mem.write_u32(saveptr, 0)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(Some(true));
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
            // strpbrk(s, accept) в†’ pointer to first char in s that is in accept, or NULL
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
            // strcspn(s, reject) в†’ length of prefix not containing any char in reject
            BionicFuncId::Strcspn => {
                let s_ptr      = GuestAddr::new(cpu.reg(Reg::R0));
                let reject_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let s      = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let reject = Self::read_c_string(mem, reject_ptr).unwrap_or_default();
                let span = s.find(|c: char| reject.contains(c)).unwrap_or(s.len());
                cpu.set_reg(Reg::R0, span as u32);
            }
            // strspn(s, accept) в†’ length of prefix containing only chars in accept
            BionicFuncId::Strspn => {
                let s_ptr      = GuestAddr::new(cpu.reg(Reg::R0));
                let accept_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let s      = Self::read_c_string(mem, s_ptr).unwrap_or_default();
                let accept = Self::read_c_string(mem, accept_ptr).unwrap_or_default();
                let span = s.find(|c: char| !accept.contains(c)).unwrap_or(s.len());
                cpu.set_reg(Reg::R0, span as u32);
            }
            // memmem(haystack, haystacklen, needle, needlelen) в†’ pointer or NULL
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
            // ──── Stage 65: Character Classification & Locale / Wide-Char ────────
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
            BionicFuncId::ExitStub => {
                let retval = cpu.reg(Reg::R0);
                self.pending_blocking_op = Some(BlockingBionicOp::ExitThread { retval });
                cpu.set_reg(Reg::R0, retval);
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
            _ => return Ok(None),
        }
        Ok(Some(true))
    }
}
