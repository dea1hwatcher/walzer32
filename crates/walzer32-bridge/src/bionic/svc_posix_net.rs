use super::*;

impl BionicBridge {
    pub(super) fn handle_svc_posix_net(
        &mut self,
        func_id: BionicFuncId,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<Option<bool>, MemoryError> {
        match func_id {
            BionicFuncId::Sigaction => {
                let sig = cpu.reg(Reg::R0);
                let act_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let oldact_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                let new_act = if act_ptr.as_u32() != 0 {
                    match walzer32_rt::signals::GuestSigaction::read_from_mem(mem, act_ptr, 8) {
                        Ok(a) => Some(a),
                        Err(_) => {
                            cpu.set_reg(Reg::R0, (-14i32) as u32);
                            return Ok(Some(true));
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
                                return Ok(Some(true));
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
                            return Ok(Some(true));
                        }
                    };
                    let high = match mem.read_u32(set_ptr.add(4)) {
                        Ok(v) => v as u64,
                        Err(_) => {
                            cpu.set_reg(Reg::R0, (-14i32) as u32);
                            return Ok(Some(true));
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
                                return Ok(Some(true));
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
                            return Ok(Some(true));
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
                                return Ok(Some(true));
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
                                // ARM32 Bionic struct epoll_event is 16 bytes (not packed):
                                // events @ +0, pad @ +4, epoll_data_t data @ +8.
                                (mem.read_u32(event_ptr.add(8)).unwrap_or(0) as u64)
                                    | ((mem.read_u32(event_ptr.add(12)).unwrap_or(0) as u64) << 32)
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
                                    r.data = (mem.read_u32(event_ptr.add(8)).unwrap_or(0) as u64)
                                        | ((mem.read_u32(event_ptr.add(12)).unwrap_or(0) as u64) << 32);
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
                        let slot = events_ptr.add((i as u32) * 16);
                        mem.write_u32(slot, *ev)?;
                        mem.write_u32(slot.add(4), 0)?;
                        mem.write_u32(slot.add(8), *data as u32)?;
                        mem.write_u32(slot.add(12), (*data >> 32) as u32)?;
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
                if !matches!(clockid, 0 | 1 | 4 | 7) {
                    self.write_errno(mem, 22); // EINVAL
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    let (sigev_value, sigev_signo) = if sevp.as_u32() != 0 {
                        (
                            mem.read_u32(sevp).unwrap_or(0) as i32,
                            mem.read_u32(sevp.add(4)).unwrap_or(14),
                        )
                    } else {
                        (0, 14) // default SIGALRM = 14
                    };

                    let timerid = self.next_timer_id;
                    self.next_timer_id += 1;

                    self.timers.insert(timerid, PosixTimer {
                        clockid,
                        sigev_signo,
                        sigev_value,
                        interval_sec: 0,
                        interval_nsec: 0,
                        value_sec: 0,
                        value_nsec: 0,
                        overrun_count: 0,
                        deadline: None,
                        armed: false,
                    });

                    if timerid_ptr.as_u32() != 0 {
                        mem.write_u32(timerid_ptr, timerid)?;
                    }
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::TimerSettime => {
                let timerid = cpu.reg(Reg::R0);
                let flags = cpu.reg(Reg::R1);
                let new_val_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let old_val_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                let mut invalid_ns = false;
                let parsed_new = if new_val_ptr.as_u32() != 0 {
                    let isec = mem.read_u32(new_val_ptr).unwrap_or(0);
                    let insec = mem.read_u32(new_val_ptr.add(4)).unwrap_or(0);
                    let vsec = mem.read_u32(new_val_ptr.add(8)).unwrap_or(0);
                    let vnsec = mem.read_u32(new_val_ptr.add(12)).unwrap_or(0);
                    if insec >= 1_000_000_000 || vnsec >= 1_000_000_000 {
                        invalid_ns = true;
                    }
                    Some((isec, insec, vsec, vnsec))
                } else {
                    None
                };

                if invalid_ns {
                    self.write_errno(mem, 22); // EINVAL
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else if let Some(timer) = self.timers.get_mut(&timerid) {
                    if old_val_ptr.as_u32() != 0 {
                        let rem = timer
                            .deadline
                            .map(|d| d.saturating_duration_since(Instant::now()))
                            .unwrap_or_default();
                        mem.write_u32(old_val_ptr, timer.interval_sec)?;
                        mem.write_u32(old_val_ptr.add(4), timer.interval_nsec)?;
                        mem.write_u32(old_val_ptr.add(8), rem.as_secs() as u32)?;
                        mem.write_u32(old_val_ptr.add(12), rem.subsec_nanos())?;
                    }
                    if let Some((isec, insec, vsec, vnsec)) = parsed_new {
                        timer.interval_sec = isec;
                        timer.interval_nsec = insec;
                        timer.value_sec = vsec;
                        timer.value_nsec = vnsec;
                        timer.overrun_count = 0;
                        let dur = Duration::new(vsec as u64, vnsec);
                        if dur.is_zero() {
                            timer.deadline = None;
                            timer.armed = false;
                        } else if (flags & 1) != 0 {
                            // TIMER_ABSTIME: treat value as target relative to current epoch clock.
                            let now_epoch = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default();
                            let rem = dur.saturating_sub(now_epoch);
                            timer.deadline = Some(Instant::now() + rem);
                            timer.armed = true;
                        } else {
                            timer.deadline = Some(Instant::now() + dur);
                            timer.armed = true;
                        }
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 22); // EINVAL
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                }
            }
            BionicFuncId::TimerGettime => {
                let timerid = cpu.reg(Reg::R0);
                let curr_val_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let mut emit_sig: Option<(u32, i32)> = None;

                if let Some(timer) = self.timers.get_mut(&timerid) {
                    let rem = if let Some(deadline) = timer.deadline {
                        let now = Instant::now();
                        if now >= deadline {
                            let interval = Duration::new(timer.interval_sec as u64, timer.interval_nsec);
                            if !interval.is_zero() {
                                let elapsed_past = now.saturating_duration_since(deadline);
                                let ticks = (elapsed_past.as_nanos() / interval.as_nanos()) as u32 + 1;
                                timer.overrun_count = timer.overrun_count.saturating_add(ticks.saturating_sub(1));
                                let next_deadline = deadline + interval.saturating_mul(ticks);
                                timer.deadline = Some(next_deadline);
                                emit_sig = Some((timer.sigev_signo, timer.sigev_value));
                                next_deadline.saturating_duration_since(now)
                            } else {
                                timer.deadline = None;
                                timer.armed = false;
                                emit_sig = Some((timer.sigev_signo, timer.sigev_value));
                                Duration::ZERO
                            }
                        } else {
                            deadline.saturating_duration_since(now)
                        }
                    } else {
                        Duration::ZERO
                    };
                    if curr_val_ptr.as_u32() != 0 {
                        mem.write_u32(curr_val_ptr, timer.interval_sec)?;
                        mem.write_u32(curr_val_ptr.add(4), timer.interval_nsec)?;
                        mem.write_u32(curr_val_ptr.add(8), rem.as_secs() as u32)?;
                        mem.write_u32(curr_val_ptr.add(12), rem.subsec_nanos())?;
                    }
                    if let Some((signo, val)) = emit_sig
                        && signo != 0
                    {
                        self.signal_state.enqueue_signal(signo, val);
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.write_errno(mem, 22); // EINVAL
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
                // Temporarily swap signal mask, wait up to a bounded slice for any
                // unblocked pending signal, restore original mask, and return -1 (EINTR).
                let set_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                let saved_mask = self.signal_state.blocked_mask;
                if set_ptr.as_u32() != 0 {
                    let lo = mem.read_u32(set_ptr).unwrap_or(0) as u64;
                    let hi = mem.read_u32(set_ptr.add(4)).unwrap_or(0) as u64;
                    self.signal_state.blocked_mask = lo | (hi << 32);
                }
                let unblocked = !self.signal_state.blocked_mask;
                let ready = self.idle_signals.wait_for_unblocked_signal(
                    self.current_thread_id,
                    unblocked,
                    Duration::from_millis(50),
                );
                if ready != 0 {
                    self.signal_state.pending_mask |= ready;
                }
                self.signal_state.blocked_mask = saved_mask;
                self.write_errno(mem, 4); // EINTR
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
                let sig = cpu.reg(Reg::R1);
                if sig > 64 {
                    cpu.set_reg(Reg::R0, 22); // EINVAL
                } else {
                    if sig != 0 {
                        let bit = 1u64 << (sig - 1);
                        self.signal_state.pending_mask |= bit;
                        let claim = self.idle_signals.queue_or_claim_signal(thread, sig);
                        self.thread_coordinator.interrupt(thread);
                        if let walzer32_rt::signals::SignalClaim::DeliverNow { sig_mask } = claim {
                            // BionicBridge does not own the DBT engine, so preserve pending bits
                            // and release the DeliveringSignal borrow immediately so callers
                            // without a signal-helper runner never deadlock on re-entry.
                            self.signal_state.pending_mask |= sig_mask;
                            self.idle_signals.finish_signal_delivery(thread);
                            self.idle_signals.requeue_pending(thread, sig_mask);
                        }
                    }
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::Sigqueue => {
                cpu.set_reg(Reg::R0, 0);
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
                    if new_ptr.as_u32() != 0 {
                        let ni_sec = mem.read_u32(new_ptr)?;
                        let ni_nsec = mem.read_u32(new_ptr.add(4))?;
                        let nv_sec = mem.read_u32(new_ptr.add(8))?;
                        let nv_nsec = mem.read_u32(new_ptr.add(12))?;
                        if (ni_sec as i32) < 0
                            || ni_nsec >= 1_000_000_000
                            || (nv_sec as i32) < 0
                            || nv_nsec >= 1_000_000_000
                        {
                            self.write_errno(mem, 22); // EINVAL
                            cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                            return Ok(Some(true));
                        }
                        if old_ptr.as_u32() != 0 {
                            mem.write_u32(old_ptr, *isec)?;
                            mem.write_u32(old_ptr.add(4), *insec)?;
                            mem.write_u32(old_ptr.add(8), *vsec)?;
                            mem.write_u32(old_ptr.add(12), *vnsec)?;
                        }
                        *isec = ni_sec;
                        *insec = ni_nsec;
                        *vsec = nv_sec;
                        *vnsec = nv_nsec;
                        *expirations = 1;
                    } else if old_ptr.as_u32() != 0 {
                        mem.write_u32(old_ptr, *isec)?;
                        mem.write_u32(old_ptr.add(4), *insec)?;
                        mem.write_u32(old_ptr.add(8), *vsec)?;
                        mem.write_u32(old_ptr.add(12), *vnsec)?;
                    }
                    ret = 0;
                } else {
                    self.write_errno(mem, 9); // EBADF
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
            BionicFuncId::Sendmsg => {
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let msg_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let flags = cpu.reg(Reg::R2) as i32;
                if msg_ptr.as_u32() == 0 {
                    self.write_errno(mem, 14); // EFAULT
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    let hdr = crate::bionic_net::read_guest_msghdr(mem, msg_ptr)?;
                    let payload = match crate::bionic_net::read_guest_iovecs(
                        mem,
                        GuestAddr::new(hdr.msg_iov),
                        hdr.msg_iovlen,
                    ) {
                        Ok(p) => p,
                        Err(_) => {
                            self.write_errno(mem, 22); // EINVAL
                            cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                            return Ok(Some(true));
                        }
                    };
                    let dest = read_guest_sockaddr(mem, GuestAddr::new(hdr.msg_name), hdr.msg_namelen)?;
                    let mut host_cmsg = Vec::new();
                    if hdr.msg_control != 0 && hdr.msg_controllen > 0 {
                        let clen = hdr.msg_controllen as usize;
                        if clen > crate::bionic_net::MAX_CMSG_BYTES {
                            self.write_errno(mem, 22);
                            cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                            return Ok(Some(true));
                        }
                        let mut raw_cmsg = vec![0u8; clen];
                        mem.read_bytes(GuestAddr::new(hdr.msg_control), &mut raw_cmsg)?;
                        match crate::bionic_net::decode_cmsg(&raw_cmsg, false) {
                            Ok(mut msgs) => {
                                if cfg!(target_pointer_width = "64") {
                                    for m in &mut msgs {
                                        if crate::bionic_net::convert_cmsg_time(m, true).is_err() {
                                            self.write_errno(mem, 22);
                                            cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                                            return Ok(Some(true));
                                        }
                                    }
                                }
                                match crate::bionic_net::encode_cmsg(&msgs, cfg!(target_pointer_width = "64")) {
                                    Ok(enc) => host_cmsg = enc,
                                    Err(_) => {
                                        self.write_errno(mem, 22);
                                        cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                                        return Ok(Some(true));
                                    }
                                }
                            }
                            Err(_) => {
                                self.write_errno(mem, 22);
                                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                                return Ok(Some(true));
                            }
                        }
                    }
                    #[cfg(target_os = "android")]
                    let android_sent = {
                        use std::os::unix::io::AsRawFd;
                        self.host_sockets.get(&fd).and_then(|s| {
                            let raw_fd = match &s.backing {
                                HostSocketBacking::TcpStream(t) => Some(t.as_raw_fd()),
                                HostSocketBacking::UdpSocket(u) => Some(u.as_raw_fd()),
                                _ => None,
                            };
                            raw_fd.map(|rf| crate::bionic_net::sendmsg_host_fd(rf, &payload, dest, &host_cmsg, flags))
                        })
                    };
                    #[cfg(target_os = "android")]
                    if let Some(res) = android_sent {
                        match res {
                            Ok(n) => cpu.set_reg(Reg::R0, n as u32),
                            Err(e) => {
                                self.write_errno(mem, e);
                                cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                            }
                        }
                    } else {
                        let sent = self.socket_send_bytes(fd, &payload, dest, mem);
                        cpu.set_reg(Reg::R0, sent as u32);
                    }
                    #[cfg(not(target_os = "android"))]
                    {
                        let _ = (flags, &host_cmsg);
                        let sent = self.socket_send_bytes(fd, &payload, dest, mem);
                        cpu.set_reg(Reg::R0, sent as u32);
                    }
                }
            }
            BionicFuncId::Recvmsg => {
                let fd = self.resolve_fd(cpu.reg(Reg::R0));
                let msg_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let flags = cpu.reg(Reg::R2) as i32;
                if msg_ptr.as_u32() == 0 {
                    self.write_errno(mem, 14); // EFAULT
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    let hdr = crate::bionic_net::read_guest_msghdr(mem, msg_ptr)?;
                    let mut total_cap = 0usize;
                    if (hdr.msg_iovlen as usize) > crate::bionic_net::MAX_IOVEC_COUNT {
                        self.write_errno(mem, 22);
                        cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                        return Ok(Some(true));
                    }
                    for i in 0..hdr.msg_iovlen {
                        let entry = GuestAddr::new(hdr.msg_iov).add(i * 8);
                        let len = mem.read_u32(entry.add(4))? as usize;
                        total_cap = total_cap.saturating_add(len).min(16 * 1024 * 1024);
                    }
                    #[cfg(target_os = "android")]
                    let android_recvd = {
                        use std::os::unix::io::AsRawFd;
                        let ccap = (hdr.msg_controllen as usize).min(crate::bionic_net::MAX_CMSG_BYTES);
                        self.host_sockets.get(&fd).and_then(|s| {
                            let raw_fd = match &s.backing {
                                HostSocketBacking::TcpStream(t) => Some(t.as_raw_fd()),
                                HostSocketBacking::UdpSocket(u) => Some(u.as_raw_fd()),
                                _ => None,
                            };
                            raw_fd.map(|rf| crate::bionic_net::recvmsg_host_fd(rf, total_cap, ccap, flags))
                        })
                    };
                    #[cfg(target_os = "android")]
                    let recv_res: Result<(Vec<u8>, Vec<u8>, u32, Option<std::net::SocketAddr>), u32> =
                        if let Some(res) = android_recvd {
                            res
                        } else {
                            let (ret, data, peer_opt) = self.socket_recv_bytes(fd, total_cap, mem)?;
                            if ret < 0 {
                                Err(11)
                            } else {
                                Ok((data, Vec::new(), 0, peer_opt))
                            }
                        };
                    #[cfg(not(target_os = "android"))]
                    let recv_res: Result<(Vec<u8>, Vec<u8>, u32, Option<std::net::SocketAddr>), u32> = {
                        let _ = flags;
                        let (ret, data, peer_opt) = self.socket_recv_bytes(fd, total_cap, mem)?;
                        if ret < 0 {
                            Err(11)
                        } else {
                            Ok((data, Vec::new(), 0, peer_opt))
                        }
                    };
                    match recv_res {
                        Ok((data, cmsg, out_flags, peer_opt)) => {
                            let written = match crate::bionic_net::write_guest_iovecs(
                                mem,
                                GuestAddr::new(hdr.msg_iov),
                                hdr.msg_iovlen,
                                &data,
                            ) {
                                Ok(w) => w,
                                Err(_) => {
                                    self.write_errno(mem, 14);
                                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                                    return Ok(Some(true));
                                }
                            };
                            if hdr.msg_name != 0 && let Some(peer) = peer_opt {
                                // msg_namelen is at offset +4 in struct msghdr.
                                write_guest_sockaddr(mem, GuestAddr::new(hdr.msg_name), msg_ptr.add(4), peer)?;
                            }
                            if hdr.msg_control != 0 && !cmsg.is_empty() {
                                let write_len = cmsg.len().min(hdr.msg_controllen as usize);
                                mem.write_bytes(GuestAddr::new(hdr.msg_control), &cmsg[..write_len])?;
                                mem.write_u32(msg_ptr.add(20), write_len as u32)?;
                            } else {
                                mem.write_u32(msg_ptr.add(20), 0)?;
                            }
                            mem.write_u32(msg_ptr.add(24), out_flags)?;
                            cpu.set_reg(Reg::R0, written as u32);
                        }
                        Err(e) => {
                            self.write_errno(mem, e);
                            cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                        }
                    }
                }
            }
            BionicFuncId::Tkill => {
                let tid = cpu.reg(Reg::R0) as i32;
                let sig = cpu.reg(Reg::R1) as i32;
                if tid <= 0 || !(0..64).contains(&sig) {
                    self.write_errno(mem, 22); // EINVAL
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                } else {
                    if sig != 0 {
                        self.thread_coordinator.interrupt(tid as u32);
                    }
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            BionicFuncId::SchedYield => {
                std::thread::yield_now();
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
            // ──── Stage 60: select / poll ────────────────────────────────────────────────────────────────────────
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
            // ──── Stage 60: name/address resolution ──────────────────────────────────────────────────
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
            // ──── Stage 60: network interface enumeration ────────────────────────────────────────
            BionicFuncId::Getifaddrs => {
                // getifaddrs(ifap) -> 0 on success with a guest-allocated loopback ifaddrs node
                // (struct ifaddrs LP32: 28 bytes).
                let ifap_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if ifap_ptr.as_u32() == 0 {
                    self.write_errno(mem, 14); // EFAULT
                    cpu.set_reg(Reg::R0, u32::MAX);
                } else {
                    let node = self.alloc_guest_memory(64, 4, mem);
                    if node.as_u32() == 0 {
                        mem.write_u32(ifap_ptr, 0)?;
                        self.write_errno(mem, 12); // ENOMEM
                        cpu.set_reg(Reg::R0, u32::MAX);
                    } else {
                        // Layout inside 64-byte block:
                        // [0..28]  struct ifaddrs
                        // [28..44] sockaddr_in (ifa_addr: 127.0.0.1)
                        // [44..60] sockaddr_in (ifa_netmask: 255.0.0.0)
                        // [60..63] "lo\0"
                        let addr_p = node.add(28);
                        let mask_p = node.add(44);
                        let name_p = node.add(60);
                        mem.write_bytes(node, &[0u8; 64])?;
                        mem.write_bytes(name_p, b"lo\0")?;
                        mem.write_u16(addr_p, AF_INET as u16)?;
                        mem.write_bytes(addr_p.add(4), &[127, 0, 0, 1])?;
                        mem.write_u16(mask_p, AF_INET as u16)?;
                        mem.write_bytes(mask_p.add(4), &[255, 0, 0, 0])?;
                        mem.write_u32(node, 0)?; // ifa_next
                        mem.write_u32(node.add(4), name_p.as_u32())?; // ifa_name
                        mem.write_u32(node.add(8), 0x0049)?; // IFF_UP | IFF_LOOPBACK | IFF_RUNNING
                        mem.write_u32(node.add(12), addr_p.as_u32())?; // ifa_addr
                        mem.write_u32(node.add(16), mask_p.as_u32())?; // ifa_netmask
                        mem.write_u32(ifap_ptr, node.as_u32())?;
                        cpu.set_reg(Reg::R0, 0);
                    }
                }
            }
            BionicFuncId::Freeifaddrs => {
                // freeifaddrs(ifa): release linked list blocks back to guest heap pool.
                let mut cur = cpu.reg(Reg::R0);
                let mut guard = 0u32;
                while cur != 0 && guard < 1024 {
                    let next = mem.read_u32(GuestAddr::new(cur)).unwrap_or(0);
                    self.free_guest_memory(cur);
                    cur = next;
                    guard += 1;
                }
                cpu.set_reg(Reg::R0, 0);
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
            _ => return Ok(None),
        }
        Ok(Some(true))
    }
}
