use walzer32_core::{FlatMemory, GuestAddr, Memory, Reg};
use walzer32_rt::{syscall::nr, DbtEngine, SyscallArgs};

#[test]
fn test_rt_clock_gettime_and_gettime64() {
    let mem = FlatMemory::new(GuestAddr::new(0x1000), 0x4000);
    let mut engine = DbtEngine::new(mem);

    // 1. nr::CLOCK_GETTIME (263) -> writes struct timespec { sec: u32, nsec: u32 }
    let tp_addr = 0x2000;
    let args = SyscallArgs {
        nr: nr::CLOCK_GETTIME,
        arg0: 0, // CLOCK_REALTIME
        arg1: tp_addr,
        arg2: 0,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    engine.syscall_handler.handle_syscall(args, &mut engine.cpu, &mut engine.mem).unwrap();
    assert_eq!(engine.cpu.reg(Reg::R0), 0);
    let sec32 = engine.mem.read_u32(GuestAddr::new(tp_addr)).unwrap();
    assert!(sec32 > 1_700_000_000);

    // 2. nr::CLOCK_GETTIME64 (403) -> writes struct timespec64 { sec: u64, nsec: u64 }
    let tp64_addr = 0x2010;
    let args64 = SyscallArgs {
        nr: nr::CLOCK_GETTIME64,
        arg0: 0,
        arg1: tp64_addr,
        arg2: 0,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    engine.syscall_handler.handle_syscall(args64, &mut engine.cpu, &mut engine.mem).unwrap();
    assert_eq!(engine.cpu.reg(Reg::R0), 0);
    let sec_low = engine.mem.read_u32(GuestAddr::new(tp64_addr)).unwrap() as u64;
    let sec_high = engine.mem.read_u32(GuestAddr::new(tp64_addr + 4)).unwrap() as u64;
    let sec64 = (sec_high << 32) | sec_low;
    assert!(sec64 > 1_700_000_000);
}

#[test]
fn test_rt_getrandom_and_prctl() {
    let mem = FlatMemory::new(GuestAddr::new(0x1000), 0x4000);
    let mut engine = DbtEngine::new(mem);

    // 1. nr::GETRANDOM (384)
    let buf_addr = 0x2100;
    let args = SyscallArgs {
        nr: nr::GETRANDOM,
        arg0: buf_addr,
        arg1: 16,
        arg2: 0,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    engine.syscall_handler.handle_syscall(args, &mut engine.cpu, &mut engine.mem).unwrap();
    assert_eq!(engine.cpu.reg(Reg::R0), 16);
    let mut b = [0u8; 16];
    engine.mem.read_bytes(GuestAddr::new(buf_addr), &mut b).unwrap();
    assert!(b.iter().any(|&x| x != 0));

    // 2. nr::PRCTL (172)
    let prctl_args = SyscallArgs {
        nr: nr::PRCTL,
        arg0: 15, // PR_SET_NAME
        arg1: 0x2200,
        arg2: 0,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    engine.syscall_handler.handle_syscall(prctl_args, &mut engine.cpu, &mut engine.mem).unwrap();
    assert_eq!(engine.cpu.reg(Reg::R0), 0);
}

#[test]
fn test_rt_statx_and_pipe2() {
    let mem = FlatMemory::new(GuestAddr::new(0x1000), 0x4000);
    let mut engine = DbtEngine::new(mem);

    // nr::STATX (397)
    let statx_addr = 0x2500;
    let args = SyscallArgs {
        nr: nr::STATX,
        arg0: 0,
        arg1: 0,
        arg2: 0,
        arg3: 0,
        arg4: statx_addr,
        arg5: 0,
    };
    engine.syscall_handler.handle_syscall(args, &mut engine.cpu, &mut engine.mem).unwrap();
    assert_eq!(engine.cpu.reg(Reg::R0), 0);

    // nr::PIPE2 (359)
    let pipe_fds_addr = 0x2600;
    let pipe_args = SyscallArgs {
        nr: nr::PIPE2,
        arg0: pipe_fds_addr,
        arg1: 0,
        arg2: 0,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    engine.syscall_handler.handle_syscall(pipe_args, &mut engine.cpu, &mut engine.mem).unwrap();
    assert_eq!(engine.cpu.reg(Reg::R0), 0);
    let rfd = engine.mem.read_u32(GuestAddr::new(pipe_fds_addr)).unwrap();
    let wfd = engine.mem.read_u32(GuestAddr::new(pipe_fds_addr + 4)).unwrap();
    assert_ne!(rfd, 0);
    assert_ne!(wfd, 0);
}

#[test]
fn test_rt_arm_eabi_timerfd_eventfd2_pselect6() {
    assert_eq!(nr::PSELECT6, 335);
    assert_eq!(nr::TIMERFD_CREATE, 350);
    assert_eq!(nr::TIMERFD_SETTIME, 353);
    assert_eq!(nr::TIMERFD_GETTIME, 354);
    assert_eq!(nr::EVENTFD2, 356);
    assert_eq!(nr::DUP3, 358);
    assert_eq!(nr::INOTIFY_INIT1, 360);
    assert_eq!(nr::PREADV, 361);

    let mem = FlatMemory::new(GuestAddr::new(0x1000), 0x4000);
    let mut engine = DbtEngine::new(mem);

    let call = |eng: &mut DbtEngine<FlatMemory>, nr: u32, a0: u32, a1: u32, a2: u32, a3: u32, a4: u32| -> u32 {
        let args = SyscallArgs { nr, arg0: a0, arg1: a1, arg2: a2, arg3: a3, arg4: a4, arg5: 0 };
        eng.syscall_handler.handle_syscall(args, &mut eng.cpu, &mut eng.mem).unwrap();
        eng.cpu.reg(Reg::R0)
    };

    // Unimplemented ARM numbers must return -ENOSYS (-38), never collide with timerfd
    assert_eq!(call(&mut engine, nr::DUP3, 0, 0, 0, 0, 0), (-38i32) as u32);
    assert_eq!(call(&mut engine, nr::INOTIFY_INIT1, 0, 0, 0, 0, 0), (-38i32) as u32);
    assert_eq!(call(&mut engine, nr::PREADV, 0, 0, 0, 0, 0), (-38i32) as u32);

    // timerfd_create(CLOCK_MONOTONIC=1, 0)
    let tfd = call(&mut engine, nr::TIMERFD_CREATE, 1, 0, 0, 0, 0);
    assert!(tfd >= 100);
    let tfd2 = call(&mut engine, nr::TIMERFD_CREATE, 1, 0, 0, 0, 0);
    assert_ne!(tfd, tfd2);

    // Invalid fd -> -EBADF (-9)
    let spec = GuestAddr::new(0x2700);
    assert_eq!(call(&mut engine, nr::TIMERFD_GETTIME, 999, spec.as_u32(), 0, 0, 0), (-9i32) as u32);

    // Valid settime + gettime round-trip
    engine.mem.write_u32(spec, 2).unwrap();
    engine.mem.write_u32(spec.add(4), 500_000_000).unwrap();
    engine.mem.write_u32(spec.add(8), 1).unwrap();
    engine.mem.write_u32(spec.add(12), 250_000_000).unwrap();
    assert_eq!(call(&mut engine, nr::TIMERFD_SETTIME, tfd, 0, spec.as_u32(), 0, 0), 0);

    let out = GuestAddr::new(0x2720);
    assert_eq!(call(&mut engine, nr::TIMERFD_GETTIME, tfd, out.as_u32(), 0, 0, 0), 0);
    assert_eq!(engine.mem.read_u32(out).unwrap(), 2);
    assert_eq!(engine.mem.read_u32(out.add(4)).unwrap(), 500_000_000);
    assert_eq!(engine.mem.read_u32(out.add(8)).unwrap(), 1);
    assert_eq!(engine.mem.read_u32(out.add(12)).unwrap(), 250_000_000);

    // Invalid tv_nsec >= 1_000_000_000 -> -EINVAL (-22), preserves previous timer
    engine.mem.write_u32(spec.add(4), 1_000_000_000).unwrap();
    assert_eq!(call(&mut engine, nr::TIMERFD_SETTIME, tfd, 0, spec.as_u32(), 0, 0), (-22i32) as u32);
    assert_eq!(call(&mut engine, nr::TIMERFD_GETTIME, tfd, out.as_u32(), 0, 0, 0), 0);
    assert_eq!(engine.mem.read_u32(out.add(4)).unwrap(), 500_000_000);

    // eventfd2
    let efd = call(&mut engine, nr::EVENTFD2, 7, 0, 0, 0, 0);
    assert!(efd >= 100 && efd != tfd && efd != tfd2);

    // pselect6 rejects invalid timeout and negative nfds
    assert_eq!(call(&mut engine, nr::PSELECT6, u32::MAX, 0, 0, 0, 0), (-22i32) as u32);
    let bad_ts = GuestAddr::new(0x2740);
    engine.mem.write_u32(bad_ts, 0).unwrap();
    engine.mem.write_u32(bad_ts.add(4), 1_000_000_000).unwrap();
    assert_eq!(call(&mut engine, nr::PSELECT6, 0, 0, 0, 0, bad_ts.as_u32()), (-22i32) as u32);
    engine.mem.write_u32(bad_ts.add(4), 0).unwrap();
    assert_eq!(call(&mut engine, nr::PSELECT6, 0, 0, 0, 0, bad_ts.as_u32()), 0);
}
