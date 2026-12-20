//! Regression test: qsort/bsearch must invoke the guest comparator callback.
//!
//! The bridge used to ignore the comparator pointer and sort raw elements
//! bytewise. Guest libvorbis sorts pointer tables with a custom comparator;
//! ignoring it corrupted codebook/floor tables and produced garbage PCM.
use walzer32_bridge::{
    dispatch_bridge_svc, BionicBridge, BionicFuncId, JniBridge, BIONIC_SVC_MAGIC,
};
use walzer32_core::{FlatMemory, GuestAddr, Memory, Reg};
use walzer32_rt::DbtEngine;

fn setup() -> (DbtEngine<FlatMemory>, BionicBridge, JniBridge) {
    let mut mem = FlatMemory::new(GuestAddr::new(0x7000_0000), 0x200_000);
    let mut bionic = BionicBridge::new(
        GuestAddr::new(0x7000_0000),
        GuestAddr::new(0x7010_0000),
        0x100_000,
    );
    bionic.install_stubs(&mut mem).unwrap();
    let mut jni = JniBridge::new(GuestAddr::new(0x7005_0000));
    jni.install(&mut mem).unwrap();
    (DbtEngine::new(mem), bionic, jni)
}

fn write_thumb_comparator(engine: &mut DbtEngine<FlatMemory>, addr: u32) {
    // ldr r0, [r0]; ldr r1, [r1]; subs r0, r0, r1; bx lr
    let code: [u16; 4] = [0x6800, 0x6809, 0x1A40, 0x4770];
    for (i, hw) in code.iter().enumerate() {
        engine
            .mem
            .write_u16(GuestAddr::new(addr + (i * 2) as u32), *hw)
            .unwrap();
    }
}

#[test]
fn test_qsort_invokes_guest_comparator() {
    let (mut engine, mut bionic, mut jni) = setup();
    let compar = 0x7002_0001u32; // Thumb comparator
    write_thumb_comparator(&mut engine, 0x7002_0000);

    let array = 0x7002_1000u32;
    for (i, &v) in [42u32, 10, 99, 3, 25].iter().enumerate() {
        engine
            .mem
            .write_u32(GuestAddr::new(array + (i * 4) as u32), v)
            .unwrap();
    }

    let sp = 0x701F_F000u32;
    engine.cpu.set_sp(sp);
    engine.cpu.set_lr(0x7003_0000);
    engine.cpu.set_pc(GuestAddr::new(0x7002_8000));
    engine.cpu.set_reg(Reg::R0, array);
    engine.cpu.set_reg(Reg::R1, 5);
    engine.cpu.set_reg(Reg::R2, 4);
    engine.cpu.set_reg(Reg::R3, compar);

    let imm = BIONIC_SVC_MAGIC | (BionicFuncId::Qsort as u32);
    dispatch_bridge_svc(
        imm, &mut engine, &mut bionic, &mut jni, &mut None, &mut None, &mut None, &mut None,
        &mut None,
    )
    .unwrap();

    let mut sorted = [0u32; 5];
    for (i, slot) in sorted.iter_mut().enumerate() {
        *slot = engine
            .mem
            .read_u32(GuestAddr::new(array + (i * 4) as u32))
            .unwrap();
    }
    assert_eq!(sorted, [3, 10, 25, 42, 99]);
    assert_eq!(engine.cpu.reg(Reg::R0), 0);
    // Caller state is preserved across comparator callbacks.
    assert_eq!(engine.cpu.pc(), GuestAddr::new(0x7002_8000));
    assert_eq!(engine.cpu.sp(), sp);
    assert_eq!(engine.cpu.lr(), 0x7003_0000);
}

#[test]
fn test_bsearch_invokes_guest_comparator() {
    let (mut engine, mut bionic, mut jni) = setup();
    let compar = 0x7002_0001u32;
    write_thumb_comparator(&mut engine, 0x7002_0000);

    let array = 0x7002_1000u32;
    for (i, &v) in [3u32, 10, 25, 42, 99].iter().enumerate() {
        engine
            .mem
            .write_u32(GuestAddr::new(array + (i * 4) as u32), v)
            .unwrap();
    }
    let key = 0x7002_2000u32;
    engine.mem.write_u32(GuestAddr::new(key), 25).unwrap();

    let sp = 0x701F_F000u32;
    engine.cpu.set_sp(sp);
    engine.cpu.set_pc(GuestAddr::new(0x7002_8000));
    engine.cpu.set_reg(Reg::R0, key);
    engine.cpu.set_reg(Reg::R1, array);
    engine.cpu.set_reg(Reg::R2, 5);
    engine.cpu.set_reg(Reg::R3, 4);
    engine.mem.write_u32(GuestAddr::new(sp), compar).unwrap();

    let imm = BIONIC_SVC_MAGIC | (BionicFuncId::Bsearch as u32);
    dispatch_bridge_svc(
        imm, &mut engine, &mut bionic, &mut jni, &mut None, &mut None, &mut None, &mut None,
        &mut None,
    )
    .unwrap();
    assert_eq!(engine.cpu.reg(Reg::R0), array + 8);

    // Missing key returns 0.
    engine.mem.write_u32(GuestAddr::new(key), 100).unwrap();
    engine.cpu.set_reg(Reg::R0, key);
    engine.cpu.set_reg(Reg::R1, array);
    engine.cpu.set_reg(Reg::R2, 5);
    engine.cpu.set_reg(Reg::R3, 4);
    engine.mem.write_u32(GuestAddr::new(sp), compar).unwrap();
    dispatch_bridge_svc(
        imm, &mut engine, &mut bionic, &mut jni, &mut None, &mut None, &mut None, &mut None,
        &mut None,
    )
    .unwrap();
    assert_eq!(engine.cpu.reg(Reg::R0), 0);
}
