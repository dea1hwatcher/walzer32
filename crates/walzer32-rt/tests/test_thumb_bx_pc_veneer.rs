use walzer32_core::{ArenaMemory, GuestAddr, Memory};
use walzer32_ir::{BlockExit, Lifter};
use walzer32_rt::DbtEngine;

#[test]
fn test_thumb_bx_pc_veneer_transitions_to_arm() {
    let mut arena = ArenaMemory::new().expect("arena");
    let code_base = GuestAddr::new(0x7103_0000);
    arena.commit_range(code_base, 0x20000).unwrap();

    // Exact GCC Thumb-to-ARM veneer pattern observed at libcoregraphics.so+0x12f4ac:
    //   0x71040000: bx pc        (0x4778)
    //   0x71040002: mov r8, r8   (0x46c0) [padding nop]
    //   0x71040004: ldr r12,[pc] (0xe59fc000) -> loads [0x7104000c] = -0x10020
    //   0x71040008: add pc, r12, pc (0xe08cf00f) -> (0x71040010 - 0x10020) = 0x7102fff0?
    //   Wait: let's target 0x71030100: offset = 0x71030100 - 0x71040010 = 0xFFFF_00F0
    let veneer = GuestAddr::new(0x7104_0000);
    let target = GuestAddr::new(0x7103_0100);
    arena.write_u16(veneer, 0x4778).unwrap(); // bx pc
    arena.write_u16(veneer.add(2), 0x46c0).unwrap(); // nop
    arena.write_u32(veneer.add(4), 0xe59f_c000).unwrap(); // ldr r12, [pc]
    arena.write_u32(veneer.add(8), 0xe08c_f00f).unwrap(); // add pc, r12, pc
    arena.write_u32(veneer.add(12), 0xffff_00f0).unwrap();

    // Also test unaligned Thumb veneer (+2):
    //   0x71040022: bx pc        (0x4778) -> Align(0x71040026, 4) = 0x71040024
    //   0x71040024: ldr r12,[pc] (0xe59fc000) -> [0x7104002c] = 0x71030100 - 0x71040030 = 0xffff00d0
    //   0x71040028: add pc, r12, pc (0xe08cf00f)
    //   0x7104002c: .word 0xffff00d0
    let veneer2 = GuestAddr::new(0x7104_0022);
    arena.write_u16(veneer2, 0x4778).unwrap();
    arena.write_u32(veneer2.add(2), 0xe59f_c000).unwrap();
    arena.write_u32(veneer2.add(6), 0xe08c_f00f).unwrap();
    arena.write_u32(veneer2.add(10), 0xffff_00d0).unwrap();

    // Target ARM code at 0x71030100: mov r0, #77; mov r7, #1; svc 0
    arena.write_u32(target, 0xe3a0_004d).unwrap();
    arena.write_u32(target.add(4), 0xe3a0_7001).unwrap();
    arena.write_u32(target.add(8), 0xef00_0000).unwrap();

    // Verify IR Lifter lowers Thumb `bx pc` to direct ARM exit at Align(pc + 4, 4)
    let b1 = Lifter::lift_block(&arena, veneer, true).unwrap();
    assert_eq!(b1.exit, BlockExit::Direct(veneer.add(4)));
    let b2 = Lifter::lift_block(&arena, veneer2, true).unwrap();
    assert_eq!(b2.exit, BlockExit::Direct(GuestAddr::new(0x7104_0024)));

    // Verify full runtime execution through both veneers
    for start in [veneer, veneer2] {
        let mut engine = DbtEngine::new(arena);
        engine.cpu.set_thumb(true);
        engine.cpu.set_pc(start);
        let rc = engine.run(50).unwrap();
        assert_eq!(rc, 77);
        assert!(!engine.cpu.is_thumb());
        arena = engine.mem;
    }
}
