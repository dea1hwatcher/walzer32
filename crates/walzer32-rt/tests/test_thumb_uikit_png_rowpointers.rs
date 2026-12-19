use walzer32_core::{ArenaMemory, GuestAddr, Memory, Reg};
use walzer32_rt::DbtEngine;

#[test]
fn test_thumb_uikit_png_row_pointers_sequence() {
    let mut arena = ArenaMemory::new().expect("arena");
    let code_base = GuestAddr::new(0x7107_0000);
    let data_base = GuestAddr::new(0x7050_0000);
    let stack_base = GuestAddr::new(0x7f7f_0000);
    arena.commit_range(code_base, 0x10000).unwrap();
    arena.commit_range(data_base, 0x10000).unwrap();
    arena.commit_range(stack_base, 0x10000).unwrap();

    // Set up height = 16 in [r5 + offset], offset = [r4]
    let r4_ptr = data_base.as_u32() + 0x100;
    let r5_ptr = data_base.as_u32() + 0x200;
    arena.write_u32(GuestAddr::new(r4_ptr), 0x10).unwrap();
    arena.write_u16(GuestAddr::new(r5_ptr + 0x10), 16).unwrap();

    let halfwords: &[(u32, u16)] = &[
        (0x479c, 0x6821), // ldr r1, [r4, #0]
        (0x479e, 0xf935), // ldrsh.w sl, [r5, r1]
        (0x47a0, 0xa001),
        (0x47a2, 0x4606), // mov r6, r0
        (0x47a4, 0xf847), // str.w r6, [r7, #-64]
        (0x47a6, 0x6c40),
        (0x47a8, 0x2e00), // cmp r6, #0
        (0x47aa, 0xd016), // beq +0x2c -> 0x47da (skip loop)
        (0x47ac, 0xf857), // ldr.w r3, [r7, #-64]
        (0x47ae, 0x3c40),
        (0x47b0, 0x2000), // movs r0, #0
        (0x47b2, 0x2100), // movs r1, #0
        (0x47b4, 0xfb00), // mla r2, r0, fp, r3
        (0x47b6, 0x320b),
        (0x47b8, 0xf848), // str.w r2, [r8, r0, lsl #2]
        (0x47ba, 0x2020),
        (0x47bc, 0x3101), // adds r1, #1
        (0x47be, 0x6820), // ldr r0, [r4, #0]
        (0x47c0, 0x5e2a), // ldrsh r2, [r5, r0]
        (0x47c2, 0xb288), // uxth r0, r1
        (0x47c4, 0x4290), // cmp r0, r2
        (0x47c6, 0xdbf5), // blt 0x47b4
        (0x47c8, 0x2701), // movs r7, #1
        (0x47ca, 0x2000), // movs r0, #0
        (0x47cc, 0xdf00), // svc 0
        (0x47da, 0x2701), // movs r7, #1
        (0x47dc, 0x202a), // movs r0, #42
        (0x47de, 0xdf00), // svc 0
    ];
    for &(off, hw) in halfwords {
        arena.write_u16(code_base.add(off), hw).unwrap();
    }

    let mut engine = DbtEngine::new(arena);
    let malloc_ptr = 0x7041_0000u32;
    let r8_rows = 0x7f7f_e980u32;
    engine.cpu.set_thumb(true);
    engine.cpu.set_reg(Reg::R0, malloc_ptr);
    engine.cpu.set_reg(Reg::R4, r4_ptr);
    engine.cpu.set_reg(Reg::R5, r5_ptr);
    engine.cpu.set_reg(Reg::R7, 0x7f7f_ea00);
    engine.cpu.set_reg(Reg::R8, r8_rows);
    engine.cpu.set_reg(Reg::R10, 0);
    engine.cpu.set_reg(Reg::R11, 0x400);
    engine.cpu.set_pc(code_base.add(0x479c));

    let exit_code = engine.run(1000).unwrap();
    assert_eq!(exit_code, 0);
    assert_eq!(engine.cpu.reg(Reg::R10), 16);
    for row in 0..16u32 {
        let got = engine.mem.read_u32(GuestAddr::new(r8_rows + row * 4)).unwrap();
        assert_eq!(got, malloc_ptr + row * 0x400, "row {row} mismatch");
    }
}
