use walzer32_core::{FlatMemory, GuestAddr, Memory, Reg};
use walzer32_decoder::{AddrMode, AddrOffset, MemSize, MulOp, Op};
use walzer32_emitter_a64::A64Compiler;
use walzer32_ir::Lifter;

#[test]
fn test_uikit_png_row_loop_decode_and_a64_emit() {
    let base = 0x7107_47a0u32;
    let mut mem = FlatMemory::new(GuestAddr::new(base), 0x100);
    // Exact halfwords from libuikit.so 0x747a2..0x747dc (minus blx calls)
    let halfwords: &[(u32, u16)] = &[
        (0x747a2, 0x4606), // mov r6, r0
        (0x747a4, 0x4658), // mov r0, fp
        (0x747a6, 0x4649), // mov r1, r9
        (0x747a8, 0xf847), // str.w r6, [r7, #-64]
        (0x747aa, 0x6c40),
        // skip blx uidiv at 747ac -> test 747b8..747da independently
        (0x747b8, 0xf857), // ldr.w r3, [r7, #-64]
        (0x747ba, 0x3c40),
        (0x747bc, 0xf1ba), // cmp.w sl, #1
        (0x747be, 0x0f01),
        (0x747c0, 0xdb0b), // blt.n 747da
        (0x747c2, 0x2000), // movs r0, #0
        (0x747c4, 0x2100), // movs r1, #0
        (0x747c6, 0xfb00), // mla r2, r0, fp, r3
        (0x747c8, 0x320b),
        (0x747ca, 0x3101), // adds r1, #1
        (0x747cc, 0xf848), // str.w r2, [r8, r0, lsl #2]
        (0x747ce, 0x2020),
        (0x747d0, 0x6820), // ldr r0, [r4, #0]
        (0x747d2, 0x5e2a), // ldrsh r2, [r5, r0]
        (0x747d4, 0xb288), // uxth r0, r1
        (0x747d6, 0x4290), // cmp r0, r2
        (0x747d8, 0xdbf5), // blt.n 747c6
        (0x747da, 0xbf00), // nop stop
    ];
    for &(off, hw) in halfwords {
        mem.write_u16(GuestAddr::new(0x7100_0000 + off), hw).unwrap();
    }

    let blk1 = Lifter::lift_block(&mem, GuestAddr::new(0x7107_47a2), true).unwrap();
    assert!(blk1.insts.iter().any(|i| matches!(
        i.op,
        Op::LoadStore {
            is_load: false,
            size: MemSize::Word,
            rd: Reg::R6,
            rn: Reg::R7,
            addr_mode: AddrMode::Offset { offset: AddrOffset::Imm(64), add: false },
            ..
        }
    )), "Expected str.w r6, [r7, #-64], got: {:?}", blk1.insts);
    let _c1 = A64Compiler::compile(&blk1);

    let blk2 = Lifter::lift_block(&mem, GuestAddr::new(0x7107_47b8), true).unwrap();
    assert!(blk2.insts.iter().any(|i| matches!(
        i.op,
        Op::LoadStore {
            is_load: true,
            size: MemSize::Word,
            rd: Reg::R3,
            rn: Reg::R7,
            addr_mode: AddrMode::Offset { offset: AddrOffset::Imm(64), add: false },
            ..
        }
    )), "Expected ldr.w r3, [r7, #-64], got: {:?}", blk2.insts);
    let _c2 = A64Compiler::compile(&blk2);

    let blk3 = Lifter::lift_block(&mem, GuestAddr::new(0x7107_47c6), true).unwrap();
    assert!(blk3.insts.iter().any(|i| matches!(
        i.op,
        Op::Mul {
            op: MulOp::Mla,
            rd: Reg::R2,
            rn: Reg::R3,
            rm: Reg::R11,
            rs: Reg::R0,
            ..
        }
    )), "Expected mla r2, r0, fp, r3, got: {:?}", blk3.insts);
    let c3 = A64Compiler::compile(&blk3);
    // Check no A64 instruction in blk3 is empty and print words for inspection
    assert!(!c3.code_bytes.is_empty());
    let words: Vec<String> = c3
        .code_bytes
        .chunks_exact(4)
        .map(|w| format!("{:08x}", u32::from_le_bytes([w[0], w[1], w[2], w[3]])))
        .collect();
    println!("blk3 A64 words: {}", words.join(" "));
}
