use walzer32_core::{Cond, GuestAddr, Memory, MemoryError, Reg};
use walzer32_decoder::{decode_next, AluOp, ArmInst, BranchTarget, Op, Operand2};
use crate::ir::{BlockExit, IrBlock};

pub const DEFAULT_MAX_BLOCK_INSTS: usize = 64;

pub struct Lifter;

impl Lifter {
    /// Lifts a contiguous basic block starting at `entry` until a control flow terminator
    pub fn lift_block(
        mem: &impl Memory,
        entry: GuestAddr,
        is_thumb: bool,
    ) -> Result<IrBlock, MemoryError> {
        Self::lift_block_with_limit(mem, entry, is_thumb, DEFAULT_MAX_BLOCK_INSTS)
    }

    pub fn lift_block_with_limit(
        mem: &impl Memory,
        entry: GuestAddr,
        is_thumb: bool,
        max_insts: usize,
    ) -> Result<IrBlock, MemoryError> {
        let aligned_entry = if is_thumb {
            GuestAddr::new(entry.as_u32() & !1)
        } else {
            GuestAddr::new(entry.as_u32() & !3)
        };
        let mut block = IrBlock::new(aligned_entry, is_thumb);
        let mut cur_pc = aligned_entry;
        let mut hit_invalid = false;
        let mut it_state: u8 = 0;

        while block.insts.len() < max_insts || it_state != 0 {
            let (mut inst, len) = match decode_next(mem, cur_pc, is_thumb) {
                Ok(res) => res,
                Err(e) => {
                    if block.insts.is_empty() {
                        return Err(e);
                    } else {
                        block.exit = BlockExit::Invalid(cur_pc);
                        hit_invalid = true;
                        break;
                    }
                }
            };

            let next_pc = cur_pc.add(len as u32);

            // In Thumb mode, track IT (If-Then) block predication
            if is_thumb {
                if let Op::It { firstcond, mask } = inst.op {
                    it_state = ((firstcond as u8) << 4) | (mask & 0x0F);
                    inst.cond = Cond::AL;
                } else if it_state != 0 {
                    let cond_u8 = it_state >> 4;
                    inst.cond = Cond::from_u8(cond_u8);
                    let next_it = (it_state & 0xE0) | ((it_state << 1) & 0x1F);
                    if (next_it & 0x0F) == 0 {
                        it_state = 0;
                    } else {
                        it_state = next_it;
                    }

                    // In Thumb-2, 16-bit ALU instructions inside an IT block never set flags
                    // (except compare/test instructions CMP, CMN, TST, TEQ).
                    if len == 2 {
                        if let Op::Alu { set_flags, op, .. } = &mut inst.op {
                            if !op.is_test() {
                                *set_flags = false;
                            }
                        }
                    }
                }
            }

            block.insts.push(inst);
            block.inst_addrs.push(cur_pc);
            block.byte_size += len;

            // Check if this instruction terminates the basic block
            match inst.op {
                Op::Branch { link, exchange, target } => {
                    let target_addr = match target {
                        BranchTarget::Imm(offset) => {
                            if exchange {
                                if is_thumb {
                                    // BLX immediate from Thumb to ARM:
                                    // Base is Align(cur_pc + 4, 4), and target is 4-byte aligned (bit 0 = 0)
                                    let pc_base = (cur_pc.as_u32() + 4) & !3;
                                    let addr = ((pc_base as i32) + offset) as u32 & !3;
                                    GuestAddr::new(addr)
                                } else {
                                    // BLX immediate from ARM to Thumb:
                                    // Base is cur_pc + 8, target is Thumb (bit 0 = 1)
                                    let pc_base = cur_pc.as_u32() + 8;
                                    let addr = (((pc_base as i32) + offset) as u32) | 1;
                                    GuestAddr::new(addr)
                                }
                            } else {
                                let pc_base = if is_thumb { 4 } else { 8 };
                                let addr = cur_pc.add(pc_base).offset(offset);
                                if is_thumb {
                                    GuestAddr::new(addr.as_u32() | 1)
                                } else {
                                    addr
                                }
                            }
                        }
                        BranchTarget::Reg(r) => {
                            let fallthrough = if is_thumb { GuestAddr::new(next_pc.as_u32() | 1) } else { next_pc };
                            if link {
                                block.is_call = true;
                                let ret_addr = fallthrough.as_u32();
                                if r == Reg::LR {
                                    block.exit = BlockExit::IndirectLink {
                                        cond: inst.cond,
                                        rm: r,
                                        ret_addr,
                                        fallthrough,
                                    };
                                    break;
                                }
                                block.insts.push(ArmInst::new(
                                    inst.cond,
                                    Op::Alu {
                                        op: AluOp::Mov,
                                        set_flags: false,
                                        rd: Reg::LR,
                                        rn: Reg::R0,
                                        op2: Operand2::Imm(ret_addr),
                                    },
                                    0,
                                ));
                                block.inst_addrs.push(cur_pc);
                            }
                            if inst.cond.is_always() {
                                block.exit = BlockExit::Indirect(r);
                            } else {
                                block.exit = BlockExit::IndirectCond {
                                    cond: inst.cond,
                                    rm: r,
                                    fallthrough,
                                };
                            }
                            break;
                        }
                    };

                    if link {
                        block.is_call = true;
                        let ret_addr = if is_thumb {
                            next_pc.as_u32() | 1
                        } else {
                            next_pc.as_u32()
                        };
                        block.insts.push(ArmInst::new(
                            inst.cond,
                            Op::Alu {
                                op: AluOp::Mov,
                                set_flags: false,
                                rd: Reg::LR,
                                rn: Reg::R0,
                                op2: Operand2::Imm(ret_addr),
                            },
                            0,
                        ));
                        block.inst_addrs.push(cur_pc);
                    }

                    if inst.cond.is_always() {
                        block.exit = BlockExit::Direct(target_addr);
                    } else {
                        // Conditional B<cond>
                        block.exit = BlockExit::BranchCond {
                            cond: inst.cond,
                            target: target_addr,
                            fallthrough: if is_thumb { GuestAddr::new(next_pc.as_u32() | 1) } else { next_pc },
                        };
                    }
                    break;
                }
                Op::BranchExchange { link, rm } => {
                    // BX / BLX
                    let fallthrough = if is_thumb { GuestAddr::new(next_pc.as_u32() | 1) } else { next_pc };
                    if link {
                        block.is_call = true;
                        let ret_addr = fallthrough.as_u32();
                        if rm == Reg::LR {
                            block.exit = BlockExit::IndirectLink {
                                cond: inst.cond,
                                rm,
                                ret_addr,
                                fallthrough,
                            };
                            break;
                        }
                        block.insts.push(ArmInst::new(
                            inst.cond,
                            Op::Alu {
                                op: AluOp::Mov,
                                set_flags: false,
                                rd: Reg::LR,
                                rn: Reg::R0,
                                op2: Operand2::Imm(ret_addr),
                            },
                            0,
                        ));
                        block.inst_addrs.push(cur_pc);
                    }
                    if rm == Reg::PC {
                        // ARMv7 BX PC / BLX PC reads Align(PC, 4) where PC = cur_pc + 4 (Thumb) or cur_pc + 8 (ARM).
                        // Bit 0 is always 0, so the branch switches to ARM mode at that aligned target.
                        let target_addr = GuestAddr::new(if is_thumb {
                            (cur_pc.as_u32().wrapping_add(4)) & !3
                        } else {
                            (cur_pc.as_u32().wrapping_add(8)) & !3
                        });
                        if inst.cond.is_always() {
                            block.exit = BlockExit::Direct(target_addr);
                        } else {
                            block.exit = BlockExit::BranchCond {
                                cond: inst.cond,
                                target: target_addr,
                                fallthrough,
                            };
                        }
                    } else if inst.cond.is_always() {
                        block.exit = BlockExit::Indirect(rm);
                    } else {
                        block.exit = BlockExit::IndirectCond {
                            cond: inst.cond,
                            rm,
                            fallthrough,
                        };
                    }
                    break;
                }
                Op::LoadStoreMultiple { reg_list, .. } => {
                    // If loading into PC (e.g. POP {..., pc})
                    if (reg_list & (1 << Reg::PC.index())) != 0 {
                        if inst.cond.is_always() {
                            block.exit = BlockExit::Indirect(Reg::PC);
                        } else {
                            block.exit = BlockExit::IndirectCond {
                                cond: inst.cond,
                                rm: Reg::PC,
                                fallthrough: if is_thumb { GuestAddr::new(next_pc.as_u32() | 1) } else { next_pc },
                            };
                        }
                        break;
                    }
                }
                Op::LoadStore { is_load, rd, .. } => {
                    // If loading into PC (e.g. LDR pc, [sp], #4)
                    if is_load && rd.is_pc() {
                        if inst.cond.is_always() {
                            block.exit = BlockExit::Indirect(Reg::PC);
                        } else {
                            block.exit = BlockExit::IndirectCond {
                                cond: inst.cond,
                                rm: Reg::PC,
                                fallthrough: if is_thumb { GuestAddr::new(next_pc.as_u32() | 1) } else { next_pc },
                            };
                        }
                        break;
                    }
                }
                Op::Alu { rd, .. } => {
                    // If writing to PC (e.g. MOV pc, lr)
                    if rd.is_pc() {
                        if inst.cond.is_always() {
                            block.exit = BlockExit::Indirect(Reg::PC);
                        } else {
                            block.exit = BlockExit::IndirectCond {
                                cond: inst.cond,
                                rm: Reg::PC,
                                fallthrough: if is_thumb { GuestAddr::new(next_pc.as_u32() | 1) } else { next_pc },
                            };
                        }
                        break;
                    }
                }
                Op::Svc { imm } => {
                    block.exit = BlockExit::Svc {
                        imm,
                        next_pc: if is_thumb { GuestAddr::new(next_pc.as_u32() | 1) } else { next_pc },
                    };
                    break;
                }
                Op::Bkpt { imm } => {
                    block.exit = BlockExit::Bkpt {
                        imm,
                        next_pc: if is_thumb { GuestAddr::new(next_pc.as_u32() | 1) } else { next_pc },
                    };
                    break;
                }
                Op::CompareBranch { is_nonzero, rn, offset } => {
                    let target_raw = cur_pc.add(4).offset(offset as i32);
                    let target_addr = GuestAddr::new(target_raw.as_u32() | 1);
                    let ft_addr = GuestAddr::new(next_pc.as_u32() | 1);
                    block.exit = BlockExit::CompareBranch {
                        is_nonzero,
                        rn,
                        target: target_addr,
                        fallthrough: ft_addr,
                    };
                    break;
                }
                Op::TableBranch { is_halfword, rn, rm } => {
                    block.exit = BlockExit::TableBranch {
                        is_halfword,
                        rn,
                        rm,
                        inst_pc: cur_pc,
                    };
                    break;
                }
                Op::Unknown(_) => {
                    block.insts.pop();
                    block.inst_addrs.pop();
                    block.byte_size -= len;
                    block.exit = BlockExit::Invalid(cur_pc);
                    hit_invalid = true;
                    break;
                }
                _ => {}
            }

            cur_pc = next_pc;
        }

        // If limit was reached without a terminator, fallthrough to next_pc
        if !hit_invalid && matches!(block.exit, BlockExit::Invalid(_)) && !block.insts.is_empty() {
            block.exit = BlockExit::Direct(if is_thumb {
                GuestAddr::new(cur_pc.as_u32() | 1)
            } else {
                cur_pc
            });
        }

        Ok(block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use walzer32_core::{Cond, FlatMemory};

    #[test]
    fn test_lift_arm_basic_block() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x2000), 0x1000);

        // 0x2000: MOV r0, #10      (0xE3A0000A)
        // 0x2004: ADD r1, r0, #5   (0xE2801005)
        // 0x2008: BNE #+16         (0x1A000004) -> target 0x2008 + 8 + 16 = 0x2020
        mem.write_u32(GuestAddr::new(0x2000), 0xE3A0_000A).unwrap();
        mem.write_u32(GuestAddr::new(0x2004), 0xE280_1005).unwrap();
        mem.write_u32(GuestAddr::new(0x2008), 0x1A00_0004).unwrap();

        let block = Lifter::lift_block(&mem, GuestAddr::new(0x2000), false).unwrap();
        assert_eq!(block.insts.len(), 3);
        assert_eq!(block.byte_size, 12);
        assert_eq!(
            block.exit,
            BlockExit::BranchCond {
                cond: Cond::NE,
                target: GuestAddr::new(0x2020),
                fallthrough: GuestAddr::new(0x200C),
            }
        );
    }

    #[test]
    fn test_lift_thumb_it_block() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x3000), 0x1000);

        // 0x3000: ITTE EQ           (0xBF06) - firstcond=EQ, mask=0b0110 (T, T, E)
        // 0x3002: ADDEQ r0, #1      (0x3001)
        // 0x3004: ADDEQ r1, #2      (0x3102)
        // 0x3006: ADDNE r2, #3      (0x3203)
        // 0x3008: MOV r3, #4        (0x2304) - outside IT block, unconditional
        mem.write_u16(GuestAddr::new(0x3000), 0xBF06).unwrap();
        mem.write_u16(GuestAddr::new(0x3002), 0x3001).unwrap();
        mem.write_u16(GuestAddr::new(0x3004), 0x3102).unwrap();
        mem.write_u16(GuestAddr::new(0x3006), 0x3203).unwrap();
        mem.write_u16(GuestAddr::new(0x3008), 0x2304).unwrap();

        let block = Lifter::lift_block_with_limit(&mem, GuestAddr::new(0x3000), true, 5).unwrap();
        assert_eq!(block.insts.len(), 5);

        // Inst 0: IT instruction
        assert_eq!(block.insts[0].cond, Cond::AL);
        // Inst 1: First THEN
        assert_eq!(block.insts[1].cond, Cond::EQ);
        // Inst 2: Second THEN
        assert_eq!(block.insts[2].cond, Cond::EQ);
        // Inst 3: ELSE
        assert_eq!(block.insts[3].cond, Cond::NE);
        // Inst 4: After IT block
        assert_eq!(block.insts[4].cond, Cond::AL);
    }

    #[test]
    fn test_lift_blx_lr_emits_indirect_link() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x4000), 0x1000);
        // ARM: BLX lr = 0xE12FFF3E
        mem.write_u32(GuestAddr::new(0x4000), 0xE12F_FF3E).unwrap();

        let block = Lifter::lift_block(&mem, GuestAddr::new(0x4000), false).unwrap();
        assert_eq!(
            block.exit,
            BlockExit::IndirectLink {
                cond: Cond::AL,
                rm: Reg::LR,
                ret_addr: 0x4004,
                fallthrough: GuestAddr::new(0x4004),
            }
        );
    }
}
