use walzer32_decoder::{AluOp, Op, Operand2, ShiftAmount, ShiftType};
use crate::superblock::Superblock;

pub struct SuperblockOptimizer;

impl SuperblockOptimizer {
    /// Applies peephole optimizations to a superblock trace while preserving
    /// side-exit instruction indices and condition codes:
    /// 1. Eliminates dead NOPs
    /// 2. Eliminates redundant self-moves: MOV rX, rX
    /// 3. Eliminates unconditional consecutive inverse moves: MOV rA, rB; MOV rB, rA
    pub fn optimize(sb: &mut Superblock) {
        if sb.insts.is_empty() {
            return;
        }

        let old_len = sb.insts.len();
        let mut opt_insts = Vec::with_capacity(old_len);
        let has_addrs = sb.inst_addrs.len() == old_len;
        let mut opt_addrs = if has_addrs { Vec::with_capacity(old_len) } else { Vec::new() };
        let mut index_map = vec![0usize; old_len + 1];
        let mut i = 0;

        while i < old_len {
            let inst = &sb.insts[i];
            index_map[i] = opt_insts.len();

            // 0. NOP elimination
            if matches!(inst.op, Op::Nop) {
                i += 1;
                continue;
            }

            // 1. Self-move elimination: MOV rX, rX (without set_flags, unshifted)
            #[allow(clippy::collapsible_if)]
            if let Op::Alu {
                op: AluOp::Mov,
                rd,
                op2: Operand2::Reg { rm, shift },
                set_flags: false,
                ..
            } = inst.op
            {
                if rd == rm && !rd.is_pc() && shift.shift_type == ShiftType::Lsl && shift.amount == ShiftAmount::Imm(0) {
                    i += 1;
                    continue;
                }
            }

            // 2. Redundant inverse move: unconditional MOV rA, rB followed by unconditional MOV rB, rA
            if i + 1 < old_len {
                let next = &sb.insts[i + 1];
                #[allow(clippy::collapsible_if)]
                if inst.cond.is_always() && next.cond.is_always() {
                    if let (
                        Op::Alu {
                            op: AluOp::Mov,
                            rd: rd1,
                            op2: Operand2::Reg { rm: rm1, shift: s1 },
                            set_flags: false,
                            ..
                        },
                        Op::Alu {
                            op: AluOp::Mov,
                            rd: rd2,
                            op2: Operand2::Reg { rm: rm2, shift: s2 },
                            set_flags: false,
                            ..
                        },
                    ) = (&inst.op, &next.op)
                    {
                        if *rd1 == *rm2
                            && *rm1 == *rd2
                            && !rd1.is_pc()
                            && !rm1.is_pc()
                            && s1.shift_type == ShiftType::Lsl
                            && s1.amount == ShiftAmount::Imm(0)
                            && s2.shift_type == ShiftType::Lsl
                            && s2.amount == ShiftAmount::Imm(0)
                        {
                            opt_insts.push(*inst);
                            if has_addrs {
                                opt_addrs.push(sb.inst_addrs[i]);
                            }
                            index_map[i + 1] = opt_insts.len();
                            i += 2;
                            continue;
                        }
                    }
                }
            }

            opt_insts.push(*inst);
            if has_addrs {
                opt_addrs.push(sb.inst_addrs[i]);
            }
            i += 1;
        }
        index_map[old_len] = opt_insts.len();

        for se in &mut sb.side_exits {
            se.inst_index = index_map[se.inst_index.min(old_len)];
        }

        sb.insts = opt_insts;
        if has_addrs {
            sb.inst_addrs = opt_addrs;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::BlockExit;
    use crate::superblock::{SideExit, Superblock};
    use walzer32_core::{Cond, GuestAddr, Reg};
    use walzer32_decoder::{AluOp, ArmInst, Op, Operand2, Shift, ShiftAmount, ShiftType};

    fn mov_reg(cond: Cond, rd: Reg, rm: Reg) -> ArmInst {
        ArmInst::new(
            cond,
            Op::Alu {
                op: AluOp::Mov,
                set_flags: false,
                rd,
                rn: Reg::R0,
                op2: Operand2::Reg {
                    rm,
                    shift: Shift {
                        shift_type: ShiftType::Lsl,
                        amount: ShiftAmount::Imm(0),
                    },
                },
            },
            0,
        )
    }

    #[test]
    fn test_optimize_preserves_conditional_moves_and_remaps_side_exits() {
        let mut sb = Superblock::new(GuestAddr::new(0x1000), false);
        // Unconditional inverse mov pair (2 insts removed -> shifts indices by 2)
        sb.insts.push(mov_reg(Cond::AL, Reg::R1, Reg::R2));
        sb.insts.push(mov_reg(Cond::AL, Reg::R2, Reg::R1));
        // Conditional inverse mov pair (must NOT be removed!)
        sb.insts.push(mov_reg(Cond::EQ, Reg::R3, Reg::R4));
        sb.insts.push(mov_reg(Cond::EQ, Reg::R4, Reg::R3));
        // Side exit attached after index 4 (was index 4 -> must become index 2)
        sb.side_exits.push(SideExit {
            inst_index: 4,
            cond: Cond::NE,
            target: GuestAddr::new(0x2000),
        });
        sb.insts.push(mov_reg(Cond::AL, Reg::R5, Reg::R6));
        sb.exit = BlockExit::Direct(GuestAddr::new(0x1014));

        SuperblockOptimizer::optimize(&mut sb);

        assert_eq!(sb.insts.len(), 4);
        assert_eq!(sb.insts[1].cond, Cond::EQ);
        assert_eq!(sb.insts[2].cond, Cond::EQ);
        assert_eq!(sb.side_exits[0].inst_index, 3);
    }
}
