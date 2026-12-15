//! Algorithm #1: Static x86-64 Syscall Clobber & Register Liveness Verifier.
//!
//! Linux x86-64 `syscall` (`0x0F 0x05`) clobbers `RCX` (saved RIP) and `R11`
//! (saved RFLAGS). This verifier decodes emitted runtime machine code and
//! runs a fixed-point forward dataflow pass tracking `RCX`/`R11` poison state
//! across basic blocks and branches, failing if either register is read before
//! being explicitly overwritten.

use std::collections::{BTreeMap, VecDeque};

const RCX: u8 = 1;
const R11: u8 = 11;

fn set_reg(arr: &mut [bool; 16], reg: u8) {
    if let Some(s) = arr.get_mut(usize::from(reg)) {
        *s = true;
    }
}
fn get_reg(arr: &[bool; 16], reg: u8) -> bool {
    arr.get(usize::from(reg)).copied().unwrap_or(false)
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
struct PoisonState {
    rcx: bool,
    r11: bool,
}

impl PoisonState {
    fn join(self, other: Self) -> Self {
        Self {
            rcx: self.rcx || other.rcx,
            r11: self.r11 || other.r11,
        }
    }
}

#[derive(Debug)]
struct DecodedInst {
    len: usize,
    reads: [bool; 16],
    writes: [bool; 16],
    is_syscall: bool,
    is_terminator: bool,
    fallthrough: bool,
    branch_target: Option<usize>,
}

fn decode_modrm_len_and_reads(
    code: &[u8],
    pos: usize,
    rex_x: u8,
    rex_b: u8,
    reads: &mut [bool; 16],
    rm_is_written_only: bool,
    writes: &mut [bool; 16],
) -> Result<(usize, u8), String> {
    let modrm = *code
        .get(pos)
        .ok_or_else(|| format!("truncated ModRM at offset {pos}"))?;
    let md = (modrm >> 6) & 3;
    let reg = (modrm >> 3) & 7;
    let rm_low = modrm & 7;
    let rm = rm_low | (rex_b << 3);

    if md == 3 {
        if rm_is_written_only {
            if let Some(slot) = writes.get_mut(usize::from(rm)) {
                *slot = true;
            }
        } else if let Some(slot) = reads.get_mut(usize::from(rm)) {
            *slot = true;
        }
        return Ok((1, reg));
    }

    let mut extra = 1usize;
    if rm_low == 4 {
        // SIB byte present
        let sib = *code
            .get(pos + 1)
            .ok_or_else(|| format!("truncated SIB at offset {pos}"))?;
        extra += 1;
        let idx = ((sib >> 3) & 7) | (rex_x << 3);
        let base_low = sib & 7;
        let base = base_low | (rex_b << 3);
        if idx != 4 {
            if let Some(slot) = reads.get_mut(usize::from(idx)) {
                *slot = true;
            }
        }
        if md == 0 && base_low == 5 {
            extra += 4;
        } else if let Some(slot) = reads.get_mut(usize::from(base)) {
            *slot = true;
        }
    } else if md == 0 && rm_low == 5 {
        // RIP-relative disp32 (does not read GPR)
        extra += 4;
    } else if let Some(slot) = reads.get_mut(usize::from(rm)) {
        *slot = true;
    }

    match md {
        1 => extra += 1,
        2 => extra += 4,
        _ => {}
    }

    Ok((extra, reg))
}

fn read_i32_le(code: &[u8], off: usize) -> Result<i32, String> {
    let slice = code
        .get(off..off + 4)
        .ok_or_else(|| format!("truncated imm32/rel32 at offset {off}"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| format!("invalid rel32 slice at offset {off}"))?;
    Ok(i32::from_le_bytes(arr))
}

fn compute_target(next_ip: usize, rel: i32, func_len: usize) -> Option<usize> {
    let target = i64::try_from(next_ip).ok()?.checked_add(i64::from(rel))?;
    let u = usize::try_from(target).ok()?;
    if u < func_len {
        Some(u)
    } else {
        None
    }
}

fn decode_inst(code: &[u8], pos: usize) -> Result<DecodedInst, String> {
    let mut cur = pos;
    let mut reads = [false; 16];
    let mut writes = [false; 16];
    let mut has_f3 = false;
    let mut has_f2 = false;
    let mut has_66 = false;
    let mut rex_w = false;
    let mut rex_r = 0u8;
    let mut rex_x = 0u8;
    let mut rex_b = 0u8;

    loop {
        let b = *code
            .get(cur)
            .ok_or_else(|| format!("unexpected EOF decoding at {cur}"))?;
        match b {
            0x66 => {
                has_66 = true;
                cur += 1;
            }
            0xF2 => {
                has_f2 = true;
                cur += 1;
            }
            0xF3 => {
                has_f3 = true;
                cur += 1;
            }
            0x40..=0x4F => {
                rex_w = (b & 0x08) != 0;
                rex_r = (b >> 2) & 1;
                rex_x = (b >> 1) & 1;
                rex_b = b & 1;
                cur += 1;
                break;
            }
            _ => break,
        }
    }

    let op = *code
        .get(cur)
        .ok_or_else(|| format!("unexpected EOF after prefix at {cur}"))?;
    cur += 1;

    // Handle REP MOVSB / REP STOSB
    if has_f3 && (op == 0xA4 || op == 0xAA) {
        set_reg(&mut reads, RCX);
        reads[7] = true; // RDI
        if op == 0xA4 {
            reads[6] = true; // RSI
        } else {
            reads[0] = true; // RAX
        }
        set_reg(&mut writes, RCX);
        writes[7] = true;
        if op == 0xA4 {
            writes[6] = true;
        }
        return Ok(DecodedInst {
            len: cur - pos,
            reads,
            writes,
            is_syscall: false,
            is_terminator: false,
            fallthrough: true,
            branch_target: None,
        });
    }

    // SSE scalar ops with F2/F3/66 + 0x0F
    if (has_f2 || has_f3 || has_66) && op == 0x0F {
        let op2 = *code
            .get(cur)
            .ok_or_else(|| format!("truncated 0x0F SSE opcode at {cur}"))?;
        cur += 1;
        let (mlen, _reg) =
            decode_modrm_len_and_reads(code, cur, rex_x, rex_b, &mut reads, false, &mut writes)?;
        cur += mlen;
        if op2 == 0xC2 {
            cur += 1; // imm8
        }
        return Ok(DecodedInst {
            len: cur - pos,
            reads,
            writes,
            is_syscall: false,
            is_terminator: false,
            fallthrough: true,
            branch_target: None,
        });
    }

    match op {
        // NOP / CDQ / CQO / CLD / STD
        0x90 | 0x99 | 0xFC | 0xFD => Ok(DecodedInst {
            len: cur - pos,
            reads,
            writes,
            is_syscall: false,
            is_terminator: false,
            fallthrough: true,
            branch_target: None,
        }),
        // RET
        0xC3 => Ok(DecodedInst {
            len: cur - pos,
            reads,
            writes,
            is_syscall: false,
            is_terminator: true,
            fallthrough: false,
            branch_target: None,
        }),
        // PUSH r64
        0x50..=0x57 => {
            let r = (op - 0x50) | (rex_b << 3);
            set_reg(&mut reads, r);
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // POP r64
        0x58..=0x5F => {
            let r = (op - 0x58) | (rex_b << 3);
            set_reg(&mut writes, r);
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // MOV r32/r64, imm32/imm64
        0xB8..=0xBF => {
            let r = (op - 0xB8) | (rex_b << 3);
            set_reg(&mut writes, r);
            cur += if rex_w { 8 } else { 4 };
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // CALL rel32
        0xE8 => {
            cur += 4;
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // JMP rel32
        0xE9 => {
            let rel = read_i32_le(code, cur)?;
            cur += 4;
            let target = compute_target(cur, rel, code.len());
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: true,
                fallthrough: false,
                branch_target: target,
            })
        }
        // JMP rel8
        0xEB => {
            let rel = (*code
                .get(cur)
                .ok_or_else(|| format!("truncated jmp rel8 at {cur}"))?)
            .cast_signed();
            cur += 1;
            let target = compute_target(cur, i32::from(rel), code.len());
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: true,
                fallthrough: false,
                branch_target: target,
            })
        }
        // MOV r/m, r (0x88, 0x89)
        0x88 | 0x89 => {
            let modrm = *code
                .get(cur)
                .ok_or_else(|| format!("truncated ModRM at {cur}"))?;
            let is_reg_dst = (modrm >> 6) == 3;
            let (mlen, reg_low) = decode_modrm_len_and_reads(
                code,
                cur,
                rex_x,
                rex_b,
                &mut reads,
                is_reg_dst,
                &mut writes,
            )?;
            let src = reg_low | (rex_r << 3);
            set_reg(&mut reads, src);
            cur += mlen;
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // MOV r, r/m (0x8A, 0x8B) and LEA r, m (0x8D)
        0x8A | 0x8B | 0x8D => {
            let (mlen, reg_low) = decode_modrm_len_and_reads(
                code,
                cur,
                rex_x,
                rex_b,
                &mut reads,
                false,
                &mut writes,
            )?;
            let dst = reg_low | (rex_r << 3);
            set_reg(&mut writes, dst);
            cur += mlen;
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // XOR r/m, r (0x31) — special-case zeroing idiom `xor r, r`
        0x31 => {
            let modrm = *code
                .get(cur)
                .ok_or_else(|| format!("truncated ModRM at {cur}"))?;
            let md = (modrm >> 6) & 3;
            let reg = ((modrm >> 3) & 7) | (rex_r << 3);
            let rm = (modrm & 7) | (rex_b << 3);
            if md == 3 && reg == rm {
                set_reg(&mut writes, rm);
                cur += 1;
            } else {
                let (mlen, _) = decode_modrm_len_and_reads(
                    code,
                    cur,
                    rex_x,
                    rex_b,
                    &mut reads,
                    false,
                    &mut writes,
                )?;
                set_reg(&mut reads, reg);
                if md == 3 {
                    set_reg(&mut writes, rm);
                }
                cur += mlen;
            }
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // ALU r/m, r (ADD 0x01, OR 0x09, AND 0x21, SUB 0x29, CMP 0x39, TEST 0x85)
        0x01 | 0x09 | 0x21 | 0x29 | 0x39 | 0x85 => {
            let (mlen, reg_low) = decode_modrm_len_and_reads(
                code,
                cur,
                rex_x,
                rex_b,
                &mut reads,
                false,
                &mut writes,
            )?;
            let src = reg_low | (rex_r << 3);
            set_reg(&mut reads, src);
            cur += mlen;
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // Group 1 r/m, imm32 (0x81) / imm8 (0x83) / shift imm8 (0xC1)
        0x81 | 0x83 | 0xC1 => {
            let (mlen, _) = decode_modrm_len_and_reads(
                code,
                cur,
                rex_x,
                rex_b,
                &mut reads,
                false,
                &mut writes,
            )?;
            cur += mlen + if op == 0x81 { 4 } else { 1 };
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // MOV r/m64, imm32 (0xC7) / MOV r/m8, imm8 (0xC6)
        0xC6 | 0xC7 => {
            let modrm = *code
                .get(cur)
                .ok_or_else(|| format!("truncated ModRM at {cur}"))?;
            let is_reg_dst = (modrm >> 6) == 3;
            let (mlen, _) = decode_modrm_len_and_reads(
                code,
                cur,
                rex_x,
                rex_b,
                &mut reads,
                is_reg_dst,
                &mut writes,
            )?;
            cur += mlen + if op == 0xC7 { 4 } else { 1 };
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // Group 3 (0xF7: TEST/NOT/NEG/MUL/IMUL/DIV/IDIV)
        0xF7 => {
            let (mlen, ext) = decode_modrm_len_and_reads(
                code,
                cur,
                rex_x,
                rex_b,
                &mut reads,
                false,
                &mut writes,
            )?;
            cur += mlen;
            if ext == 0 || ext == 1 {
                cur += 4; // TEST r/m, imm32
            }
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: false,
                fallthrough: true,
                branch_target: None,
            })
        }
        // Group 5 (0xFF: INC/DEC/CALL/JMP/PUSH r/m)
        0xFF => {
            let (mlen, ext) = decode_modrm_len_and_reads(
                code,
                cur,
                rex_x,
                rex_b,
                &mut reads,
                false,
                &mut writes,
            )?;
            cur += mlen;
            let is_jmp = ext == 4;
            Ok(DecodedInst {
                len: cur - pos,
                reads,
                writes,
                is_syscall: false,
                is_terminator: is_jmp,
                fallthrough: !is_jmp,
                branch_target: None,
            })
        }
        // Two-byte 0x0F opcodes
        0x0F => {
            let op2 = *code
                .get(cur)
                .ok_or_else(|| format!("truncated 0x0F opcode at {cur}"))?;
            cur += 1;
            match op2 {
                // SYSCALL
                0x05 => Ok(DecodedInst {
                    len: cur - pos,
                    reads,
                    writes,
                    is_syscall: true,
                    is_terminator: false,
                    fallthrough: true,
                    branch_target: None,
                }),
                // UD2
                0x0B => Ok(DecodedInst {
                    len: cur - pos,
                    reads,
                    writes,
                    is_syscall: false,
                    is_terminator: true,
                    fallthrough: false,
                    branch_target: None,
                }),
                // Jcc rel32
                0x80..=0x8F => {
                    let rel = read_i32_le(code, cur)?;
                    cur += 4;
                    let target = compute_target(cur, rel, code.len());
                    Ok(DecodedInst {
                        len: cur - pos,
                        reads,
                        writes,
                        is_syscall: false,
                        is_terminator: false,
                        fallthrough: true,
                        branch_target: target,
                    })
                }
                // SETcc r/m8
                0x90..=0x9F => {
                    let modrm = *code
                        .get(cur)
                        .ok_or_else(|| format!("truncated ModRM at {cur}"))?;
                    let is_reg_dst = (modrm >> 6) == 3;
                    let (mlen, _) = decode_modrm_len_and_reads(
                        code,
                        cur,
                        rex_x,
                        rex_b,
                        &mut reads,
                        is_reg_dst,
                        &mut writes,
                    )?;
                    cur += mlen;
                    Ok(DecodedInst {
                        len: cur - pos,
                        reads,
                        writes,
                        is_syscall: false,
                        is_terminator: false,
                        fallthrough: true,
                        branch_target: None,
                    })
                }
                // IMUL r, r/m (0xAF)
                0xAF => {
                    let (mlen, reg_low) = decode_modrm_len_and_reads(
                        code,
                        cur,
                        rex_x,
                        rex_b,
                        &mut reads,
                        false,
                        &mut writes,
                    )?;
                    let dst = reg_low | (rex_r << 3);
                    set_reg(&mut reads, dst);
                    set_reg(&mut writes, dst);
                    cur += mlen;
                    Ok(DecodedInst {
                        len: cur - pos,
                        reads,
                        writes,
                        is_syscall: false,
                        is_terminator: false,
                        fallthrough: true,
                        branch_target: None,
                    })
                }
                // MOVZX / MOVSX (0xB6, 0xB7, 0xBE, 0xBF)
                0xB6 | 0xB7 | 0xBE | 0xBF => {
                    let (mlen, reg_low) = decode_modrm_len_and_reads(
                        code,
                        cur,
                        rex_x,
                        rex_b,
                        &mut reads,
                        false,
                        &mut writes,
                    )?;
                    let dst = reg_low | (rex_r << 3);
                    set_reg(&mut writes, dst);
                    cur += mlen;
                    Ok(DecodedInst {
                        len: cur - pos,
                        reads,
                        writes,
                        is_syscall: false,
                        is_terminator: false,
                        fallthrough: true,
                        branch_target: None,
                    })
                }
                _ => Err(format!(
                    "syscall verifier: unsupported 0x0F 0x{op2:02X} opcode at offset {pos}"
                )),
            }
        }
        _ => Err(format!(
            "syscall verifier: unsupported opcode 0x{op:02X} at offset {pos}"
        )),
    }
}

/// Verifies a single function slice for post-`syscall` `RCX`/`R11` clobber bugs.
pub fn verify_function_syscall_clobbers(name: &str, code: &[u8]) -> Result<(), String> {
    if code.is_empty() {
        return Ok(());
    }
    let mut visited: BTreeMap<usize, PoisonState> = BTreeMap::new();
    let mut worklist: VecDeque<(usize, PoisonState)> = VecDeque::new();
    worklist.push_back((0, PoisonState::default()));

    let mut steps = 0usize;
    let max_steps = code.len().saturating_mul(8).max(256);

    while let Some((off, in_state)) = worklist.pop_front() {
        if off >= code.len() {
            continue;
        }
        steps += 1;
        if steps > max_steps {
            return Err(format!(
                "syscall verifier: analysis step budget exceeded in `{name}`"
            ));
        }

        let merged = match visited.get(&off).copied() {
            Some(prev) => {
                let next = prev.join(in_state);
                if next == prev {
                    continue;
                }
                next
            }
            None => in_state,
        };
        visited.insert(off, merged);

        let inst = decode_inst(code, off)?;
        if merged.rcx && get_reg(&inst.reads, RCX) {
            return Err(format!(
                "syscall clobber bug in `{name}` at +{off:#x}: RCX read after `syscall` without being overwritten"
            ));
        }
        if merged.r11 && get_reg(&inst.reads, R11) {
            return Err(format!(
                "syscall clobber bug in `{name}` at +{off:#x}: R11 read after `syscall` without being overwritten"
            ));
        }

        let mut out_state = merged;
        if inst.is_syscall {
            out_state.rcx = true;
            out_state.r11 = true;
        } else {
            if get_reg(&inst.writes, RCX) {
                out_state.rcx = false;
            }
            if get_reg(&inst.writes, R11) {
                out_state.r11 = false;
            }
        }

        if let Some(target) = inst.branch_target {
            worklist.push_back((target, out_state));
        }
        if inst.fallthrough && !inst.is_terminator {
            let next_off = off
                .checked_add(inst.len)
                .ok_or_else(|| format!("syscall verifier: offset overflow in `{name}` at {off}"))?;
            if next_off < code.len() {
                worklist.push_back((next_off, out_state));
            }
        }
    }

    Ok(())
}

/// Verifies all emitted runtime symbols in a code buffer for `syscall` `RCX`/`R11` clobbers.
pub fn verify_syscall_clobbers(code: &[u8], symbols: &BTreeMap<String, u32>) -> Result<(), String> {
    let mut sorted: Vec<(&str, usize)> = symbols
        .iter()
        .map(|(name, &off)| (name.as_str(), off as usize))
        .collect();
    sorted.sort_by_key(|&(_, off)| off);

    for (idx, &(name, start)) in sorted.iter().enumerate() {
        let end = sorted
            .get(idx + 1)
            .map_or(code.len(), |&(_, next_start)| next_start)
            .min(code.len());
        if start < end {
            if let Some(slice) = code.get(start..end) {
                verify_function_syscall_clobbers(name, slice)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{Encoder, Reg};
    use crate::runtime::{emit_runtime_helpers, emit_runtime_rodata};
    use crate::{EmitKind, Target};

    #[test]
    fn verify_linux_runtime_no_syscall_clobber() {
        for emit_kind in [EmitKind::Executable, EmitKind::SharedLib] {
            let mut rodata = Vec::new();
            let Ok(rt_ro) = emit_runtime_rodata(&mut rodata) else {
                panic!("rodata failed");
            };
            let mut enc = Encoder::new();
            let mut symbols = BTreeMap::new();
            let mut relocs = Vec::new();
            let mut pdata = Vec::new();
            assert!(emit_runtime_helpers(
                Target::LinuxX64,
                emit_kind,
                &mut enc,
                &mut symbols,
                &mut relocs,
                &mut pdata,
                &rt_ro,
                "main",
            )
            .is_ok());
            assert!(verify_syscall_clobbers(&enc.buf, &symbols).is_ok());
        }
    }

    #[test]
    fn verify_catches_rcx_clobber_after_syscall() {
        let mut enc = Encoder::new();
        enc.mov_r32_imm32(Reg::Rax, 0);
        enc.syscall();
        enc.mov_mem_r64(Reg::Rcx, 0, Reg::Rax); // Bug #1!
        enc.ret();
        let Err(err) = verify_function_syscall_clobbers("buggy_fs_read", &enc.buf) else {
            panic!("must detect RCX read after syscall");
        };
        assert!(err.contains("RCX"), "unexpected error: {err}");
    }

    #[test]
    fn verify_catches_r11_clobber_after_syscall() {
        let mut enc = Encoder::new();
        enc.mov_r32_imm32(Reg::Rax, 1);
        enc.syscall();
        enc.mov_r64_r64(Reg::Rax, Reg::R11);
        enc.ret();
        let Err(err) = verify_function_syscall_clobbers("buggy_r11", &enc.buf) else {
            panic!("must detect R11 read after syscall");
        };
        assert!(err.contains("R11"), "unexpected error: {err}");
    }

    #[test]
    fn alg24_linux_runtime_fs_close_stack_aligned_before_call() {
        let mut rodata = Vec::new();
        let Ok(rt_ro) = emit_runtime_rodata(&mut rodata) else {
            panic!("rodata failed");
        };
        let mut enc = Encoder::new();
        let mut symbols = BTreeMap::new();
        let mut relocs = Vec::new();
        let mut pdata = Vec::new();
        assert!(emit_runtime_helpers(
            Target::LinuxX64,
            EmitKind::Executable,
            &mut enc,
            &mut symbols,
            &mut relocs,
            &mut pdata,
            &rt_ro,
            "main",
        )
        .is_ok());

        let Some(&fs_close_start) = symbols.get("__billet_fs_close") else {
            panic!("missing __billet_fs_close");
        };
        let fs_close_end = symbols
            .values()
            .copied()
            .filter(|&v| v > fs_close_start)
            .min()
            .unwrap_or_else(|| u32::try_from(enc.buf.len()).unwrap_or(0));
        let slice = enc
            .buf
            .get(fs_close_start as usize..fs_close_end as usize)
            .unwrap_or(&[]);
        // On function entry RSP % 16 == 8; verify `sub rsp, 8` (48 83 EC 08 or 48 81 EC 08 00 00 00)
        // precedes the `call rel32` (E8) in `__billet_fs_close`.
        let call_pos = slice.iter().position(|&b| b == 0xE8);
        assert!(
            call_pos.is_some(),
            "__billet_fs_close must call __billet_map_fs_err"
        );
        let before_call = slice.get(..call_pos.unwrap_or(0)).unwrap_or(&[]);
        let has_sub_rsp_8 = before_call
            .windows(4)
            .any(|w| w == [0x48, 0x83, 0xEC, 0x08])
            || before_call
                .windows(7)
                .any(|w| w == [0x48, 0x81, 0xEC, 0x08, 0x00, 0x00, 0x00]);
        assert!(
            has_sub_rsp_8,
            "Algorithm #24: __billet_fs_close must align RSP by 8 bytes before CALL"
        );
    }
}
