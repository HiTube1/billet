use crate::encode::{CondCode, Encoder, Reg};
use crate::runtime::{checked_prolog_off, push_reloc, sym_pos};
use crate::{Reloc, RelocKind, Target, UnwindOp, UnwindRecord};
use std::collections::BTreeMap;

pub(super) fn emit_all_os(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    emit_os_args_count(target, enc, symbols, relocs, pdata)?;
    emit_os_arg(target, enc, symbols, relocs, pdata)?;
    emit_os_env(target, enc, symbols, relocs, pdata)?;
    emit_os_cwd(target, enc, symbols, relocs, pdata)?;
    Ok(())
}

fn emit_os_args_count(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_os_args_count".into(), start);
    match target {
        Target::Win64 => {
            enc.sub_r64_imm32(Reg::Rsp, 40);
            let prolog_end = sym_pos(enc)?;
            let prolog_size = checked_prolog_off(prolog_end, start)?;
            let p_cmd = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_cmd,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetCommandLineA".into(),
                },
            )?;
            // r8 = ptr, r9 = count, r10 = in_quote
            enc.mov_r64_r64(Reg::R8, Reg::Rax);
            enc.xor_r32_r32(Reg::R9, Reg::R9);
            enc.xor_r32_r32(Reg::R10, Reg::R10);

            let skip_ws = enc.pos();
            enc.movzx_r64_m8(Reg::Rax, Reg::R8, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_done = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 32);
            let je_ws1 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 9);
            let je_ws2 = enc.jcc_rel32(CondCode::E);
            enc.add_r64_imm32(Reg::R9, 1);

            let tok_loop = enc.pos();
            enc.movzx_r64_m8(Reg::Rax, Reg::R8, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_done2 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 34); // '"'
            let jne_not_q = enc.jcc_rel32(CondCode::Ne);
            enc.mov_r32_imm32(Reg::R11, 1);
            enc.xor_r64_r64(Reg::R10, Reg::R11);
            let j_next_ch = enc.jmp_rel32();

            let not_q = enc.pos();
            enc.patch_rel32_local(jne_not_q, not_q)?;
            enc.test_r64_r64(Reg::R10, Reg::R10);
            let jnz_in_q = enc.jcc_rel32(CondCode::Ne);
            enc.cmp_r64_imm32(Reg::Rax, 32);
            let je_end_tok1 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 9);
            let je_end_tok2 = enc.jcc_rel32(CondCode::E);

            let next_ch = enc.pos();
            enc.patch_rel32_local(j_next_ch, next_ch)?;
            enc.patch_rel32_local(jnz_in_q, next_ch)?;
            enc.add_r64_imm32(Reg::R8, 1);
            let j_tok = enc.jmp_rel32();
            enc.patch_rel32_local(j_tok, tok_loop)?;

            let ws_step = enc.pos();
            enc.patch_rel32_local(je_ws1, ws_step)?;
            enc.patch_rel32_local(je_ws2, ws_step)?;
            enc.patch_rel32_local(je_end_tok1, ws_step)?;
            enc.patch_rel32_local(je_end_tok2, ws_step)?;
            enc.add_r64_imm32(Reg::R8, 1);
            let j_ws = enc.jmp_rel32();
            enc.patch_rel32_local(j_ws, skip_ws)?;

            let done = enc.pos();
            enc.patch_rel32_local(jz_done, done)?;
            enc.patch_rel32_local(jz_done2, done)?;
            enc.mov_r64_r64(Reg::Rax, Reg::R9);
            enc.add_r64_imm32(Reg::Rsp, 40);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size,
                stack_alloc: 40,
                saved_regs: Vec::new(),
                ops: vec![UnwindOp::Alloc {
                    prolog_off: prolog_size,
                    size: 40,
                }],
            });
        }
        Target::LinuxX64 => {
            let p_bss = enc.lea_r64_rip_rel32(Reg::Rax);
            push_reloc(relocs, p_bss, RelocKind::BssRipRel32 { bss_off: 0 })?;
            enc.mov_r64_mem(Reg::Rax, Reg::Rax, 0);
            enc.ret();
        }
    }
    Ok(())
}

fn emit_os_arg(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_os_arg".into(), start);
    match target {
        Target::Win64 => {
            // rcx = index, rdx = out_ptr, r8 = out_len, r9 = out_n_ptr
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rbp,
            });
            for reg in [Reg::R12, Reg::R13, Reg::R14, Reg::R15] {
                enc.push_r64(reg);
                ops.push(UnwindOp::PushNonvol {
                    prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                    reg,
                });
            }
            enc.sub_r64_imm32(Reg::Rsp, 48); // 4*8 + 48 + 8 + 8 = 96 (16B aligned)
            ops.push(UnwindOp::Alloc {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                size: 48,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            let prolog_end = sym_pos(enc)?;
            ops.push(UnwindOp::SetFpreg {
                prolog_off: checked_prolog_off(prolog_end, start)?,
            });

            enc.mov_r64_r64(Reg::R12, Reg::Rcx); // target index
            enc.mov_r64_r64(Reg::R13, Reg::Rdx); // out_ptr
            enc.mov_r64_r64(Reg::R14, Reg::R8); // out_len
            enc.mov_r64_r64(Reg::R15, Reg::R9); // out_n_ptr

            let p_cmd = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_cmd,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetCommandLineA".into(),
                },
            )?;
            // r8 = ptr, r9 = cur_idx, r10 = in_quote
            enc.mov_r64_r64(Reg::R8, Reg::Rax);
            enc.xor_r32_r32(Reg::R9, Reg::R9);
            enc.xor_r32_r32(Reg::R10, Reg::R10);

            let skip_ws = enc.pos();
            enc.movzx_r64_m8(Reg::Rax, Reg::R8, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_oor = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 32);
            let je_ws1 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 9);
            let je_ws2 = enc.jcc_rel32(CondCode::E);

            // Found start of token r9. Is r9 == r12?
            enc.cmp_r64_r64(Reg::R9, Reg::R12);
            let je_found = enc.jcc_rel32(CondCode::E);

            // Skip this token
            let skip_tok = enc.pos();
            enc.movzx_r64_m8(Reg::Rax, Reg::R8, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_oor2 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 34);
            let jne_sq = enc.jcc_rel32(CondCode::Ne);
            enc.mov_r32_imm32(Reg::R11, 1);
            enc.xor_r64_r64(Reg::R10, Reg::R11);
            let j_sn = enc.jmp_rel32();

            let sq = enc.pos();
            enc.patch_rel32_local(jne_sq, sq)?;
            enc.test_r64_r64(Reg::R10, Reg::R10);
            let jnz_sq = enc.jcc_rel32(CondCode::Ne);
            enc.cmp_r64_imm32(Reg::Rax, 32);
            let je_end_skip1 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 9);
            let je_end_skip2 = enc.jcc_rel32(CondCode::E);

            let sn = enc.pos();
            enc.patch_rel32_local(j_sn, sn)?;
            enc.patch_rel32_local(jnz_sq, sn)?;
            enc.add_r64_imm32(Reg::R8, 1);
            let j_st = enc.jmp_rel32();
            enc.patch_rel32_local(j_st, skip_tok)?;

            let end_skip = enc.pos();
            enc.patch_rel32_local(je_end_skip1, end_skip)?;
            enc.patch_rel32_local(je_end_skip2, end_skip)?;
            enc.add_r64_imm32(Reg::R9, 1);

            let ws_step = enc.pos();
            enc.patch_rel32_local(je_ws1, ws_step)?;
            enc.patch_rel32_local(je_ws2, ws_step)?;
            enc.add_r64_imm32(Reg::R8, 1);
            let j_ws = enc.jmp_rel32();
            enc.patch_rel32_local(j_ws, skip_ws)?;

            // Copy target token: rcx = written_len
            let found = enc.pos();
            enc.patch_rel32_local(je_found, found)?;
            enc.xor_r32_r32(Reg::Rcx, Reg::Rcx);

            let copy_loop = enc.pos();
            enc.movzx_r64_m8(Reg::Rax, Reg::R8, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_copy_done = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 34);
            let jne_cq = enc.jcc_rel32(CondCode::Ne);
            enc.mov_r32_imm32(Reg::R11, 1);
            enc.xor_r64_r64(Reg::R10, Reg::R11);
            let j_cn = enc.jmp_rel32();

            let cq = enc.pos();
            enc.patch_rel32_local(jne_cq, cq)?;
            enc.test_r64_r64(Reg::R10, Reg::R10);
            let jnz_cinq = enc.jcc_rel32(CondCode::Ne);
            enc.cmp_r64_imm32(Reg::Rax, 32);
            let je_cd1 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 9);
            let je_cd2 = enc.jcc_rel32(CondCode::E);

            let cinq = enc.pos();
            enc.patch_rel32_local(jnz_cinq, cinq)?;
            enc.cmp_r64_r64(Reg::Rcx, Reg::R14);
            let jae_small = enc.jcc_rel32(CondCode::Ae);
            enc.mov_m8_r8(Reg::R13, 0, Reg::Rax);
            enc.add_r64_imm32(Reg::R13, 1);
            enc.add_r64_imm32(Reg::Rcx, 1);

            let cn = enc.pos();
            enc.patch_rel32_local(j_cn, cn)?;
            enc.add_r64_imm32(Reg::R8, 1);
            let j_cl = enc.jmp_rel32();
            enc.patch_rel32_local(j_cl, copy_loop)?;

            let copy_done = enc.pos();
            enc.patch_rel32_local(jz_copy_done, copy_done)?;
            enc.patch_rel32_local(je_cd1, copy_done)?;
            enc.patch_rel32_local(je_cd2, copy_done)?;
            enc.mov_mem_r64(Reg::R15, 0, Reg::Rcx);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_ret = enc.jmp_rel32();

            let oor = enc.pos();
            enc.patch_rel32_local(jz_oor, oor)?;
            enc.patch_rel32_local(jz_oor2, oor)?;
            enc.mov_r32_imm32(Reg::Rax, 2); // 1 + OutOfRange(1)
            let j_ret2 = enc.jmp_rel32();

            let small = enc.pos();
            enc.patch_rel32_local(jae_small, small)?;
            enc.mov_r32_imm32(Reg::Rax, 1); // 1 + BufferTooSmall(0)

            let done = enc.pos();
            enc.patch_rel32_local(j_ret, done)?;
            enc.patch_rel32_local(j_ret2, done)?;
            enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 48);
            enc.pop_r64(Reg::R15);
            enc.pop_r64(Reg::R14);
            enc.pop_r64(Reg::R13);
            enc.pop_r64(Reg::R12);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size: checked_prolog_off(prolog_end, start)?,
                stack_alloc: 48,
                saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13, Reg::R14, Reg::R15],
                ops,
            });
        }
        Target::LinuxX64 => {
            // rdi = index, rsi = out_ptr, rdx = out_len, rcx = out_n_ptr
            let p_bss = enc.lea_r64_rip_rel32(Reg::R8);
            push_reloc(relocs, p_bss, RelocKind::BssRipRel32 { bss_off: 0 })?;
            enc.mov_r64_mem(Reg::R9, Reg::R8, 0); // argc
            enc.cmp_r64_r64(Reg::Rdi, Reg::R9);
            let jae_oor = enc.jcc_rel32(CondCode::Ae);
            enc.mov_r64_mem(Reg::R8, Reg::R8, 8); // argv
            enc.test_r64_r64(Reg::R8, Reg::R8);
            let jz_argv_null = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::R10, 8);
            enc.imul_r64_r64(Reg::Rdi, Reg::R10);
            enc.add_r64_r64(Reg::R8, Reg::Rdi);
            enc.mov_r64_mem(Reg::R8, Reg::R8, 0); // argv[index]
            enc.test_r64_r64(Reg::R8, Reg::R8);
            let jz_arg_entry_null = enc.jcc_rel32(CondCode::E);

            // Measure length in r9
            enc.xor_r32_r32(Reg::R9, Reg::R9);
            let len_loop = enc.pos();
            enc.mov_r64_r64(Reg::R10, Reg::R8);
            enc.add_r64_r64(Reg::R10, Reg::R9);
            enc.movzx_r64_m8(Reg::Rax, Reg::R10, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_len_done = enc.jcc_rel32(CondCode::E);
            enc.add_r64_imm32(Reg::R9, 1);
            let j_len = enc.jmp_rel32();
            enc.patch_rel32_local(j_len, len_loop)?;

            let len_done = enc.pos();
            enc.patch_rel32_local(jz_len_done, len_done)?;
            enc.cmp_r64_r64(Reg::R9, Reg::Rdx);
            let ja_small = enc.jcc_rel32(CondCode::A);

            enc.mov_mem_r64(Reg::Rcx, 0, Reg::R9);
            enc.mov_r64_r64(Reg::Rdi, Reg::Rsi);
            enc.mov_r64_r64(Reg::Rsi, Reg::R8);
            enc.mov_r64_r64(Reg::Rcx, Reg::R9);
            enc.rep_movsb();
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.ret();

            let oor = enc.pos();
            enc.patch_rel32_local(jae_oor, oor)?;
            enc.patch_rel32_local(jz_argv_null, oor)?;
            enc.patch_rel32_local(jz_arg_entry_null, oor)?;
            enc.mov_r32_imm32(Reg::Rax, 2);
            enc.ret();

            let small = enc.pos();
            enc.patch_rel32_local(ja_small, small)?;
            enc.mov_r32_imm32(Reg::Rax, 1);
            enc.ret();
        }
    }
    Ok(())
}

fn emit_os_env(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_os_env".into(), start);
    match target {
        Target::Win64 => {
            // rcx = key_slice_ptr, rdx = out_slice_ptr, r8 = out_n_ptr
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rbp,
            });
            for reg in [Reg::R12, Reg::R13, Reg::R14] {
                enc.push_r64(reg);
                ops.push(UnwindOp::PushNonvol {
                    prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                    reg,
                });
            }
            enc.mov_r32_imm32(Reg::Rax, 8264); // 3*8 + 8264 + rbp(8)+ret(8) = 8304 (16B aligned)
            let p_chk = enc.call_rel32();
            push_reloc(
                relocs,
                p_chk,
                RelocKind::TextRel32 {
                    target_sym: "__billet_chkstk".into(),
                },
            )?;
            enc.sub_r64_imm32(Reg::Rsp, 8264);
            ops.push(UnwindOp::Alloc {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                size: 8264,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            let prolog_end = sym_pos(enc)?;
            ops.push(UnwindOp::SetFpreg {
                prolog_off: checked_prolog_off(prolog_end, start)?,
            });

            enc.mov_r64_mem(Reg::R12, Reg::Rdx, 0); // out_ptr
            enc.mov_r64_mem(Reg::R13, Reg::Rdx, 8); // out_len
            enc.mov_r64_r64(Reg::R14, Reg::R8); // out_n_ptr

            enc.mov_r64_mem(Reg::Rdx, Reg::Rcx, 8); // key_len
            enc.mov_r64_mem(Reg::Rcx, Reg::Rcx, 0); // key_ptr
            enc.lea_r64_mem(Reg::R8, Reg::Rbp, 64);
            let p_copy = enc.call_rel32();
            push_reloc(
                relocs,
                p_copy,
                RelocKind::TextRel32 {
                    target_sym: "__billet_copy_cstr_4096".into(),
                },
            )?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jnz_nf = enc.jcc_rel32(CondCode::Ne);

            // Clear LastError before GetEnvironmentVariableA so an empty env var ("")
            // returning 0 with LastError == 0 is distinguished from ERROR_ENVVAR_NOT_FOUND (203).
            enc.xor_r32_r32(Reg::Rcx, Reg::Rcx);
            let p_sle = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_sle,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "SetLastError".into(),
                },
            )?;

            // If out_len < 4096, query into a 4096-byte scratch buffer at [rbp + 4160]
            // so exact-length buffers (out_len == value_len) and empty env vars (out_len == 0)
            // succeed without requiring an extra NUL byte from the caller.
            enc.cmp_r64_imm32(Reg::R13, 4096);
            let jae_large = enc.jcc_rel32(CondCode::Ae);

            enc.lea_r64_mem(Reg::Rcx, Reg::Rbp, 64);
            enc.lea_r64_mem(Reg::Rdx, Reg::Rbp, 4160);
            enc.mov_r32_imm32(Reg::R8, 4096);
            let p_env_s = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_env_s,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetEnvironmentVariableA".into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_zero_s = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 4096);
            let jae_small_s1 = enc.jcc_rel32(CondCode::Ae);
            enc.cmp_r64_r64(Reg::Rax, Reg::R13);
            let ja_small_s2 = enc.jcc_rel32(CondCode::A);
            // Copy rax bytes from [rbp + 4160] to R12
            enc.mov_r64_r64(Reg::R8, Reg::Rax);
            enc.lea_r64_mem(Reg::R9, Reg::Rbp, 4160);
            enc.xor_r32_r32(Reg::Rcx, Reg::Rcx);
            let env_copy_loop = enc.pos();
            enc.cmp_r64_r64(Reg::Rcx, Reg::R8);
            let jae_env_copy_done = enc.jcc_rel32(CondCode::Ae);
            enc.mov_r64_r64(Reg::R10, Reg::R9);
            enc.add_r64_r64(Reg::R10, Reg::Rcx);
            enc.movzx_r64_m8(Reg::Rdx, Reg::R10, 0);
            enc.mov_r64_r64(Reg::R10, Reg::R12);
            enc.add_r64_r64(Reg::R10, Reg::Rcx);
            enc.mov_m8_r8(Reg::R10, 0, Reg::Rdx);
            enc.add_r64_imm32(Reg::Rcx, 1);
            let j_env_copy = enc.jmp_rel32();
            enc.patch_rel32_local(j_env_copy, env_copy_loop)?;
            let env_copy_done = enc.pos();
            enc.patch_rel32_local(jae_env_copy_done, env_copy_done)?;
            enc.mov_mem_r64(Reg::R14, 0, Reg::R8);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_done_s = enc.jmp_rel32();

            let l_large = enc.pos();
            enc.patch_rel32_local(jae_large, l_large)?;
            enc.lea_r64_mem(Reg::Rcx, Reg::Rbp, 64);
            enc.mov_r64_r64(Reg::Rdx, Reg::R12);
            enc.mov_r64_r64(Reg::R8, Reg::R13);
            enc.mov_r64_imm64(Reg::R10, 0x7FFF_FFFF_i64);
            enc.cmp_r64_r64(Reg::R8, Reg::R10);
            let jbe_ok = enc.jcc_rel32(CondCode::Be);
            enc.mov_r64_r64(Reg::R8, Reg::R10);
            let len_ok = enc.pos();
            enc.patch_rel32_local(jbe_ok, len_ok)?;
            let p_env = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_env,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetEnvironmentVariableA".into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_zero = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_r64(Reg::Rax, Reg::R13);
            let ja_small = enc.jcc_rel32(CondCode::Ae);
            enc.mov_mem_r64(Reg::R14, 0, Reg::Rax);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_done = enc.jmp_rel32();

            let l_zero = enc.pos();
            enc.patch_rel32_local(jz_zero_s, l_zero)?;
            enc.patch_rel32_local(jz_zero, l_zero)?;
            let p_le = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_le,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetLastError".into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_empty = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 203); // ERROR_ENVVAR_NOT_FOUND
            let je_nf = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::Rax, 4); // 1 + IoError(3)
            let j_done_io = enc.jmp_rel32();

            let l_empty = enc.pos();
            enc.patch_rel32_local(jz_empty, l_empty)?;
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.mov_mem_r64(Reg::R14, 0, Reg::Rax);
            let j_done2 = enc.jmp_rel32();

            let nf = enc.pos();
            enc.patch_rel32_local(jnz_nf, nf)?;
            enc.patch_rel32_local(je_nf, nf)?;
            enc.mov_r32_imm32(Reg::Rax, 3); // 1 + NotFound(2)
            let j_done3 = enc.jmp_rel32();

            let small = enc.pos();
            enc.patch_rel32_local(jae_small_s1, small)?;
            enc.patch_rel32_local(ja_small_s2, small)?;
            enc.patch_rel32_local(ja_small, small)?;
            enc.mov_r32_imm32(Reg::Rax, 1); // 1 + BufferTooSmall(0)

            let done = enc.pos();
            enc.patch_rel32_local(j_done_s, done)?;
            enc.patch_rel32_local(j_done, done)?;
            enc.patch_rel32_local(j_done_io, done)?;
            enc.patch_rel32_local(j_done2, done)?;
            enc.patch_rel32_local(j_done3, done)?;
            enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 8264);
            enc.pop_r64(Reg::R14);
            enc.pop_r64(Reg::R13);
            enc.pop_r64(Reg::R12);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size: checked_prolog_off(prolog_end, start)?,
                stack_alloc: 8264,
                saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13, Reg::R14],
                ops,
            });
        }
        Target::LinuxX64 => {
            // rdi = key_slice_ptr, rsi = out_slice_ptr, rdx = out_n_ptr
            enc.push_r64(Reg::R12);
            enc.push_r64(Reg::R13);
            enc.push_r64(Reg::R14);
            enc.mov_r64_mem(Reg::R8, Reg::Rdi, 0); // key_ptr
            enc.mov_r64_mem(Reg::R9, Reg::Rdi, 8); // key_len
            enc.mov_r64_mem(Reg::R12, Reg::Rsi, 0); // out_ptr
            enc.mov_r64_mem(Reg::R13, Reg::Rsi, 8); // out_len
            enc.mov_r64_r64(Reg::R14, Reg::Rdx); // out_n_ptr

            let p_bss = enc.lea_r64_rip_rel32(Reg::R10);
            push_reloc(relocs, p_bss, RelocKind::BssRipRel32 { bss_off: 0 })?;
            enc.mov_r64_mem(Reg::R10, Reg::R10, 16); // envp
            enc.test_r64_r64(Reg::R10, Reg::R10);
            let jz_envp_null = enc.jcc_rel32(CondCode::E);

            let env_loop = enc.pos();
            enc.mov_r64_mem(Reg::R11, Reg::R10, 0);
            enc.test_r64_r64(Reg::R11, Reg::R11);
            let jz_nf = enc.jcc_rel32(CondCode::E);

            // Compare key[0..r9] with entry[0..r9]
            enc.xor_r32_r32(Reg::Rcx, Reg::Rcx);
            let cmp_loop = enc.pos();
            enc.cmp_r64_r64(Reg::Rcx, Reg::R9);
            let jae_eq_check = enc.jcc_rel32(CondCode::Ae);
            enc.mov_r64_r64(Reg::Rdi, Reg::R11);
            enc.add_r64_r64(Reg::Rdi, Reg::Rcx);
            enc.movzx_r64_m8(Reg::Rax, Reg::Rdi, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_next_env = enc.jcc_rel32(CondCode::E);
            enc.mov_r64_r64(Reg::Rsi, Reg::R8);
            enc.add_r64_r64(Reg::Rsi, Reg::Rcx);
            enc.movzx_r64_m8(Reg::Rdx, Reg::Rsi, 0);
            enc.cmp_r64_r64(Reg::Rax, Reg::Rdx);
            let jne_next_env = enc.jcc_rel32(CondCode::Ne);
            enc.add_r64_imm32(Reg::Rcx, 1);
            let j_cmp = enc.jmp_rel32();
            enc.patch_rel32_local(j_cmp, cmp_loop)?;

            let eq_check = enc.pos();
            enc.patch_rel32_local(jae_eq_check, eq_check)?;
            enc.mov_r64_r64(Reg::Rdi, Reg::R11);
            enc.add_r64_r64(Reg::Rdi, Reg::R9);
            enc.movzx_r64_m8(Reg::Rax, Reg::Rdi, 0);
            enc.cmp_r64_imm32(Reg::Rax, 61); // '='
            let je_found = enc.jcc_rel32(CondCode::E);

            let next_env = enc.pos();
            enc.patch_rel32_local(jz_next_env, next_env)?;
            enc.patch_rel32_local(jne_next_env, next_env)?;
            enc.add_r64_imm32(Reg::R10, 8);
            let j_env = enc.jmp_rel32();
            enc.patch_rel32_local(j_env, env_loop)?;

            let found = enc.pos();
            enc.patch_rel32_local(je_found, found)?;
            enc.add_r64_imm32(Reg::Rdi, 1); // val_ptr
            enc.xor_r32_r32(Reg::Rcx, Reg::Rcx);
            let vlen_loop = enc.pos();
            enc.mov_r64_r64(Reg::Rsi, Reg::Rdi);
            enc.add_r64_r64(Reg::Rsi, Reg::Rcx);
            enc.movzx_r64_m8(Reg::Rax, Reg::Rsi, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_vlen_done = enc.jcc_rel32(CondCode::E);
            enc.add_r64_imm32(Reg::Rcx, 1);
            let j_vl = enc.jmp_rel32();
            enc.patch_rel32_local(j_vl, vlen_loop)?;

            let vlen_done = enc.pos();
            enc.patch_rel32_local(jz_vlen_done, vlen_done)?;
            enc.cmp_r64_r64(Reg::Rcx, Reg::R13);
            let ja_small = enc.jcc_rel32(CondCode::A);
            enc.mov_mem_r64(Reg::R14, 0, Reg::Rcx);
            enc.mov_r64_r64(Reg::Rsi, Reg::Rdi);
            enc.mov_r64_r64(Reg::Rdi, Reg::R12);
            enc.rep_movsb();
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_ret = enc.jmp_rel32();

            let nf = enc.pos();
            enc.patch_rel32_local(jz_nf, nf)?;
            enc.mov_r32_imm32(Reg::Rax, 3);
            let j_ret2 = enc.jmp_rel32();

            // SharedLib (.so) fallback when .bss envp == NULL: read /proc/self/environ via raw syscalls.
            let l_proc_fallback = enc.pos();
            enc.patch_rel32_local(jz_envp_null, l_proc_fallback)?;
            enc.push_r64(Reg::Rbx);
            enc.push_r64(Reg::R15);
            enc.sub_r64_imm32(Reg::Rsp, 16448);
            enc.mov_mem_r64(Reg::Rsp, 16416, Reg::R8); // save key_ptr
            enc.mov_mem_r64(Reg::Rsp, 16424, Reg::R9); // save key_len
                                                       // Write "/proc/self/environ\0" at [rsp + 0..24]
            enc.mov_r64_imm64(Reg::Rax, 0x6573_2F63_6F72_702F_i64);
            enc.mov_mem_r64(Reg::Rsp, 0, Reg::Rax);
            enc.mov_r64_imm64(Reg::Rax, 0x7269_766E_652F_666C_i64);
            enc.mov_mem_r64(Reg::Rsp, 8, Reg::Rax);
            enc.mov_r64_imm64(Reg::Rax, 0x0000_0000_0000_6E6F_i64);
            enc.mov_mem_r64(Reg::Rsp, 16, Reg::Rax);
            // SYS_openat(AT_FDCWD=-100, "/proc/self/environ", O_RDONLY=0, 0)
            enc.mov_r64_imm64(Reg::Rdi, -100);
            enc.mov_r64_r64(Reg::Rsi, Reg::Rsp);
            enc.xor_r32_r32(Reg::Rdx, Reg::Rdx);
            enc.xor_r32_r32(Reg::R10, Reg::R10);
            enc.mov_r32_imm32(Reg::Rax, 257);
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -4095);
            let jae_proc_nf = enc.jcc_rel32(CondCode::Ae);
            enc.mov_r64_r64(Reg::Rbx, Reg::Rax); // fd
            enc.xor_r32_r32(Reg::R15, Reg::R15); // total read
            let proc_read_loop = enc.pos();
            enc.mov_r32_imm32(Reg::Rdx, 16384);
            enc.sub_r64_r64(Reg::Rdx, Reg::R15);
            enc.test_r64_r64(Reg::Rdx, Reg::Rdx);
            let jz_proc_read_done = enc.jcc_rel32(CondCode::E);
            enc.mov_r64_r64(Reg::Rdi, Reg::Rbx);
            enc.lea_r64_mem(Reg::Rsi, Reg::Rsp, 32);
            enc.add_r64_r64(Reg::Rsi, Reg::R15);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax); // SYS_read
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -4); // -EINTR
            let je_proc_eintr = enc.jcc_rel32(CondCode::E);
            enc.patch_rel32_local(je_proc_eintr, proc_read_loop)?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jle_proc_read_done = enc.jcc_rel32(CondCode::Le);
            enc.add_r64_r64(Reg::R15, Reg::Rax);
            let j_proc_read = enc.jmp_rel32();
            enc.patch_rel32_local(j_proc_read, proc_read_loop)?;
            let proc_read_done = enc.pos();
            enc.patch_rel32_local(jz_proc_read_done, proc_read_done)?;
            enc.patch_rel32_local(jle_proc_read_done, proc_read_done)?;
            // SYS_close(fd)
            enc.mov_r64_r64(Reg::Rdi, Reg::Rbx);
            enc.mov_r32_imm32(Reg::Rax, 3);
            enc.syscall();
            // Restore key_ptr (R8), key_len (R9)
            enc.mov_r64_mem(Reg::R8, Reg::Rsp, 16416);
            enc.mov_r64_mem(Reg::R9, Reg::Rsp, 16424);
            // Scan NUL-separated entries in [rsp+32 .. rsp+32+r15)
            enc.lea_r64_mem(Reg::R10, Reg::Rsp, 32); // cursor
            enc.mov_r64_r64(Reg::R11, Reg::R10);
            enc.add_r64_r64(Reg::R11, Reg::R15); // end
            let proc_entry_loop = enc.pos();
            enc.cmp_r64_r64(Reg::R10, Reg::R11);
            let jae_proc_nf2 = enc.jcc_rel32(CondCode::Ae);
            enc.xor_r32_r32(Reg::Rcx, Reg::Rcx);
            let proc_cmp_loop = enc.pos();
            enc.cmp_r64_r64(Reg::Rcx, Reg::R9);
            let jae_proc_eq = enc.jcc_rel32(CondCode::Ae);
            enc.mov_r64_r64(Reg::Rdi, Reg::R10);
            enc.add_r64_r64(Reg::Rdi, Reg::Rcx);
            enc.cmp_r64_r64(Reg::Rdi, Reg::R11);
            let jae_proc_nf3 = enc.jcc_rel32(CondCode::Ae);
            enc.movzx_r64_m8(Reg::Rax, Reg::Rdi, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_proc_next = enc.jcc_rel32(CondCode::E);
            enc.mov_r64_r64(Reg::Rsi, Reg::R8);
            enc.add_r64_r64(Reg::Rsi, Reg::Rcx);
            enc.movzx_r64_m8(Reg::Rdx, Reg::Rsi, 0);
            enc.cmp_r64_r64(Reg::Rax, Reg::Rdx);
            let jne_proc_next = enc.jcc_rel32(CondCode::Ne);
            enc.add_r64_imm32(Reg::Rcx, 1);
            let j_proc_cmp = enc.jmp_rel32();
            enc.patch_rel32_local(j_proc_cmp, proc_cmp_loop)?;
            let proc_eq = enc.pos();
            enc.patch_rel32_local(jae_proc_eq, proc_eq)?;
            enc.mov_r64_r64(Reg::Rdi, Reg::R10);
            enc.add_r64_r64(Reg::Rdi, Reg::R9);
            enc.cmp_r64_r64(Reg::Rdi, Reg::R11);
            let jae_proc_nf4 = enc.jcc_rel32(CondCode::Ae);
            enc.movzx_r64_m8(Reg::Rax, Reg::Rdi, 0);
            enc.cmp_r64_imm32(Reg::Rax, 61); // '='
            let je_proc_found = enc.jcc_rel32(CondCode::E);
            // Skip to next NUL
            let proc_next = enc.pos();
            enc.patch_rel32_local(jz_proc_next, proc_next)?;
            enc.patch_rel32_local(jne_proc_next, proc_next)?;
            let proc_skip_loop = enc.pos();
            enc.cmp_r64_r64(Reg::R10, Reg::R11);
            let jae_proc_nf5 = enc.jcc_rel32(CondCode::Ae);
            enc.movzx_r64_m8(Reg::Rax, Reg::R10, 0);
            enc.add_r64_imm32(Reg::R10, 1);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jnz_proc_skip = enc.jcc_rel32(CondCode::Ne);
            enc.patch_rel32_local(jnz_proc_skip, proc_skip_loop)?;
            let j_proc_entry = enc.jmp_rel32();
            enc.patch_rel32_local(j_proc_entry, proc_entry_loop)?;

            let proc_found = enc.pos();
            enc.patch_rel32_local(je_proc_found, proc_found)?;
            enc.add_r64_imm32(Reg::Rdi, 1); // val_ptr
            enc.xor_r32_r32(Reg::Rcx, Reg::Rcx);
            let proc_vlen = enc.pos();
            enc.mov_r64_r64(Reg::Rsi, Reg::Rdi);
            enc.add_r64_r64(Reg::Rsi, Reg::Rcx);
            enc.cmp_r64_r64(Reg::Rsi, Reg::R11);
            let jae_proc_vlen_done = enc.jcc_rel32(CondCode::Ae);
            enc.movzx_r64_m8(Reg::Rax, Reg::Rsi, 0);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_proc_vlen_done = enc.jcc_rel32(CondCode::E);
            enc.add_r64_imm32(Reg::Rcx, 1);
            let j_pvl = enc.jmp_rel32();
            enc.patch_rel32_local(j_pvl, proc_vlen)?;
            let proc_vlen_done = enc.pos();
            enc.patch_rel32_local(jae_proc_vlen_done, proc_vlen_done)?;
            enc.patch_rel32_local(jz_proc_vlen_done, proc_vlen_done)?;
            enc.cmp_r64_r64(Reg::Rcx, Reg::R13);
            let ja_proc_small = enc.jcc_rel32(CondCode::A);
            enc.mov_mem_r64(Reg::R14, 0, Reg::Rcx);
            enc.mov_r64_r64(Reg::Rsi, Reg::Rdi);
            enc.mov_r64_r64(Reg::Rdi, Reg::R12);
            enc.rep_movsb();
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_proc_done = enc.jmp_rel32();

            let proc_small = enc.pos();
            enc.patch_rel32_local(ja_proc_small, proc_small)?;
            enc.mov_r32_imm32(Reg::Rax, 1);
            let j_proc_done2 = enc.jmp_rel32();

            let proc_nf = enc.pos();
            enc.patch_rel32_local(jae_proc_nf, proc_nf)?;
            enc.patch_rel32_local(jae_proc_nf2, proc_nf)?;
            enc.patch_rel32_local(jae_proc_nf3, proc_nf)?;
            enc.patch_rel32_local(jae_proc_nf4, proc_nf)?;
            enc.patch_rel32_local(jae_proc_nf5, proc_nf)?;
            enc.mov_r32_imm32(Reg::Rax, 3);

            let proc_epilog = enc.pos();
            enc.patch_rel32_local(j_proc_done, proc_epilog)?;
            enc.patch_rel32_local(j_proc_done2, proc_epilog)?;
            enc.add_r64_imm32(Reg::Rsp, 16448);
            enc.pop_r64(Reg::R15);
            enc.pop_r64(Reg::Rbx);
            let j_ret_proc = enc.jmp_rel32();

            let small = enc.pos();
            enc.patch_rel32_local(ja_small, small)?;
            enc.mov_r32_imm32(Reg::Rax, 1);

            let done = enc.pos();
            enc.patch_rel32_local(j_ret, done)?;
            enc.patch_rel32_local(j_ret2, done)?;
            enc.patch_rel32_local(j_ret_proc, done)?;
            enc.pop_r64(Reg::R14);
            enc.pop_r64(Reg::R13);
            enc.pop_r64(Reg::R12);
            enc.ret();
        }
    }
    Ok(())
}

fn emit_os_cwd(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_os_cwd".into(), start);
    match target {
        Target::Win64 => {
            // rcx = out_ptr, rdx = out_len, r8 = out_n_ptr
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rbp,
            });
            for reg in [Reg::R12, Reg::R13, Reg::R14] {
                enc.push_r64(reg);
                ops.push(UnwindOp::PushNonvol {
                    prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                    reg,
                });
            }
            enc.mov_r32_imm32(Reg::Rax, 4152); // 3*8 + 4152 + rbp(8) + ret(8) = 4192 (16B aligned)
            let p_chk = enc.call_rel32();
            push_reloc(
                relocs,
                p_chk,
                RelocKind::TextRel32 {
                    target_sym: "__billet_chkstk".into(),
                },
            )?;
            enc.sub_r64_imm32(Reg::Rsp, 4152);
            ops.push(UnwindOp::Alloc {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                size: 4152,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            let prolog_end = sym_pos(enc)?;
            ops.push(UnwindOp::SetFpreg {
                prolog_off: checked_prolog_off(prolog_end, start)?,
            });

            enc.mov_r64_r64(Reg::R12, Reg::Rcx); // out_ptr
            enc.mov_r64_r64(Reg::R13, Reg::Rdx); // out_len
            enc.mov_r64_r64(Reg::R14, Reg::R8); // out_n_ptr

            // Use 4096-byte stack scratch buffer at [rbp + 48] when out_len < 4096 so
            // exact-length buffers (out_len == cwd_len) succeed without needing a trailing NUL.
            enc.cmp_r64_imm32(Reg::R13, 4096);
            let jae_large = enc.jcc_rel32(CondCode::Ae);

            enc.mov_r32_imm32(Reg::Rcx, 4096);
            enc.lea_r64_mem(Reg::Rdx, Reg::Rbp, 48);
            let p_cwd_s = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_cwd_s,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetCurrentDirectoryA".into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_err_s = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 4096);
            let jae_small_s1 = enc.jcc_rel32(CondCode::Ae);
            enc.cmp_r64_r64(Reg::Rax, Reg::R13);
            let ja_small_s2 = enc.jcc_rel32(CondCode::A);
            enc.mov_r64_r64(Reg::R8, Reg::Rax);
            enc.lea_r64_mem(Reg::R9, Reg::Rbp, 48);
            enc.xor_r32_r32(Reg::Rcx, Reg::Rcx);
            let cwd_copy_loop = enc.pos();
            enc.cmp_r64_r64(Reg::Rcx, Reg::R8);
            let jae_cwd_copy_done = enc.jcc_rel32(CondCode::Ae);
            enc.mov_r64_r64(Reg::R10, Reg::R9);
            enc.add_r64_r64(Reg::R10, Reg::Rcx);
            enc.movzx_r64_m8(Reg::Rdx, Reg::R10, 0);
            enc.mov_r64_r64(Reg::R10, Reg::R12);
            enc.add_r64_r64(Reg::R10, Reg::Rcx);
            enc.mov_m8_r8(Reg::R10, 0, Reg::Rdx);
            enc.add_r64_imm32(Reg::Rcx, 1);
            let j_cwd_copy = enc.jmp_rel32();
            enc.patch_rel32_local(j_cwd_copy, cwd_copy_loop)?;
            let cwd_copy_done = enc.pos();
            enc.patch_rel32_local(jae_cwd_copy_done, cwd_copy_done)?;
            enc.mov_mem_r64(Reg::R14, 0, Reg::R8);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_done_s = enc.jmp_rel32();

            let l_large = enc.pos();
            enc.patch_rel32_local(jae_large, l_large)?;
            enc.mov_r64_r64(Reg::Rdx, Reg::R12); // lpBuffer
            enc.mov_r64_r64(Reg::Rcx, Reg::R13); // nBufferLength
            enc.mov_r64_imm64(Reg::R10, 0x7FFF_FFFF_i64);
            enc.cmp_r64_r64(Reg::Rcx, Reg::R10);
            let jbe_ok = enc.jcc_rel32(CondCode::Be);
            enc.mov_r64_r64(Reg::Rcx, Reg::R10);
            let len_ok = enc.pos();
            enc.patch_rel32_local(jbe_ok, len_ok)?;
            let p_cwd = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_cwd,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetCurrentDirectoryA".into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_err = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_r64(Reg::Rax, Reg::R13);
            let ja_small = enc.jcc_rel32(CondCode::Ae);
            enc.mov_mem_r64(Reg::R14, 0, Reg::Rax);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_done = enc.jmp_rel32();

            let err = enc.pos();
            enc.patch_rel32_local(jz_err_s, err)?;
            enc.patch_rel32_local(jz_err, err)?;
            enc.mov_r32_imm32(Reg::Rax, 4); // 1 + IoError(3)
            let j_done2 = enc.jmp_rel32();

            let small = enc.pos();
            enc.patch_rel32_local(jae_small_s1, small)?;
            enc.patch_rel32_local(ja_small_s2, small)?;
            enc.patch_rel32_local(ja_small, small)?;
            enc.mov_r32_imm32(Reg::Rax, 1); // 1 + BufferTooSmall(0)

            let done = enc.pos();
            enc.patch_rel32_local(j_done_s, done)?;
            enc.patch_rel32_local(j_done, done)?;
            enc.patch_rel32_local(j_done2, done)?;
            enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 4152);
            enc.pop_r64(Reg::R14);
            enc.pop_r64(Reg::R13);
            enc.pop_r64(Reg::R12);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size: checked_prolog_off(prolog_end, start)?,
                stack_alloc: 4152,
                saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13, Reg::R14],
                ops,
            });
        }
        Target::LinuxX64 => {
            // rdi = out_ptr, rsi = out_len, rdx = out_n_ptr
            enc.cmp_r64_imm32(Reg::Rsi, 4096);
            let jae_large = enc.jcc_rel32(CondCode::Ae);

            // Scratch path for out_len < 4096 so exact-length buffers (out_len == cwd_len) succeed
            enc.push_r64(Reg::R12);
            enc.push_r64(Reg::R13);
            enc.push_r64(Reg::R14);
            enc.sub_r64_imm32(Reg::Rsp, 4096);
            enc.mov_r64_r64(Reg::R12, Reg::Rdi);
            enc.mov_r64_r64(Reg::R13, Reg::Rsi);
            enc.mov_r64_r64(Reg::R14, Reg::Rdx);
            enc.mov_r64_r64(Reg::Rdi, Reg::Rsp);
            enc.mov_r32_imm32(Reg::Rsi, 4096);
            enc.mov_r32_imm32(Reg::Rax, 79); // SYS_getcwd
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -34); // -ERANGE
            let je_small_s = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, -4095);
            let jae_err_s = enc.jcc_rel32(CondCode::Ae);
            enc.sub_r64_imm32(Reg::Rax, 1); // exclude NUL
            enc.cmp_r64_r64(Reg::Rax, Reg::R13);
            let ja_small_s = enc.jcc_rel32(CondCode::A);
            enc.mov_mem_r64(Reg::R14, 0, Reg::Rax);
            enc.mov_r64_r64(Reg::Rcx, Reg::Rax);
            enc.mov_r64_r64(Reg::Rsi, Reg::Rsp);
            enc.mov_r64_r64(Reg::Rdi, Reg::R12);
            enc.rep_movsb();
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_done_s = enc.jmp_rel32();

            let small_s = enc.pos();
            enc.patch_rel32_local(je_small_s, small_s)?;
            enc.patch_rel32_local(ja_small_s, small_s)?;
            enc.mov_r32_imm32(Reg::Rax, 1);
            let j_done_s2 = enc.jmp_rel32();

            let err_s = enc.pos();
            enc.patch_rel32_local(jae_err_s, err_s)?;
            enc.mov_r32_imm32(Reg::Rax, 4);

            let done_s = enc.pos();
            enc.patch_rel32_local(j_done_s, done_s)?;
            enc.patch_rel32_local(j_done_s2, done_s)?;
            enc.add_r64_imm32(Reg::Rsp, 4096);
            enc.pop_r64(Reg::R14);
            enc.pop_r64(Reg::R13);
            enc.pop_r64(Reg::R12);
            enc.ret();

            let l_large = enc.pos();
            enc.patch_rel32_local(jae_large, l_large)?;
            enc.mov_r64_r64(Reg::R8, Reg::Rdx); // out_n_ptr
            enc.mov_r32_imm32(Reg::Rax, 79); // SYS_getcwd
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -34); // -ERANGE
            let je_small = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, -4095);
            let jae_err = enc.jcc_rel32(CondCode::Ae);
            enc.sub_r64_imm32(Reg::Rax, 1); // exclude NUL
            enc.mov_mem_r64(Reg::R8, 0, Reg::Rax);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.ret();

            let small = enc.pos();
            enc.patch_rel32_local(je_small, small)?;
            enc.mov_r32_imm32(Reg::Rax, 1);
            enc.ret();

            let err = enc.pos();
            enc.patch_rel32_local(jae_err, err)?;
            enc.mov_r32_imm32(Reg::Rax, 4);
            enc.ret();
        }
    }
    Ok(())
}
