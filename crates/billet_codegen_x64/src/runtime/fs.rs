use crate::encode::{CondCode, Encoder, Reg};
use crate::runtime::{checked_prolog_off, push_reloc, sym_pos};
use crate::{Reloc, RelocKind, Target, UnwindOp, UnwindRecord};
use std::collections::BTreeMap;

pub(super) fn emit_all_fs(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    emit_copy_cstr_4096(target, enc, symbols)?;
    emit_map_fs_err(target, enc, symbols, relocs, pdata)?;
    emit_fs_open(target, enc, symbols, relocs, pdata, false)?;
    emit_fs_open(target, enc, symbols, relocs, pdata, true)?;
    emit_fs_rw(target, enc, symbols, relocs, pdata, false)?;
    emit_fs_rw(target, enc, symbols, relocs, pdata, true)?;
    emit_fs_close(target, enc, symbols, relocs, pdata)?;
    emit_fs_exists(target, enc, symbols, relocs, pdata)?;
    emit_fs_path_op(target, enc, symbols, relocs, pdata, false)?;
    emit_fs_path_op(target, enc, symbols, relocs, pdata, true)?;
    Ok(())
}

/// Copies `len` bytes from `ptr` into `dst_buf` (max 4095 bytes + NUL), rejecting
/// lengths >= 4096 or embedded `\0` bytes.
/// Returns `0` on success, `4` (`1 + FsErr.InvalidPath(3)`) on invalid path.
fn emit_copy_cstr_4096(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_copy_cstr_4096".into(), start);
    let (a0, a1, a2) = match target {
        Target::Win64 => (Reg::Rcx, Reg::Rdx, Reg::R8),
        Target::LinuxX64 => (Reg::Rdi, Reg::Rsi, Reg::Rdx),
    };
    enc.mov_r64_r64(Reg::R9, a0);
    enc.mov_r64_r64(Reg::R10, a1);
    enc.mov_r64_r64(Reg::R11, a2);

    enc.cmp_r64_imm32(Reg::R10, 4096);
    let jae_inv = enc.jcc_rel32(CondCode::Ae);

    let loop_top = enc.pos();
    enc.test_r64_r64(Reg::R10, Reg::R10);
    let jz_done = enc.jcc_rel32(CondCode::E);
    enc.movzx_r64_m8(Reg::Rax, Reg::R9, 0);
    enc.test_r64_r64(Reg::Rax, Reg::Rax);
    let jz_inv = enc.jcc_rel32(CondCode::E);
    enc.mov_m8_r8(Reg::R11, 0, Reg::Rax);
    enc.add_r64_imm32(Reg::R9, 1);
    enc.add_r64_imm32(Reg::R11, 1);
    enc.sub_r64_imm32(Reg::R10, 1);
    let jmp_loop = enc.jmp_rel32();
    enc.patch_rel32_local(jmp_loop, loop_top)?;

    let done = enc.pos();
    enc.patch_rel32_local(jz_done, done)?;
    enc.xor_r32_r32(Reg::Rax, Reg::Rax);
    enc.mov_m8_r8(Reg::R11, 0, Reg::Rax);
    enc.ret();

    let inv = enc.pos();
    enc.patch_rel32_local(jae_inv, inv)?;
    enc.patch_rel32_local(jz_inv, inv)?;
    enc.mov_r32_imm32(Reg::Rax, 4); // 1 + FsErr.InvalidPath(3)
    enc.ret();
    Ok(())
}

fn emit_map_fs_err(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_map_fs_err".into(), start);
    match target {
        Target::Win64 => {
            enc.sub_r64_imm32(Reg::Rsp, 40);
            let prolog_end = sym_pos(enc)?;
            let prolog_size = checked_prolog_off(prolog_end, start)?;
            let p_err = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_err,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetLastError".into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.cmp_r64_imm32(Reg::Rax, 2); // ERROR_FILE_NOT_FOUND
            let j1 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 3); // ERROR_PATH_NOT_FOUND
            let j2 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 5); // ERROR_ACCESS_DENIED
            let j3 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 80); // ERROR_FILE_EXISTS
            let j4 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 183); // ERROR_ALREADY_EXISTS
            let j5 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 123); // ERROR_INVALID_NAME
            let j6 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, 161); // ERROR_BAD_PATHNAME
            let j7 = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::Rax, 5); // IoError
            let j_end_default = enc.jmp_rel32();

            let l_not_found = enc.pos();
            enc.patch_rel32_local(j1, l_not_found)?;
            enc.patch_rel32_local(j2, l_not_found)?;
            enc.mov_r32_imm32(Reg::Rax, 1);
            let j_end1 = enc.jmp_rel32();

            let l_perm = enc.pos();
            enc.patch_rel32_local(j3, l_perm)?;
            enc.mov_r32_imm32(Reg::Rax, 2);
            let j_end2 = enc.jmp_rel32();

            let l_exists = enc.pos();
            enc.patch_rel32_local(j4, l_exists)?;
            enc.patch_rel32_local(j5, l_exists)?;
            enc.mov_r32_imm32(Reg::Rax, 3);
            let j_end3 = enc.jmp_rel32();

            let l_inv = enc.pos();
            enc.patch_rel32_local(j6, l_inv)?;
            enc.patch_rel32_local(j7, l_inv)?;
            enc.mov_r32_imm32(Reg::Rax, 4);

            let done = enc.pos();
            for j in [j_end_default, j_end1, j_end2, j_end3] {
                enc.patch_rel32_local(j, done)?;
            }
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
            // rdi = -errno
            enc.cmp_r64_imm32(Reg::Rdi, -2); // ENOENT
            let j1 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rdi, -20); // ENOTDIR
            let j2 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rdi, -13); // EACCES
            let j3 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rdi, -1); // EPERM
            let j4 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rdi, -17); // EEXIST
            let j5 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rdi, -22); // EINVAL
            let j6 = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rdi, -36); // ENAMETOOLONG
            let j7 = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::Rax, 5);
            enc.ret();

            let l1 = enc.pos();
            enc.patch_rel32_local(j1, l1)?;
            enc.patch_rel32_local(j2, l1)?;
            enc.mov_r32_imm32(Reg::Rax, 1);
            enc.ret();

            let l2 = enc.pos();
            enc.patch_rel32_local(j3, l2)?;
            enc.patch_rel32_local(j4, l2)?;
            enc.mov_r32_imm32(Reg::Rax, 2);
            enc.ret();

            let l3 = enc.pos();
            enc.patch_rel32_local(j5, l3)?;
            enc.mov_r32_imm32(Reg::Rax, 3);
            enc.ret();

            let l4 = enc.pos();
            enc.patch_rel32_local(j6, l4)?;
            enc.patch_rel32_local(j7, l4)?;
            enc.mov_r32_imm32(Reg::Rax, 4);
            enc.ret();
        }
    }
    Ok(())
}

fn emit_fs_open(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    is_write: bool,
) -> Result<(), String> {
    let name = if is_write {
        "__billet_fs_open_write"
    } else {
        "__billet_fs_open_read"
    };
    let start = sym_pos(enc)?;
    symbols.insert(name.into(), start);
    match target {
        Target::Win64 => {
            // rcx = ptr, rdx = len, r8 = out_handle_ptr
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rbp,
            });
            enc.push_r64(Reg::R12);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::R12,
            });
            enc.mov_r32_imm32(Reg::Rax, 4168); // 1*8 + 4160 = 4176 + rbp(8)+ret(8) = 4192 (16B aligned)
            let p_chk = enc.call_rel32();
            push_reloc(
                relocs,
                p_chk,
                RelocKind::TextRel32 {
                    target_sym: "__billet_chkstk".into(),
                },
            )?;
            enc.sub_r64_imm32(Reg::Rsp, 4168);
            ops.push(UnwindOp::Alloc {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                size: 4168,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            let prolog_end = sym_pos(enc)?;
            ops.push(UnwindOp::SetFpreg {
                prolog_off: checked_prolog_off(prolog_end, start)?,
            });

            enc.mov_r64_r64(Reg::R12, Reg::R8); // out_handle_ptr
            enc.lea_r64_mem(Reg::R8, Reg::Rbp, 64); // cstr buf
            let p_copy = enc.call_rel32();
            push_reloc(
                relocs,
                p_copy,
                RelocKind::TextRel32 {
                    target_sym: "__billet_copy_cstr_4096".into(),
                },
            )?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jnz_inv = enc.jcc_rel32(CondCode::Ne);

            enc.lea_r64_mem(Reg::Rcx, Reg::Rbp, 64);
            if is_write {
                enc.mov_r32_imm32(Reg::Rdx, 0x4000_0000); // GENERIC_WRITE
                enc.xor_r32_r32(Reg::R8, Reg::R8);
                enc.xor_r32_r32(Reg::R9, Reg::R9);
                enc.mov_r32_imm32(Reg::Rax, 2); // CREATE_ALWAYS
            } else {
                enc.mov_r32_imm32(Reg::Rdx, 0x8000_0000); // GENERIC_READ
                enc.mov_r32_imm32(Reg::R8, 1); // FILE_SHARE_READ
                enc.xor_r32_r32(Reg::R9, Reg::R9);
                enc.mov_r32_imm32(Reg::Rax, 3); // OPEN_EXISTING
            }
            enc.mov_mem_r64(Reg::Rsp, 32, Reg::Rax);
            enc.mov_r32_imm32(Reg::Rax, 0x80); // FILE_ATTRIBUTE_NORMAL
            enc.mov_mem_r64(Reg::Rsp, 40, Reg::Rax);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.mov_mem_r64(Reg::Rsp, 48, Reg::Rax);
            let p_cf = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_cf,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "CreateFileA".into(),
                },
            )?;
            enc.cmp_r64_imm32(Reg::Rax, -1); // INVALID_HANDLE_VALUE
            let je_err = enc.jcc_rel32(CondCode::E);
            enc.mov_mem_r64(Reg::R12, 0, Reg::Rax);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_ok = enc.jmp_rel32();

            let l_err = enc.pos();
            enc.patch_rel32_local(je_err, l_err)?;
            let p_map = enc.call_rel32();
            push_reloc(
                relocs,
                p_map,
                RelocKind::TextRel32 {
                    target_sym: "__billet_map_fs_err".into(),
                },
            )?;

            let done = enc.pos();
            enc.patch_rel32_local(jnz_inv, done)?;
            enc.patch_rel32_local(j_ok, done)?;
            enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 4168);
            enc.pop_r64(Reg::R12);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size: checked_prolog_off(prolog_end, start)?,
                stack_alloc: 4168,
                saved_regs: vec![Reg::Rbp, Reg::R12],
                ops,
            });
        }
        Target::LinuxX64 => {
            // rdi = ptr, rsi = len, rdx = out_handle_ptr
            enc.push_r64(Reg::R12);
            enc.sub_r64_imm32(Reg::Rsp, 4112); // 4112 + 8 + 8 = 4128 (16B aligned)
            enc.mov_r64_r64(Reg::R12, Reg::Rdx);
            enc.mov_r64_r64(Reg::Rdx, Reg::Rsp);
            let p_copy = enc.call_rel32();
            push_reloc(
                relocs,
                p_copy,
                RelocKind::TextRel32 {
                    target_sym: "__billet_copy_cstr_4096".into(),
                },
            )?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jnz_inv = enc.jcc_rel32(CondCode::Ne);

            enc.mov_r64_imm64(Reg::Rdi, -100); // AT_FDCWD
            enc.mov_r64_r64(Reg::Rsi, Reg::Rsp);
            if is_write {
                enc.mov_r32_imm32(Reg::Rdx, 577); // O_WRONLY | O_CREAT | O_TRUNC
                enc.mov_r32_imm32(Reg::R10, 420); // 0644
            } else {
                enc.xor_r32_r32(Reg::Rdx, Reg::Rdx); // O_RDONLY
                enc.xor_r32_r32(Reg::R10, Reg::R10);
            }
            enc.mov_r32_imm32(Reg::Rax, 257); // SYS_openat
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -4095);
            let jae_err = enc.jcc_rel32(CondCode::Ae);
            enc.mov_mem_r64(Reg::R12, 0, Reg::Rax);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_ok = enc.jmp_rel32();

            let l_err = enc.pos();
            enc.patch_rel32_local(jae_err, l_err)?;
            enc.mov_r64_r64(Reg::Rdi, Reg::Rax);
            let p_map = enc.call_rel32();
            push_reloc(
                relocs,
                p_map,
                RelocKind::TextRel32 {
                    target_sym: "__billet_map_fs_err".into(),
                },
            )?;

            let done = enc.pos();
            enc.patch_rel32_local(jnz_inv, done)?;
            enc.patch_rel32_local(j_ok, done)?;
            enc.add_r64_imm32(Reg::Rsp, 4112);
            enc.pop_r64(Reg::R12);
            enc.ret();
        }
    }
    Ok(())
}

fn emit_fs_rw(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    is_write: bool,
) -> Result<(), String> {
    let name = if is_write {
        "__billet_fs_write"
    } else {
        "__billet_fs_read"
    };
    let start = sym_pos(enc)?;
    symbols.insert(name.into(), start);
    match target {
        Target::Win64 => {
            // rcx = handle, rdx = buf_ptr, r8 = buf_len, r9 = out_n_ptr
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rbp,
            });
            enc.push_r64(Reg::R12);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::R12,
            });
            enc.sub_r64_imm32(Reg::Rsp, 72); // 8 + 72 + 8 + 8 = 96 (16B aligned)
            ops.push(UnwindOp::Alloc {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                size: 72,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            let prolog_end = sym_pos(enc)?;
            ops.push(UnwindOp::SetFpreg {
                prolog_off: checked_prolog_off(prolog_end, start)?,
            });

            enc.mov_r64_r64(Reg::R12, Reg::R9);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.mov_mem_r64(Reg::Rbp, 48, Reg::Rax); // DWORD count = 0
            enc.mov_r64_imm64(Reg::R10, 0x7FFF_FFFF_i64);
            enc.cmp_r64_r64(Reg::R8, Reg::R10);
            let jbe_ok = enc.jcc_rel32(CondCode::Be);
            enc.mov_r64_r64(Reg::R8, Reg::R10);
            let len_ok = enc.pos();
            enc.patch_rel32_local(jbe_ok, len_ok)?;
            enc.lea_r64_mem(Reg::R9, Reg::Rbp, 48);
            enc.mov_mem_r64(Reg::Rsp, 32, Reg::Rax); // lpOverlapped = NULL
            let func_name = if is_write { "WriteFile" } else { "ReadFile" };
            let p_rw = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_rw,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: func_name.into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_err = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_mem(Reg::Rax, Reg::Rbp, 48);
            enc.mov_mem_r64(Reg::R12, 0, Reg::Rax);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_ok = enc.jmp_rel32();

            let l_err = enc.pos();
            enc.patch_rel32_local(jz_err, l_err)?;
            let p_map = enc.call_rel32();
            push_reloc(
                relocs,
                p_map,
                RelocKind::TextRel32 {
                    target_sym: "__billet_map_fs_err".into(),
                },
            )?;

            let done = enc.pos();
            enc.patch_rel32_local(j_ok, done)?;
            enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 72);
            enc.pop_r64(Reg::R12);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size: checked_prolog_off(prolog_end, start)?,
                stack_alloc: 72,
                saved_regs: vec![Reg::Rbp, Reg::R12],
                ops,
            });
        }
        Target::LinuxX64 => {
            // rdi = fd, rsi = ptr, rdx = len, rcx = out_n_ptr
            // Save out_n_ptr in callee-saved R12 because `syscall` clobbers RCX and R11.
            // Pushing 1 register also 16-byte aligns RSP for any call to __billet_map_fs_err.
            enc.push_r64(Reg::R12);
            enc.mov_r64_r64(Reg::R12, Reg::Rcx);
            let retry = enc.pos();
            enc.mov_r32_imm32(Reg::Rax, u32::from(is_write)); // 0 = SYS_read, 1 = SYS_write
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -4); // EINTR
            let je_eintr = enc.jcc_rel32(CondCode::E);
            enc.patch_rel32_local(je_eintr, retry)?;
            enc.cmp_r64_imm32(Reg::Rax, -4095);
            let jae_err = enc.jcc_rel32(CondCode::Ae);
            enc.mov_mem_r64(Reg::R12, 0, Reg::Rax);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.pop_r64(Reg::R12);
            enc.ret();

            let l_err = enc.pos();
            enc.patch_rel32_local(jae_err, l_err)?;
            enc.mov_r64_r64(Reg::Rdi, Reg::Rax);
            let p_map = enc.call_rel32();
            push_reloc(
                relocs,
                p_map,
                RelocKind::TextRel32 {
                    target_sym: "__billet_map_fs_err".into(),
                },
            )?;
            enc.pop_r64(Reg::R12);
            enc.ret();
        }
    }
    Ok(())
}

fn emit_fs_close(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_fs_close".into(), start);
    match target {
        Target::Win64 => {
            enc.sub_r64_imm32(Reg::Rsp, 40);
            let prolog_end = sym_pos(enc)?;
            let prolog_size = checked_prolog_off(prolog_end, start)?;
            let p_cl = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_cl,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "CloseHandle".into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_err = enc.jcc_rel32(CondCode::E);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_ok = enc.jmp_rel32();

            let l_err = enc.pos();
            enc.patch_rel32_local(jz_err, l_err)?;
            let p_map = enc.call_rel32();
            push_reloc(
                relocs,
                p_map,
                RelocKind::TextRel32 {
                    target_sym: "__billet_map_fs_err".into(),
                },
            )?;
            let done = enc.pos();
            enc.patch_rel32_local(j_ok, done)?;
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
            enc.mov_r32_imm32(Reg::Rax, 3); // SYS_close
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -4095);
            let jae_err = enc.jcc_rel32(CondCode::Ae);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.ret();

            let l_err = enc.pos();
            enc.patch_rel32_local(jae_err, l_err)?;
            enc.sub_r64_imm32(Reg::Rsp, 8);
            enc.mov_r64_r64(Reg::Rdi, Reg::Rax);
            let p_map = enc.call_rel32();
            push_reloc(
                relocs,
                p_map,
                RelocKind::TextRel32 {
                    target_sym: "__billet_map_fs_err".into(),
                },
            )?;
            enc.add_r64_imm32(Reg::Rsp, 8);
            enc.ret();
        }
    }
    Ok(())
}

fn emit_fs_exists(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_fs_exists".into(), start);
    match target {
        Target::Win64 => {
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rbp,
            });
            enc.mov_r32_imm32(Reg::Rax, 4160);
            let p_chk = enc.call_rel32();
            push_reloc(
                relocs,
                p_chk,
                RelocKind::TextRel32 {
                    target_sym: "__billet_chkstk".into(),
                },
            )?;
            enc.sub_r64_imm32(Reg::Rsp, 4160);
            ops.push(UnwindOp::Alloc {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                size: 4160,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            let prolog_end = sym_pos(enc)?;
            ops.push(UnwindOp::SetFpreg {
                prolog_off: checked_prolog_off(prolog_end, start)?,
            });

            enc.lea_r64_mem(Reg::R8, Reg::Rbp, 48);
            let p_copy = enc.call_rel32();
            push_reloc(
                relocs,
                p_copy,
                RelocKind::TextRel32 {
                    target_sym: "__billet_copy_cstr_4096".into(),
                },
            )?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jnz_false = enc.jcc_rel32(CondCode::Ne);

            enc.lea_r64_mem(Reg::Rcx, Reg::Rbp, 48);
            let p_attr = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_attr,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetFileAttributesA".into(),
                },
            )?;
            enc.movsxd_r64_r32(Reg::Rax, Reg::Rax);
            enc.cmp_r64_imm32(Reg::Rax, -1); // INVALID_FILE_ATTRIBUTES
            let je_false = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::Rax, 1);
            let j_done = enc.jmp_rel32();

            let l_false = enc.pos();
            enc.patch_rel32_local(jnz_false, l_false)?;
            enc.patch_rel32_local(je_false, l_false)?;
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);

            let done = enc.pos();
            enc.patch_rel32_local(j_done, done)?;
            enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 4160);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size: checked_prolog_off(prolog_end, start)?,
                stack_alloc: 4160,
                saved_regs: vec![Reg::Rbp],
                ops,
            });
        }
        Target::LinuxX64 => {
            enc.sub_r64_imm32(Reg::Rsp, 4104); // 4104 + 8 = 4112 (16B aligned)
            enc.mov_r64_r64(Reg::Rdx, Reg::Rsp);
            let p_copy = enc.call_rel32();
            push_reloc(
                relocs,
                p_copy,
                RelocKind::TextRel32 {
                    target_sym: "__billet_copy_cstr_4096".into(),
                },
            )?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jnz_false = enc.jcc_rel32(CondCode::Ne);

            enc.mov_r64_imm64(Reg::Rdi, -100); // AT_FDCWD
            enc.mov_r64_r64(Reg::Rsi, Reg::Rsp);
            enc.xor_r32_r32(Reg::Rdx, Reg::Rdx); // F_OK
            enc.xor_r32_r32(Reg::R10, Reg::R10);
            enc.mov_r32_imm32(Reg::Rax, 269); // SYS_faccessat
            enc.syscall();
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jnz_err = enc.jcc_rel32(CondCode::Ne);
            enc.mov_r32_imm32(Reg::Rax, 1);
            let j_done = enc.jmp_rel32();

            let l_false = enc.pos();
            enc.patch_rel32_local(jnz_false, l_false)?;
            enc.patch_rel32_local(jnz_err, l_false)?;
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);

            let done = enc.pos();
            enc.patch_rel32_local(j_done, done)?;
            enc.add_r64_imm32(Reg::Rsp, 4104);
            enc.ret();
        }
    }
    Ok(())
}

fn emit_fs_path_op(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    is_mkdir: bool,
) -> Result<(), String> {
    let name = if is_mkdir {
        "__billet_fs_mkdir"
    } else {
        "__billet_fs_remove"
    };
    let start = sym_pos(enc)?;
    symbols.insert(name.into(), start);
    match target {
        Target::Win64 => {
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rbp,
            });
            enc.mov_r32_imm32(Reg::Rax, 4160);
            let p_chk = enc.call_rel32();
            push_reloc(
                relocs,
                p_chk,
                RelocKind::TextRel32 {
                    target_sym: "__billet_chkstk".into(),
                },
            )?;
            enc.sub_r64_imm32(Reg::Rsp, 4160);
            ops.push(UnwindOp::Alloc {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                size: 4160,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            let prolog_end = sym_pos(enc)?;
            ops.push(UnwindOp::SetFpreg {
                prolog_off: checked_prolog_off(prolog_end, start)?,
            });

            enc.lea_r64_mem(Reg::R8, Reg::Rbp, 48);
            let p_copy = enc.call_rel32();
            push_reloc(
                relocs,
                p_copy,
                RelocKind::TextRel32 {
                    target_sym: "__billet_copy_cstr_4096".into(),
                },
            )?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jnz_inv = enc.jcc_rel32(CondCode::Ne);

            enc.lea_r64_mem(Reg::Rcx, Reg::Rbp, 48);
            if is_mkdir {
                enc.xor_r32_r32(Reg::Rdx, Reg::Rdx);
            }
            let func_name = if is_mkdir {
                "CreateDirectoryA"
            } else {
                "DeleteFileA"
            };
            let p_op = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_op,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: func_name.into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_err = enc.jcc_rel32(CondCode::E);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_ok = enc.jmp_rel32();

            let l_err = enc.pos();
            enc.patch_rel32_local(jz_err, l_err)?;
            let p_map = enc.call_rel32();
            push_reloc(
                relocs,
                p_map,
                RelocKind::TextRel32 {
                    target_sym: "__billet_map_fs_err".into(),
                },
            )?;

            let done = enc.pos();
            enc.patch_rel32_local(jnz_inv, done)?;
            enc.patch_rel32_local(j_ok, done)?;
            enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 4160);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size: checked_prolog_off(prolog_end, start)?,
                stack_alloc: 4160,
                saved_regs: vec![Reg::Rbp],
                ops,
            });
        }
        Target::LinuxX64 => {
            enc.sub_r64_imm32(Reg::Rsp, 4104);
            enc.mov_r64_r64(Reg::Rdx, Reg::Rsp);
            let p_copy = enc.call_rel32();
            push_reloc(
                relocs,
                p_copy,
                RelocKind::TextRel32 {
                    target_sym: "__billet_copy_cstr_4096".into(),
                },
            )?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jnz_inv = enc.jcc_rel32(CondCode::Ne);

            enc.mov_r64_imm64(Reg::Rdi, -100); // AT_FDCWD
            enc.mov_r64_r64(Reg::Rsi, Reg::Rsp);
            if is_mkdir {
                enc.mov_r32_imm32(Reg::Rdx, 493); // 0755
                enc.mov_r32_imm32(Reg::Rax, 258); // SYS_mkdirat
            } else {
                enc.xor_r32_r32(Reg::Rdx, Reg::Rdx);
                enc.mov_r32_imm32(Reg::Rax, 263); // SYS_unlinkat
            }
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -4095);
            let jae_err = enc.jcc_rel32(CondCode::Ae);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let j_ok = enc.jmp_rel32();

            let l_err = enc.pos();
            enc.patch_rel32_local(jae_err, l_err)?;
            enc.mov_r64_r64(Reg::Rdi, Reg::Rax);
            let p_map = enc.call_rel32();
            push_reloc(
                relocs,
                p_map,
                RelocKind::TextRel32 {
                    target_sym: "__billet_map_fs_err".into(),
                },
            )?;

            let done = enc.pos();
            enc.patch_rel32_local(jnz_inv, done)?;
            enc.patch_rel32_local(j_ok, done)?;
            enc.add_r64_imm32(Reg::Rsp, 4104);
            enc.ret();
        }
    }
    Ok(())
}
