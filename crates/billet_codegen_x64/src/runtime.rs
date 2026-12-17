mod float;
mod fs;
mod io;
mod mem;
mod os;
mod traps;

use crate::encode::{CondCode, Encoder, Reg};
use crate::{EmitKind, Reloc, RelocKind, Target, UnwindRecord};
use std::collections::BTreeMap;

pub struct RuntimeRodata {
    pub true_off: u32,
    pub false_off: u32,
    pub nl_off: u32,
    pub nan_off: u32,
    pub inf_off: u32,
    pub minus_off: u32,
    pub dot_off: u32,
    pub zero_dot_zero_off: u32,
    pub e_plus_off: u32,
    pub e_minus_off: u32,
    pub trap_prefix_at: (u32, u32),
    pub trap_prefix_no_loc: (u32, u32),
    pub trap_colon_space: (u32, u32),
    pub trap_div_zero: (u32, u32),
    pub trap_div_overflow: (u32, u32),
    pub trap_bounds: (u32, u32),
    pub trap_shift_oob: (u32, u32),
    pub trap_abort: (u32, u32),
}

fn push_rodata(rodata: &mut Vec<u8>, s: &[u8]) -> Result<(u32, u32), String> {
    let off = u32::try_from(rodata.len()).map_err(|_| "rodata offset overflow".to_owned())?;
    rodata.extend_from_slice(s);
    let len = u32::try_from(s.len()).map_err(|_| "rodata length overflow".to_owned())?;
    Ok((off, len))
}

pub fn emit_runtime_rodata(rodata: &mut Vec<u8>) -> Result<RuntimeRodata, String> {
    let (true_off, _) = push_rodata(rodata, b"true")?;
    let (false_off, _) = push_rodata(rodata, b"false")?;
    let (nl_off, _) = push_rodata(rodata, b"\n")?;
    let (nan_off, _) = push_rodata(rodata, b"NaN")?;
    let (inf_off, _) = push_rodata(rodata, b"Inf")?;
    let (minus_off, _) = push_rodata(rodata, b"-")?;
    let (dot_off, _) = push_rodata(rodata, b".")?;
    let (zero_dot_zero_off, _) = push_rodata(rodata, b"0.0")?;
    let (e_plus_off, _) = push_rodata(rodata, b"e+")?;
    let (e_minus_off, _) = push_rodata(rodata, b"e-")?;
    let trap_prefix_at = push_rodata(rodata, b"billet runtime trap at ")?;
    let trap_prefix_no_loc = push_rodata(rodata, b"billet runtime trap: ")?;
    let trap_colon_space = push_rodata(rodata, b": ")?;
    let trap_div_zero = push_rodata(rodata, b"integer division or modulo by zero\n")?;
    let trap_div_overflow = push_rodata(rodata, b"signed integer division overflow\n")?;
    let trap_bounds = push_rodata(rodata, b"slice index out of bounds\n")?;
    let trap_shift_oob = push_rodata(rodata, b"shift count out of range (>= bit width)\n")?;
    let trap_abort = push_rodata(rodata, b"explicit trap\n")?;
    Ok(RuntimeRodata {
        true_off,
        false_off,
        nl_off,
        nan_off,
        inf_off,
        minus_off,
        dot_off,
        zero_dot_zero_off,
        e_plus_off,
        e_minus_off,
        trap_prefix_at,
        trap_prefix_no_loc,
        trap_colon_space,
        trap_div_zero,
        trap_div_overflow,
        trap_bounds,
        trap_shift_oob,
        trap_abort,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn emit_runtime_helpers(
    target: Target,
    emit_kind: EmitKind,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    rt_ro: &RuntimeRodata,
    entry_fn_name: &str,
) -> Result<(), String> {
    match (emit_kind, target) {
        (EmitKind::Executable, _) => {
            emit_start(target, enc, symbols, relocs, pdata, entry_fn_name)?;
        }
        (EmitKind::SharedLib, Target::Win64) => {
            let start = sym_pos(enc)?;
            symbols.insert("DllMain".to_owned(), start);
            enc.mov_r32_imm32(Reg::Rax, 1);
            enc.ret();
        }
        (EmitKind::SharedLib, Target::LinuxX64) => {}
    }
    emit_os_exit(target, enc, symbols, relocs, pdata)?;
    if target == Target::Win64 {
        emit_chkstk(enc, symbols)?;
    }
    traps::emit_all_traps(target, enc, symbols, relocs, pdata, rt_ro)?;
    io::emit_write_bytes(target, enc, symbols, relocs, pdata)?;
    io::emit_read_bytes(target, enc, symbols, relocs, pdata)?;
    io::emit_write_int(target, enc, symbols, relocs, pdata)?;
    float::emit_write_float(target, enc, symbols, relocs, pdata, rt_ro)?;
    io::emit_write_bool(target, enc, symbols, relocs, rt_ro)?;
    io::emit_write_newline(target, enc, symbols, relocs, rt_ro)?;
    mem::emit_mem_zero(target, enc, symbols, pdata)?;
    mem::emit_mem_copy(target, enc, symbols, pdata)?;
    mem::emit_mem_eq(target, enc, symbols)?;
    fs::emit_all_fs(target, enc, symbols, relocs, pdata)?;
    os::emit_all_os(target, enc, symbols, relocs, pdata)?;
    Ok(())
}

pub(crate) fn sym_pos(enc: &Encoder) -> Result<u32, String> {
    u32::try_from(enc.pos()).map_err(|_| "code section offset overflow".to_owned())
}

pub(crate) fn checked_prolog_off(pos: u32, start: u32) -> Result<u8, String> {
    let delta = pos
        .checked_sub(start)
        .ok_or_else(|| "prolog offset underflow".to_owned())?;
    u8::try_from(delta).map_err(|_| "Win64 prolog exceeds 255 bytes".to_owned())
}

pub(crate) fn push_reloc(
    relocs: &mut Vec<Reloc>,
    patch_off: usize,
    kind: RelocKind,
) -> Result<(), String> {
    let off = u32::try_from(patch_off).map_err(|_| "relocation offset overflow".to_owned())?;
    relocs.push(Reloc {
        patch_off: off,
        kind,
    });
    Ok(())
}

fn emit_start(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    entry_fn_name: &str,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("_start".into(), start);
    match target {
        Target::Win64 => {
            enc.sub_r64_imm32(Reg::Rsp, 40);
            let prolog_end = sym_pos(enc)?;
            let prolog_size = checked_prolog_off(prolog_end, start)?;
            enc.cld();
            let call_patch = enc.call_rel32();
            push_reloc(
                relocs,
                call_patch,
                RelocKind::TextRel32 {
                    target_sym: entry_fn_name.to_owned(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rcx, Reg::Rax);
            let exit_patch = enc.call_rip_rel32();
            push_reloc(
                relocs,
                exit_patch,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "ExitProcess".into(),
                },
            )?;
            enc.ud2();
            let end_off = sym_pos(enc)?;
            pdata.push(UnwindRecord {
                start,
                end: end_off,
                prolog_size,
                stack_alloc: 40,
                saved_regs: Vec::new(),
                ops: vec![crate::UnwindOp::Alloc {
                    prolog_off: prolog_size,
                    size: 40,
                }],
            });
        }
        Target::LinuxX64 => {
            // Capture initial argc, argv, envp from rsp before 16-byte stack alignment
            enc.mov_r64_mem(Reg::Rax, Reg::Rsp, 0); // argc
            enc.lea_r64_mem(Reg::Rbx, Reg::Rsp, 8); // argv
            enc.mov_r64_r64(Reg::Rcx, Reg::Rax);
            enc.add_r64_imm32(Reg::Rcx, 1);
            enc.mov_r32_imm32(Reg::Rdx, 8);
            enc.imul_r64_r64(Reg::Rcx, Reg::Rdx);
            enc.add_r64_r64(Reg::Rcx, Reg::Rbx); // envp = argv + (argc + 1) * 8
            let bss_patch = enc.lea_r64_rip_rel32(Reg::R8);
            push_reloc(relocs, bss_patch, RelocKind::BssRipRel32 { bss_off: 0 })?;
            enc.mov_mem_r64(Reg::R8, 0, Reg::Rax);
            enc.mov_mem_r64(Reg::R8, 8, Reg::Rbx);
            enc.mov_mem_r64(Reg::R8, 16, Reg::Rcx);

            enc.cld();
            enc.and_r64_imm32(Reg::Rsp, -16);
            let call_patch = enc.call_rel32();
            push_reloc(
                relocs,
                call_patch,
                RelocKind::TextRel32 {
                    target_sym: entry_fn_name.to_owned(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rdi, Reg::Rax);
            enc.mov_r32_imm32(Reg::Rax, 60);
            enc.syscall();
            enc.ud2();
        }
    }
    Ok(())
}

fn emit_os_exit(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_os_exit".into(), start);
    match target {
        Target::Win64 => {
            enc.sub_r64_imm32(Reg::Rsp, 40);
            let prolog_end = sym_pos(enc)?;
            let prolog_size = checked_prolog_off(prolog_end, start)?;
            let patch = enc.call_rip_rel32();
            push_reloc(
                relocs,
                patch,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "ExitProcess".into(),
                },
            )?;
            enc.ud2();
            let end_off = sym_pos(enc)?;
            pdata.push(UnwindRecord {
                start,
                end: end_off,
                prolog_size,
                stack_alloc: 40,
                saved_regs: Vec::new(),
                ops: vec![crate::UnwindOp::Alloc {
                    prolog_off: prolog_size,
                    size: 40,
                }],
            });
        }
        Target::LinuxX64 => {
            enc.mov_r32_imm32(Reg::Rax, 60);
            enc.syscall();
            enc.ud2();
        }
    }
    Ok(())
}

/// Out-of-line Win64 stack probe helper (`__billet_chkstk`).
///
/// Input: `RAX` = bytes to allocate.
/// Touches each 4096-byte guard page using volatile `R10`/`R11` without modifying `RSP`,
/// `RAX`, or any argument registers (`RCX`, `RDX`, `R8`, `R9`, `XMM0..3`).
fn emit_chkstk(enc: &mut Encoder, symbols: &mut BTreeMap<String, u32>) -> Result<(), String> {
    while !enc.pos().is_multiple_of(16) {
        enc.nop();
    }
    symbols.insert("__billet_chkstk".into(), sym_pos(enc)?);
    enc.lea_r64_mem(Reg::R10, Reg::Rsp, 8);
    enc.mov_r64_r64(Reg::R11, Reg::Rax);
    let probe_loop = enc.pos();
    enc.cmp_r64_imm32(Reg::R11, 4096);
    let jbe_last = enc.jcc_rel32(CondCode::Be);
    enc.sub_r64_imm32(Reg::R10, 4096);
    enc.test_mem_r64(Reg::R10, 0, Reg::R10);
    enc.sub_r64_imm32(Reg::R11, 4096);
    let jmp_loop = enc.jmp_rel32();
    enc.patch_rel32_local(jmp_loop, probe_loop)?;
    let last_pos = enc.pos();
    enc.patch_rel32_local(jbe_last, last_pos)?;
    enc.sub_r64_r64(Reg::R10, Reg::R11);
    enc.test_mem_r64(Reg::R10, 0, Reg::R10);
    enc.ret();
    Ok(())
}

// Linux preserves the openat arguments in RDI, RSI, RDX and R10 across syscall.
fn emit_openat(enc: &mut Encoder) -> Result<(), String> {
    let retry = enc.pos();
    enc.mov_r32_imm32(Reg::Rax, 257);
    enc.syscall();
    enc.cmp_r64_imm32(Reg::Rax, -4);
    let interrupted = enc.jcc_rel32(CondCode::E);
    enc.patch_rel32_local(interrupted, retry)
}

#[cfg(test)]
mod v024_tests {
    use super::*;
    #[test]
    fn v024_bug2_win64_virtualalloc_null_maps_to_io_error() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut enc = Encoder::new();
        let mut relocs = Vec::new();
        let mut unwind = Vec::new();
        os::emit_all_os(
            Target::Win64,
            &mut enc,
            &mut BTreeMap::new(),
            &mut relocs,
            &mut unwind,
        )?;
        let mut count = 0;
        for r in relocs {
            if matches!(r.kind,RelocKind::Win64ImportRipRel32{ref func,..} if func=="VirtualAlloc")
            {
                count += 1;
                let pos = usize::try_from(r.patch_off)? + 4;
                assert_eq!(
                    enc.buf.get(pos..pos + 5),
                    Some([0x48, 0x85, 0xc0, 0x0f, 0x84].as_slice())
                );
                let disp = i32::from_le_bytes(
                    enc.buf
                        .get(pos + 5..pos + 9)
                        .ok_or("missing branch")?
                        .try_into()?,
                );
                let dst = pos + 9 + usize::try_from(disp)?;
                assert_eq!(
                    enc.buf.get(dst..dst + 5),
                    Some([0xb8, 4, 0, 0, 0].as_slice())
                );
            }
        }
        assert_eq!(count, 2);
        Ok(())
    }
    #[test]
    fn v024_bug18_linux_openat_eintr_retry() -> Result<(), Box<dyn std::error::Error>> {
        let mut enc = Encoder::new();
        for emit in [os::emit_all_os, fs::emit_all_fs] {
            emit(
                Target::LinuxX64,
                &mut enc,
                &mut BTreeMap::new(),
                &mut Vec::new(),
                &mut Vec::new(),
            )?;
        }
        // mov eax,257 / syscall / cmp rax,-4 / je back to mov
        let retry = [
            0xb8, 1, 1, 0, 0, 0x0f, 5, 0x48, 0x83, 0xf8, 0xfc, 0x0f, 0x84, 0xef, 0xff, 0xff, 0xff,
        ];
        assert_eq!(
            enc.buf.windows(retry.len()).filter(|w| *w == retry).count(),
            5
        );
        Ok(())
    }
}
