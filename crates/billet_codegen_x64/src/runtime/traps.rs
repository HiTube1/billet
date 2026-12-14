use crate::encode::{CondCode, Encoder, Reg};
use crate::runtime::{checked_prolog_off, push_reloc, sym_pos, RuntimeRodata};
use crate::{Reloc, RelocKind, Target, UnwindOp, UnwindRecord};
use std::collections::BTreeMap;

pub(super) fn emit_all_traps(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    rt_ro: &RuntimeRodata,
) -> Result<(), String> {
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        pdata,
        "__billet_trap_abort",
        rt_ro,
        rt_ro.trap_abort,
    )?;
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        pdata,
        "__billet_trap_div_zero",
        rt_ro,
        rt_ro.trap_div_zero,
    )?;
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        pdata,
        "__billet_trap_div_overflow",
        rt_ro,
        rt_ro.trap_div_overflow,
    )?;
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        pdata,
        "__billet_trap_bounds",
        rt_ro,
        rt_ro.trap_bounds,
    )?;
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        pdata,
        "__billet_trap_shift_oob",
        rt_ro,
        rt_ro.trap_shift_oob,
    )?;
    Ok(())
}

/// Emits a non-returning trap helper taking `(loc_ptr, loc_len)` in `(a0, a1)`.
/// Prints:
/// - `billet runtime trap at <loc>: <reason>\n` when `loc_len != 0`
/// - `billet runtime trap: <reason>\n` when `loc_len == 0`
///
/// Then exits immediately with code 101.
#[allow(clippy::too_many_arguments)]
fn emit_trap_helper(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    sym_name: &str,
    rt_ro: &RuntimeRodata,
    reason: (u32, u32),
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert(sym_name.to_owned(), start);
    let mut win64_prolog_size = 0u8;
    let (a0, a1, a2) = match target {
        Target::Win64 => {
            enc.sub_r64_imm32(Reg::Rsp, 40);
            win64_prolog_size = checked_prolog_off(sym_pos(enc)?, start)?;
            (Reg::Rcx, Reg::Rdx, Reg::R8)
        }
        Target::LinuxX64 => {
            enc.and_r64_imm32(Reg::Rsp, -16);
            (Reg::Rdi, Reg::Rsi, Reg::Rdx)
        }
    };

    // Save loc_ptr in R12 and loc_len in R13 (helper never returns)
    enc.mov_r64_r64(Reg::R12, a0);
    enc.mov_r64_r64(Reg::R13, a1);

    enc.test_r64_r64(Reg::R13, Reg::R13);
    let jz_no_loc = enc.jcc_rel32(CondCode::E);

    // Has location: print "billet runtime trap at " + loc + ": "
    emit_write_rodata(enc, relocs, a0, a1, a2, rt_ro.trap_prefix_at)?;
    enc.mov_r32_imm32(a0, 1);
    enc.mov_r64_r64(a1, Reg::R12);
    enc.mov_r64_r64(a2, Reg::R13);
    let p_loc = enc.call_rel32();
    push_reloc(
        relocs,
        p_loc,
        RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    )?;
    emit_write_rodata(enc, relocs, a0, a1, a2, rt_ro.trap_colon_space)?;
    let jmp_reason = enc.jmp_rel32();

    // No location: print "billet runtime trap: "
    let no_loc_pos = enc.pos();
    enc.patch_rel32_local(jz_no_loc, no_loc_pos)?;
    emit_write_rodata(enc, relocs, a0, a1, a2, rt_ro.trap_prefix_no_loc)?;

    let reason_pos = enc.pos();
    enc.patch_rel32_local(jmp_reason, reason_pos)?;
    emit_write_rodata(enc, relocs, a0, a1, a2, reason)?;

    match target {
        Target::Win64 => {
            enc.mov_r32_imm32(Reg::Rcx, 101);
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
                prolog_size: win64_prolog_size,
                stack_alloc: 40,
                saved_regs: Vec::new(),
                ops: vec![UnwindOp::Alloc {
                    prolog_off: win64_prolog_size,
                    size: 40,
                }],
            });
        }
        Target::LinuxX64 => {
            enc.mov_r32_imm32(Reg::Rdi, 101);
            enc.mov_r32_imm32(Reg::Rax, 60);
            enc.syscall();
            enc.ud2();
        }
    }
    Ok(())
}

fn emit_write_rodata(
    enc: &mut Encoder,
    relocs: &mut Vec<Reloc>,
    a0: Reg,
    a1: Reg,
    a2: Reg,
    blob: (u32, u32),
) -> Result<(), String> {
    enc.mov_r32_imm32(a0, 1); // stderr = true
    let p_msg = enc.lea_r64_rip_rel32(a1);
    push_reloc(
        relocs,
        p_msg,
        RelocKind::RodataRipRel32 { rodata_off: blob.0 },
    )?;
    enc.mov_r32_imm32(a2, blob.1);
    let p_wr = enc.call_rel32();
    push_reloc(
        relocs,
        p_wr,
        RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    )?;
    Ok(())
}
