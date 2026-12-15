use crate::{ObjModule, RelocKind, UnwindOp};
use std::fmt::Write;

/// Formats an `ObjModule` into a readable x86-64 disassembly/object listing for `--emit-asm`.
#[must_use]
pub fn format_asm(obj: &ObjModule) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "; billet x86-64 object listing (target={:?}, entry={}, .text={}B, .rodata={}B)",
        obj.target,
        obj.entry_sym,
        obj.text.len(),
        obj.rodata.len()
    );

    let mut syms: Vec<(u32, &str)> = obj
        .symbols
        .iter()
        .map(|(name, &off)| (off, name.as_str()))
        .collect();
    syms.sort_by_key(|&(off, name)| (off, name));

    for (idx, &(start, name)) in syms.iter().enumerate() {
        let end = syms
            .get(idx + 1)
            .map_or(u32::try_from(obj.text.len()).unwrap_or(start), |&(n, _)| n);
        let Ok(s) = usize::try_from(start) else {
            continue;
        };
        let e = usize::try_from(end).map_or(obj.text.len(), |v| v.min(obj.text.len()));
        let _ = writeln!(
            out,
            "\n{name}: ; 0x{start:04X}..0x{end:04X} ({} bytes)",
            e.saturating_sub(s)
        );

        let mut off = s;
        while off < e {
            let row_end = (off + 16).min(e);
            let _ = write!(out, "  {off:04X}: ");
            if let Some(slice) = obj.text.get(off..row_end) {
                for b in slice {
                    let _ = write!(out, "{b:02X} ");
                }
            }
            out.push('\n');
            off = row_end;
        }

        for rel in &obj.relocs {
            if rel.patch_off >= start && rel.patch_off < end {
                match &rel.kind {
                    RelocKind::TextRel32 { target_sym } => {
                        let _ = writeln!(
                            out,
                            "  ; reloc @ 0x{:04X}: TextRel32 -> {target_sym}",
                            rel.patch_off
                        );
                    }
                    RelocKind::RodataRipRel32 { rodata_off } => {
                        let _ = writeln!(
                            out,
                            "  ; reloc @ 0x{:04X}: RodataRipRel32 -> .rodata+0x{rodata_off:X}",
                            rel.patch_off
                        );
                    }
                    RelocKind::BssRipRel32 { bss_off } => {
                        let _ = writeln!(
                            out,
                            "  ; reloc @ 0x{:04X}: BssRipRel32 -> .bss+0x{bss_off:X}",
                            rel.patch_off
                        );
                    }
                    RelocKind::Win64ImportRipRel32 { dll, func } => {
                        let _ = writeln!(
                            out,
                            "  ; reloc @ 0x{:04X}: Win64Import -> {dll}!{func}",
                            rel.patch_off
                        );
                    }
                    RelocKind::LinuxPltRel32 { lib, func } => {
                        let _ = writeln!(
                            out,
                            "  ; reloc @ 0x{:04X}: LinuxPltRel32 -> {lib}!{func}",
                            rel.patch_off
                        );
                    }
                }
            }
        }
    }

    if !obj.pdata.is_empty() {
        out.push_str("\n; Win64 .pdata / UNWIND_INFO:\n");
        for rec in &obj.pdata {
            let _ = writeln!(
                out,
                "  0x{:04X}..0x{:04X} prolog={}B alloc={}B ops={}",
                rec.start,
                rec.end,
                rec.prolog_size,
                rec.stack_alloc,
                rec.ops.len()
            );
            for op in &rec.ops {
                match op {
                    UnwindOp::PushNonvol { prolog_off, reg } => {
                        let _ = writeln!(out, "    +0x{prolog_off:02X}: UWOP_PUSH_NONVOL({reg:?})");
                    }
                    UnwindOp::SetFpreg { prolog_off } => {
                        let _ = writeln!(out, "    +0x{prolog_off:02X}: UWOP_SET_FPREG(RBP)");
                    }
                    UnwindOp::Alloc { prolog_off, size } => {
                        let _ = writeln!(out, "    +0x{prolog_off:02X}: UWOP_ALLOC({size}B)");
                    }
                }
            }
        }
    }

    out
}
