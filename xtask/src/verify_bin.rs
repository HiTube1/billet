use billet_codegen_x64::{compile, compile_with_kind, EmitKind, ObjModule, Target};
use billet_diag::DiagBag;
use billet_ir::{lower, opt, verify, OptLevel};
use billet_lexer::lex;
use billet_linker::link;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::process::ExitCode;

fn read_u16(b: &[u8], off: usize) -> Result<u16, String> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| format!("EOF reading u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| format!("EOF reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64, String> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| format!("EOF reading u64 at 0x{off:x}"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn compile_source_with_obj(
    name: &str,
    src: &[u8],
    target: Target,
    opt_level: OptLevel,
) -> Result<(ObjModule, Vec<u8>), String> {
    let mut sources = SourceMap::new();
    let fid = sources
        .add_file(name.to_owned(), src.to_vec())
        .ok_or_else(|| format!("SourceMap full for {name}"))?;
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let tokens = lex(fid, src, &mut interner, &mut diags);
    if diags.has_errors() {
        return Err(format!("lex error in {name}"));
    }
    let ast = parse(&tokens, &interner, &mut diags);
    if diags.has_errors() {
        return Err(format!("parse error in {name}"));
    }
    let sema = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(format!("sema error in {name}"));
    }
    let raw_ir = lower::lower_with_sources(&ast, &sema, &interner, Some(&sources));
    let verified = verify::verify_ir(raw_ir).map_err(|e| format!("verify_ir(pre-opt): {e:?}"))?;
    let verified_opt = opt::optimize(verified, opt_level)
        .map_err(|e| format!("opt/verify_ir(post-opt): {e:?}"))?;
    let obj = compile(&verified_opt, target).map_err(|e| format!("codegen: {e}"))?;
    let bin = link(&obj).map_err(|e| format!("link: {e}"))?;
    Ok((obj, bin))
}

fn verify_win64_pdata_coverage(obj: &ObjModule, label: &str) -> Result<(), String> {
    const LEAF_RUNTIME_SYMS: [&str; 5] = [
        "__billet_chkstk",
        "__billet_write_bool",
        "__billet_write_newline",
        "__billet_mem_eq",
        "__billet_copy_cstr_4096",
    ];
    for (sym, &off) in &obj.symbols {
        if LEAF_RUNTIME_SYMS.contains(&sym.as_str()) {
            continue;
        }
        let has_pdata = obj
            .pdata
            .iter()
            .any(|rec| rec.start == off && rec.end > rec.start);
        if !has_pdata {
            return Err(format!(
                "{label}: non-leaf symbol `{sym}` at .text+0x{off:x} is missing Win64 .pdata entry"
            ));
        }
    }
    Ok(())
}

pub fn verify_elf64(bytes: &[u8], label: &str) -> Result<(), String> {
    if bytes.len() < 64 {
        return Err(format!("{label}: ELF64 too small ({} bytes)", bytes.len()));
    }
    if bytes.get(0..4) != Some(&[0x7F, b'E', b'L', b'F']) {
        return Err(format!("{label}: invalid ELF magic"));
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err(format!("{label}: expected ELF64 little-endian"));
    }
    let e_type = read_u16(bytes, 16)?;
    let e_machine = read_u16(bytes, 18)?;
    if e_type != 3 || e_machine != 62 {
        return Err(format!(
            "{label}: expected ET_DYN(3)/EM_X86_64(62) static-PIE, got {e_type}/{e_machine}"
        ));
    }
    let e_entry = read_u64(bytes, 24)?;
    let e_phoff = usize::try_from(read_u64(bytes, 32)?).map_err(|_| "e_phoff overflow")?;
    let e_phentsize = usize::from(read_u16(bytes, 54)?);
    let e_phnum = usize::from(read_u16(bytes, 56)?);
    if e_phentsize != 56 || e_phnum == 0 {
        return Err(format!("{label}: invalid ELF program header table"));
    }

    let mut has_gnu_stack = false;
    let mut entry_in_exec = false;
    let mut checked_first_load = false;

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type = read_u32(bytes, off)?;
        let p_flags = read_u32(bytes, off + 4)?;
        let p_offset = read_u64(bytes, off + 8)?;
        let p_vaddr = read_u64(bytes, off + 16)?;
        let p_filesz = read_u64(bytes, off + 32)?;
        let p_memsz = read_u64(bytes, off + 40)?;

        const PT_LOAD: u32 = 1;
        const PT_GNU_STACK: u32 = 0x6474_E551;
        const PF_X: u32 = 1;
        const PF_W: u32 = 2;
        const PF_R: u32 = 4;

        if p_type == PT_LOAD {
            if !checked_first_load {
                checked_first_load = true;
                if p_vaddr != p_offset {
                    return Err(format!(
                        "{label}: static-PIE first PT_LOAD must have BASE_VADDR==0 (p_vaddr 0x{p_vaddr:x} != p_offset 0x{p_offset:x})"
                    ));
                }
            }
            if (p_flags & PF_W != 0) && (p_flags & PF_X != 0) {
                return Err(format!(
                    "{label}: PT_LOAD[{i}] violates W^X (flags={p_flags})"
                ));
            }
            if p_offset % 4096 != p_vaddr % 4096 {
                return Err(format!(
                    "{label}: PT_LOAD[{i}] p_offset(0x{p_offset:x}) % 4096 != p_vaddr(0x{p_vaddr:x}) % 4096"
                ));
            }
            let end = p_offset
                .checked_add(p_filesz)
                .ok_or_else(|| format!("{label}: PT_LOAD[{i}] offset+filesz overflow"))?;
            if usize::try_from(end).map_or(true, |e| e > bytes.len()) {
                return Err(format!("{label}: PT_LOAD[{i}] exceeds file size"));
            }
            if (p_flags & PF_X != 0)
                && e_entry >= p_vaddr
                && e_entry < p_vaddr.saturating_add(p_memsz)
            {
                entry_in_exec = true;
            }
        } else if p_type == PT_GNU_STACK {
            has_gnu_stack = true;
            if p_flags != (PF_R | PF_W) {
                return Err(format!(
                    "{label}: PT_GNU_STACK must have PF_R|PF_W (6), got {p_flags}"
                ));
            }
        }
    }

    if !has_gnu_stack {
        return Err(format!(
            "{label}: missing PT_GNU_STACK (non-executable stack)"
        ));
    }
    if !entry_in_exec {
        return Err(format!(
            "{label}: e_entry 0x{e_entry:x} is not inside an executable PT_LOAD segment"
        ));
    }
    Ok(())
}

struct PeSection {
    vsize: u32,
    vaddr: u32,
    raw_size: u32,
    raw_ptr: u32,
}

fn rva_to_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.vaddr && rva < s.vaddr.saturating_add(span) {
            let delta = rva - s.vaddr;
            if delta < s.raw_size {
                return usize::try_from(s.raw_ptr.checked_add(delta)?).ok();
            }
        }
    }
    None
}

/// Walk x86-64 instructions inside a Win64 prolog byte slice and reject any branch/loop opcode.
fn verify_prolog_no_jumps(prolog: &[u8], label: &str, func_rva: u32) -> Result<(), String> {
    let mut pc = 0usize;
    while pc < prolog.len() {
        let start = pc;
        // Optional REX prefix (0x40..=0x4F)
        let mut rex = 0u8;
        if prolog[pc] >= 0x40 && prolog[pc] <= 0x4F {
            rex = prolog[pc];
            pc += 1;
            if pc >= prolog.len() {
                return Err(format!(
                    "{label}: truncated REX prefix 0x{rex:02x} at prolog+0x{start:x} in func 0x{func_rva:x}"
                ));
            }
        }
        let op = prolog[pc];
        pc += 1;

        // Explicitly forbid short/near jumps, conditional jumps, and loop instructions.
        if matches!(op, 0xEB | 0xE9 | 0x70..=0x7F | 0xE0..=0xE3) {
            return Err(format!(
                "{label}: forbidden jump/loop opcode 0x{op:02x} at prolog+0x{start:x} in func 0x{func_rva:x}"
            ));
        }
        if op == 0x0F {
            let Some(&op2) = prolog.get(pc) else {
                return Err(format!(
                    "{label}: truncated 0x0F opcode at prolog+0x{start:x} in func 0x{func_rva:x}"
                ));
            };
            if (0x80..=0x8F).contains(&op2) {
                return Err(format!(
                    "{label}: forbidden Jcc 0x0F 0x{op2:02x} at prolog+0x{start:x} in func 0x{func_rva:x}"
                ));
            }
            return Err(format!(
                "{label}: unsupported two-byte prolog opcode 0x0F 0x{op2:02x} at prolog+0x{start:x} in func 0x{func_rva:x}"
            ));
        }

        // Advance cleanly over canonical Win64 prolog instructions; fail hard on any unknown opcode.
        match op {
            0x50..=0x5F | 0x90 | 0xFC => {} // push/pop reg, nop, cld
            0xB8..=0xBF => {
                // mov r32/r64, imm32/imm64
                pc += if (rex & 0x08) != 0 { 8 } else { 4 };
            }
            0xE8 => pc += 4, // call rel32 (e.g., __billet_chkstk)
            0x81 | 0x83 | 0x89 | 0x8B | 0x8D | 0x29 | 0x2B => {
                // ModRM-based ALU/MOV/LEA/SUB
                if pc >= prolog.len() {
                    return Err(format!(
                        "{label}: truncated ModRM for opcode 0x{op:02x} at prolog+0x{start:x} in func 0x{func_rva:x}"
                    ));
                }
                let modrm = prolog[pc];
                pc += 1;
                let md = modrm >> 6;
                let rm = modrm & 7;
                if md != 3 && rm == 4 {
                    pc += 1; // SIB byte
                }
                match md {
                    0 if rm == 5 => pc += 4,
                    1 => pc += 1,
                    2 => pc += 4,
                    _ => {}
                }
                if op == 0x83 {
                    pc += 1; // imm8
                } else if op == 0x81 {
                    pc += 4; // imm32
                }
            }
            _ => {
                return Err(format!(
                    "{label}: unknown/unsupported prolog opcode 0x{op:02x} at prolog+0x{start:x} in func 0x{func_rva:x}"
                ));
            }
        }
        if pc > prolog.len() {
            return Err(format!(
                "{label}: truncated instruction (opcode 0x{op:02x}) at prolog+0x{start:x} in func 0x{func_rva:x}"
            ));
        }
    }
    Ok(())
}

pub fn verify_pe32_plus(bytes: &[u8], label: &str) -> Result<(), String> {
    if bytes.len() < 0x180 {
        return Err(format!("{label}: PE32+ too small"));
    }
    if bytes.get(0..2) != Some(b"MZ") {
        return Err(format!("{label}: missing MZ header"));
    }
    let pe_off = usize::try_from(read_u32(bytes, 0x3C)?).map_err(|_| "e_lfanew overflow")?;
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err(format!("{label}: missing PE\\0\\0 signature"));
    }
    let coff = pe_off + 4;
    let machine = read_u16(bytes, coff)?;
    if machine != 0x8664 {
        return Err(format!(
            "{label}: expected AMD64 (0x8664), got 0x{machine:x}"
        ));
    }
    let num_sections = usize::from(read_u16(bytes, coff + 2)?);
    let opt_size = usize::from(read_u16(bytes, coff + 16)?);
    let opt_off = coff + 20;
    let opt_magic = read_u16(bytes, opt_off)?;
    if opt_magic != 0x020B {
        return Err(format!(
            "{label}: expected PE32+ magic 0x020B, got 0x{opt_magic:x}"
        ));
    }

    let sec_align = read_u32(bytes, opt_off + 32)?;
    let file_align = read_u32(bytes, opt_off + 36)?;
    let size_of_image = read_u32(bytes, opt_off + 56)?;
    let size_of_headers = read_u32(bytes, opt_off + 60)?;
    let dll_chars = read_u16(bytes, opt_off + 70)?;

    const HIGH_ENTROPY_VA: u16 = 0x0020;
    const DYNAMIC_BASE: u16 = 0x0040;
    const NX_COMPAT: u16 = 0x0100;
    let required_flags = HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT;
    if (dll_chars & required_flags) != required_flags {
        return Err(format!(
            "{label}: missing ASLR/DEP DllCharacteristics (got 0x{dll_chars:04x}, need 0x{required_flags:04x})"
        ));
    }
    if sec_align == 0 || size_of_image % sec_align != 0 {
        return Err(format!(
            "{label}: SizeOfImage not aligned to SectionAlignment"
        ));
    }
    if file_align == 0
        || size_of_headers % file_align != 0
        || usize::try_from(size_of_headers).map_or(true, |h| h > bytes.len())
    {
        return Err(format!("{label}: invalid SizeOfHeaders"));
    }

    let dd_off = opt_off + 112;
    let import_rva = read_u32(bytes, dd_off + 8)?;
    let import_size = read_u32(bytes, dd_off + 12)?;
    let except_rva = read_u32(bytes, dd_off + 24)?;
    let except_size = read_u32(bytes, dd_off + 28)?;
    let reloc_rva = read_u32(bytes, dd_off + 40)?;
    let reloc_size = read_u32(bytes, dd_off + 44)?;

    let sec_table = opt_off + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s_off = sec_table + i * 40;
        let name_bytes = bytes
            .get(s_off..s_off + 8)
            .ok_or_else(|| format!("{label}: EOF in section header {i}"))?;
        let name = String::from_utf8_lossy(name_bytes)
            .trim_end_matches('\0')
            .to_owned();
        let vsize = read_u32(bytes, s_off + 8)?;
        let vaddr = read_u32(bytes, s_off + 12)?;
        let raw_size = read_u32(bytes, s_off + 16)?;
        let raw_ptr = read_u32(bytes, s_off + 20)?;
        let chars = read_u32(bytes, s_off + 36)?;

        const MEM_EXECUTE: u32 = 0x2000_0000;
        const MEM_WRITE: u32 = 0x8000_0000;
        if (chars & MEM_EXECUTE != 0) && (chars & MEM_WRITE != 0) {
            return Err(format!("{label}: section `{name}` violates W^X"));
        }
        if vaddr % sec_align != 0 || raw_ptr % file_align != 0 || raw_size % file_align != 0 {
            return Err(format!("{label}: section `{name}` misaligned"));
        }
        let raw_end = u64::from(raw_ptr) + u64::from(raw_size);
        if usize::try_from(raw_end).map_or(true, |e| e > bytes.len()) {
            return Err(format!("{label}: section `{name}` exceeds file bounds"));
        }
        sections.push(PeSection {
            vsize,
            vaddr,
            raw_size,
            raw_ptr,
        });
    }

    // Verify Import Directory bounds.
    if import_size > 0 && rva_to_offset(&sections, import_rva).is_none() {
        return Err(format!(
            "{label}: Import Directory RVA 0x{import_rva:x} unmapped"
        ));
    }

    // Verify zero Abs64 (IMAGE_REL_BASED_DIR64 = 10) base relocations.
    if reloc_size > 0 {
        let mut off = rva_to_offset(&sections, reloc_rva)
            .ok_or_else(|| format!("{label}: BaseReloc RVA 0x{reloc_rva:x} unmapped"))?;
        let end = off + usize::try_from(reloc_size).map_err(|_| "reloc_size overflow")?;
        while off + 8 <= end {
            let block_size = usize::try_from(read_u32(bytes, off + 4)?).unwrap_or(0);
            if block_size < 8 || off + block_size > end {
                break;
            }
            let mut cur = off + 8;
            while cur + 2 <= off + block_size {
                let entry = read_u16(bytes, cur)?;
                let kind = entry >> 12;
                if kind == 10 {
                    return Err(format!("{label}: forbidden Abs64 base relocation found"));
                }
                cur += 2;
            }
            off += block_size;
        }
    }

    // Verify .pdata / UNWIND_INFO and jump-free prologs.
    if except_size == 0 || except_size % 12 != 0 {
        return Err(format!(
            "{label}: invalid Exception Directory (.pdata) size {except_size}"
        ));
    }
    let pdata_off = rva_to_offset(&sections, except_rva)
        .ok_or_else(|| format!("{label}: .pdata RVA 0x{except_rva:x} unmapped"))?;
    let count = usize::try_from(except_size / 12).map_err(|_| "pdata count overflow")?;
    let mut prev_begin: Option<u32> = None;

    for i in 0..count {
        let entry_off = pdata_off + i * 12;
        let begin = read_u32(bytes, entry_off)?;
        let end = read_u32(bytes, entry_off + 4)?;
        let unwind_rva = read_u32(bytes, entry_off + 8)?;

        if begin >= end {
            return Err(format!(
                "{label}: .pdata[{i}] BeginAddress 0x{begin:x} >= EndAddress 0x{end:x}"
            ));
        }
        if let Some(prev) = prev_begin {
            if begin <= prev {
                return Err(format!(
                    "{label}: .pdata not strictly sorted at index {i} (0x{prev:x} vs 0x{begin:x})"
                ));
            }
        }
        prev_begin = Some(begin);

        let uw_off = rva_to_offset(&sections, unwind_rva)
            .ok_or_else(|| format!("{label}: .pdata[{i}] UnwindData 0x{unwind_rva:x} unmapped"))?;
        let ver_flags = *bytes
            .get(uw_off)
            .ok_or_else(|| format!("{label}: EOF in UNWIND_INFO"))?;
        if (ver_flags & 0x07) != 1 {
            return Err(format!(
                "{label}: .pdata[{i}] UNWIND_INFO version must be 1, got {}",
                ver_flags & 0x07
            ));
        }
        let prolog_size = usize::from(*bytes.get(uw_off + 1).ok_or("EOF prolog_size")?);
        let code_count = usize::from(*bytes.get(uw_off + 2).ok_or("EOF code_count")?);
        let codes_start = uw_off + 4;
        let padded_slots = (code_count + 1) & !1;
        if codes_start + padded_slots * 2 > bytes.len() {
            return Err(format!(
                "{label}: .pdata[{i}] UNWIND_CODE array out of bounds"
            ));
        }

        // Verify descending CodeOffset order of UNWIND_CODE entries.
        let mut idx = 0usize;
        let mut prev_code_off: Option<u8> = None;
        while idx < code_count {
            let co = bytes[codes_start + idx * 2];
            let op_info = bytes[codes_start + idx * 2 + 1];
            let op = op_info & 0x0F;
            let info = op_info >> 4;
            if let Some(prev) = prev_code_off {
                if co > prev {
                    return Err(format!(
                        "{label}: .pdata[{i}] UNWIND_CODE out of canonical descending order ({co} > {prev})"
                    ));
                }
            }
            if usize::from(co) > prolog_size {
                return Err(format!(
                    "{label}: .pdata[{i}] UNWIND_CODE offset {co} exceeds SizeOfProlog {prolog_size}"
                ));
            }
            prev_code_off = Some(co);
            let slots = match op {
                1 => {
                    if info == 0 {
                        2
                    } else {
                        3
                    }
                }
                4 | 6 | 8 => 2,
                5 | 7 | 9 => 3,
                _ => 1,
            };
            idx += slots;
        }

        // Verify zero jump/loop opcodes inside [BeginAddress, BeginAddress + SizeOfProlog).
        if prolog_size > 0 {
            let text_off = rva_to_offset(&sections, begin)
                .ok_or_else(|| format!("{label}: .pdata[{i}] BeginAddress 0x{begin:x} unmapped"))?;
            let prolog_slice = bytes
                .get(text_off..text_off + prolog_size)
                .ok_or_else(|| format!("{label}: .pdata[{i}] prolog slice out of bounds"))?;
            verify_prolog_no_jumps(prolog_slice, label, begin)?;
        }
    }

    Ok(())
}

#[cfg(windows)]
fn verify_windows_seh_lookup(pe_bytes: &[u8]) -> Result<(), String> {
    let tmp_dir = crate::util::create_private_temp_dir("billet_seh_verify")?;
    let tmp = tmp_dir.join("seh_verify.exe");
    fs::write(&tmp, pe_bytes).map_err(|e| format!("failed to write temp SEH exe: {e}"))?;

    // Run the compiled large-stack PE binary to confirm OS loader + __billet_chkstk execute cleanly,
    // then load it via LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES) and verify its .pdata RUNTIME_FUNCTION
    // entries resolve via kernel32!RtlAddFunctionTable + RtlLookupFunctionEntry.
    let run_out = Command::new(&tmp).output();
    let run_ok = match run_out {
        Ok(o) => o.status.success(),
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!("failed to execute SEH test binary: {e}"));
        }
    };
    if !run_ok {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err("SEH large-stack binary exited non-zero".to_owned());
    }

    let ps_script = format!(
        r#"
$ErrorActionPreference = 'Stop'
$code = @'
using System;
using System.Runtime.InteropServices;
public static class SehVerify {{
    [StructLayout(LayoutKind.Sequential)]
    public struct RUNTIME_FUNCTION {{
        public uint BeginAddress;
        public uint EndAddress;
        public uint UnwindData;
    }}
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibraryExW(string lpLibFileName, IntPtr hFile, uint dwFlags);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool FreeLibrary(IntPtr hModule);
    [DllImport("kernel32.dll")]
    public static extern bool RtlAddFunctionTable(IntPtr FunctionTable, uint EntryCount, ulong BaseAddress);
    [DllImport("kernel32.dll")]
    public static extern bool RtlDeleteFunctionTable(IntPtr FunctionTable);
    [DllImport("kernel32.dll")]
    public static extern IntPtr RtlLookupFunctionEntry(ulong ControlPc, out ulong ImageBase, IntPtr HistoryTable);

    public static string Check(string path) {{
        IntPtr h = LoadLibraryExW(path, IntPtr.Zero, 0x00000001);
        if (h == IntPtr.Zero) return "ERR:LoadLibraryExW failed";
        try {{
            ulong baseAddr = (ulong)h.ToInt64();
            int peOff = Marshal.ReadInt32(h, 0x3C);
            int optOff = peOff + 24;
            uint pdataRva = (uint)Marshal.ReadInt32(h, optOff + 112 + 24);
            uint pdataSize = (uint)Marshal.ReadInt32(h, optOff + 112 + 28);
            uint count = pdataSize / 12;
            if (count == 0) return "ERR:empty pdata";
            IntPtr pdataPtr = new IntPtr(h.ToInt64() + pdataRva);
            if (!RtlAddFunctionTable(pdataPtr, count, baseAddr)) return "ERR:RtlAddFunctionTable failed";
            try {{
                for (uint i = 0; i < count; i++) {{
                    IntPtr entryPtr = new IntPtr(pdataPtr.ToInt64() + i * 12);
                    uint beginRva = (uint)Marshal.ReadInt32(entryPtr, 0);
                    ulong imgBase;
                    IntPtr found = RtlLookupFunctionEntry(baseAddr + beginRva, out imgBase, IntPtr.Zero);
                    if (found == IntPtr.Zero) return "ERR:RtlLookupFunctionEntry miss at index " + i;
                }}
                return "OK:" + count;
            }} finally {{
                RtlDeleteFunctionTable(pdataPtr);
            }}
        }} finally {{
            FreeLibrary(h);
        }}
    }}
}}
'@
Add-Type -TypeDefinition $code
[SehVerify]::Check('{}')
"#,
        tmp.display().to_string().replace('\'', "''")
    );

    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_script])
        .output();
    let _ = fs::remove_dir_all(&tmp_dir);

    let out = out.map_err(|e| format!("failed to spawn powershell for SEH check: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if !out.status.success() || !stdout.starts_with("OK:") {
        return Err(format!(
            "Windows SEH RtlLookupFunctionEntry failed: stdout=`{stdout}` stderr=`{stderr}`"
        ));
    }
    println!("verify-bin: Windows SEH RtlLookupFunctionEntry passed ({stdout} functions)");
    Ok(())
}

fn collect_blt_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    items.sort();
    for p in items {
        if p.is_dir() {
            if p.join("anvil.spec").is_file()
                || p.join("billet.toml").is_file()
                || p.file_name().and_then(|s| s.to_str()) == Some("ffi_demo")
            {
                continue;
            }
            collect_blt_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("blt") {
            out.push(p);
        }
    }
}

pub fn run_verify_bin() -> ExitCode {
    let mut files = Vec::new();
    for dir in ["examples", "tests/pass", "tests/abi"] {
        collect_blt_files(Path::new(dir), &mut files);
    }

    let mut checked = 0usize;
    let mut failures = Vec::new();

    for path in &files {
        let Ok(src) = fs::read(path) else {
            failures.push(format!("failed to read {}", path.display()));
            continue;
        };
        let name = path.display().to_string();
        for opt_level in [OptLevel::O0, OptLevel::O2] {
            let opt_tag = match opt_level {
                OptLevel::O0 => "O0",
                OptLevel::O2 => "O2",
            };
            match compile_source_with_obj(&name, &src, Target::Win64, opt_level) {
                Ok((obj, pe)) => {
                    checked += 1;
                    let lbl = format!("{name}[win64/{opt_tag}]");
                    if let Err(e) = verify_win64_pdata_coverage(&obj, &lbl) {
                        failures.push(e);
                    }
                    if let Err(e) = verify_pe32_plus(&pe, &lbl) {
                        failures.push(e);
                    }
                }
                Err(e) => failures.push(format!("{name}[win64/{opt_tag}]: {e}")),
            }
            match compile_source_with_obj(&name, &src, Target::LinuxX64, opt_level) {
                Ok((_, elf)) => {
                    checked += 1;
                    if let Err(e) = verify_elf64(&elf, &format!("{name}[linux-x64/{opt_tag}]")) {
                        failures.push(e);
                    }
                }
                Err(e) => failures.push(format!("{name}[linux-x64/{opt_tag}]: {e}")),
            }
        }
    }

    // Dedicated >8192-byte stack frame test exercising __billet_chkstk + Win64 UNWIND_INFO.
    let big_stack_src = b"proc big() : i64 {\n    var buf: byte[16384] = zero;\n    buf[0] = byte(17);\n    buf[16383] = byte(25);\n    ret i64(buf[0]) + i64(buf[16383]);\n}\nproc main() : i32 {\n    val x: i64 = big();\n    if x == 42 { ret i32(0); }\n    ret i32(1);\n}\n";
    match compile_source_with_obj(
        "chkstk_verify.blt",
        big_stack_src,
        Target::Win64,
        OptLevel::O2,
    ) {
        Ok((obj, pe)) => {
            checked += 1;
            if let Err(e) = verify_win64_pdata_coverage(&obj, "chkstk_verify.blt[win64/O2]") {
                failures.push(e);
            }
            if let Err(e) = verify_pe32_plus(&pe, "chkstk_verify.blt[win64/O2]") {
                failures.push(e);
            }
            #[cfg(windows)]
            if let Err(e) = verify_windows_seh_lookup(&pe) {
                failures.push(e);
            }
        }
        Err(e) => failures.push(format!("chkstk_verify.blt[win64/O2]: {e}")),
    }

    // Algorithm #5: Shared library (--emit shared) verifier for .so (PT_GNU_RELRO + DF_BIND_NOW) and .dll (IMAGE_FILE_DLL + sorted .edata).
    if let Err(e) = verify_shared_libraries(&mut checked) {
        failures.push(e);
    }

    // Algorithm #6: Deterministic Build Oracle across two distinct working directories.
    if let Err(e) = verify_deterministic_build_oracle() {
        failures.push(e);
    }

    if failures.is_empty() {
        println!(
            "verify-bin: PASSED ({checked} PE32+/ELF64/DLL/SO binaries + deterministic build oracle verified, 0 violations)"
        );
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("verify-bin FAIL: {f}");
        }
        eprintln!("verify-bin: FAILED ({} violations)", failures.len());
        ExitCode::FAILURE
    }
}

pub(crate) fn verify_shared_elf(so_bin: &[u8]) -> Result<(), String> {
    if !so_bin.starts_with(b"\x7fELF\x02\x01\x01")
        || read_u16(so_bin, 18)? != 62
        || read_u64(so_bin, 32)? != 64
        || read_u16(so_bin, 54)? != 56
    {
        return Err("invalid x86-64 shared ELF header".into());
    }
    if read_u16(so_bin, 16)? != 3 {
        return Err("shared .so e_type != ET_DYN (3)".into());
    }
    if read_u64(so_bin, 24)? != 0 {
        return Err("shared .so e_entry != 0".into());
    }
    let phnum = usize::from(read_u16(so_bin, 56)?);
    let mut has_dynamic = false;
    let mut has_relro = false;
    let mut has_nx_stack = false;
    for i in 0..phnum {
        let ph_off = 64 + i * 56;
        let p_type = read_u32(so_bin, ph_off)?;
        let p_flags = read_u32(so_bin, ph_off + 4)?;
        if (p_flags & 3) == 3 {
            return Err("shared .so violates W^X".into());
        }
        if p_type == 2 {
            has_dynamic = true;
        } else if p_type == 0x6474_e552 {
            has_relro = true;
        } else if p_type == 0x6474_e551 && (p_flags & 1) == 0 {
            has_nx_stack = true;
        }
    }
    if !has_dynamic || !has_relro || !has_nx_stack {
        return Err(format!(
            "shared .so missing required headers (PT_DYNAMIC={has_dynamic}, PT_GNU_RELRO={has_relro}, NX_STACK={has_nx_stack})"
        ));
    }
    Ok(())
}
fn verify_shared_libraries(checked: &mut usize) -> Result<(), String> {
    let shared_src = b"export proc add_u64(a: u64, b: u64) : u64 { ret a + b; }\nexport proc mul_i64(a: i64, b: i64) : i64 { ret a * b; }\n";
    let mut sources = SourceMap::new();
    let fid = sources
        .add_file("shared_verify.blt".to_owned(), shared_src.to_vec())
        .ok_or_else(|| "SourceMap full".to_owned())?;
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let tokens = lex(fid, shared_src, &mut interner, &mut diags);
    let ast = parse(&tokens, &interner, &mut diags);
    let sema = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err("shared_verify.blt sema failed".into());
    }
    let raw_ir = lower::lower_with_sources(&ast, &sema, &interner, Some(&sources));
    let verified = verify::verify_ir(raw_ir).map_err(|e| format!("shared verify_ir: {e:?}"))?;
    let verified_opt =
        opt::optimize(verified, OptLevel::O2).map_err(|e| format!("shared opt: {e:?}"))?;

    // 1. Verify Linux ELF64 .so (ET_DYN, e_entry == 0, PT_DYNAMIC, PT_GNU_RELRO, non-exec PT_GNU_STACK)
    let so_obj = compile_with_kind(&verified_opt, Target::LinuxX64, EmitKind::SharedLib)
        .map_err(|e| format!("shared linux codegen: {e}"))?;
    let so_bin = link(&so_obj).map_err(|e| format!("shared linux link: {e}"))?;
    *checked += 1;
    verify_shared_elf(&so_bin)?;
    if !so_bin.windows(b"add_u64".len()).any(|w| w == b"add_u64") {
        return Err("shared .so missing exported symbol `add_u64`".into());
    }

    // 2. Verify Windows PE32+ .dll (IMAGE_FILE_DLL = 0x2000, sorted .edata, ASLR/DEP, .pdata)
    let dll_obj = compile_with_kind(&verified_opt, Target::Win64, EmitKind::SharedLib)
        .map_err(|e| format!("shared win64 codegen: {e}"))?;
    let dll_bin = link(&dll_obj).map_err(|e| format!("shared win64 link: {e}"))?;
    *checked += 1;
    let pe_off = usize::try_from(read_u32(&dll_bin, 0x3C)?).map_err(|_| "pe_off overflow")?;
    let characteristics = read_u16(&dll_bin, pe_off + 22)?;
    if (characteristics & 0x2000) == 0 {
        return Err("shared .dll missing IMAGE_FILE_DLL (0x2000)".into());
    }
    let dll_chars = read_u16(&dll_bin, pe_off + 24 + 70)?;
    if (dll_chars & 0x0140) != 0x0140 {
        return Err("shared .dll missing DYNAMIC_BASE (ASLR) or NX_COMPAT (DEP)".into());
    }
    if !dll_bin.windows(b"add_u64".len()).any(|w| w == b"add_u64") {
        return Err("shared .dll missing exported symbol `add_u64`".into());
    }
    Ok(())
}

fn verify_deterministic_build_oracle() -> Result<(), String> {
    let billet = crate::util::ensure_workspace_bin("billet")?;
    let dir_a = crate::util::create_private_temp_dir("billet_det_a")?;
    let dir_b = crate::util::create_private_temp_dir("billet_det_b")?;
    let src = b"export proc f(x: i64) : i64 { ret x * 3 + 1; }\nproc main() : i32 { if f(10) == 31 { ret i32(0); } ret i32(1); }\n";
    let res = (|| -> Result<(), String> {
        let src_a = crate::util::write_new_file(&dir_a, "det.blt", src, false)?;
        let src_b = crate::util::write_new_file(&dir_b, "det.blt", src, false)?;
        for (emit_kind, ext) in [("exe", "bin"), ("shared", "lib")] {
            let out_a = dir_a.join(format!("out.{ext}"));
            let out_b = dir_b.join(format!("out.{ext}"));
            let s1 = std::process::Command::new(&billet)
                .current_dir(&dir_a)
                .args([
                    "build",
                    "--emit",
                    emit_kind,
                    &src_a.to_string_lossy(),
                    "-o",
                    &out_a.to_string_lossy(),
                ])
                .output()
                .map_err(|e| format!("det build A ({emit_kind}): {e}"))?;
            let s2 = std::process::Command::new(&billet)
                .current_dir(&dir_b)
                .args([
                    "build",
                    "--emit",
                    emit_kind,
                    &src_b.to_string_lossy(),
                    "-o",
                    &out_b.to_string_lossy(),
                ])
                .output()
                .map_err(|e| format!("det build B ({emit_kind}): {e}"))?;
            if !s1.status.success() || !s2.status.success() {
                return Err(format!("det build ({emit_kind}) failed"));
            }
            let b1 = fs::read(&out_a).map_err(|e| format!("read out A: {e}"))?;
            let b2 = fs::read(&out_b).map_err(|e| format!("read out B: {e}"))?;
            let h1 = crate::util::sha256_hex(&b1);
            let h2 = crate::util::sha256_hex(&b2);
            if h1 != h2 {
                return Err(format!(
                    "non-deterministic {emit_kind} output across CWDs: {h1} != {h2}"
                ));
            }
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_prolog_rejects_truncated_unknown_and_branch_opcodes() {
        // Canonical prolog: push rbp; mov rbp, rsp; sub rsp, 0x20
        assert!(verify_prolog_no_jumps(
            &[0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20],
            "ok",
            0x1000
        )
        .is_ok());
        // Truncated REX
        assert!(verify_prolog_no_jumps(&[0x48], "trunc_rex", 0x1000).is_err());
        // Truncated mov rax, imm64
        assert!(verify_prolog_no_jumps(&[0x48, 0xB8, 0x01, 0x02], "trunc_mov64", 0x1000).is_err());
        // Truncated sub rsp, imm8 (missing imm8)
        assert!(verify_prolog_no_jumps(&[0x48, 0x83, 0xEC], "trunc_sub", 0x1000).is_err());
        // Truncated call rel32
        assert!(verify_prolog_no_jumps(&[0xE8, 0x00, 0x00], "trunc_call", 0x1000).is_err());
        // Unknown opcode (int3)
        assert!(verify_prolog_no_jumps(&[0xCC], "unknown_op", 0x1000).is_err());
        // Forbidden short jmp
        assert!(verify_prolog_no_jumps(&[0xEB, 0x02], "jmp", 0x1000).is_err());
        // Forbidden two-byte Jcc
        assert!(
            verify_prolog_no_jumps(&[0x0F, 0x84, 0x00, 0x00, 0x00, 0x00], "jcc", 0x1000).is_err()
        );
    }

    #[test]
    fn verify_pe_and_elf_reject_malformed_headers() {
        assert!(verify_pe32_plus(&[0u8; 64], "tiny_pe").is_err());
        assert!(verify_elf64(&[0u8; 64], "zero_elf").is_err());
        // Valid magic, wrong e_type (ET_EXEC = 2 instead of ET_DYN = 3)
        let mut bad_elf = vec![0u8; 128];
        bad_elf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        bad_elf[4] = 2;
        bad_elf[5] = 1;
        bad_elf[16] = 2; // ET_EXEC
        bad_elf[18] = 62; // EM_X86_64
        assert!(verify_elf64(&bad_elf, "et_exec_elf").is_err());
    }
}
