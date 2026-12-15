use crate::{align_up_u64, patch_rel32, LinkError};
use billet_codegen_x64::{EmitKind, ObjModule, RelocKind, Target};
use std::collections::{BTreeMap, BTreeSet};

const BASE_VADDR: u64 = 0;
const PAGE_SIZE: u64 = 0x1000;
const TEXT_OFFSET: u64 = 0x1000;
const TEXT_VADDR: u64 = BASE_VADDR + TEXT_OFFSET;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PT_GNU_STACK: u32 = 0x6474_E551;
const PT_GNU_RELRO: u32 = 0x6474_E552;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const PF_WX: u32 = PF_W | PF_X;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_PLTGOT: u64 = 3;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_SONAME: u64 = 14;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_RELA: u64 = 7;
const DT_FLAGS: u64 = 30;
const DT_FLAGS_1: u64 = 0x6FFF_FFFB;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

const R_X86_64_JUMP_SLOT: u64 = 7;
const LINUX_INTERP: &[u8] = b"/lib64/ld-linux-x86-64.so.2\0";

pub fn link_elf(obj: &ObjModule) -> Result<Vec<u8>, LinkError> {
    if obj.target != Target::LinuxX64 {
        return Err(LinkError::TargetMismatch);
    }

    let mut needed_libs: BTreeSet<String> = BTreeSet::new();
    let mut plt_funcs_set: BTreeSet<String> = BTreeSet::new();
    for reloc in &obj.relocs {
        if let RelocKind::LinuxPltRel32 { lib, func } = &reloc.kind {
            needed_libs.insert(lib.clone());
            plt_funcs_set.insert(func.clone());
        }
    }

    let is_shared = obj.emit_kind == EmitKind::SharedLib;
    let is_dynamic = is_shared || !plt_funcs_set.is_empty();
    if is_dynamic {
        link_elf_dynamic(obj, is_shared, &needed_libs, &plt_funcs_set)
    } else {
        link_elf_static(obj)
    }
}

fn link_elf_static(obj: &ObjModule) -> Result<Vec<u8>, LinkError> {
    let entry_off = *obj
        .symbols
        .get(&obj.entry_sym)
        .ok_or_else(|| LinkError::MissingSymbol(obj.entry_sym.clone()))?;

    let mut text = obj.text.clone();
    if text.is_empty() {
        text.push(0xC3);
    }
    let text_len = u64::try_from(text.len()).map_err(|_| LinkError::ImageOverflow)?;
    let rodata_offset = align_up_u64(
        TEXT_OFFSET
            .checked_add(text_len)
            .ok_or(LinkError::ImageOverflow)?,
        PAGE_SIZE,
    )?;
    let rodata_vaddr = BASE_VADDR
        .checked_add(rodata_offset)
        .ok_or(LinkError::ImageOverflow)?;
    let rodata = if obj.rodata.is_empty() {
        vec![0u8]
    } else {
        obj.rodata.clone()
    };
    let rodata_len = u64::try_from(rodata.len()).map_err(|_| LinkError::ImageOverflow)?;
    let has_bss = obj.bss_size > 0;
    let phnum: u16 = if has_bss { 4 } else { 3 };
    let bss_vaddr = align_up_u64(
        rodata_vaddr
            .checked_add(rodata_len)
            .ok_or(LinkError::ImageOverflow)?,
        PAGE_SIZE,
    )?;

    for reloc in &obj.relocs {
        let next_ip_va = TEXT_VADDR
            .checked_add(u64::from(reloc.patch_off))
            .and_then(|v| v.checked_add(4))
            .ok_or(LinkError::ImageOverflow)?;
        match &reloc.kind {
            RelocKind::TextRel32 { target_sym } => {
                let sym_off = *obj
                    .symbols
                    .get(target_sym)
                    .ok_or_else(|| LinkError::MissingSymbol(target_sym.clone()))?;
                let target_va = TEXT_VADDR
                    .checked_add(u64::from(sym_off))
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_va, next_ip_va)?;
            }
            RelocKind::RodataRipRel32 { rodata_off } => {
                let target_va = rodata_vaddr
                    .checked_add(u64::from(*rodata_off))
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_va, next_ip_va)?;
            }
            RelocKind::BssRipRel32 { bss_off } => {
                if !has_bss {
                    return Err(LinkError::UnsupportedReloc(
                        "BSS relocation with zero BSS size".into(),
                    ));
                }
                let target_va = bss_vaddr
                    .checked_add(u64::from(*bss_off))
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_va, next_ip_va)?;
            }
            RelocKind::Win64ImportRipRel32 { dll, func } => {
                return Err(LinkError::UnsupportedReloc(format!(
                    "Win64 import {dll}!{func} in ELF64 binary"
                )));
            }
            RelocKind::LinuxPltRel32 { lib, func } => {
                return Err(LinkError::UnsupportedReloc(format!(
                    "unexpected PLT import {lib}!{func} in static ELF64 path"
                )));
            }
        }
    }

    let total_size = rodata_offset
        .checked_add(rodata_len)
        .ok_or(LinkError::ImageOverflow)?;
    let mut image = vec![0u8; usize::try_from(total_size).map_err(|_| LinkError::ImageOverflow)?];

    let entry_vaddr = TEXT_VADDR
        .checked_add(u64::from(entry_off))
        .ok_or(LinkError::ImageOverflow)?;
    write_elf_header(&mut image, entry_vaddr, phnum);

    let text_flags = PF_R | PF_X;
    let rodata_flags = PF_R;
    let stack_flags = PF_R | PF_W;
    check_wx(text_flags)?;
    check_wx(rodata_flags)?;
    check_wx(stack_flags)?;

    write_phdr(
        &mut image,
        64,
        PT_LOAD,
        text_flags,
        TEXT_OFFSET,
        TEXT_VADDR,
        text_len,
        text_len,
        PAGE_SIZE,
    );
    write_phdr(
        &mut image,
        64 + 56,
        PT_LOAD,
        rodata_flags,
        rodata_offset,
        rodata_vaddr,
        rodata_len,
        rodata_len,
        PAGE_SIZE,
    );
    write_phdr(
        &mut image,
        64 + 56 * 2,
        PT_GNU_STACK,
        stack_flags,
        0,
        0,
        0,
        0,
        16,
    );
    if has_bss {
        let bss_memsz = align_up_u64(obj.bss_size, PAGE_SIZE)?;
        write_phdr(
            &mut image,
            64 + 56 * 3,
            PT_LOAD,
            PF_R | PF_W,
            0,
            bss_vaddr,
            0,
            bss_memsz,
            PAGE_SIZE,
        );
    }

    copy_slice(&mut image, TEXT_OFFSET, &text)?;
    copy_slice(&mut image, rodata_offset, &rodata)?;
    Ok(image)
}

fn link_elf_dynamic(
    obj: &ObjModule,
    is_shared: bool,
    needed_libs: &BTreeSet<String>,
    plt_funcs_set: &BTreeSet<String>,
) -> Result<Vec<u8>, LinkError> {
    let entry_off = if is_shared {
        None
    } else {
        Some(
            *obj.symbols
                .get(&obj.entry_sym)
                .ok_or_else(|| LinkError::MissingSymbol(obj.entry_sym.clone()))?,
        )
    };

    let plt_funcs: Vec<String> = plt_funcs_set.iter().cloned().collect();
    let mut exported_set: BTreeSet<String> = BTreeSet::new();
    for exp in &obj.exports {
        crate::validate_c_string_name(exp, "ELF export symbol")?;
        if plt_funcs_set.contains(exp) {
            return Err(LinkError::InvalidSymbolName(format!(
                "duplicate ELF dynamic symbol `{exp}` (both imported and exported)"
            )));
        }
        exported_set.insert(exp.clone());
    }
    let exported_funcs: Vec<String> = exported_set.into_iter().collect();

    // Build .dynstr: byte 0 is always '\0'
    let mut dynstr: Vec<u8> = vec![0];
    let mut needed_offsets: Vec<u64> = Vec::with_capacity(needed_libs.len());
    for lib in needed_libs {
        crate::validate_c_string_name(lib, "ELF DT_NEEDED library")?;
        let off = u64::try_from(dynstr.len()).map_err(|_| LinkError::ImageOverflow)?;
        needed_offsets.push(off);
        dynstr.extend_from_slice(lib.as_bytes());
        dynstr.push(0);
    }
    let soname_off = if is_shared {
        let off = u64::try_from(dynstr.len()).map_err(|_| LinkError::ImageOverflow)?;
        let name = obj.soname.as_deref().unwrap_or("libbillet_mod.so");
        crate::validate_c_string_name(name, "ELF DT_SONAME")?;
        dynstr.extend_from_slice(name.as_bytes());
        dynstr.push(0);
        Some(off)
    } else {
        None
    };

    let mut plt_name_offs: Vec<u32> = Vec::with_capacity(plt_funcs.len());
    let mut plt_index_map: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, func) in plt_funcs.iter().enumerate() {
        crate::validate_c_string_name(func, "ELF PLT import symbol")?;
        let off = u32::try_from(dynstr.len()).map_err(|_| LinkError::ImageOverflow)?;
        plt_name_offs.push(off);
        plt_index_map.insert(func.clone(), idx);
        dynstr.extend_from_slice(func.as_bytes());
        dynstr.push(0);
    }

    let mut exp_name_offs: Vec<u32> = Vec::with_capacity(exported_funcs.len());
    for func in &exported_funcs {
        let off = u32::try_from(dynstr.len()).map_err(|_| LinkError::ImageOverflow)?;
        exp_name_offs.push(off);
        dynstr.extend_from_slice(func.as_bytes());
        dynstr.push(0);
    }

    // Total dynsym entries: [0]=UNDEF, [1..=M]=imports, [M+1..=M+E]=exports
    let n_imports = plt_funcs.len();
    let n_exports = exported_funcs.len();
    let total_syms = 1usize
        .checked_add(n_imports)
        .and_then(|v| v.checked_add(n_exports))
        .ok_or(LinkError::ImageOverflow)?;

    // Build SysV .hash table (nbucket = total_syms, nchain = total_syms)
    let nbucket = u32::try_from(total_syms).map_err(|_| LinkError::ImageOverflow)?;
    let nchain = nbucket;
    let mut buckets = vec![0u32; total_syms];
    let mut chains = vec![0u32; total_syms];
    for (idx, func) in plt_funcs.iter().enumerate() {
        let sym_idx = u32::try_from(idx + 1).map_err(|_| LinkError::ImageOverflow)?;
        insert_elf_hash(&mut buckets, &mut chains, nbucket, func.as_bytes(), sym_idx);
    }
    for (idx, func) in exported_funcs.iter().enumerate() {
        let sym_idx = u32::try_from(1 + n_imports + idx).map_err(|_| LinkError::ImageOverflow)?;
        insert_elf_hash(&mut buckets, &mut chains, nbucket, func.as_bytes(), sym_idx);
    }
    let mut hash_bytes =
        Vec::with_capacity((2usize + total_syms.saturating_mul(2)).saturating_mul(4));
    hash_bytes.extend_from_slice(&nbucket.to_le_bytes());
    hash_bytes.extend_from_slice(&nchain.to_le_bytes());
    for b in &buckets {
        hash_bytes.extend_from_slice(&b.to_le_bytes());
    }
    for c in &chains {
        hash_bytes.extend_from_slice(&c.to_le_bytes());
    }

    // Program Headers count:
    // Shared: PT_LOAD(RO), PT_LOAD(RX), PT_LOAD(RW), PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 6
    // Exec:   PT_PHDR, PT_INTERP, PT_LOAD(RO), PT_LOAD(RX), PT_LOAD(RW), PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 8
    // Note: PT_PHDR is required by glibc ld-linux-x86-64.so.2 on PIE dynamic executables so
    // `_dl_start` can compute `l_addr = AT_PHDR - PT_PHDR.p_vaddr` instead of leaving `l_addr == 0`.
    let phnum: u16 = if is_shared { 6 } else { 8 };
    let headers_end = 64u64
        .checked_add(
            u64::from(phnum)
                .checked_mul(56)
                .ok_or(LinkError::ImageOverflow)?,
        )
        .ok_or(LinkError::ImageOverflow)?;

    // Segment 0 (RO, offset 0, vaddr 0):
    // [EHDR + PHDRs] [.interp (if !shared)] [.hash] [.dynsym] [.dynstr] [.rela.plt] [.rodata]
    let mut cur = headers_end;
    let interp_off = if is_shared {
        0
    } else {
        let off = cur;
        cur = cur
            .checked_add(u64::try_from(LINUX_INTERP.len()).map_err(|_| LinkError::ImageOverflow)?)
            .ok_or(LinkError::ImageOverflow)?;
        off
    };

    cur = align_up_u64(cur, 8)?;
    let hash_off = cur;
    cur = cur
        .checked_add(u64::try_from(hash_bytes.len()).map_err(|_| LinkError::ImageOverflow)?)
        .ok_or(LinkError::ImageOverflow)?;

    cur = align_up_u64(cur, 8)?;
    let dynsym_off = cur;
    let dynsym_len = u64::try_from(total_syms)
        .map_err(|_| LinkError::ImageOverflow)?
        .checked_mul(24)
        .ok_or(LinkError::ImageOverflow)?;
    cur = cur
        .checked_add(dynsym_len)
        .ok_or(LinkError::ImageOverflow)?;

    let dynstr_off = cur;
    let dynstr_len = u64::try_from(dynstr.len()).map_err(|_| LinkError::ImageOverflow)?;
    cur = cur
        .checked_add(dynstr_len)
        .ok_or(LinkError::ImageOverflow)?;

    cur = align_up_u64(cur, 8)?;
    let rela_plt_off = cur;
    let rela_plt_len = u64::try_from(n_imports)
        .map_err(|_| LinkError::ImageOverflow)?
        .checked_mul(24)
        .ok_or(LinkError::ImageOverflow)?;
    cur = cur
        .checked_add(rela_plt_len)
        .ok_or(LinkError::ImageOverflow)?;

    cur = align_up_u64(cur, 16)?;
    let rodata_off = cur;
    let rodata = if obj.rodata.is_empty() {
        vec![0u8]
    } else {
        obj.rodata.clone()
    };
    let rodata_len = u64::try_from(rodata.len()).map_err(|_| LinkError::ImageOverflow)?;
    let seg0_filesz = rodata_off
        .checked_add(rodata_len)
        .ok_or(LinkError::ImageOverflow)?;

    // Segment 1 (RX): [.text] [aligned .plt]
    let text_off = align_up_u64(seg0_filesz, PAGE_SIZE)?;
    let text_vaddr = BASE_VADDR
        .checked_add(text_off)
        .ok_or(LinkError::ImageOverflow)?;

    let mut text = obj.text.clone();
    if text.is_empty() {
        text.push(0xC3);
    }
    while !text.len().is_multiple_of(16) {
        text.push(0x90);
    }
    let plt_start_in_text = u64::try_from(text.len()).map_err(|_| LinkError::ImageOverflow)?;
    let plt_vaddr = text_vaddr
        .checked_add(plt_start_in_text)
        .ok_or(LinkError::ImageOverflow)?;
    let plt_size = if n_imports > 0 {
        u64::try_from(n_imports + 1)
            .map_err(|_| LinkError::ImageOverflow)?
            .checked_mul(16)
            .ok_or(LinkError::ImageOverflow)?
    } else {
        0
    };
    let seg1_filesz = plt_start_in_text
        .checked_add(plt_size)
        .ok_or(LinkError::ImageOverflow)?;

    // Segment 2 (RW): [.dynamic] [.got.plt] (+ .bss in memsz)
    let rw_off = align_up_u64(
        text_off
            .checked_add(seg1_filesz)
            .ok_or(LinkError::ImageOverflow)?,
        PAGE_SIZE,
    )?;
    let rw_vaddr = BASE_VADDR
        .checked_add(rw_off)
        .ok_or(LinkError::ImageOverflow)?;

    // Count .dynamic entries
    let mut dyn_entries: Vec<(u64, u64)> = Vec::new();
    for off in &needed_offsets {
        dyn_entries.push((DT_NEEDED, *off));
    }
    if let Some(off) = soname_off {
        dyn_entries.push((DT_SONAME, off));
    }
    dyn_entries.push((DT_HASH, hash_off));
    dyn_entries.push((DT_STRTAB, dynstr_off));
    dyn_entries.push((DT_SYMTAB, dynsym_off));
    dyn_entries.push((DT_STRSZ, dynstr_len));
    dyn_entries.push((DT_SYMENT, 24));
    dyn_entries.push((DT_FLAGS, DF_BIND_NOW));
    dyn_entries.push((DT_FLAGS_1, DF_1_NOW));
    let has_plt = n_imports > 0;
    let dyn_count = dyn_entries
        .len()
        .checked_add(if has_plt { 5 } else { 1 })
        .ok_or(LinkError::ImageOverflow)?;
    let dynamic_len = u64::try_from(dyn_count)
        .map_err(|_| LinkError::ImageOverflow)?
        .checked_mul(16)
        .ok_or(LinkError::ImageOverflow)?;

    let got_plt_off_in_rw = align_up_u64(dynamic_len, 8)?;
    let got_plt_vaddr = rw_vaddr
        .checked_add(got_plt_off_in_rw)
        .ok_or(LinkError::ImageOverflow)?;
    let got_plt_entries = 3usize
        .checked_add(n_imports)
        .ok_or(LinkError::ImageOverflow)?;
    let got_plt_len = u64::try_from(got_plt_entries)
        .map_err(|_| LinkError::ImageOverflow)?
        .checked_mul(8)
        .ok_or(LinkError::ImageOverflow)?;

    if has_plt {
        dyn_entries.push((DT_PLTGOT, got_plt_vaddr));
        dyn_entries.push((DT_PLTRELSZ, rela_plt_len));
        dyn_entries.push((DT_PLTREL, DT_RELA));
        dyn_entries.push((DT_JMPREL, rela_plt_off));
    }
    dyn_entries.push((DT_NULL, 0));

    let seg2_filesz = got_plt_off_in_rw
        .checked_add(got_plt_len)
        .ok_or(LinkError::ImageOverflow)?;
    // Page-align RELRO end so `.dynamic` + `.got.plt` become strictly PROT_READ after
    // relocation while `.bss` begins on the next writable page.
    let relro_memsz = align_up_u64(seg2_filesz, PAGE_SIZE)?;
    let bss_off_in_rw = relro_memsz;
    let bss_vaddr = rw_vaddr
        .checked_add(bss_off_in_rw)
        .ok_or(LinkError::ImageOverflow)?;
    let seg2_memsz = if obj.bss_size > 0 {
        bss_off_in_rw
            .checked_add(obj.bss_size)
            .ok_or(LinkError::ImageOverflow)?
    } else {
        relro_memsz
    };

    // Build .dynsym now that text_vaddr is known
    let mut dynsym = vec![0u8; usize::try_from(dynsym_len).map_err(|_| LinkError::ImageOverflow)?];
    for (idx, &name_off) in plt_name_offs.iter().enumerate() {
        let base = (idx + 1).checked_mul(24).ok_or(LinkError::ImageOverflow)?;
        write_u32(&mut dynsym, base, name_off);
        if let Some(b) = dynsym.get_mut(base + 4) {
            *b = 0x12; // STB_GLOBAL | STT_FUNC
        }
    }
    for (idx, func) in exported_funcs.iter().enumerate() {
        let sym_off = *obj
            .symbols
            .get(func)
            .ok_or_else(|| LinkError::MissingSymbol(func.clone()))?;
        let sym_va = text_vaddr
            .checked_add(u64::from(sym_off))
            .ok_or(LinkError::ImageOverflow)?;
        let base = (1 + n_imports + idx)
            .checked_mul(24)
            .ok_or(LinkError::ImageOverflow)?;
        let name_off = *exp_name_offs.get(idx).ok_or(LinkError::ImageOverflow)?;
        write_u32(&mut dynsym, base, name_off);
        if let Some(b) = dynsym.get_mut(base + 4) {
            *b = 0x12; // STB_GLOBAL | STT_FUNC
        }
        write_u16(&mut dynsym, base + 6, 1); // defined section index
        write_u64(&mut dynsym, base + 8, sym_va);
    }

    // Build .rela.plt and .got.plt and .plt stubs
    let mut rela_plt =
        vec![0u8; usize::try_from(rela_plt_len).map_err(|_| LinkError::ImageOverflow)?];
    let mut got_plt =
        vec![0u8; usize::try_from(got_plt_len).map_err(|_| LinkError::ImageOverflow)?];
    write_u64(&mut got_plt, 0, rw_vaddr); // got_plt[0] = &_DYNAMIC

    if has_plt {
        // PLT[0] (16 bytes): push [rip + got_plt[1]]; jmp [rip + got_plt[2]]; nop4
        let plt0_va = plt_vaddr;
        let got1_va = got_plt_vaddr
            .checked_add(8)
            .ok_or(LinkError::ImageOverflow)?;
        let got2_va = got_plt_vaddr
            .checked_add(16)
            .ok_or(LinkError::ImageOverflow)?;
        let rel_got1 = rel32_checked(got1_va, plt0_va + 6)?;
        let rel_got2 = rel32_checked(got2_va, plt0_va + 12)?;
        text.extend_from_slice(&[0xFF, 0x35]);
        text.extend_from_slice(&rel_got1.to_le_bytes());
        text.extend_from_slice(&[0xFF, 0x25]);
        text.extend_from_slice(&rel_got2.to_le_bytes());
        text.extend_from_slice(&[0x0F, 0x1F, 0x40, 0x00]);

        for idx in 0..n_imports {
            let entry_va = plt_vaddr
                .checked_add(
                    u64::try_from(idx + 1)
                        .map_err(|_| LinkError::ImageOverflow)?
                        .checked_mul(16)
                        .ok_or(LinkError::ImageOverflow)?,
                )
                .ok_or(LinkError::ImageOverflow)?;
            let got_slot_off = u64::try_from(3 + idx)
                .map_err(|_| LinkError::ImageOverflow)?
                .checked_mul(8)
                .ok_or(LinkError::ImageOverflow)?;
            let got_slot_va = got_plt_vaddr
                .checked_add(got_slot_off)
                .ok_or(LinkError::ImageOverflow)?;

            // got_plt[3 + idx] initially points to push instruction (entry_va + 6)
            write_u64(
                &mut got_plt,
                usize::try_from(got_slot_off).map_err(|_| LinkError::ImageOverflow)?,
                entry_va + 6,
            );

            // PLT[1 + idx]: jmp [rip + got_slot]; push idx; jmp PLT[0]
            let rel_got = rel32_checked(got_slot_va, entry_va + 6)?;
            let rel_plt0 = rel32_checked(plt0_va, entry_va + 16)?;
            text.extend_from_slice(&[0xFF, 0x25]);
            text.extend_from_slice(&rel_got.to_le_bytes());
            text.push(0x68);
            text.extend_from_slice(
                &u32::try_from(idx)
                    .map_err(|_| LinkError::ImageOverflow)?
                    .to_le_bytes(),
            );
            text.push(0xE9);
            text.extend_from_slice(&rel_plt0.to_le_bytes());

            // .rela.plt entry
            let sym_idx = u64::try_from(idx + 1).map_err(|_| LinkError::ImageOverflow)?;
            let r_info = (sym_idx << 32) | R_X86_64_JUMP_SLOT;
            let rbase = idx.checked_mul(24).ok_or(LinkError::ImageOverflow)?;
            write_u64(&mut rela_plt, rbase, got_slot_va);
            write_u64(&mut rela_plt, rbase + 8, r_info);
            write_u64(&mut rela_plt, rbase + 16, 0);
        }
    }

    // Patch all relocations in `.text`
    for reloc in &obj.relocs {
        let next_ip_va = text_vaddr
            .checked_add(u64::from(reloc.patch_off))
            .and_then(|v| v.checked_add(4))
            .ok_or(LinkError::ImageOverflow)?;
        match &reloc.kind {
            RelocKind::TextRel32 { target_sym } => {
                let sym_off = *obj
                    .symbols
                    .get(target_sym)
                    .ok_or_else(|| LinkError::MissingSymbol(target_sym.clone()))?;
                let target_va = text_vaddr
                    .checked_add(u64::from(sym_off))
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_va, next_ip_va)?;
            }
            RelocKind::RodataRipRel32 { rodata_off: ro_off } => {
                let target_va = rodata_off
                    .checked_add(u64::from(*ro_off))
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_va, next_ip_va)?;
            }
            RelocKind::BssRipRel32 { bss_off } => {
                if obj.bss_size == 0 {
                    return Err(LinkError::UnsupportedReloc(
                        "BSS relocation with zero BSS size".into(),
                    ));
                }
                let target_va = bss_vaddr
                    .checked_add(u64::from(*bss_off))
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_va, next_ip_va)?;
            }
            RelocKind::LinuxPltRel32 { func, .. } => {
                let idx = *plt_index_map
                    .get(func)
                    .ok_or_else(|| LinkError::MissingSymbol(func.clone()))?;
                let target_va = plt_vaddr
                    .checked_add(
                        u64::try_from(idx + 1)
                            .map_err(|_| LinkError::ImageOverflow)?
                            .checked_mul(16)
                            .ok_or(LinkError::ImageOverflow)?,
                    )
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_va, next_ip_va)?;
            }
            RelocKind::Win64ImportRipRel32 { dll, func } => {
                return Err(LinkError::UnsupportedReloc(format!(
                    "Win64 import {dll}!{func} in ELF64 binary"
                )));
            }
        }
    }

    // Build .dynamic bytes
    let mut dynamic_bytes =
        vec![0u8; usize::try_from(dynamic_len).map_err(|_| LinkError::ImageOverflow)?];
    for (idx, (tag, val)) in dyn_entries.iter().enumerate() {
        let base = idx.checked_mul(16).ok_or(LinkError::ImageOverflow)?;
        write_u64(&mut dynamic_bytes, base, *tag);
        write_u64(&mut dynamic_bytes, base + 8, *val);
    }

    let total_size = rw_off
        .checked_add(seg2_filesz)
        .ok_or(LinkError::ImageOverflow)?;
    let mut image = vec![0u8; usize::try_from(total_size).map_err(|_| LinkError::ImageOverflow)?];

    let entry_vaddr = match entry_off {
        Some(off) => text_vaddr
            .checked_add(u64::from(off))
            .ok_or(LinkError::ImageOverflow)?,
        None => 0,
    };
    write_elf_header(&mut image, entry_vaddr, phnum);

    // Strict W^X verification
    check_wx(PF_R)?;
    check_wx(PF_R | PF_X)?;
    check_wx(PF_R | PF_W)?;

    let mut ph_idx = 0usize;
    // PT_PHDR + PT_INTERP must precede PT_LOAD for dynamic ELF64 PIE executables.
    if !is_shared {
        let phdr_table_size = u64::from(phnum)
            .checked_mul(56)
            .ok_or(LinkError::ImageOverflow)?;
        write_phdr(
            &mut image,
            64 + ph_idx * 56,
            PT_PHDR,
            PF_R,
            64,
            64,
            phdr_table_size,
            phdr_table_size,
            8,
        );
        ph_idx += 1;

        let interp_len = u64::try_from(LINUX_INTERP.len()).map_err(|_| LinkError::ImageOverflow)?;
        write_phdr(
            &mut image,
            64 + ph_idx * 56,
            PT_INTERP,
            PF_R,
            interp_off,
            interp_off,
            interp_len,
            interp_len,
            1,
        );
        ph_idx += 1;
    }
    // PT_LOAD 0: RO
    write_phdr(
        &mut image,
        64 + ph_idx * 56,
        PT_LOAD,
        PF_R,
        0,
        0,
        seg0_filesz,
        seg0_filesz,
        PAGE_SIZE,
    );
    ph_idx += 1;
    // PT_LOAD 1: RX (.text + .plt)
    write_phdr(
        &mut image,
        64 + ph_idx * 56,
        PT_LOAD,
        PF_R | PF_X,
        text_off,
        text_vaddr,
        seg1_filesz,
        seg1_filesz,
        PAGE_SIZE,
    );
    ph_idx += 1;
    // PT_LOAD 2: RW (.dynamic + .got.plt + .bss)
    write_phdr(
        &mut image,
        64 + ph_idx * 56,
        PT_LOAD,
        PF_R | PF_W,
        rw_off,
        rw_vaddr,
        seg2_filesz,
        seg2_memsz,
        PAGE_SIZE,
    );
    ph_idx += 1;
    // PT_DYNAMIC
    write_phdr(
        &mut image,
        64 + ph_idx * 56,
        PT_DYNAMIC,
        PF_R | PF_W,
        rw_off,
        rw_vaddr,
        dynamic_len,
        dynamic_len,
        8,
    );
    ph_idx += 1;
    // PT_GNU_STACK
    write_phdr(
        &mut image,
        64 + ph_idx * 56,
        PT_GNU_STACK,
        PF_R | PF_W,
        0,
        0,
        0,
        0,
        16,
    );
    ph_idx += 1;
    // PT_GNU_RELRO (covers .dynamic + .got.plt up to page-aligned relro_memsz)
    write_phdr(
        &mut image,
        64 + ph_idx * 56,
        PT_GNU_RELRO,
        PF_R,
        rw_off,
        rw_vaddr,
        seg2_filesz,
        relro_memsz,
        1,
    );

    // Copy all sections into image
    if !is_shared {
        copy_slice(&mut image, interp_off, LINUX_INTERP)?;
    }
    copy_slice(&mut image, hash_off, &hash_bytes)?;
    copy_slice(&mut image, dynsym_off, &dynsym)?;
    copy_slice(&mut image, dynstr_off, &dynstr)?;
    copy_slice(&mut image, rela_plt_off, &rela_plt)?;
    copy_slice(&mut image, rodata_off, &rodata)?;
    copy_slice(&mut image, text_off, &text)?;
    copy_slice(&mut image, rw_off, &dynamic_bytes)?;
    copy_slice(
        &mut image,
        rw_off
            .checked_add(got_plt_off_in_rw)
            .ok_or(LinkError::ImageOverflow)?,
        &got_plt,
    )?;

    Ok(image)
}

fn check_wx(flags: u32) -> Result<(), LinkError> {
    if (flags & PF_WX) == PF_WX {
        return Err(LinkError::UnsupportedReloc(
            "ELF64 W^X violation: RWX segment forbidden".into(),
        ));
    }
    Ok(())
}

fn rel32_checked(target_va: u64, next_ip_va: u64) -> Result<i32, LinkError> {
    let delta = i128::from(target_va) - i128::from(next_ip_va);
    i32::try_from(delta).map_err(|_| LinkError::Rel32Overflow)
}

fn elf_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in name {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xF000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

fn insert_elf_hash(
    buckets: &mut [u32],
    chains: &mut [u32],
    nbucket: u32,
    name: &[u8],
    sym_idx: u32,
) {
    if nbucket == 0 {
        return;
    }
    let (Ok(b), Ok(idx)) = (
        usize::try_from(elf_hash(name) % nbucket),
        usize::try_from(sym_idx),
    ) else {
        return;
    };
    if let (Some(b_slot), Some(c_slot)) = (buckets.get_mut(b), chains.get_mut(idx)) {
        *c_slot = *b_slot;
        *b_slot = sym_idx;
    }
}

fn write_elf_header(image: &mut [u8], entry_vaddr: u64, phnum: u16) {
    if let Some(ident) = image.get_mut(0..8) {
        ident.copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
    }
    write_u16(image, 16, 3); // e_type = ET_DYN (PIE / shared object)
    write_u16(image, 18, 62); // e_machine = EM_X86_64
    write_u32(image, 20, 1); // e_version = 1
    write_u64(image, 24, entry_vaddr);
    write_u64(image, 32, 64); // e_phoff
    write_u64(image, 40, 0); // e_shoff
    write_u32(image, 48, 0); // e_flags
    write_u16(image, 52, 64); // e_ehsize
    write_u16(image, 54, 56); // e_phentsize
    write_u16(image, 56, phnum);
    write_u16(image, 58, 0);
    write_u16(image, 60, 0);
    write_u16(image, 62, 0);
}

fn copy_slice(dst: &mut [u8], off: u64, src: &[u8]) -> Result<(), LinkError> {
    let start = usize::try_from(off).map_err(|_| LinkError::ImageOverflow)?;
    let end = start
        .checked_add(src.len())
        .ok_or(LinkError::ImageOverflow)?;
    let slice = dst.get_mut(start..end).ok_or(LinkError::ImageOverflow)?;
    slice.copy_from_slice(src);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    buf: &mut [u8],
    off: usize,
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) {
    write_u32(buf, off, p_type);
    write_u32(buf, off + 4, p_flags);
    write_u64(buf, off + 8, p_offset);
    write_u64(buf, off + 16, p_vaddr);
    write_u64(buf, off + 24, p_vaddr); // p_paddr
    write_u64(buf, off + 32, p_filesz);
    write_u64(buf, off + 40, p_memsz);
    write_u64(buf, off + 48, p_align);
}

fn write_u16(buf: &mut [u8], off: usize, v: u16) {
    if let Some(s) = buf.get_mut(off..off + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    if let Some(s) = buf.get_mut(off..off + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    if let Some(s) = buf.get_mut(off..off + 8) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}
