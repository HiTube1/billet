use crate::{align_up_u32, patch_rel32, LinkError};
use billet_codegen_x64::{EmitKind, ObjModule, RelocKind, Target, UnwindOp, UnwindRecord};
use std::collections::{BTreeMap, BTreeSet};

const IMAGE_BASE_EXE: u64 = 0x0000_0001_4000_0000;
const IMAGE_BASE_DLL: u64 = 0x0000_0001_8000_0000;
const SECTION_ALIGN: u32 = 0x1000;
const FILE_ALIGN: u32 = 0x200;
const HEADERS_SIZE: u32 = 0x200;
const TEXT_RVA: u32 = 0x1000;

pub fn link_pe(obj: &ObjModule) -> Result<Vec<u8>, LinkError> {
    if obj.target != Target::Win64 {
        return Err(LinkError::TargetMismatch);
    }
    let entry_off = *obj
        .symbols
        .get(&obj.entry_sym)
        .ok_or_else(|| LinkError::MissingSymbol(obj.entry_sym.clone()))?;

    let mut text = obj.text.clone();
    if text.is_empty() {
        text.push(0xC3);
    }
    let text_vsize = u32::try_from(text.len()).map_err(|_| LinkError::ImageOverflow)?;
    let text_raw_size = align_up_u32(text_vsize, FILE_ALIGN)?;
    let rdata_rva = TEXT_RVA
        .checked_add(align_up_u32(text_vsize, SECTION_ALIGN)?)
        .ok_or(LinkError::ImageOverflow)?;

    // Collect & deduplicate Win64 imports case-insensitively by DLL name (deterministic BTreeMap)
    let mut dll_imports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for reloc in &obj.relocs {
        if let RelocKind::Win64ImportRipRel32 { dll, func } = &reloc.kind {
            dll_imports
                .entry(dll.to_ascii_lowercase())
                .or_default()
                .insert(func.clone());
        }
    }

    // Build .rdata: [rodata] [aligned Import Table + IAT + ILT + Hint/Names] [aligned .xdata]
    let mut rdata = obj.rodata.clone();
    while !rdata.len().is_multiple_of(8) {
        rdata.push(0);
    }

    let mut iat_rva_map: BTreeMap<(String, String), u32> = BTreeMap::new();
    let mut import_dir_rva = 0u32;
    let mut import_dir_size = 0u32;
    let mut iat_table_rva = 0u32;
    let mut iat_table_size = 0u32;

    if !dll_imports.is_empty() {
        let dll_list: Vec<(String, Vec<String>)> = dll_imports
            .into_iter()
            .map(|(d, fs)| (d, fs.into_iter().collect()))
            .collect();

        let idt_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        let idt_size = u32::try_from(
            dll_list
                .len()
                .checked_add(1)
                .ok_or(LinkError::ImageOverflow)?,
        )
        .map_err(|_| LinkError::ImageOverflow)?
        .checked_mul(20)
        .ok_or(LinkError::ImageOverflow)?;
        import_dir_rva = rdata_rva
            .checked_add(idt_off)
            .ok_or(LinkError::ImageOverflow)?;
        import_dir_size = idt_size;
        rdata.resize(
            usize::try_from(
                idt_off
                    .checked_add(idt_size)
                    .ok_or(LinkError::ImageOverflow)?,
            )
            .map_err(|_| LinkError::ImageOverflow)?,
            0,
        );
        while !rdata.len().is_multiple_of(8) {
            rdata.push(0);
        }

        // IAT section
        let iat_off_start = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        iat_table_rva = rdata_rva
            .checked_add(iat_off_start)
            .ok_or(LinkError::ImageOverflow)?;
        let mut dll_iat_offs: Vec<u32> = Vec::with_capacity(dll_list.len());
        for (_, funcs) in &dll_list {
            let off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
            dll_iat_offs.push(off);
            let bytes = funcs
                .len()
                .checked_add(1)
                .and_then(|n| n.checked_mul(8))
                .ok_or(LinkError::ImageOverflow)?;
            let new_len = rdata
                .len()
                .checked_add(bytes)
                .ok_or(LinkError::ImageOverflow)?;
            rdata.resize(new_len, 0);
        }
        let iat_off_end = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        iat_table_size = iat_off_end.saturating_sub(iat_off_start);

        // ILT section
        let mut dll_ilt_offs: Vec<u32> = Vec::with_capacity(dll_list.len());
        for (_, funcs) in &dll_list {
            let off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
            dll_ilt_offs.push(off);
            let bytes = funcs
                .len()
                .checked_add(1)
                .and_then(|n| n.checked_mul(8))
                .ok_or(LinkError::ImageOverflow)?;
            let new_len = rdata
                .len()
                .checked_add(bytes)
                .ok_or(LinkError::ImageOverflow)?;
            rdata.resize(new_len, 0);
        }

        // Hint/Name entries + DLL name strings, patching ILT/IAT and IDT
        for (idx, (dll, funcs)) in dll_list.iter().enumerate() {
            let ilt_off = *dll_ilt_offs.get(idx).ok_or(LinkError::ImageOverflow)?;
            let iat_off = *dll_iat_offs.get(idx).ok_or(LinkError::ImageOverflow)?;

            for (fidx, func) in funcs.iter().enumerate() {
                if !rdata.len().is_multiple_of(2) {
                    rdata.push(0);
                }
                crate::validate_c_string_name(func, "PE import symbol")?;
                let hn_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
                let hn_rva = rdata_rva
                    .checked_add(hn_off)
                    .ok_or(LinkError::ImageOverflow)?;
                rdata.extend_from_slice(&0u16.to_le_bytes()); // Hint = 0
                rdata.extend_from_slice(func.as_bytes());
                rdata.push(0);

                let slot_delta = u32::try_from(fidx)
                    .map_err(|_| LinkError::ImageOverflow)?
                    .checked_mul(8)
                    .ok_or(LinkError::ImageOverflow)?;
                let ilt_slot = usize::try_from(
                    ilt_off
                        .checked_add(slot_delta)
                        .ok_or(LinkError::ImageOverflow)?,
                )
                .map_err(|_| LinkError::ImageOverflow)?;
                let iat_slot = usize::try_from(
                    iat_off
                        .checked_add(slot_delta)
                        .ok_or(LinkError::ImageOverflow)?,
                )
                .map_err(|_| LinkError::ImageOverflow)?;
                let entry_val = u64::from(hn_rva).to_le_bytes();
                if let Some(s) = rdata.get_mut(ilt_slot..ilt_slot + 8) {
                    s.copy_from_slice(&entry_val);
                }
                if let Some(s) = rdata.get_mut(iat_slot..iat_slot + 8) {
                    s.copy_from_slice(&entry_val);
                }
                let iat_slot_rva = rdata_rva
                    .checked_add(iat_off)
                    .and_then(|v| v.checked_add(slot_delta))
                    .ok_or(LinkError::ImageOverflow)?;
                iat_rva_map.insert((dll.clone(), func.clone()), iat_slot_rva);
            }

            crate::validate_c_string_name(dll, "PE import DLL")?;
            let name_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
            let name_rva = rdata_rva
                .checked_add(name_off)
                .ok_or(LinkError::ImageOverflow)?;
            rdata.extend_from_slice(dll.as_bytes());
            rdata.push(0);

            // Write IMAGE_IMPORT_DESCRIPTOR (20 bytes)
            let desc_off = usize::try_from(
                idt_off
                    .checked_add(
                        u32::try_from(idx)
                            .map_err(|_| LinkError::ImageOverflow)?
                            .checked_mul(20)
                            .ok_or(LinkError::ImageOverflow)?,
                    )
                    .ok_or(LinkError::ImageOverflow)?,
            )
            .map_err(|_| LinkError::ImageOverflow)?;
            let ilt_rva = rdata_rva
                .checked_add(ilt_off)
                .ok_or(LinkError::ImageOverflow)?;
            let iat_rva = rdata_rva
                .checked_add(iat_off)
                .ok_or(LinkError::ImageOverflow)?;
            write_u32_at(&mut rdata, desc_off, ilt_rva);
            write_u32_at(&mut rdata, desc_off + 4, 0); // TimeDateStamp = 0
            write_u32_at(&mut rdata, desc_off + 8, 0); // ForwarderChain = 0
            write_u32_at(&mut rdata, desc_off + 12, name_rva);
            write_u32_at(&mut rdata, desc_off + 16, iat_rva);
        }
    }

    // Build Export Directory (.edata) inside .rdata when emitting a Win64 DLL
    let mut export_dir_rva = 0u32;
    let mut export_dir_size = 0u32;
    if obj.emit_kind == EmitKind::SharedLib && !obj.exports.is_empty() {
        let mut sorted_exports: BTreeSet<&str> = BTreeSet::new();
        for name in &obj.exports {
            sorted_exports.insert(name.as_str());
        }
        let exp_names: Vec<&str> = sorted_exports.into_iter().collect();
        let n_exp = u32::try_from(exp_names.len()).map_err(|_| LinkError::ImageOverflow)?;

        while !rdata.len().is_multiple_of(4) {
            rdata.push(0);
        }
        let exp_dir_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        export_dir_rva = rdata_rva
            .checked_add(exp_dir_off)
            .ok_or(LinkError::ImageOverflow)?;
        let dir_end = usize::try_from(exp_dir_off)
            .map_err(|_| LinkError::ImageOverflow)?
            .checked_add(40)
            .ok_or(LinkError::ImageOverflow)?;
        rdata.resize(dir_end, 0);

        let eat_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        let eat_rva = rdata_rva
            .checked_add(eat_off)
            .ok_or(LinkError::ImageOverflow)?;
        for name in &exp_names {
            let sym_off = *obj
                .symbols
                .get(*name)
                .ok_or_else(|| LinkError::MissingSymbol((*name).to_owned()))?;
            let func_rva = TEXT_RVA
                .checked_add(sym_off)
                .ok_or(LinkError::ImageOverflow)?;
            rdata.extend_from_slice(&func_rva.to_le_bytes());
        }

        let enpt_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        let enpt_rva = rdata_rva
            .checked_add(enpt_off)
            .ok_or(LinkError::ImageOverflow)?;
        let enpt_bytes = exp_names
            .len()
            .checked_mul(4)
            .ok_or(LinkError::ImageOverflow)?;
        let enpt_end = rdata
            .len()
            .checked_add(enpt_bytes)
            .ok_or(LinkError::ImageOverflow)?;
        rdata.resize(enpt_end, 0);

        let eot_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        let eot_rva = rdata_rva
            .checked_add(eot_off)
            .ok_or(LinkError::ImageOverflow)?;
        for idx in 0..exp_names.len() {
            let ord = u16::try_from(idx).map_err(|_| LinkError::ImageOverflow)?;
            rdata.extend_from_slice(&ord.to_le_bytes());
        }

        let dll_name_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        let dll_name_rva = rdata_rva
            .checked_add(dll_name_off)
            .ok_or(LinkError::ImageOverflow)?;
        let dll_name = obj.soname.as_deref().unwrap_or("billet_mod.dll");
        crate::validate_c_string_name(dll_name, "PE export DLL")?;
        rdata.extend_from_slice(dll_name.as_bytes());
        rdata.push(0);

        for (idx, name) in exp_names.iter().enumerate() {
            crate::validate_c_string_name(name, "PE export symbol")?;
            let str_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
            let str_rva = rdata_rva
                .checked_add(str_off)
                .ok_or(LinkError::ImageOverflow)?;
            rdata.extend_from_slice(name.as_bytes());
            rdata.push(0);

            let slot = usize::try_from(enpt_off)
                .map_err(|_| LinkError::ImageOverflow)?
                .checked_add(idx.checked_mul(4).ok_or(LinkError::ImageOverflow)?)
                .ok_or(LinkError::ImageOverflow)?;
            write_u32_at(&mut rdata, slot, str_rva);
        }

        let exp_end_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        export_dir_size = exp_end_off.saturating_sub(exp_dir_off);

        let d = usize::try_from(exp_dir_off).map_err(|_| LinkError::ImageOverflow)?;
        write_u32_at(&mut rdata, d, 0); // Characteristics
        write_u32_at(&mut rdata, d + 4, 0); // TimeDateStamp
        write_u16_at(&mut rdata, d + 8, 0); // MajorVersion
        write_u16_at(&mut rdata, d + 10, 0); // MinorVersion
        write_u32_at(&mut rdata, d + 12, dll_name_rva); // Name
        write_u32_at(&mut rdata, d + 16, 1); // Base (ordinal base = 1)
        write_u32_at(&mut rdata, d + 20, n_exp); // NumberOfFunctions
        write_u32_at(&mut rdata, d + 24, n_exp); // NumberOfNames
        write_u32_at(&mut rdata, d + 28, eat_rva); // AddressOfFunctions
        write_u32_at(&mut rdata, d + 32, enpt_rva); // AddressOfNames
        write_u32_at(&mut rdata, d + 36, eot_rva); // AddressOfNameOrdinals
    }

    // Build .xdata (UNWIND_INFO v1 + UNWIND_CODE[]) inside .rdata and sorted .pdata (RUNTIME_FUNCTION)
    let mut sorted_pdata: Vec<UnwindRecord> = obj.pdata.clone();
    sorted_pdata.sort_by_key(|u| u.start);
    let mut pdata_bytes: Vec<u8> = Vec::with_capacity(sorted_pdata.len().saturating_mul(12));
    for rec in &sorted_pdata {
        while !rdata.len().is_multiple_of(4) {
            rdata.push(0);
        }
        let xdata_off = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
        let xdata_rva = rdata_rva
            .checked_add(xdata_off)
            .ok_or(LinkError::ImageOverflow)?;
        encode_unwind_info(rec, &mut rdata)?;

        let begin_rva = TEXT_RVA
            .checked_add(rec.start)
            .ok_or(LinkError::ImageOverflow)?;
        let end_rva = TEXT_RVA
            .checked_add(rec.end)
            .ok_or(LinkError::ImageOverflow)?;
        pdata_bytes.extend_from_slice(&begin_rva.to_le_bytes());
        pdata_bytes.extend_from_slice(&end_rva.to_le_bytes());
        pdata_bytes.extend_from_slice(&xdata_rva.to_le_bytes());
    }

    if rdata.is_empty() {
        rdata.push(0);
    }
    let rdata_vsize = u32::try_from(rdata.len()).map_err(|_| LinkError::ImageOverflow)?;
    let rdata_raw_size = align_up_u32(rdata_vsize, FILE_ALIGN)?;

    let pdata_rva = rdata_rva
        .checked_add(align_up_u32(rdata_vsize, SECTION_ALIGN)?)
        .ok_or(LinkError::ImageOverflow)?;
    let pdata_vsize = u32::try_from(pdata_bytes.len()).map_err(|_| LinkError::ImageOverflow)?;
    let pdata_raw_size = if pdata_vsize == 0 {
        FILE_ALIGN
    } else {
        align_up_u32(pdata_vsize, FILE_ALIGN)?
    };
    let has_bss = obj.bss_size > 0
        || obj
            .relocs
            .iter()
            .any(|r| matches!(r.kind, RelocKind::BssRipRel32 { .. }));
    let bss_rva = pdata_rva
        .checked_add(align_up_u32(pdata_vsize.max(1), SECTION_ALIGN)?)
        .ok_or(LinkError::ImageOverflow)?;
    let bss_vsize = if has_bss {
        u32::try_from(obj.bss_size.max(1)).map_err(|_| LinkError::ImageOverflow)?
    } else {
        0
    };
    let size_of_image = if has_bss {
        bss_rva
            .checked_add(align_up_u32(bss_vsize, SECTION_ALIGN)?)
            .ok_or(LinkError::ImageOverflow)?
    } else {
        bss_rva
    };

    // ASLR invariant: DYNAMIC_BASE (0x0040) without a .reloc table requires 100% RIP-relative
    // relocations and zero absolute (Abs64) fixups.
    for reloc in &obj.relocs {
        match &reloc.kind {
            RelocKind::TextRel32 { .. }
            | RelocKind::RodataRipRel32 { .. }
            | RelocKind::BssRipRel32 { .. }
            | RelocKind::Win64ImportRipRel32 { .. } => {}
            RelocKind::LinuxPltRel32 { lib, func } => {
                return Err(LinkError::UnsupportedReloc(format!(
                    "Linux PLT import {lib}!{func} in PE32+ image"
                )));
            }
        }
    }

    // Patch all relocations in `.text`
    for reloc in &obj.relocs {
        let next_ip_rva = u64::from(TEXT_RVA)
            .checked_add(u64::from(reloc.patch_off))
            .and_then(|v| v.checked_add(4))
            .ok_or(LinkError::ImageOverflow)?;
        match &reloc.kind {
            RelocKind::TextRel32 { target_sym } => {
                let sym_off = *obj
                    .symbols
                    .get(target_sym)
                    .ok_or_else(|| LinkError::MissingSymbol(target_sym.clone()))?;
                let target_rva = u64::from(TEXT_RVA)
                    .checked_add(u64::from(sym_off))
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_rva, next_ip_rva)?;
            }
            RelocKind::RodataRipRel32 { rodata_off } => {
                let target_rva = u64::from(rdata_rva)
                    .checked_add(u64::from(*rodata_off))
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_rva, next_ip_rva)?;
            }
            RelocKind::BssRipRel32 { bss_off } => {
                if !has_bss || u64::from(*bss_off) >= obj.bss_size.max(1) {
                    return Err(LinkError::ImageOverflow);
                }
                let target_rva = u64::from(bss_rva)
                    .checked_add(u64::from(*bss_off))
                    .ok_or(LinkError::ImageOverflow)?;
                patch_rel32(&mut text, reloc.patch_off, target_rva, next_ip_rva)?;
            }
            RelocKind::Win64ImportRipRel32 { dll, func } => {
                let key = (dll.to_ascii_lowercase(), func.clone());
                let slot_rva = *iat_rva_map
                    .get(&key)
                    .ok_or_else(|| LinkError::MissingSymbol(format!("{dll}!{func}")))?;
                patch_rel32(&mut text, reloc.patch_off, u64::from(slot_rva), next_ip_rva)?;
            }
            RelocKind::LinuxPltRel32 { lib, func } => {
                return Err(LinkError::UnsupportedReloc(format!(
                    "Linux PLT import {lib}!{func} in PE32+ image"
                )));
            }
        }
    }

    // File offsets (4 sections require 0x188 + 4*40 = 0x228 -> align up to 0x400)
    let headers_size = if has_bss { 0x400 } else { HEADERS_SIZE };
    let text_file_off = headers_size;
    let rdata_file_off = text_file_off
        .checked_add(text_raw_size)
        .ok_or(LinkError::ImageOverflow)?;
    let pdata_file_off = rdata_file_off
        .checked_add(rdata_raw_size)
        .ok_or(LinkError::ImageOverflow)?;
    let total_file_size = pdata_file_off
        .checked_add(pdata_raw_size)
        .ok_or(LinkError::ImageOverflow)?;

    let mut image =
        vec![0u8; usize::try_from(total_file_size).map_err(|_| LinkError::ImageOverflow)?];

    // DOS Header
    if let Some(mz) = image.get_mut(0..2) {
        mz.copy_from_slice(b"MZ");
    }
    write_u32_at(&mut image, 0x3C, 0x80); // e_lfanew = 0x80

    // PE signature + COFF Header at 0x80
    if let Some(sig) = image.get_mut(0x80..0x84) {
        sig.copy_from_slice(b"PE\0\0");
    }
    write_u16_at(&mut image, 0x84, 0x8664); // AMD64
    let num_sections: u16 = if has_bss { 4 } else { 3 };
    write_u16_at(&mut image, 0x86, num_sections); // NumberOfSections (.text, .rdata, .pdata[, .bss])
    write_u32_at(&mut image, 0x88, 0); // TimeDateStamp = 0 (deterministic)
    write_u32_at(&mut image, 0x8C, 0); // PointerToSymbolTable
    write_u32_at(&mut image, 0x90, 0); // NumberOfSymbols
    write_u16_at(&mut image, 0x94, 240); // SizeOfOptionalHeader
    let is_dll = obj.emit_kind == EmitKind::SharedLib;
    let coff_chars: u16 = if is_dll { 0x2022 } else { 0x0022 }; // IMAGE_FILE_DLL | LARGE_ADDRESS_AWARE | EXECUTABLE_IMAGE
    write_u16_at(&mut image, 0x96, coff_chars);

    // Optional Header (PE32+) at 0x98
    let opt = 0x98usize;
    write_u16_at(&mut image, opt, 0x020B); // PE32+
    if let Some(ver) = image.get_mut(opt + 2..opt + 4) {
        ver.copy_from_slice(&[0, 2]); // MajorLinkerVersion = 0, MinorLinkerVersion = 2
    }
    write_u32_at(&mut image, opt + 4, text_raw_size); // SizeOfCode
    write_u32_at(
        &mut image,
        opt + 8,
        rdata_raw_size
            .checked_add(pdata_raw_size)
            .ok_or(LinkError::ImageOverflow)?,
    );
    let uninit_size = if has_bss {
        align_up_u32(bss_vsize, SECTION_ALIGN)?
    } else {
        0
    };
    write_u32_at(&mut image, opt + 12, uninit_size); // SizeOfUninitializedData
    write_u32_at(
        &mut image,
        opt + 16,
        TEXT_RVA
            .checked_add(entry_off)
            .ok_or(LinkError::ImageOverflow)?,
    );
    write_u32_at(&mut image, opt + 20, TEXT_RVA); // BaseOfCode
    write_u64_at(
        &mut image,
        opt + 24,
        if is_dll {
            IMAGE_BASE_DLL
        } else {
            IMAGE_BASE_EXE
        },
    );
    write_u32_at(&mut image, opt + 32, SECTION_ALIGN);
    write_u32_at(&mut image, opt + 36, FILE_ALIGN);
    write_u16_at(&mut image, opt + 40, 6); // MajorOSVersion
    write_u16_at(&mut image, opt + 42, 0);
    write_u16_at(&mut image, opt + 48, 6); // MajorSubsystemVersion
    write_u16_at(&mut image, opt + 50, 0);
    write_u32_at(&mut image, opt + 56, size_of_image);
    write_u32_at(&mut image, opt + 60, headers_size);
    write_u32_at(&mut image, opt + 64, 0); // CheckSum
    write_u16_at(&mut image, opt + 68, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    write_u16_at(&mut image, opt + 70, 0x8160); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TSA
    write_u64_at(&mut image, opt + 72, 0x0010_0000); // StackReserve (1 MiB)
    write_u64_at(&mut image, opt + 80, 0x0000_1000); // StackCommit
    write_u64_at(&mut image, opt + 88, 0x0010_0000); // HeapReserve
    write_u64_at(&mut image, opt + 96, 0x0000_1000); // HeapCommit
    write_u32_at(&mut image, opt + 108, 16); // NumberOfRvaAndSizes

    // Data Directories at opt + 112
    let dd = opt + 112;
    // [0] Export Table (.edata)
    if export_dir_size > 0 {
        write_u32_at(&mut image, dd, export_dir_rva);
        write_u32_at(&mut image, dd + 4, export_dir_size);
    }
    // [1] Import Table
    write_u32_at(&mut image, dd + 8, import_dir_rva);
    write_u32_at(&mut image, dd + 12, import_dir_size);
    // [3] Exception Table (.pdata)
    if pdata_vsize > 0 {
        write_u32_at(&mut image, dd + 24, pdata_rva);
        write_u32_at(&mut image, dd + 28, pdata_vsize);
    }
    // [12] IAT
    write_u32_at(&mut image, dd + 96, iat_table_rva);
    write_u32_at(&mut image, dd + 100, iat_table_size);

    // Section Headers at opt + 240 = 0x188 (3 * 40 = 120 bytes -> ends at 0x200!)
    let sh = opt + 240;
    write_section_header(
        &mut image,
        sh,
        b".text\0\0\0",
        text_vsize,
        TEXT_RVA,
        text_raw_size,
        text_file_off,
        0x6000_0020,
    );
    write_section_header(
        &mut image,
        sh + 40,
        b".rdata\0\0",
        rdata_vsize,
        rdata_rva,
        rdata_raw_size,
        rdata_file_off,
        0x4000_0040,
    );
    write_section_header(
        &mut image,
        sh + 80,
        b".pdata\0\0",
        pdata_vsize.max(1),
        pdata_rva,
        pdata_raw_size,
        pdata_file_off,
        0x4000_0040,
    );
    if has_bss {
        write_section_header(
            &mut image,
            sh + 120,
            b".bss\0\0\0\0",
            bss_vsize,
            bss_rva,
            0,
            0,
            0xC000_0080,
        );
    }

    // Copy section data
    copy_into(&mut image, text_file_off, &text)?;
    copy_into(&mut image, rdata_file_off, &rdata)?;
    copy_into(&mut image, pdata_file_off, &pdata_bytes)?;

    Ok(image)
}

#[allow(clippy::too_many_arguments)]
fn write_section_header(
    buf: &mut [u8],
    off: usize,
    name: &[u8; 8],
    vsize: u32,
    rva: u32,
    raw_size: u32,
    raw_off: u32,
    chars: u32,
) {
    if let Some(dst) = buf.get_mut(off..off + 8) {
        dst.copy_from_slice(name);
    }
    write_u32_at(buf, off + 8, vsize);
    write_u32_at(buf, off + 12, rva);
    write_u32_at(buf, off + 16, raw_size);
    write_u32_at(buf, off + 20, raw_off);
    write_u32_at(buf, off + 36, chars);
}

fn copy_into(dst: &mut [u8], file_off: u32, src: &[u8]) -> Result<(), LinkError> {
    let start = usize::try_from(file_off).map_err(|_| LinkError::ImageOverflow)?;
    let end = start
        .checked_add(src.len())
        .ok_or(LinkError::ImageOverflow)?;
    let slice = dst.get_mut(start..end).ok_or(LinkError::ImageOverflow)?;
    slice.copy_from_slice(src);
    Ok(())
}

fn write_u16_at(buf: &mut [u8], off: usize, v: u16) {
    if let Some(s) = buf.get_mut(off..off + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn write_u32_at(buf: &mut [u8], off: usize, v: u32) {
    if let Some(s) = buf.get_mut(off..off + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn write_u64_at(buf: &mut [u8], off: usize, v: u64) {
    if let Some(s) = buf.get_mut(off..off + 8) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// Encodes a Win64 x64 `UNWIND_INFO` (Version 1) structure and its reversed `UNWIND_CODE[]`
/// array (padded to an even number of `u16` slots for 4-byte alignment) into `out`.
fn encode_unwind_info(rec: &UnwindRecord, out: &mut Vec<u8>) -> Result<(), LinkError> {
    const UWOP_PUSH_NONVOL: u8 = 0;
    const UWOP_ALLOC_LARGE: u8 = 1;
    const UWOP_ALLOC_SMALL: u8 = 2;
    const UWOP_SET_FPREG: u8 = 3;

    let mut codes: Vec<u16> = Vec::new();
    let mut has_fpreg = false;

    // Win64 UNWIND_CODE entries must be sorted in descending order of CodeOffset
    // (reverse order of prolog execution).
    for op in rec.ops.iter().rev() {
        match *op {
            UnwindOp::PushNonvol { prolog_off, reg } => {
                let op_byte = (reg.id() << 4) | UWOP_PUSH_NONVOL;
                codes.push(u16::from_le_bytes([prolog_off, op_byte]));
            }
            UnwindOp::SetFpreg { prolog_off } => {
                has_fpreg = true;
                let op_byte = UWOP_SET_FPREG;
                codes.push(u16::from_le_bytes([prolog_off, op_byte]));
            }
            UnwindOp::Alloc { prolog_off, size } => {
                if size == 0 {
                    continue;
                }
                if (8..=128).contains(&size) && size.is_multiple_of(8) {
                    let info =
                        u8::try_from((size / 8) - 1).map_err(|_| LinkError::ImageOverflow)?;
                    let op_byte = (info << 4) | UWOP_ALLOC_SMALL;
                    codes.push(u16::from_le_bytes([prolog_off, op_byte]));
                } else if size <= 524_280 && size.is_multiple_of(8) {
                    let op_byte = UWOP_ALLOC_LARGE; // OpInfo = 0 -> scaled by 8 in 1 extra u16
                    let scaled = u16::try_from(size / 8).map_err(|_| LinkError::ImageOverflow)?;
                    codes.push(u16::from_le_bytes([prolog_off, op_byte]));
                    codes.push(scaled);
                } else {
                    let op_byte = (1u8 << 4) | UWOP_ALLOC_LARGE; // OpInfo = 1 -> raw u32 in 2 extra u16s
                    let lo = u16::try_from(size & 0xFFFF).map_err(|_| LinkError::ImageOverflow)?;
                    let hi = u16::try_from(size >> 16).map_err(|_| LinkError::ImageOverflow)?;
                    codes.push(u16::from_le_bytes([prolog_off, op_byte]));
                    codes.push(lo);
                    codes.push(hi);
                }
            }
        }
    }

    let count_of_codes = u8::try_from(codes.len()).map_err(|_| LinkError::ImageOverflow)?;
    let frame_reg_byte = if has_fpreg { 0x05 } else { 0x00 }; // RBP = 5, FrameOffset = 0

    out.push(0x01); // Version 1, Flags 0
    out.push(rec.prolog_size);
    out.push(count_of_codes);
    out.push(frame_reg_byte);
    for slot in &codes {
        out.extend_from_slice(&slot.to_le_bytes());
    }
    if !codes.len().is_multiple_of(2) {
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    Ok(())
}
