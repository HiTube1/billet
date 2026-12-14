use crate::{align_up_u64, patch_rel32, LinkError};
use billet_codegen_x64::{ObjModule, RelocKind, Target};

const BASE_VADDR: u64 = 0;
const PAGE_SIZE: u64 = 0x1000;
const TEXT_OFFSET: u64 = 0x1000;
const TEXT_VADDR: u64 = BASE_VADDR + TEXT_OFFSET;

pub fn link_elf(obj: &ObjModule) -> Result<Vec<u8>, LinkError> {
    if obj.target != Target::LinuxX64 {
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
    let text_len = u64::try_from(text.len()).map_err(|_| LinkError::ImageOverflow)?;
    let rodata_offset = align_up_u64(
        TEXT_OFFSET
            .checked_add(text_len)
            .ok_or(LinkError::ImageOverflow)?,
        PAGE_SIZE,
    )?;
    // Guarantee p_vaddr % 0x1000 == p_offset % 0x1000
    let rodata_vaddr = BASE_VADDR
        .checked_add(rodata_offset)
        .ok_or(LinkError::ImageOverflow)?;
    let rodata = if obj.rodata.is_empty() {
        vec![0u8]
    } else {
        obj.rodata.clone()
    };
    let rodata_len = u64::try_from(rodata.len()).map_err(|_| LinkError::ImageOverflow)?;

    // Patch all relocations in `.text`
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
            RelocKind::Win64ImportRipRel32 { dll, func } => {
                return Err(LinkError::UnsupportedReloc(format!(
                    "Win64 import {dll}!{func} in ELF64 binary"
                )));
            }
        }
    }

    let total_size = rodata_offset
        .checked_add(rodata_len)
        .ok_or(LinkError::ImageOverflow)?;
    let mut image = vec![0u8; usize::try_from(total_size).map_err(|_| LinkError::ImageOverflow)?];

    // ELF64 Header (64 bytes)
    let entry_vaddr = TEXT_VADDR
        .checked_add(u64::from(entry_off))
        .ok_or(LinkError::ImageOverflow)?;
    if let Some(ident) = image.get_mut(0..8) {
        ident.copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
    }
    write_u16(&mut image, 16, 3); // e_type = ET_DYN (static-PIE with full ASLR)
    write_u16(&mut image, 18, 62); // e_machine = EM_X86_64
    write_u32(&mut image, 20, 1); // e_version = 1
    write_u64(&mut image, 24, entry_vaddr);
    write_u64(&mut image, 32, 64); // e_phoff
    write_u64(&mut image, 40, 0); // e_shoff
    write_u32(&mut image, 48, 0); // e_flags
    write_u16(&mut image, 52, 64); // e_ehsize
    write_u16(&mut image, 54, 56); // e_phentsize
    write_u16(&mut image, 56, 3); // e_phnum (PT_LOAD .text, PT_LOAD .rodata, PT_GNU_STACK)
    write_u16(&mut image, 58, 0); // e_shentsize
    write_u16(&mut image, 60, 0); // e_shnum
    write_u16(&mut image, 62, 0); // e_shstrndx

    // Program Header 0: PT_LOAD (.text, PF_R | PF_X = 5)
    let text_flags: u32 = 5;
    // Program Header 1: PT_LOAD (.rodata, PF_R = 4)
    let rodata_flags: u32 = 4;
    // Program Header 2: PT_GNU_STACK (non-executable stack: PF_R | PF_W = 6)
    const PT_GNU_STACK: u32 = 0x6474_E551;
    let stack_flags: u32 = 6;
    // Strict W^X security invariant: no segment may be both writable (PF_W=2) and executable (PF_X=1).
    const PF_WX: u32 = 2 | 1;
    if (text_flags & PF_WX) == PF_WX
        || (rodata_flags & PF_WX) == PF_WX
        || (stack_flags & PF_WX) == PF_WX
    {
        return Err(LinkError::UnsupportedReloc(
            "ELF64 W^X violation: RWX segment forbidden".into(),
        ));
    }

    write_phdr(
        &mut image,
        64,
        1,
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
        1,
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

    // Copy .text and .rodata
    let text_start = usize::try_from(TEXT_OFFSET).map_err(|_| LinkError::ImageOverflow)?;
    let text_end = text_start
        .checked_add(text.len())
        .ok_or(LinkError::ImageOverflow)?;
    if let Some(dst) = image.get_mut(text_start..text_end) {
        dst.copy_from_slice(&text);
    }

    let ro_start = usize::try_from(rodata_offset).map_err(|_| LinkError::ImageOverflow)?;
    let ro_end = ro_start
        .checked_add(rodata.len())
        .ok_or(LinkError::ImageOverflow)?;
    if let Some(dst) = image.get_mut(ro_start..ro_end) {
        dst.copy_from_slice(&rodata);
    }

    Ok(image)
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
