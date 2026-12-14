pub mod elf;
pub mod pe;

use billet_codegen_x64::{ObjModule, Target};
use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinkError {
    MissingSymbol(String),
    Rel32Overflow,
    UnsupportedReloc(String),
    TargetMismatch,
    ImageOverflow,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSymbol(s) => write!(f, "unresolved symbol `{s}`"),
            Self::Rel32Overflow => write!(f, "rel32 relocation delta overflowed i32"),
            Self::UnsupportedReloc(s) => write!(f, "unsupported relocation: {s}"),
            Self::TargetMismatch => write!(f, "object target does not match linker format"),
            Self::ImageOverflow => write!(f, "binary image size overflow"),
        }
    }
}

pub fn link(obj: &ObjModule) -> Result<Vec<u8>, LinkError> {
    match obj.target {
        Target::Win64 => pe::link_pe(obj),
        Target::LinuxX64 => elf::link_elf(obj),
    }
}

pub(crate) fn align_up_u32(val: u32, align: u32) -> Result<u32, LinkError> {
    if align <= 1 {
        return Ok(val);
    }
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem).ok_or(LinkError::ImageOverflow)
    }
}

pub(crate) fn align_up_u64(val: u64, align: u64) -> Result<u64, LinkError> {
    if align <= 1 {
        return Ok(val);
    }
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem).ok_or(LinkError::ImageOverflow)
    }
}

pub(crate) fn patch_rel32(
    text: &mut [u8],
    patch_off: u32,
    target_va: u64,
    next_ip_va: u64,
) -> Result<(), LinkError> {
    let off = usize::try_from(patch_off).map_err(|_| LinkError::ImageOverflow)?;
    let end = off.checked_add(4).ok_or(LinkError::ImageOverflow)?;
    let delta = i128::from(target_va) - i128::from(next_ip_va);
    let rel = i32::try_from(delta).map_err(|_| LinkError::Rel32Overflow)?;
    let slice = text.get_mut(off..end).ok_or(LinkError::ImageOverflow)?;
    slice.copy_from_slice(&rel.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use billet_codegen_x64::{ObjModule, Reloc, RelocKind, Target};
    use std::collections::BTreeMap;

    fn sample_obj(target: Target) -> ObjModule {
        let mut symbols = BTreeMap::new();
        symbols.insert("_start".into(), 0);
        let relocs = if target == Target::Win64 {
            vec![Reloc {
                patch_off: 2,
                kind: RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "ExitProcess".into(),
                },
            }]
        } else {
            vec![]
        };
        ObjModule {
            target,
            text: vec![0xFF, 0x15, 0, 0, 0, 0, 0xC3],
            rodata: b"hello".to_vec(),
            symbols,
            relocs,
            entry_sym: "_start".into(),
            pdata: vec![],
        }
    }

    #[test]
    fn emits_valid_pe32_plus_headers_deterministically() {
        let obj = sample_obj(Target::Win64);
        let Ok(b1) = link(&obj) else {
            panic!("pe link failed");
        };
        let Ok(b2) = link(&obj) else {
            panic!("pe link failed");
        };
        assert_eq!(b1, b2);
        assert_eq!(b1.get(0..2), Some(&b"MZ"[..]));
        assert_eq!(b1.get(0x80..0x84), Some(&b"PE\0\0"[..]));
        // Machine = 0x8664 at 0x84..0x86
        assert_eq!(b1.get(0x84..0x86), Some(&0x8664u16.to_le_bytes()[..]));
        // Optional magic = 0x020B (PE32+) at 0x98..0x9A
        assert_eq!(b1.get(0x98..0x9A), Some(&0x020Bu16.to_le_bytes()[..]));
    }

    #[test]
    fn emits_valid_static_elf64_headers_deterministically() {
        let obj = sample_obj(Target::LinuxX64);
        let Ok(b1) = link(&obj) else {
            panic!("elf link failed");
        };
        let Ok(b2) = link(&obj) else {
            panic!("elf link failed");
        };
        assert_eq!(b1, b2);
        assert_eq!(b1.get(0..4), Some(&[0x7F, b'E', b'L', b'F'][..]));
        assert_eq!(b1.get(4), Some(&2)); // ELFCLASS64
        assert_eq!(b1.get(16..18), Some(&2u16.to_le_bytes()[..])); // ET_EXEC
        assert_eq!(b1.get(18..20), Some(&62u16.to_le_bytes()[..])); // EM_X86_64
    }
}
