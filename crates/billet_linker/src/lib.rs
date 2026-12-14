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
    use billet_codegen_x64::encode::Reg;
    use billet_codegen_x64::{ObjModule, Reloc, RelocKind, Target, UnwindOp, UnwindRecord};
    use std::collections::BTreeMap;

    fn read_u8(buf: &[u8], off: usize) -> u8 {
        buf.get(off).copied().unwrap_or(0)
    }

    fn read_u16(buf: &[u8], off: usize) -> u16 {
        let Some(s) = buf.get(off..off + 2) else {
            return 0;
        };
        u16::from_le_bytes([
            s.first().copied().unwrap_or(0),
            s.get(1).copied().unwrap_or(0),
        ])
    }

    fn read_u32(buf: &[u8], off: usize) -> u32 {
        let Some(s) = buf.get(off..off + 4) else {
            return 0;
        };
        let mut arr = [0u8; 4];
        arr.copy_from_slice(s);
        u32::from_le_bytes(arr)
    }

    fn read_u64(buf: &[u8], off: usize) -> u64 {
        let Some(s) = buf.get(off..off + 8) else {
            return 0;
        };
        let mut arr = [0u8; 8];
        arr.copy_from_slice(s);
        u64::from_le_bytes(arr)
    }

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
        assert_eq!(b1.get(16..18), Some(&3u16.to_le_bytes()[..])); // ET_DYN (static-PIE)
        assert_eq!(b1.get(18..20), Some(&62u16.to_le_bytes()[..])); // EM_X86_64
                                                                    // Verify strict W^X on every PT_LOAD program header + PT_GNU_STACK non-executable
        let phnum = read_u16(&b1, 56);
        assert_eq!(phnum, 3);
        let mut saw_gnu_stack = false;
        for i in 0..usize::from(phnum) {
            let ph_off = 64 + i * 56;
            let p_type = read_u32(&b1, ph_off);
            let p_flags = read_u32(&b1, ph_off + 4);
            let p_offset = read_u64(&b1, ph_off + 8);
            let p_vaddr = read_u64(&b1, ph_off + 16);
            assert_ne!(
                p_flags & 3,
                3,
                "segment {i} violates W^X (flags={p_flags:#x})"
            );
            if p_type == 1 {
                assert_eq!(p_vaddr % 0x1000, p_offset % 0x1000);
            } else if p_type == 0x6474_E551 {
                assert_eq!(p_flags, 6, "PT_GNU_STACK must be PF_R|PF_W (non-exec)");
                saw_gnu_stack = true;
            }
        }
        assert!(saw_gnu_stack, "PT_GNU_STACK header must be present");
    }

    #[test]
    fn emits_spec_compliant_win64_unwind_info_and_aslr_nx_flags() {
        let mut obj = sample_obj(Target::Win64);
        obj.pdata.push(UnwindRecord {
            start: 0,
            end: 7,
            prolog_size: 14,
            stack_alloc: 48,
            saved_regs: vec![Reg::Rbx],
            ops: vec![
                UnwindOp::PushNonvol {
                    prolog_off: 1,
                    reg: Reg::Rbp,
                },
                UnwindOp::SetFpreg { prolog_off: 4 },
                UnwindOp::PushNonvol {
                    prolog_off: 5,
                    reg: Reg::Rbx,
                },
                UnwindOp::Alloc {
                    prolog_off: 9,
                    size: 48,
                },
            ],
        });
        let Ok(pe) = link(&obj) else {
            panic!("pe link failed");
        };

        // Verify DllCharacteristics at 0x98 + 70 = 0xDE has DYNAMIC_BASE (0x40) and NX_COMPAT (0x100)
        let dll_chars = read_u16(&pe, 0x98 + 70);
        assert_ne!(dll_chars & 0x0040, 0, "DYNAMIC_BASE must be set");
        assert_ne!(dll_chars & 0x0100, 0, "NX_COMPAT must be set");

        // Locate .rdata and .pdata section headers at 0x98 + 240 = 0x188
        let sh = 0x98 + 240;
        let rdata_rva = read_u32(&pe, sh + 40 + 12);
        let rdata_raw = read_u32(&pe, sh + 40 + 20);
        let pdata_raw = read_u32(&pe, sh + 80 + 20);

        // Read first RUNTIME_FUNCTION (BeginRVA, EndRVA, UnwindDataRVA)
        let p = pdata_raw as usize;
        let begin_rva = read_u32(&pe, p);
        let end_rva = read_u32(&pe, p + 4);
        let unwind_rva = read_u32(&pe, p + 8);
        assert_eq!(begin_rva, 0x1000);
        assert_eq!(end_rva, 0x1007);
        assert!(unwind_rva >= rdata_rva);

        // Parse UNWIND_INFO in .rdata
        let u = (rdata_raw + (unwind_rva - rdata_rva)) as usize;
        assert_eq!(read_u8(&pe, u) & 0x07, 1, "UNWIND_INFO version must be 1");
        assert_eq!(read_u8(&pe, u + 1), 14, "SizeOfProlog must match");
        assert_eq!(read_u8(&pe, u + 2), 4, "CountOfCodes must be 4");
        assert_eq!(
            read_u8(&pe, u + 3) & 0x0F,
            5,
            "FrameRegister must be RBP (5)"
        );

        // Verify codes are in strictly descending CodeOffset order (reverse prolog order):
        // [0]: Alloc 48 -> off=9, op=2 (UWOP_ALLOC_SMALL), info=(48/8)-1 = 5
        assert_eq!(read_u8(&pe, u + 4), 9);
        assert_eq!(read_u8(&pe, u + 5) & 0x0F, 2);
        assert_eq!(read_u8(&pe, u + 5) >> 4, 5);
        // [1]: PushNonvol RBX(3) -> off=5, op=0, info=3
        assert_eq!(read_u8(&pe, u + 6), 5);
        assert_eq!(read_u8(&pe, u + 7) & 0x0F, 0);
        assert_eq!(read_u8(&pe, u + 7) >> 4, 3);
        // [2]: SetFpreg -> off=4, op=3, info=0
        assert_eq!(read_u8(&pe, u + 8), 4);
        assert_eq!(read_u8(&pe, u + 9) & 0x0F, 3);
        // [3]: PushNonvol RBP(5) -> off=1, op=0, info=5
        assert_eq!(read_u8(&pe, u + 10), 1);
        assert_eq!(read_u8(&pe, u + 11) & 0x0F, 0);
        assert_eq!(read_u8(&pe, u + 11) >> 4, 5);
    }
}
