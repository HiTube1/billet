/// x86-64 64-bit general-purpose registers.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
pub enum Reg {
    Rax = 0,
    Rcx = 1,
    Rdx = 2,
    Rbx = 3,
    Rsp = 4,
    Rbp = 5,
    Rsi = 6,
    Rdi = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15,
}

impl Reg {
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn low3(self) -> u8 {
        self.id() & 7
    }

    #[must_use]
    pub const fn is_ext(self) -> bool {
        self.id() >= 8
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CondCode {
    E = 0x84,
    Ne = 0x85,
    B = 0x82,
    Ae = 0x83,
    Be = 0x86,
    A = 0x87,
    L = 0x8C,
    Ge = 0x8D,
    Le = 0x8E,
    G = 0x8F,
    P = 0x8A,
    Np = 0x8B,
}

#[derive(Default, Clone, Debug)]
pub struct Encoder {
    pub buf: Vec<u8>,
}

impl Encoder {
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    #[must_use]
    pub fn pos(&self) -> usize {
        self.buf.len()
    }

    pub fn emit_u8(&mut self, b: u8) {
        self.buf.push(b);
    }

    pub fn emit_i32_le(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn emit_u32_le(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn emit_u64_le(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn emit_rex(&mut self, w: bool, r: bool, x: bool, b: bool) {
        let rex = 0x40 | (u8::from(w) << 3) | (u8::from(r) << 2) | (u8::from(x) << 1) | u8::from(b);
        self.emit_u8(rex);
    }

    fn emit_rex_opt(&mut self, w: bool, r: bool, x: bool, b: bool) {
        if w || r || x || b {
            self.emit_rex(w, r, x, b);
        }
    }

    /// Encodes `[base + disp]` safely for ALL x86-64 GPRs:
    /// - `RSP`/`R12` (`low3 == 4`) ALWAYS emit SIB `0x24`.
    /// - `RBP`/`R13` (`low3 == 5`) with `disp == 0` emit `mod = 01, disp8 = 0`.
    /// - `disp8` (`mod = 01`) ONLY for `-128..=127`; otherwise `disp32` (`mod = 10`).
    pub fn emit_modrm_disp(&mut self, reg_field: u8, base: Reg, disp: i32) {
        let r = reg_field & 7;
        let b = base.low3();
        let needs_sib = b == 4;

        if disp == 0 && b != 5 {
            self.emit_u8((r << 3) | b);
            if needs_sib {
                self.emit_u8(0x24);
            }
        } else if let Ok(d8) = i8::try_from(disp) {
            self.emit_u8(0x40 | (r << 3) | b);
            if needs_sib {
                self.emit_u8(0x24);
            }
            self.emit_u8(d8.to_ne_bytes()[0]);
        } else {
            self.emit_u8(0x80 | (r << 3) | b);
            if needs_sib {
                self.emit_u8(0x24);
            }
            self.emit_i32_le(disp);
        }
    }

    fn emit_modrm_rr(&mut self, reg: Reg, rm: Reg) {
        self.emit_u8(0xC0 | (reg.low3() << 3) | rm.low3());
    }

    fn emit_modrm_ext(&mut self, ext: u8, rm: Reg) {
        self.emit_u8(0xC0 | ((ext & 7) << 3) | rm.low3());
    }

    pub fn nop(&mut self) {
        self.emit_u8(0x90);
    }

    pub fn ret(&mut self) {
        self.emit_u8(0xC3);
    }

    pub fn cld(&mut self) {
        self.emit_u8(0xFC);
    }

    pub fn std(&mut self) {
        self.emit_u8(0xFD);
    }

    pub fn ud2(&mut self) {
        self.emit_u8(0x0F);
        self.emit_u8(0x0B);
    }

    pub fn syscall(&mut self) {
        self.emit_u8(0x0F);
        self.emit_u8(0x05);
    }

    pub fn rep_movsb(&mut self) {
        self.emit_u8(0xF3);
        self.emit_u8(0xA4);
    }

    pub fn rep_stosb(&mut self) {
        self.emit_u8(0xF3);
        self.emit_u8(0xAA);
    }

    pub fn push_r64(&mut self, r: Reg) {
        if r.is_ext() {
            self.emit_rex(false, false, false, true);
        }
        self.emit_u8(0x50 | r.low3());
    }

    pub fn pop_r64(&mut self, r: Reg) {
        if r.is_ext() {
            self.emit_rex(false, false, false, true);
        }
        self.emit_u8(0x58 | r.low3());
    }

    pub fn mov_r64_r64(&mut self, dst: Reg, src: Reg) {
        if dst == src {
            return;
        }
        self.emit_rex(true, src.is_ext(), false, dst.is_ext());
        self.emit_u8(0x89);
        self.emit_modrm_rr(src, dst);
    }

    pub fn mov_r32_r32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex_opt(false, src.is_ext(), false, dst.is_ext());
        self.emit_u8(0x89);
        self.emit_modrm_rr(src, dst);
    }

    pub fn mov_r64_imm64(&mut self, dst: Reg, imm: i64) {
        if imm == 0 {
            self.xor_r32_r32(dst, dst);
            return;
        }
        if let Ok(u32_val) = u32::try_from(imm) {
            self.mov_r32_imm32(dst, u32_val);
            return;
        }
        if let Ok(i32_val) = i32::try_from(imm) {
            self.emit_rex(true, false, false, dst.is_ext());
            self.emit_u8(0xC7);
            self.emit_modrm_ext(0, dst);
            self.emit_i32_le(i32_val);
            return;
        }
        self.emit_rex(true, false, false, dst.is_ext());
        self.emit_u8(0xB8 | dst.low3());
        self.emit_u64_le(u64::from_ne_bytes(imm.to_ne_bytes()));
    }

    pub fn mov_r32_imm32(&mut self, dst: Reg, imm: u32) {
        if dst.is_ext() {
            self.emit_rex(false, false, false, true);
        }
        self.emit_u8(0xB8 | dst.low3());
        self.emit_u32_le(imm);
    }

    pub fn xor_r32_r32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex_opt(false, src.is_ext(), false, dst.is_ext());
        self.emit_u8(0x31);
        self.emit_modrm_rr(src, dst);
    }

    pub fn lea_r64_mem(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.is_ext(), false, base.is_ext());
        self.emit_u8(0x8D);
        self.emit_modrm_disp(dst.low3(), base, disp);
    }

    /// Emits `lea dst, [rip + rel32]` and returns the byte offset of the `rel32` field.
    pub fn lea_r64_rip_rel32(&mut self, dst: Reg) -> usize {
        self.emit_rex(true, dst.is_ext(), false, false);
        self.emit_u8(0x8D);
        self.emit_u8((dst.low3() << 3) | 5);
        let patch = self.pos();
        self.emit_i32_le(0);
        patch
    }

    pub fn mov_r64_mem(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.is_ext(), false, base.is_ext());
        self.emit_u8(0x8B);
        self.emit_modrm_disp(dst.low3(), base, disp);
    }

    pub fn mov_mem_r64(&mut self, base: Reg, disp: i32, src: Reg) {
        self.emit_rex(true, src.is_ext(), false, base.is_ext());
        self.emit_u8(0x89);
        self.emit_modrm_disp(src.low3(), base, disp);
    }

    pub fn mov_r32_mem(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex_opt(false, dst.is_ext(), false, base.is_ext());
        self.emit_u8(0x8B);
        self.emit_modrm_disp(dst.low3(), base, disp);
    }

    pub fn movsxd_r64_mem(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.is_ext(), false, base.is_ext());
        self.emit_u8(0x63);
        self.emit_modrm_disp(dst.low3(), base, disp);
    }

    pub fn movzx_r64_m8(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex_opt(false, dst.is_ext(), false, base.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0xB6);
        self.emit_modrm_disp(dst.low3(), base, disp);
    }

    pub fn movsx_r64_m8(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.is_ext(), false, base.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0xBE);
        self.emit_modrm_disp(dst.low3(), base, disp);
    }

    pub fn movzx_r64_m16(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex_opt(false, dst.is_ext(), false, base.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0xB7);
        self.emit_modrm_disp(dst.low3(), base, disp);
    }

    pub fn movsx_r64_m16(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.is_ext(), false, base.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0xBF);
        self.emit_modrm_disp(dst.low3(), base, disp);
    }

    pub fn mov_m8_r8(&mut self, base: Reg, disp: i32, src: Reg) {
        // Force REX when src is RSP/RBP/RSI/RDI (id 4..=7) so we encode SPL/BPL/SIL/DIL!
        let need_rex = src.id() >= 4 || base.is_ext();
        if need_rex {
            self.emit_rex(false, src.is_ext(), false, base.is_ext());
        }
        self.emit_u8(0x88);
        self.emit_modrm_disp(src.low3(), base, disp);
    }

    pub fn mov_m16_r16(&mut self, base: Reg, disp: i32, src: Reg) {
        self.emit_u8(0x66);
        self.emit_rex_opt(false, src.is_ext(), false, base.is_ext());
        self.emit_u8(0x89);
        self.emit_modrm_disp(src.low3(), base, disp);
    }

    pub fn mov_m32_r32(&mut self, base: Reg, disp: i32, src: Reg) {
        self.emit_rex_opt(false, src.is_ext(), false, base.is_ext());
        self.emit_u8(0x89);
        self.emit_modrm_disp(src.low3(), base, disp);
    }

    pub fn movzx_r64_r8(&mut self, dst: Reg, src: Reg) {
        let need_rex = dst.is_ext() || src.id() >= 4;
        if need_rex {
            self.emit_rex(false, dst.is_ext(), false, src.is_ext());
        }
        self.emit_u8(0x0F);
        self.emit_u8(0xB6);
        self.emit_modrm_rr(dst, src);
    }

    pub fn movsx_r64_r8(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, dst.is_ext(), false, src.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0xBE);
        self.emit_modrm_rr(dst, src);
    }

    pub fn movzx_r64_r16(&mut self, dst: Reg, src: Reg) {
        self.emit_rex_opt(false, dst.is_ext(), false, src.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0xB7);
        self.emit_modrm_rr(dst, src);
    }

    pub fn movsx_r64_r16(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, dst.is_ext(), false, src.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0xBF);
        self.emit_modrm_rr(dst, src);
    }

    pub fn movsxd_r64_r32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, dst.is_ext(), false, src.is_ext());
        self.emit_u8(0x63);
        self.emit_modrm_rr(dst, src);
    }

    pub fn add_r64_r64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.is_ext(), false, dst.is_ext());
        self.emit_u8(0x01);
        self.emit_modrm_rr(src, dst);
    }

    pub fn add_r64_imm32(&mut self, dst: Reg, imm: i32) {
        self.emit_rex(true, false, false, dst.is_ext());
        if let Ok(i8v) = i8::try_from(imm) {
            self.emit_u8(0x83);
            self.emit_modrm_ext(0, dst);
            self.emit_u8(i8v.to_ne_bytes()[0]);
        } else {
            self.emit_u8(0x81);
            self.emit_modrm_ext(0, dst);
            self.emit_i32_le(imm);
        }
    }

    pub fn sub_r64_r64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.is_ext(), false, dst.is_ext());
        self.emit_u8(0x29);
        self.emit_modrm_rr(src, dst);
    }

    pub fn sub_r64_imm32(&mut self, dst: Reg, imm: i32) {
        self.emit_rex(true, false, false, dst.is_ext());
        if let Ok(i8v) = i8::try_from(imm) {
            self.emit_u8(0x83);
            self.emit_modrm_ext(5, dst);
            self.emit_u8(i8v.to_ne_bytes()[0]);
        } else {
            self.emit_u8(0x81);
            self.emit_modrm_ext(5, dst);
            self.emit_i32_le(imm);
        }
    }

    pub fn and_r64_imm32(&mut self, dst: Reg, imm: i32) {
        self.emit_rex(true, false, false, dst.is_ext());
        if let Ok(i8v) = i8::try_from(imm) {
            self.emit_u8(0x83);
            self.emit_modrm_ext(4, dst);
            self.emit_u8(i8v.to_ne_bytes()[0]);
        } else {
            self.emit_u8(0x81);
            self.emit_modrm_ext(4, dst);
            self.emit_i32_le(imm);
        }
    }

    pub fn imul_r64_r64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, dst.is_ext(), false, src.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0xAF);
        self.emit_modrm_rr(dst, src);
    }

    pub fn and_r64_r64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.is_ext(), false, dst.is_ext());
        self.emit_u8(0x21);
        self.emit_modrm_rr(src, dst);
    }

    pub fn or_r64_r64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.is_ext(), false, dst.is_ext());
        self.emit_u8(0x09);
        self.emit_modrm_rr(src, dst);
    }

    pub fn xor_r64_r64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.is_ext(), false, dst.is_ext());
        self.emit_u8(0x31);
        self.emit_modrm_rr(src, dst);
    }

    pub fn neg_r64(&mut self, r: Reg) {
        self.emit_rex(true, false, false, r.is_ext());
        self.emit_u8(0xF7);
        self.emit_modrm_ext(3, r);
    }

    pub fn not_r64(&mut self, r: Reg) {
        self.emit_rex(true, false, false, r.is_ext());
        self.emit_u8(0xF7);
        self.emit_modrm_ext(2, r);
    }

    pub fn shl_r64_cl(&mut self, dst: Reg) {
        self.emit_rex(true, false, false, dst.is_ext());
        self.emit_u8(0xD3);
        self.emit_modrm_ext(4, dst);
    }

    pub fn shr_r64_cl(&mut self, dst: Reg) {
        self.emit_rex(true, false, false, dst.is_ext());
        self.emit_u8(0xD3);
        self.emit_modrm_ext(5, dst);
    }

    pub fn sar_r64_cl(&mut self, dst: Reg) {
        self.emit_rex(true, false, false, dst.is_ext());
        self.emit_u8(0xD3);
        self.emit_modrm_ext(7, dst);
    }

    pub fn cqo(&mut self) {
        self.emit_rex(true, false, false, false);
        self.emit_u8(0x99);
    }

    pub fn idiv_r64(&mut self, divisor: Reg) {
        self.emit_rex(true, false, false, divisor.is_ext());
        self.emit_u8(0xF7);
        self.emit_modrm_ext(7, divisor);
    }

    pub fn div_r64(&mut self, divisor: Reg) {
        self.emit_rex(true, false, false, divisor.is_ext());
        self.emit_u8(0xF7);
        self.emit_modrm_ext(6, divisor);
    }

    pub fn cmp_r64_r64(&mut self, lhs: Reg, rhs: Reg) {
        self.emit_rex(true, rhs.is_ext(), false, lhs.is_ext());
        self.emit_u8(0x39);
        self.emit_modrm_rr(rhs, lhs);
    }

    pub fn cmp_r64_imm32(&mut self, lhs: Reg, imm: i32) {
        self.emit_rex(true, false, false, lhs.is_ext());
        if let Ok(i8v) = i8::try_from(imm) {
            self.emit_u8(0x83);
            self.emit_modrm_ext(7, lhs);
            self.emit_u8(i8v.to_ne_bytes()[0]);
        } else {
            self.emit_u8(0x81);
            self.emit_modrm_ext(7, lhs);
            self.emit_i32_le(imm);
        }
    }

    pub fn test_r64_r64(&mut self, a: Reg, b: Reg) {
        self.emit_rex(true, b.is_ext(), false, a.is_ext());
        self.emit_u8(0x85);
        self.emit_modrm_rr(b, a);
    }

    pub fn test_mem_r64(&mut self, base: Reg, disp: i32, src: Reg) {
        self.emit_rex(true, src.is_ext(), false, base.is_ext());
        self.emit_u8(0x85);
        self.emit_modrm_disp(src.low3(), base, disp);
    }

    pub fn setcc_al(&mut self, cc: CondCode) {
        // SETcc opcode is 0x0F (0x90 + (cc - 0x80))
        let op2 = (cc as u8).wrapping_add(0x10);
        self.emit_u8(0x0F);
        self.emit_u8(op2);
        self.emit_u8(0xC0); // AL
    }

    pub fn setcc_cl(&mut self, cc: CondCode) {
        let op2 = (cc as u8).wrapping_add(0x10);
        self.emit_u8(0x0F);
        self.emit_u8(op2);
        self.emit_u8(0xC1); // CL
    }

    pub fn and_al_cl(&mut self) {
        self.emit_u8(0x20);
        self.emit_u8(0xC8);
    }

    pub fn or_al_cl(&mut self) {
        self.emit_u8(0x08);
        self.emit_u8(0xC8);
    }

    // ---- SSE2 scalar floating-point instructions (XMM0..XMM7) ----

    pub fn movq_xmm_r64(&mut self, xmm: u8, src: Reg) {
        self.emit_u8(0x66);
        self.emit_rex(true, false, false, src.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0x6E);
        self.emit_u8(0xC0 | ((xmm & 7) << 3) | src.low3());
    }

    pub fn movq_r64_xmm(&mut self, dst: Reg, xmm: u8) {
        self.emit_u8(0x66);
        self.emit_rex(true, false, false, dst.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0x7E);
        self.emit_u8(0xC0 | ((xmm & 7) << 3) | dst.low3());
    }

    pub fn movd_xmm_r32(&mut self, xmm: u8, src: Reg) {
        self.emit_u8(0x66);
        self.emit_rex_opt(false, false, false, src.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0x6E);
        self.emit_u8(0xC0 | ((xmm & 7) << 3) | src.low3());
    }

    pub fn movd_r32_xmm(&mut self, dst: Reg, xmm: u8) {
        self.emit_u8(0x66);
        self.emit_rex_opt(false, false, false, dst.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0x7E);
        self.emit_u8(0xC0 | ((xmm & 7) << 3) | dst.low3());
    }

    pub fn addsd(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF2);
        self.emit_u8(0x0F);
        self.emit_u8(0x58);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn subsd(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF2);
        self.emit_u8(0x0F);
        self.emit_u8(0x5C);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn mulsd(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF2);
        self.emit_u8(0x0F);
        self.emit_u8(0x59);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn divsd(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF2);
        self.emit_u8(0x0F);
        self.emit_u8(0x5E);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn ucomisd(&mut self, a: u8, b: u8) {
        self.emit_u8(0x66);
        self.emit_u8(0x0F);
        self.emit_u8(0x2E);
        self.emit_u8(0xC0 | ((a & 7) << 3) | (b & 7));
    }

    pub fn addss(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF3);
        self.emit_u8(0x0F);
        self.emit_u8(0x58);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn subss(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF3);
        self.emit_u8(0x0F);
        self.emit_u8(0x5C);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn mulss(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF3);
        self.emit_u8(0x0F);
        self.emit_u8(0x59);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn divss(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF3);
        self.emit_u8(0x0F);
        self.emit_u8(0x5E);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn ucomiss(&mut self, a: u8, b: u8) {
        self.emit_u8(0x0F);
        self.emit_u8(0x2E);
        self.emit_u8(0xC0 | ((a & 7) << 3) | (b & 7));
    }

    pub fn cvtsi2sd_xmm_r64(&mut self, xmm: u8, src: Reg) {
        self.emit_u8(0xF2);
        self.emit_rex(true, false, false, src.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0x2A);
        self.emit_u8(0xC0 | ((xmm & 7) << 3) | src.low3());
    }

    pub fn cvtsi2ss_xmm_r64(&mut self, xmm: u8, src: Reg) {
        self.emit_u8(0xF3);
        self.emit_rex(true, false, false, src.is_ext());
        self.emit_u8(0x0F);
        self.emit_u8(0x2A);
        self.emit_u8(0xC0 | ((xmm & 7) << 3) | src.low3());
    }

    pub fn cvttsd2si_r64_xmm(&mut self, dst: Reg, xmm: u8) {
        self.emit_u8(0xF2);
        self.emit_rex(true, dst.is_ext(), false, false);
        self.emit_u8(0x0F);
        self.emit_u8(0x2C);
        self.emit_u8(0xC0 | (dst.low3() << 3) | (xmm & 7));
    }

    pub fn cvttss2si_r64_xmm(&mut self, dst: Reg, xmm: u8) {
        self.emit_u8(0xF3);
        self.emit_rex(true, dst.is_ext(), false, false);
        self.emit_u8(0x0F);
        self.emit_u8(0x2C);
        self.emit_u8(0xC0 | (dst.low3() << 3) | (xmm & 7));
    }

    pub fn cvtss2sd(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF3);
        self.emit_u8(0x0F);
        self.emit_u8(0x5A);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn cvtsd2ss(&mut self, dst: u8, src: u8) {
        self.emit_u8(0xF2);
        self.emit_u8(0x0F);
        self.emit_u8(0x5A);
        self.emit_u8(0xC0 | ((dst & 7) << 3) | (src & 7));
    }

    pub fn jmp_rel32(&mut self) -> usize {
        self.emit_u8(0xE9);
        let patch = self.pos();
        self.emit_i32_le(0);
        patch
    }

    pub fn jcc_rel32(&mut self, cc: CondCode) -> usize {
        self.emit_u8(0x0F);
        self.emit_u8(cc as u8);
        let patch = self.pos();
        self.emit_i32_le(0);
        patch
    }

    pub fn call_rel32(&mut self) -> usize {
        self.emit_u8(0xE8);
        let patch = self.pos();
        self.emit_i32_le(0);
        patch
    }

    /// Emits `call qword ptr [rip + rel32]` (Win64 IAT call) and returns `rel32` patch offset.
    pub fn call_rip_rel32(&mut self) -> usize {
        self.emit_u8(0xFF);
        self.emit_u8(0x15);
        let patch = self.pos();
        self.emit_i32_le(0);
        patch
    }

    pub fn patch_rel32_local(&mut self, patch_off: usize, target_off: usize) -> Result<(), String> {
        let next_ip = patch_off
            .checked_add(4)
            .ok_or_else(|| "patch offset overflow".to_owned())?;
        let delta = i128::try_from(target_off).map_err(|_| "target overflow".to_owned())?
            - i128::try_from(next_ip).map_err(|_| "next_ip overflow".to_owned())?;
        let rel = i32::try_from(delta).map_err(|_| "rel32 overflow".to_owned())?;
        let slice = self
            .buf
            .get_mut(patch_off..next_ip)
            .ok_or_else(|| "patch slice out of bounds".to_owned())?;
        slice.copy_from_slice(&rel.to_le_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modrm_disp_boundary_127_vs_128_and_neg128_vs_neg129() {
        let mut e = Encoder::new();
        e.emit_modrm_disp(0, Reg::Rax, 127);
        assert_eq!(e.buf, vec![0x40, 127]);

        e.buf.clear();
        e.emit_modrm_disp(0, Reg::Rax, 128);
        assert_eq!(e.buf, vec![0x80, 128, 0, 0, 0]);

        e.buf.clear();
        e.emit_modrm_disp(0, Reg::Rax, -128);
        assert_eq!(e.buf, vec![0x40, 0x80]);

        e.buf.clear();
        e.emit_modrm_disp(0, Reg::Rax, -129);
        let expected = (-129i32).to_le_bytes();
        assert_eq!(
            e.buf,
            vec![0x80, expected[0], expected[1], expected[2], expected[3]]
        );
    }

    #[test]
    fn modrm_rsp_r12_sib_and_rbp_r13_disp0() {
        let mut e = Encoder::new();
        e.emit_modrm_disp(0, Reg::Rsp, 0);
        assert_eq!(e.buf, vec![0x04, 0x24]);

        e.buf.clear();
        e.emit_modrm_disp(0, Reg::R12, 16);
        assert_eq!(e.buf, vec![0x44, 0x24, 16]);

        e.buf.clear();
        e.emit_modrm_disp(0, Reg::Rbp, 0);
        assert_eq!(e.buf, vec![0x45, 0x00]);

        e.buf.clear();
        e.emit_modrm_disp(0, Reg::R13, 0);
        assert_eq!(e.buf, vec![0x45, 0x00]);
    }
}
