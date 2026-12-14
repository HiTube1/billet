mod abi;
pub mod encode;
pub mod fmt_asm;
mod func;
mod inst;
pub mod regalloc;
pub mod runtime;

use billet_ir::VerifiedIr;
use encode::{Encoder, Reg};
use std::collections::BTreeMap;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Target {
    Win64,
    LinuxX64,
}

impl Target {
    #[must_use]
    pub fn arg_regs(self) -> &'static [Reg] {
        match self {
            Self::Win64 => &[Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9],
            Self::LinuxX64 => &[Reg::Rdi, Reg::Rsi, Reg::Rdx, Reg::Rcx, Reg::R8, Reg::R9],
        }
    }

    #[must_use]
    pub const fn shadow_space(self) -> u64 {
        match self {
            Self::Win64 => 32,
            Self::LinuxX64 => 0,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RelocKind {
    TextRel32 { target_sym: String },
    RodataRipRel32 { rodata_off: u32 },
    Win64ImportRipRel32 { dll: String, func: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reloc {
    pub patch_off: u32,
    pub kind: RelocKind,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnwindOp {
    PushNonvol { prolog_off: u8, reg: Reg },
    SetFpreg { prolog_off: u8 },
    Alloc { prolog_off: u8, size: u32 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnwindRecord {
    pub start: u32,
    pub end: u32,
    pub prolog_size: u8,
    pub stack_alloc: u32,
    pub saved_regs: Vec<Reg>,
    pub ops: Vec<UnwindOp>,
}

#[derive(Clone, Debug)]
pub struct ObjModule {
    pub target: Target,
    pub text: Vec<u8>,
    pub rodata: Vec<u8>,
    pub symbols: BTreeMap<String, u32>,
    pub relocs: Vec<Reloc>,
    pub entry_sym: String,
    pub pdata: Vec<UnwindRecord>,
}

pub fn compile(verified: &VerifiedIr, target: Target) -> Result<ObjModule, String> {
    let module = verified.module();
    let mut enc = Encoder::new();
    let mut rodata = Vec::new();
    let mut rodata_offsets = Vec::with_capacity(module.rodata.len());
    let mut rodata_lens = Vec::with_capacity(module.rodata.len());
    for blob in &module.rodata {
        let off = u32::try_from(rodata.len()).map_err(|_| "rodata offset overflow".to_owned())?;
        let len = u32::try_from(blob.len()).map_err(|_| "rodata length overflow".to_owned())?;
        rodata_offsets.push(off);
        rodata_lens.push(len);
        rodata.extend_from_slice(blob);
    }
    let rt_ro = runtime::emit_runtime_rodata(&mut rodata)?;

    let mut symbols: BTreeMap<String, u32> = BTreeMap::new();
    let mut relocs: Vec<Reloc> = Vec::new();
    let mut pdata: Vec<UnwindRecord> = Vec::new();

    let entry_fn_name = module
        .entry_proc
        .and_then(|pid| module.funcs.get(pid.index()))
        .map_or_else(|| "main".to_owned(), |f| f.name.clone());

    runtime::emit_runtime_helpers(
        target,
        &mut enc,
        &mut symbols,
        &mut relocs,
        &mut pdata,
        &rt_ro,
        &entry_fn_name,
    )?;

    for f in &module.funcs {
        func::compile_func(
            f,
            &module.funcs,
            &rodata_offsets,
            &rodata_lens,
            target,
            &mut enc,
            &mut symbols,
            &mut relocs,
            &mut pdata,
        )?;
    }

    Ok(ObjModule {
        target,
        text: enc.buf,
        rodata,
        symbols,
        relocs,
        entry_sym: "_start".into(),
        pdata,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use billet_diag::DiagBag;
    use billet_ir::{lower, opt, verify, OptLevel};
    use billet_lexer::lex;
    use billet_parser::parse;
    use billet_sema::check;
    use billet_span::{SourceMap, StringInterner};

    #[test]
    fn compiles_port_parser_to_win64_and_linux_obj() {
        let src = br#"
inc sys.io
flag ParseErr { Overflow, BadToken }
proc parse_port(text: byte[]) : u16!ParseErr {
    var acc: u32 = 0
    rep b in text {
        if b < '0' || b > '9' { trap ParseErr.BadToken }
        acc = acc * 10 + u32(b - '0')
        if acc > 65535 { trap ParseErr.Overflow }
    }
    ret u16(acc)
}
proc main() : i32 {
    var buf: byte[64] = zero
    at_ret io.clear(buf)
    val port = parse_port("8080") catch e {
        cmp e {
            ParseErr.Overflow : 80
            ParseErr.BadToken : 0
        }
    }
    io.out("port = ", port)
    ret 0
}
"#;
        let mut sm = SourceMap::new();
        let Some(fid) = sm.add_file("port_parser.blt", src.to_vec()) else {
            panic!("add_file");
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, src, &mut interner, &mut diags);
        let ast = parse(&ts, &interner, &mut diags);
        let typed = check(&ast, &interner, &mut diags);
        assert!(!diags.has_errors());
        let ir = lower::lower_with_sources(&ast, &typed, &interner, Some(&sm));
        let Ok(ver) = verify::verify_ir(ir) else {
            panic!("verify failed");
        };
        let Ok(opt_ir) = opt::optimize(ver, OptLevel::O2) else {
            panic!("opt failed");
        };
        let Ok(win_obj) = compile(&opt_ir, Target::Win64) else {
            panic!("win64 compile failed");
        };
        let Ok(lin_obj) = compile(&opt_ir, Target::LinuxX64) else {
            panic!("linux compile failed");
        };
        assert!(!win_obj.text.is_empty());
        assert!(!win_obj.pdata.is_empty());
        assert!(!lin_obj.text.is_empty());
    }

    #[test]
    fn parallel_moves_handles_cyclic_swap() {
        use crate::regalloc::{Location, RegAllocResult};
        use billet_ir::VReg;
        use std::collections::HashMap;

        let v0 = VReg::from_index(0).unwrap_or_else(|| unreachable!());
        let v1 = VReg::from_index(1).unwrap_or_else(|| unreachable!());
        let mut locations = HashMap::new();
        locations.insert(v0, Location::Reg(Reg::Rbx));
        locations.insert(v1, Location::Reg(Reg::R12));
        let alloc = RegAllocResult {
            locations,
            used_callee_regs: vec![Reg::Rbx, Reg::R12],
            spill_bytes: 0,
        };
        let mut enc = Encoder::new();
        func::emit_parallel_moves(&mut enc, &alloc, &[v0, v1], &[v1, v0]);
        // Must emit non-empty cycle-breaking sequence using R11 + Rax
        assert!(enc.pos() >= 9);
    }
}
