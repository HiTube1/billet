pub mod fmt_ir;
pub mod interp;
pub mod lower;
pub mod opt;
pub mod verify;

use billet_sema::ty::{PassMode, ProcId};
use std::num::NonZeroU32;

macro_rules! define_ir_id {
    ($name:ident) => {
        #[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
        pub struct $name(NonZeroU32);

        impl $name {
            #[must_use]
            pub fn from_index(idx: usize) -> Option<Self> {
                u32::try_from(idx)
                    .ok()?
                    .checked_add(1)
                    .and_then(NonZeroU32::new)
                    .map(Self)
            }

            #[must_use]
            pub const fn index(self) -> usize {
                (self.0.get() - 1) as usize
            }

            #[must_use]
            pub const fn raw(self) -> u32 {
                self.0.get()
            }
        }

        const _: () = assert!(std::mem::size_of::<Option<$name>>() == 4);
    };
}

define_ir_id!(VReg);
define_ir_id!(BlockId);
define_ir_id!(SlotId);
define_ir_id!(RodataId);

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum OptLevel {
    O0,
    O2,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum IrBinOp {
    Add,
    Sub,
    Mul,
    SDiv,
    UDiv,
    SMod,
    UMod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    LShr,
    AShr,
    Eq,
    Ne,
    SLt,
    SLe,
    SGt,
    SGe,
    ULt,
    ULe,
    UGt,
    UGe,
    F32Add,
    F32Sub,
    F32Mul,
    F32Div,
    F32Eq,
    F32Ne,
    F32Lt,
    F32Le,
    F32Gt,
    F32Ge,
    F64Add,
    F64Sub,
    F64Mul,
    F64Div,
    F64Eq,
    F64Ne,
    F64Lt,
    F64Le,
    F64Gt,
    F64Ge,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum IrUnaryOp {
    Neg,
    Not,
    BitNot,
    F32Neg,
    F64Neg,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FloatCastKind {
    SIntToF32,
    UIntToF32,
    SIntToF64,
    UIntToF64,
    F32ToSInt,
    F32ToUInt,
    F64ToSInt,
    F64ToUInt,
    F32ToF64,
    F64ToF32,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SysCallKind {
    IoWriteBytes { stderr: bool },
    IoWriteInt { stderr: bool, signed: bool },
    IoWriteFloat { stderr: bool, is_f32: bool },
    IoWriteBool { stderr: bool },
    IoWriteNewline { stderr: bool },
    IoRead,
    MemZeroDyn,
    MemCopyDyn,
    MemEqDyn,
    OsExit,
    FsOpenRead,
    FsOpenWrite,
    FsRead,
    FsWrite,
    FsClose,
    FsExists,
    FsRemove,
    FsMkdir,
    OsArgsCount,
    OsArg,
    OsEnv,
    OsCwd,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IrOp {
    ConstInt(i64),
    ConstRodata(RodataId),
    Copy(VReg),
    StackAddr(SlotId),
    Load {
        addr: VReg,
        width: u8,
        signed: bool,
    },
    Store {
        addr: VReg,
        val: VReg,
        width: u8,
    },
    LoadVol {
        addr: VReg,
        width: u8,
        signed: bool,
    },
    StoreVol {
        addr: VReg,
        val: VReg,
        width: u8,
    },
    Memcpy {
        dst: VReg,
        src: VReg,
        size: u32,
    },
    Memzero {
        dst: VReg,
        size: u32,
    },
    BinOp {
        op: IrBinOp,
        lhs: VReg,
        rhs: VReg,
        width: u8,
    },
    Unary {
        op: IrUnaryOp,
        src: VReg,
        width: u8,
        signed: bool,
    },
    Cast {
        src: VReg,
        from_width: u8,
        from_signed: bool,
        to_width: u8,
        to_signed: bool,
    },
    FloatCast {
        src: VReg,
        kind: FloatCastKind,
    },
    BoundsCheck {
        idx: VReg,
        len: VReg,
    },
    Call {
        proc_idx: u32,
        args_start: u32,
        args_len: u16,
    },
    SysCall {
        kind: SysCallKind,
        args_start: u32,
        args_len: u16,
    },
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct IrInst {
    pub dst: Option<VReg>,
    pub op: IrOp,
    pub trap_loc: Option<RodataId>,
}

const _: () = assert!(std::mem::size_of::<IrInst>() <= 32);

impl IrOp {
    /// Returns `true` if the operation may trap, access memory/volatile state, or perform calls.
    /// Dead-code elimination MUST NOT remove instructions where this returns `true`.
    #[must_use]
    pub const fn may_trap_or_side_effect(&self) -> bool {
        matches!(
            self,
            Self::Load { .. }
                | Self::Store { .. }
                | Self::LoadVol { .. }
                | Self::StoreVol { .. }
                | Self::Memcpy { .. }
                | Self::Memzero { .. }
                | Self::BoundsCheck { .. }
                | Self::Call { .. }
                | Self::SysCall { .. }
                | Self::BinOp {
                    op: IrBinOp::SDiv
                        | IrBinOp::UDiv
                        | IrBinOp::SMod
                        | IrBinOp::UMod
                        | IrBinOp::Shl
                        | IrBinOp::LShr
                        | IrBinOp::AShr,
                    ..
                }
        )
    }
}

impl IrInst {
    #[must_use]
    pub const fn has_side_effects(&self) -> bool {
        self.op.may_trap_or_side_effect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Terminator {
    Jump {
        target: BlockId,
        args: Vec<VReg>,
    },
    Branch {
        cond: VReg,
        then_bb: BlockId,
        then_args: Vec<VReg>,
        else_bb: BlockId,
        else_args: Vec<VReg>,
    },
    Ret(Option<VReg>),
    TrapAbort,
}

#[derive(Clone, Debug)]
pub struct IrBlock {
    pub id: BlockId,
    pub params: Vec<VReg>,
    pub insts: Vec<IrInst>,
    pub term: Terminator,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct StackSlot {
    pub id: SlotId,
    pub size: u64,
    pub align: u64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct IrParam {
    pub vreg: VReg,
    pub mode: PassMode,
}

#[derive(Clone, Debug)]
pub struct IrFunc {
    pub id: ProcId,
    pub name: String,
    pub is_export: bool,
    pub params: Vec<IrParam>,
    pub has_sret: bool,
    pub ret_mode: PassMode,
    pub slots: Vec<StackSlot>,
    pub blocks: Vec<IrBlock>,
    pub call_args: Vec<VReg>,
    pub next_vreg: u32,
}

#[derive(Clone, Debug)]
pub struct IrExternFunc {
    pub id: ProcId,
    pub name: String,
    pub win_lib: String,
    pub linux_lib: String,
    pub win_sym: String,
    pub linux_sym: String,
    pub param_modes: Vec<PassMode>,
    pub has_sret: bool,
    pub ret_mode: PassMode,
}

impl IrFunc {
    #[must_use]
    pub fn args_slice(&self, start: u32, len: u16) -> &[VReg] {
        let s = usize::try_from(start).unwrap_or(0);
        let l = usize::from(len);
        s.checked_add(l)
            .and_then(|e| self.call_args.get(s..e))
            .unwrap_or(&[])
    }
}

#[derive(Clone, Debug)]
pub struct IrModule {
    pub funcs: Vec<IrFunc>,
    pub extern_funcs: Vec<IrExternFunc>,
    pub rodata: Vec<Vec<u8>>,
    pub entry_proc: Option<ProcId>,
}

/// Typestate wrapper proving an `IrModule` passed `verify_ir`.
#[derive(Clone, Debug)]
pub struct VerifiedIr(IrModule);

impl VerifiedIr {
    #[must_use]
    pub const fn module(&self) -> &IrModule {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> IrModule {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use billet_diag::DiagBag;
    use billet_lexer::lex;
    use billet_parser::parse;
    use billet_sema::check;
    use billet_span::{SourceMap, StringInterner};

    fn compile_to_ir(src: &[u8], opt_level: OptLevel) -> VerifiedIr {
        let mut sm = SourceMap::new();
        let Some(fid) = sm.add_file("test.blt", src.to_vec()) else {
            panic!("add_file failed");
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, src, &mut interner, &mut diags);
        let ast = parse(&ts, &interner, &mut diags);
        let typed = check(&ast, &interner, &mut diags);
        assert!(!diags.has_errors(), "sema diags: {:?}", diags.items());
        let ir = lower::lower(&ast, &typed, &interner);
        let verified = match verify::verify_ir(ir) {
            Ok(v) => v,
            Err(e) => panic!("IR verification failed: {e:?}"),
        };
        match opt::optimize(verified, opt_level) {
            Ok(v) => v,
            Err(e) => panic!("IR post-opt verification failed: {e:?}"),
        }
    }

    #[test]
    fn lowers_verifies_and_optimizes_port_parser() {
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
        let v0 = compile_to_ir(src, OptLevel::O0);
        let v2 = compile_to_ir(src, OptLevel::O2);
        assert_eq!(v0.module().funcs.len(), 2);
        assert_eq!(v2.module().funcs.len(), 2);
    }

    #[test]
    fn verifier_rejects_zero_byte_memcpy() {
        let Some(v1) = VReg::from_index(0) else {
            panic!("vreg");
        };
        let Some(bb) = BlockId::from_index(0) else {
            panic!("bb");
        };
        let Some(pid) = ProcId::from_index(0) else {
            panic!("pid");
        };
        let module = IrModule {
            funcs: vec![IrFunc {
                id: pid,
                name: "bad".into(),
                is_export: false,
                params: vec![IrParam {
                    vreg: v1,
                    mode: PassMode::DirectReg {
                        width: 8,
                        signed: false,
                        is_float: false,
                    },
                }],
                has_sret: false,
                ret_mode: PassMode::Void,
                slots: vec![],
                blocks: vec![IrBlock {
                    id: bb,
                    params: vec![],
                    insts: vec![IrInst {
                        dst: None,
                        op: IrOp::Memcpy {
                            dst: v1,
                            src: v1,
                            size: 0,
                        },
                        trap_loc: None,
                    }],
                    term: Terminator::Ret(None),
                }],
                call_args: vec![],
                next_vreg: 1,
            }],
            extern_funcs: vec![],
            rodata: vec![],
            entry_proc: Some(pid),
        };
        assert!(verify::verify_ir(module).is_err());
    }

    #[test]
    fn alg14_strict_ir_verifier_dst_arity_ret_mode_and_unreachable_ssa() {
        let Some(v1) = VReg::from_index(0) else {
            panic!("v1")
        };
        let Some(v2) = VReg::from_index(1) else {
            panic!("v2")
        };
        let Some(bb0) = BlockId::from_index(0) else {
            panic!("bb0")
        };
        let Some(bb1) = BlockId::from_index(1) else {
            panic!("bb1")
        };
        let Some(pid) = ProcId::from_index(0) else {
            panic!("pid")
        };

        let make_mod = |ret_mode: PassMode, blocks: Vec<IrBlock>, call_args: Vec<VReg>| IrModule {
            funcs: vec![IrFunc {
                id: pid,
                name: "f".into(),
                is_export: false,
                params: vec![],
                has_sret: false,
                ret_mode,
                slots: vec![],
                blocks,
                call_args,
                next_vreg: 2,
            }],
            extern_funcs: vec![],
            rodata: vec![],
            entry_proc: Some(pid),
        };

        // 1. Value-producing op missing dst
        let m1 = make_mod(
            PassMode::Void,
            vec![IrBlock {
                id: bb0,
                params: vec![],
                insts: vec![IrInst {
                    dst: None,
                    op: IrOp::ConstInt(1),
                    trap_loc: None,
                }],
                term: Terminator::Ret(None),
            }],
            vec![],
        );
        assert!(verify::verify_ir(m1).is_err());

        // 2. Wrong SysCall arity (FsClose expects 1, given 0)
        let m2 = make_mod(
            PassMode::Void,
            vec![IrBlock {
                id: bb0,
                params: vec![],
                insts: vec![IrInst {
                    dst: Some(v1),
                    op: IrOp::SysCall {
                        kind: SysCallKind::FsClose,
                        args_start: 0,
                        args_len: 0,
                    },
                    trap_loc: None,
                }],
                term: Terminator::Ret(None),
            }],
            vec![],
        );
        assert!(verify::verify_ir(m2).is_err());

        // 3. DirectReg function returning Ret(None)
        let m3 = make_mod(
            PassMode::DirectReg {
                width: 8,
                signed: true,
                is_float: false,
            },
            vec![IrBlock {
                id: bb0,
                params: vec![],
                insts: vec![],
                term: Terminator::Ret(None),
            }],
            vec![],
        );
        assert!(verify::verify_ir(m3).is_err());

        // 4. Use-before-def inside unreachable block
        let m4 = make_mod(
            PassMode::Void,
            vec![
                IrBlock {
                    id: bb0,
                    params: vec![],
                    insts: vec![],
                    term: Terminator::Ret(None),
                },
                IrBlock {
                    id: bb1,
                    params: vec![],
                    insts: vec![
                        IrInst {
                            dst: Some(v1),
                            op: IrOp::Copy(v2),
                            trap_loc: None,
                        },
                        IrInst {
                            dst: Some(v2),
                            op: IrOp::ConstInt(7),
                            trap_loc: None,
                        },
                    ],
                    term: Terminator::Ret(None),
                },
            ],
            vec![],
        );
        assert!(verify::verify_ir(m4).is_err());
    }

    #[test]
    fn alg15_sandboxed_ir_interpreter_blocks_host_fs() {
        let probe =
            std::env::temp_dir().join(format!("billet_alg15_probe_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&probe);
        let probe_esc = probe.display().to_string().replace('\\', "\\\\");
        let src = format!(
            "use sys.fs\nproc main() -> i32 {{\n    val h: u64 = fs.open_write(\"{probe_esc}\") catch e {{ ret 77 }}\n    fs.close(h) catch e {{ ret 1 }}\n    ret 0\n}}\n"
        );
        let mut diags = billet_diag::DiagBag::new();
        let mut interner = billet_span::StringInterner::new();
        let Some(fid) = billet_span::FileId::from_index(0) else {
            panic!("fid");
        };
        let ts = billet_lexer::lex(fid, src.as_bytes(), &mut interner, &mut diags);
        let ast = billet_parser::parse(&ts, &interner, &mut diags);
        let typed = billet_sema::check(&ast, &interner, &mut diags);
        assert!(!diags.has_errors(), "sema errors: {:?}", diags.items());
        let ir = lower::lower(&ast, &typed, &interner);
        let Ok(verified) = verify::verify_ir(ir) else {
            panic!("verify failed");
        };
        let Ok(out) = interp::interpret(&verified) else {
            panic!("interp failed");
        };
        assert_eq!(
            out.exit_code, 77,
            "sandboxed interp must return PermissionDenied"
        );
        assert!(
            !probe.exists(),
            "sandboxed interp must NOT create host files"
        );
    }
}
