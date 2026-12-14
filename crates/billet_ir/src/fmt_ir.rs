use crate::{IrFunc, IrInst, IrModule, IrOp, Terminator};
use std::fmt::Write;

/// Formats an `IrModule` into a human-readable SSA IR listing for `--emit-ir`.
#[must_use]
pub fn format_ir(module: &IrModule) -> String {
    let mut out = String::new();
    for (i, blob) in module.rodata.iter().enumerate() {
        let preview = String::from_utf8_lossy(blob);
        let _ = writeln!(out, "rodata r{i} ({} bytes): {preview:?}", blob.len());
    }
    if !module.rodata.is_empty() {
        out.push('\n');
    }
    for func in &module.funcs {
        format_func(func, &mut out);
        out.push('\n');
    }
    out
}

fn format_func(func: &IrFunc, out: &mut String) {
    let _ = write!(out, "func @{}(", func.name);
    for (i, p) in func.params.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "v{}: {:?}", p.vreg.raw(), p.mode);
    }
    let _ = writeln!(out, ") -> {:?} [sret={}]:", func.ret_mode, func.has_sret);
    for slot in &func.slots {
        let _ = writeln!(
            out,
            "  slot s{}: size={} align={}",
            slot.id.raw(),
            slot.size,
            slot.align
        );
    }
    for bb in &func.blocks {
        let _ = write!(out, "  bb{}(", bb.id.raw());
        for (i, bp) in bb.params.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "v{}", bp.raw());
        }
        out.push_str("):\n");
        for inst in &bb.insts {
            format_inst(func, inst, out);
        }
        format_term(&bb.term, out);
    }
}

fn format_inst(func: &IrFunc, inst: &IrInst, out: &mut String) {
    out.push_str("    ");
    if let Some(d) = inst.dst {
        let _ = write!(out, "v{} = ", d.raw());
    }
    match inst.op {
        IrOp::ConstInt(c) => {
            let _ = writeln!(out, "const {c}");
        }
        IrOp::ConstRodata(r) => {
            let _ = writeln!(out, "rodata r{}", r.raw());
        }
        IrOp::Copy(v) => {
            let _ = writeln!(out, "copy v{}", v.raw());
        }
        IrOp::StackAddr(s) => {
            let _ = writeln!(out, "stack_addr s{}", s.raw());
        }
        IrOp::Load {
            addr,
            width,
            signed,
        } => {
            let _ = writeln!(out, "load.{width}b(signed={signed}) [v{}]", addr.raw());
        }
        IrOp::Store { addr, val, width } => {
            let _ = writeln!(out, "store.{width}b [v{}] = v{}", addr.raw(), val.raw());
        }
        IrOp::LoadVol {
            addr,
            width,
            signed,
        } => {
            let _ = writeln!(out, "load.vol.{width}b(signed={signed}) [v{}]", addr.raw());
        }
        IrOp::StoreVol { addr, val, width } => {
            let _ = writeln!(out, "store.vol.{width}b [v{}] = v{}", addr.raw(), val.raw());
        }
        IrOp::Memcpy { dst, src, size } => {
            let _ = writeln!(
                out,
                "memcpy dst=v{}, src=v{}, size={size}",
                dst.raw(),
                src.raw()
            );
        }
        IrOp::Memzero { dst, size } => {
            let _ = writeln!(out, "memzero dst=v{}, size={size}", dst.raw());
        }
        IrOp::BinOp {
            op,
            lhs,
            rhs,
            width,
        } => {
            let _ = writeln!(out, "{op:?}.{width}b v{}, v{}", lhs.raw(), rhs.raw());
        }
        IrOp::Unary {
            op,
            src,
            width,
            signed,
        } => {
            let _ = writeln!(out, "{op:?}.{width}b(signed={signed}) v{}", src.raw());
        }
        IrOp::Cast {
            src,
            from_width,
            from_signed,
            to_width,
            to_signed,
        } => {
            let _ = writeln!(
                out,
                "cast v{} ({from_width}b,s={from_signed} -> {to_width}b,s={to_signed})",
                src.raw()
            );
        }
        IrOp::FloatCast { src, kind } => {
            let _ = writeln!(out, "float_cast.{kind:?} v{}", src.raw());
        }
        IrOp::BoundsCheck { idx, len } => {
            let _ = writeln!(out, "bounds_check idx=v{}, len=v{}", idx.raw(), len.raw());
        }
        IrOp::Call {
            proc_idx,
            args_start,
            args_len,
        } => {
            let _ = write!(out, "call proc#{proc_idx}(");
            for (i, a) in func.args_slice(args_start, args_len).iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "v{}", a.raw());
            }
            out.push_str(")\n");
        }
        IrOp::SysCall {
            kind,
            args_start,
            args_len,
        } => {
            let _ = write!(out, "syscall {kind:?}(");
            for (i, a) in func.args_slice(args_start, args_len).iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "v{}", a.raw());
            }
            out.push_str(")\n");
        }
    }
}

fn format_term(term: &Terminator, out: &mut String) {
    out.push_str("    ");
    match term {
        Terminator::Jump { target, args } => {
            let _ = write!(out, "jmp bb{}(", target.raw());
            for (i, a) in args.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "v{}", a.raw());
            }
            out.push_str(")\n");
        }
        Terminator::Branch {
            cond,
            then_bb,
            else_bb,
            ..
        } => {
            let _ = writeln!(
                out,
                "br v{} ? bb{} : bb{}",
                cond.raw(),
                then_bb.raw(),
                else_bb.raw()
            );
        }
        Terminator::Ret(Some(v)) => {
            let _ = writeln!(out, "ret v{}", v.raw());
        }
        Terminator::Ret(None) => {
            out.push_str("ret\n");
        }
        Terminator::TrapAbort => {
            out.push_str("trap_abort\n");
        }
    }
}
