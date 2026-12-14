use billet_codegen_x64::Target;
use billet_diag::DiagBag;
use billet_ir::{lower, opt, verify, OptLevel};
use billet_lexer::{lex, TokenKind, TokenStream};
use billet_linker::link;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
use std::fmt::Write as _;

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct EmitFlags {
    pub tokens: bool,
    pub ast: bool,
    pub ir: bool,
    pub asm: bool,
}

fn format_tokens(ts: &TokenStream, interner: &StringInterner) -> String {
    let mut out = String::new();
    for (idx, tok) in ts.tokens.iter().enumerate() {
        let extra = match tok.kind {
            TokenKind::Ident => ts
                .sym(*tok)
                .map_or_else(String::new, |sym| format!(" `{}`", interner.resolve(sym))),
            TokenKind::IntLit => ts
                .int_value(*tok)
                .map_or_else(String::new, |v| format!(" {v}")),
            TokenKind::FloatLit => ts
                .float_value(*tok)
                .map_or_else(String::new, |v| format!(" {v}")),
            TokenKind::StrLit => ts.str_bytes(*tok).map_or_else(String::new, |b| {
                format!(" {:?}", String::from_utf8_lossy(b))
            }),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "{idx:4}: {:>12?} {}..{}{extra}",
            tok.kind, tok.start, tok.end
        );
    }
    out
}

pub fn check_bytes_with_emit(
    file_name: &str,
    src: &[u8],
    target: Target,
    opt_level: OptLevel,
    emit: EmitFlags,
) -> Result<(), String> {
    let mut sm = SourceMap::new();
    let fid = sm
        .add_file(file_name, src.to_vec())
        .ok_or_else(|| "failed to register source file".to_owned())?;
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src, &mut interner, &mut diags);
    if emit.tokens {
        print!("=== TOKENS ===\n{}", format_tokens(&ts, &interner));
    }
    let ast = parse(&ts, &interner, &mut diags);
    if emit.ast {
        println!("=== AST ===\n{ast:#?}");
    }
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    let typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    if emit.ir || emit.asm {
        let ir = lower::lower(&ast, &typed, &interner);
        let verified = verify::verify_ir(ir).map_err(|e| {
            format!(
                "internal IR verification error in `{}`: {}",
                e.func, e.message
            )
        })?;
        let opt_ir = opt::optimize(verified, opt_level).map_err(|e| {
            format!(
                "internal post-opt IR verification error in `{}`: {}",
                e.func, e.message
            )
        })?;
        if emit.ir {
            print!(
                "=== IR ===\n{}",
                billet_ir::fmt_ir::format_ir(opt_ir.module())
            );
        }
        if emit.asm {
            let obj = billet_codegen_x64::compile(&opt_ir, target)?;
            print!(
                "=== ASM ===\n{}",
                billet_codegen_x64::fmt_asm::format_asm(&obj)
            );
        }
    }
    Ok(())
}

pub fn compile_bytes_with_emit(
    file_name: &str,
    src: &[u8],
    target: Target,
    opt_level: OptLevel,
    emit: EmitFlags,
) -> Result<Vec<u8>, String> {
    let mut sm = SourceMap::new();
    let fid = sm
        .add_file(file_name, src.to_vec())
        .ok_or_else(|| "failed to register source file".to_owned())?;
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();

    let ts = lex(fid, src, &mut interner, &mut diags);
    if emit.tokens {
        print!("=== TOKENS ===\n{}", format_tokens(&ts, &interner));
    }
    let ast = parse(&ts, &interner, &mut diags);
    if emit.ast {
        println!("=== AST ===\n{ast:#?}");
    }
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    let typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }

    let ir = lower::lower(&ast, &typed, &interner);
    let verified = verify::verify_ir(ir).map_err(|e| {
        format!(
            "internal IR verification error in `{}`: {}",
            e.func, e.message
        )
    })?;
    let opt_ir = opt::optimize(verified, opt_level).map_err(|e| {
        format!(
            "internal post-opt IR verification error in `{}`: {}",
            e.func, e.message
        )
    })?;
    if emit.ir {
        print!(
            "=== IR ===\n{}",
            billet_ir::fmt_ir::format_ir(opt_ir.module())
        );
    }

    let obj = billet_codegen_x64::compile(&opt_ir, target)?;
    if emit.asm {
        print!(
            "=== ASM ===\n{}",
            billet_codegen_x64::fmt_asm::format_asm(&obj)
        );
    }
    link(&obj).map_err(|e| format!("linker error: {e}"))
}

pub fn compile_bytes(
    file_name: &str,
    src: &[u8],
    target: Target,
    opt_level: OptLevel,
) -> Result<Vec<u8>, String> {
    compile_bytes_with_emit(file_name, src, target, opt_level, EmitFlags::default())
}
