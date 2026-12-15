use billet_bltl::ModuleLoader;
use billet_codegen_x64::{EmitKind, Target};
use billet_diag::DiagBag;
use billet_ir::{lower, opt, verify, OptLevel};
use billet_lexer::{lex, TokenKind, TokenStream};
use billet_linker::link;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct EmitFlags {
    pub tokens: bool,
    pub ast: bool,
    pub ir: bool,
    pub asm: bool,
}

fn write_stdout_safe(text: &str) {
    use std::io::{self, Write as _};
    let mut out = io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        if e.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("billet: stdout write error: {e}");
        std::process::exit(1);
    }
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
    entry_path: Option<&Path>,
    include_dirs: &[PathBuf],
) -> Result<(), String> {
    let mut sm = SourceMap::new();
    let fid = sm
        .add_file(file_name, src.to_vec())
        .ok_or_else(|| "failed to register source file".to_owned())?;
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src, &mut interner, &mut diags);
    if emit.tokens {
        write_stdout_safe(&format!(
            "=== TOKENS ===\n{}",
            format_tokens(&ts, &interner)
        ));
    }
    let mut ast = parse(&ts, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    let mut loader = ModuleLoader::new(entry_path, include_dirs);
    loader.resolve_and_merge(&mut ast, &mut sm, &mut interner, &mut diags);
    if emit.ast {
        write_stdout_safe(&format!("=== AST ===\n{ast:#?}\n"));
    }
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    let typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    if emit.ir || emit.asm {
        let ir = lower::lower_with_sources(&ast, &typed, &interner, Some(&sm));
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
            write_stdout_safe(&format!(
                "=== IR ===\n{}",
                billet_ir::fmt_ir::format_ir(opt_ir.module())
            ));
        }
        if emit.asm {
            let obj = billet_codegen_x64::compile(&opt_ir, target)?;
            write_stdout_safe(&format!(
                "=== ASM ===\n{}",
                billet_codegen_x64::fmt_asm::format_asm(&obj)
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn compile_bytes_with_options(
    file_name: &str,
    src: &[u8],
    target: Target,
    opt_level: OptLevel,
    emit: EmitFlags,
    emit_kind: EmitKind,
    soname: Option<String>,
    entry_path: Option<&Path>,
    include_dirs: &[PathBuf],
) -> Result<Vec<u8>, String> {
    let mut sm = SourceMap::new();
    let fid = sm
        .add_file(file_name, src.to_vec())
        .ok_or_else(|| "failed to register source file".to_owned())?;
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();

    let ts = lex(fid, src, &mut interner, &mut diags);
    if emit.tokens {
        write_stdout_safe(&format!(
            "=== TOKENS ===\n{}",
            format_tokens(&ts, &interner)
        ));
    }
    let mut ast = parse(&ts, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    let mut loader = ModuleLoader::new(entry_path, include_dirs);
    loader.resolve_and_merge(&mut ast, &mut sm, &mut interner, &mut diags);
    if emit.ast {
        write_stdout_safe(&format!("=== AST ===\n{ast:#?}\n"));
    }
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    let typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }

    let ir = lower::lower_with_sources(&ast, &typed, &interner, Some(&sm));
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
        write_stdout_safe(&format!(
            "=== IR ===\n{}",
            billet_ir::fmt_ir::format_ir(opt_ir.module())
        ));
    }

    let mut obj = billet_codegen_x64::compile_with_kind(&opt_ir, target, emit_kind)?;
    obj.soname = soname;
    if emit.asm {
        write_stdout_safe(&format!(
            "=== ASM ===\n{}",
            billet_codegen_x64::fmt_asm::format_asm(&obj)
        ));
    }
    link(&obj).map_err(|e| format!("linker error: {e}"))
}

pub fn compile_bytes_with_emit(
    file_name: &str,
    src: &[u8],
    target: Target,
    opt_level: OptLevel,
    emit: EmitFlags,
    entry_path: Option<&Path>,
    include_dirs: &[PathBuf],
) -> Result<Vec<u8>, String> {
    compile_bytes_with_options(
        file_name,
        src,
        target,
        opt_level,
        emit,
        EmitKind::Executable,
        None,
        entry_path,
        include_dirs,
    )
}

pub fn compile_bytes(
    file_name: &str,
    src: &[u8],
    target: Target,
    opt_level: OptLevel,
    entry_path: Option<&Path>,
    include_dirs: &[PathBuf],
) -> Result<Vec<u8>, String> {
    compile_bytes_with_emit(
        file_name,
        src,
        target,
        opt_level,
        EmitFlags::default(),
        entry_path,
        include_dirs,
    )
}
