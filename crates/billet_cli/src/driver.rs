use billet_codegen_x64::Target;
use billet_diag::DiagBag;
use billet_ir::{lower, opt, verify, OptLevel};
use billet_lexer::lex;
use billet_linker::link;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};

pub fn check_bytes(file_name: &str, src: &[u8]) -> Result<(), String> {
    let mut sm = SourceMap::new();
    let fid = sm
        .add_file(file_name, src.to_vec())
        .ok_or_else(|| "failed to register source file".to_owned())?;
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src, &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    let _typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    Ok(())
}

pub fn compile_bytes(
    file_name: &str,
    src: &[u8],
    target: Target,
    opt_level: OptLevel,
) -> Result<Vec<u8>, String> {
    let mut sm = SourceMap::new();
    let fid = sm
        .add_file(file_name, src.to_vec())
        .ok_or_else(|| "failed to register source file".to_owned())?;
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();

    let ts = lex(fid, src, &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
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

    let obj = billet_codegen_x64::compile(&opt_ir, target)?;
    link(&obj).map_err(|e| format!("linker error: {e}"))
}
