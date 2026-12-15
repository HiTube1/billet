mod driver;

use billet_bltl::safe_path;

use billet_codegen_x64::{EmitKind, Target};
use billet_ir::OptLevel;
use driver::EmitFlags;
use safe_path::{
    is_symlink_or_reparse, is_windows_reserved_device_name, read_source_capped, write_file_atomic,
    write_unique_temp_exe, SafeRelPath,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const VERSION: &str = env!("BILLET_VERSION");

fn host_target() -> Target {
    if cfg!(windows) {
        Target::Win64
    } else {
        Target::LinuxX64
    }
}

fn resolve_path_for_comparison(p: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(p) {
        return canon;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(p)
    } else {
        p.to_path_buf()
    };
    if let (Some(parent), Some(fname)) = (abs.parent(), abs.file_name()) {
        if let Ok(cparent) = fs::canonicalize(parent) {
            return cparent.join(fname);
        }
    }
    abs
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    let ra = resolve_path_for_comparison(a);
    let rb = resolve_path_for_comparison(b);
    if cfg!(windows) {
        ra.to_string_lossy().to_ascii_lowercase() == rb.to_string_lossy().to_ascii_lowercase()
    } else {
        ra == rb
    }
}

fn default_out_path(input: &Path, target: Target, emit_kind: EmitKind) -> PathBuf {
    let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("a");
    let candidate = match (target, emit_kind) {
        (Target::Win64, EmitKind::Executable) => input.with_file_name(format!("{stem}.exe")),
        (Target::Win64, EmitKind::SharedLib) => input.with_file_name(format!("{stem}.dll")),
        (Target::LinuxX64, EmitKind::Executable) => input.with_file_name(stem),
        (Target::LinuxX64, EmitKind::SharedLib) => input.with_file_name(format!("lib{stem}.so")),
    };
    if paths_refer_to_same_file(input, &candidate) {
        let suffix = match (target, emit_kind) {
            (Target::Win64, EmitKind::Executable) => "exe",
            (Target::Win64, EmitKind::SharedLib) => "dll",
            (Target::LinuxX64, EmitKind::Executable) => "out",
            (Target::LinuxX64, EmitKind::SharedLib) => "so",
        };
        input.with_file_name(format!("{stem}.{suffix}"))
    } else {
        candidate
    }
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

fn validate_cli_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("empty path is forbidden".into());
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!("illegal control character in path `{raw}`"));
    }
    // Normalize `/` -> `\` before checking UNC (`\\server\share`, `\/server\share`, `/\server\share`)
    // and Windows Device Namespace (`\\.\`, `\\?\`, `/./`, `/?/`), while allowing POSIX hidden paths
    // like `/.config/billet/foo.blt`.
    let norm = raw.replace('/', "\\");
    if norm.starts_with("\\\\")
        || norm.starts_with("\\?\\")
        || norm.starts_with("\\.\\")
        || norm == "\\?"
        || norm == "\\."
    {
        return Err(format!(
            "UNC or Windows device namespace path is forbidden: `{raw}`"
        ));
    }
    let p = Path::new(raw);
    if p.is_absolute() || p.has_root() {
        for comp in p.components() {
            match comp {
                std::path::Component::ParentDir => {
                    return Err(format!(
                        "parent directory traversal `..` forbidden in path `{raw}`"
                    ));
                }
                std::path::Component::Prefix(prefix) => {
                    use std::path::Prefix;
                    match prefix.kind() {
                        Prefix::Disk(_) => {}
                        _ => {
                            return Err(format!(
                                "UNC or non-disk path prefix is forbidden: `{raw}`"
                            ));
                        }
                    }
                }
                std::path::Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if s.contains(':') {
                        return Err(format!("illegal `:` (NTFS ADS) in path component `{raw}`"));
                    }
                    if is_windows_reserved_device_name(&s) {
                        return Err(format!(
                            "Windows reserved device name forbidden in path `{raw}`"
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(p.to_path_buf())
    } else {
        SafeRelPath::parse(raw)
            .map(|sp| sp.as_path().to_path_buf())
            .map_err(|e| format!("unsafe relative path `{raw}`: {e:?}"))
    }
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run_cli(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("billet: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".into());
    };
    let rest = args.get(1..).unwrap_or(&[]);
    match cmd {
        "--version" | "-V" => {
            if !rest.is_empty() {
                return Err("unexpected extra arguments after `--version`".into());
            }
            write_stdout_safe(&format!("billet {VERSION}\n"));
            Ok(ExitCode::SUCCESS)
        }
        "--help" | "-h" => {
            print_usage();
            Ok(ExitCode::SUCCESS)
        }
        "check" => cmd_check(rest),
        "build" => cmd_build(rest),
        "run" => cmd_run(rest),
        "test" => cmd_test(rest),
        other => Err(format!(
            "unknown subcommand `{other}` (expected build, run, check, test, --version)"
        )),
    }
}

fn print_usage() {
    write_stdout_safe(&format!(
        "billet {VERSION} — standalone native x86-64 compiler\n\
         \n\
         USAGE:\n\
         \tbillet check [-I <dir>] [--emit-tokens] [--emit-ast] [--emit-ir] [--emit-asm] [-O0|-O2] <file.blt>\n\
         \tbillet build [-I <dir>] [--target win64|linux-x64] [--emit exe|shared] [--soname NAME] [-O0|-O2] [--emit-tokens] [--emit-ast] [--emit-ir] [--emit-asm] [-o <output>] <file.blt>\n\
         \tbillet run [-I <dir>] [-O0|-O2] <file.blt> [-- <args...>]\n\
         \tbillet test [-I <dir>] <file.blt | dir>\n\
         \tbillet --version\n"
    ));
}

fn parse_emit_flag(flag: &str, emit: &mut EmitFlags) -> Result<bool, String> {
    match flag {
        "--emit-tokens" => {
            if emit.tokens {
                return Err("duplicate `--emit-tokens` flag".into());
            }
            emit.tokens = true;
            Ok(true)
        }
        "--emit-ast" => {
            if emit.ast {
                return Err("duplicate `--emit-ast` flag".into());
            }
            emit.ast = true;
            Ok(true)
        }
        "--emit-ir" => {
            if emit.ir {
                return Err("duplicate `--emit-ir` flag".into());
            }
            emit.ir = true;
            Ok(true)
        }
        "--emit-asm" => {
            if emit.asm {
                return Err("duplicate `--emit-asm` flag".into());
            }
            emit.asm = true;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn cmd_check(args: &[String]) -> Result<ExitCode, String> {
    let mut emit = EmitFlags::default();
    let mut opt: Option<OptLevel> = None;
    let mut input: Option<PathBuf> = None;
    let mut include_dirs: Vec<PathBuf> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let Some(a) = args.get(i).map(String::as_str) else {
            break;
        };
        if parse_emit_flag(a, &mut emit)? {
            i += 1;
            continue;
        }
        match a {
            "-I" => {
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    return Err("missing directory path after `-I`".into());
                };
                include_dirs.push(validate_cli_path(val)?);
                i += 2;
            }
            "-O0" => {
                if opt.is_some() {
                    return Err("duplicate optimization flag".into());
                }
                opt = Some(OptLevel::O0);
                i += 1;
            }
            "-O2" => {
                if opt.is_some() {
                    return Err("duplicate optimization flag".into());
                }
                opt = Some(OptLevel::O2);
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag `{flag}` for `billet check`"));
            }
            raw => {
                if input.is_some() {
                    return Err(format!("unexpected extra input file `{raw}`"));
                }
                input = Some(validate_cli_path(raw)?);
                i += 1;
            }
        }
    }
    let path = input.ok_or_else(|| "missing input `.blt` file".to_owned())?;
    let src = read_source_capped(&path)?;
    let name = path.display().to_string();
    driver::check_bytes_with_emit(
        &name,
        &src,
        host_target(),
        opt.unwrap_or(OptLevel::O2),
        emit,
        Some(&path),
        &include_dirs,
    )?;
    Ok(ExitCode::SUCCESS)
}

fn validate_soname(val: &str) -> Result<String, String> {
    if val.is_empty() {
        return Err("`--soname` cannot be empty".into());
    }
    if val.contains('/') || val.contains('\\') || val.contains("..") || val.starts_with('.') {
        return Err(format!(
            "invalid `--soname` `{val}`: must be a bare filename without path separators or `..`"
        ));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(format!(
            "invalid `--soname` `{val}`: only ASCII `[A-Za-z0-9._+-]` characters are allowed"
        ));
    }
    Ok(val.to_owned())
}

fn cmd_build(args: &[String]) -> Result<ExitCode, String> {
    let mut target: Option<Target> = None;
    let mut opt: Option<OptLevel> = None;
    let mut output: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut include_dirs: Vec<PathBuf> = Vec::new();
    let mut emit = EmitFlags::default();
    let mut emit_kind: Option<EmitKind> = None;
    let mut soname_opt: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let Some(a) = args.get(i).map(String::as_str) else {
            break;
        };
        if parse_emit_flag(a, &mut emit)? {
            i += 1;
            continue;
        }
        match a {
            "-I" => {
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    return Err("missing directory path after `-I`".into());
                };
                include_dirs.push(validate_cli_path(val)?);
                i += 2;
            }
            "--emit" => {
                if emit_kind.is_some() {
                    return Err("duplicate `--emit` flag".into());
                }
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    return Err("missing value after `--emit` (expected exe or shared)".into());
                };
                emit_kind = Some(match val {
                    "exe" => EmitKind::Executable,
                    "shared" => EmitKind::SharedLib,
                    other => {
                        return Err(format!(
                            "unsupported `--emit` value `{other}` (expected exe or shared)"
                        ))
                    }
                });
                i += 2;
            }
            "--soname" => {
                if soname_opt.is_some() {
                    return Err("duplicate `--soname` flag".into());
                }
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    return Err("missing value after `--soname`".into());
                };
                soname_opt = Some(validate_soname(val)?);
                i += 2;
            }
            "--target" => {
                if target.is_some() {
                    return Err("duplicate `--target` flag".into());
                }
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    return Err("missing value after `--target`".into());
                };
                target = Some(match val {
                    "win64" => Target::Win64,
                    "linux-x64" => Target::LinuxX64,
                    other => {
                        return Err(format!(
                            "unsupported target `{other}` (expected win64 or linux-x64)"
                        ))
                    }
                });
                i += 2;
            }
            "-o" | "--output" => {
                if output.is_some() {
                    return Err("duplicate `-o` / `--output` flag".into());
                }
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    return Err("missing path after `-o`".into());
                };
                output = Some(validate_cli_path(val)?);
                i += 2;
            }
            "-O0" => {
                if opt.is_some() {
                    return Err("duplicate optimization flag".into());
                }
                opt = Some(OptLevel::O0);
                i += 1;
            }
            "-O2" => {
                if opt.is_some() {
                    return Err("duplicate optimization flag".into());
                }
                opt = Some(OptLevel::O2);
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag `{flag}` for `billet build`"));
            }
            raw => {
                if input.is_some() {
                    return Err(format!("unexpected extra input file `{raw}`"));
                }
                input = Some(validate_cli_path(raw)?);
                i += 1;
            }
        }
    }

    let in_path = input.ok_or_else(|| "missing input `.blt` file".to_owned())?;
    let tgt = target.unwrap_or_else(host_target);
    let opt_level = opt.unwrap_or(OptLevel::O2);
    let kind = emit_kind.unwrap_or(EmitKind::Executable);
    let out_path = output.unwrap_or_else(|| default_out_path(&in_path, tgt, kind));
    if paths_refer_to_same_file(&in_path, &out_path) {
        return Err(format!(
            "refusing to overwrite source file `{}` with compiled output",
            in_path.display()
        ));
    }

    let soname = match soname_opt {
        Some(s) => Some(s),
        None if kind == EmitKind::SharedLib => {
            let inferred = out_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    format!("cannot derive valid soname from `{}`", out_path.display())
                })?;
            Some(validate_soname(inferred)?)
        }
        None => None,
    };
    let src = read_source_capped(&in_path)?;
    let bytes = driver::compile_bytes_with_options(
        &in_path.display().to_string(),
        &src,
        tgt,
        opt_level,
        emit,
        kind,
        soname,
        Some(&in_path),
        &include_dirs,
    )?;
    write_file_atomic(&out_path, &bytes)?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_run(args: &[String]) -> Result<ExitCode, String> {
    let mut opt: Option<OptLevel> = None;
    let mut input: Option<PathBuf> = None;
    let mut include_dirs: Vec<PathBuf> = Vec::new();
    let mut prog_args: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let Some(a) = args.get(i).map(String::as_str) else {
            break;
        };
        match a {
            "--" => {
                if let Some(rest) = args.get(i + 1..) {
                    prog_args.extend(rest.iter().cloned());
                }
                break;
            }
            "-I" => {
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    return Err("missing directory path after `-I`".into());
                };
                include_dirs.push(validate_cli_path(val)?);
                i += 2;
            }
            "-O0" => {
                if opt.is_some() {
                    return Err("duplicate optimization flag".into());
                }
                opt = Some(OptLevel::O0);
                i += 1;
            }
            "-O2" => {
                if opt.is_some() {
                    return Err("duplicate optimization flag".into());
                }
                opt = Some(OptLevel::O2);
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag `{flag}` for `billet run`"));
            }
            raw => {
                if input.is_some() {
                    return Err(format!("unexpected extra input `{raw}`"));
                }
                input = Some(validate_cli_path(raw)?);
                i += 1;
            }
        }
    }
    let in_path = input.ok_or_else(|| "missing input `.blt` file".to_owned())?;
    let tgt = host_target();
    let opt_level = opt.unwrap_or(OptLevel::O2);
    let src = read_source_capped(&in_path)?;
    let bytes = driver::compile_bytes(
        &in_path.display().to_string(),
        &src,
        tgt,
        opt_level,
        Some(&in_path),
        &include_dirs,
    )?;

    let ext = if tgt == Target::Win64 { "exe" } else { "bin" };
    let tmp_guard = TempFileGuard(write_unique_temp_exe("billet_run", ext, &bytes)?);

    let status = Command::new(&tmp_guard.0)
        .args(&prog_args)
        .status()
        .map_err(|e| format!("failed to execute compiled binary: {e}"))?;
    drop(tmp_guard);

    let code = exit_code_from_status(status);
    if let Ok(exit_u8) = u8::try_from(code) {
        Ok(ExitCode::from(exit_u8))
    } else {
        // Preserve full 32-bit Windows exit codes > 255 or negative NTSTATUS codes.
        std::process::exit(code);
    }
}

#[cfg(unix)]
fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt as _;
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128i32.saturating_add(sig)
    } else {
        1
    }
}

#[cfg(not(unix))]
fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

fn cmd_test(args: &[String]) -> Result<ExitCode, String> {
    let mut include_dirs: Vec<PathBuf> = Vec::new();
    let mut target_arg: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        let Some(a) = args.get(i).map(String::as_str) else {
            break;
        };
        match a {
            "-I" => {
                let Some(val) = args.get(i + 1).map(String::as_str) else {
                    return Err("missing directory path after `-I`".into());
                };
                include_dirs.push(validate_cli_path(val)?);
                i += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag `{flag}` for `billet test`"));
            }
            raw => {
                if target_arg.is_some() {
                    return Err("`billet test` expects a single `.blt` file or directory".into());
                }
                target_arg = Some(validate_cli_path(raw)?);
                i += 1;
            }
        }
    }
    let path = target_arg.ok_or_else(|| "missing test path".to_owned())?;
    let root_meta = fs::symlink_metadata(&path)
        .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
    if is_symlink_or_reparse(&root_meta) {
        return Err(format!(
            "refusing to traverse symlink or reparse point `{}`",
            path.display()
        ));
    }
    let mut files = Vec::new();
    if root_meta.is_dir() {
        let entries = fs::read_dir(&path)
            .map_err(|e| format!("failed to read test dir `{}`: {e}", path.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let ep = entry.path();
            if ep.extension().and_then(|s| s.to_str()) == Some("blt") {
                let emeta = fs::symlink_metadata(&ep)
                    .map_err(|e| format!("failed to stat `{}`: {e}", ep.display()))?;
                if is_symlink_or_reparse(&emeta) {
                    return Err(format!(
                        "refusing to read symlink or reparse point `{}`",
                        ep.display()
                    ));
                }
                files.push(ep);
            }
        }
        files.sort();
    } else {
        files.push(path);
    }

    let tgt = host_target();
    let mut passed = 0usize;
    let mut failed = 0usize;
    for file in &files {
        let src = read_source_capped(file)?;
        match driver::compile_bytes(
            &file.display().to_string(),
            &src,
            tgt,
            OptLevel::O2,
            Some(file),
            &include_dirs,
        ) {
            Ok(bytes) => {
                let ext = if tgt == Target::Win64 { "exe" } else { "bin" };
                let tmp_guard = TempFileGuard(write_unique_temp_exe("billet_test", ext, &bytes)?);
                let ok = Command::new(&tmp_guard.0)
                    .status()
                    .is_ok_and(|s| s.success());
                drop(tmp_guard);
                if ok {
                    write_stdout_safe(&format!("PASS {}\n", file.display()));
                    passed += 1;
                } else {
                    eprintln!("FAIL {} (non-zero exit)", file.display());
                    failed += 1;
                }
            }
            Err(err) => {
                eprintln!("FAIL {}:\n{err}", file.display());
                failed += 1;
            }
        }
    }
    write_stdout_safe(&format!("billet test: {passed} passed, {failed} failed\n"));
    if failed == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_fails_closed_on_unknown_and_duplicate_flags() {
        let args1 = vec!["build".into(), "--bogus".into(), "a.blt".into()];
        assert!(run_cli(&args1).is_err());

        let args2 = vec!["build".into(), "-O0".into(), "-O2".into(), "a.blt".into()];
        assert!(run_cli(&args2).is_err());

        let args3 = vec!["build".into(), "--target".into()];
        assert!(run_cli(&args3).is_err());

        let args4 = vec![
            "check".into(),
            "--emit-ir".into(),
            "--emit-ir".into(),
            "a.blt".into(),
        ];
        assert!(run_cli(&args4).is_err());
    }

    #[test]
    fn absolute_path_rejects_parent_traversal_and_ntfs_ads() {
        assert!(validate_cli_path("C:\\tmp\\..\\evil.exe").is_err());
        assert!(validate_cli_path("C:\\tmp\\out.exe:stream").is_err());
        assert!(validate_cli_path("/tmp/../evil").is_err());
    }

    #[test]
    fn cli_security_rejects_unc_devicens_ads_control_chars_and_cleans_temp_guard() {
        for bad in [
            "\\\\127.0.0.1\\c$\\evil.blt",
            "//server/share/evil.blt",
            "\\/server\\share\\x.blt",
            "/\\server\\share\\x.blt",
            "/./NUL",
            "/?/UNC/a/b",
            "\\\\?\\UNC\\server\\share\\evil.blt",
            "\\\\.\\NUL",
            "\\\\?\\C:\\evil.blt",
            "foo.blt:stream",
            "../escape.blt",
            "bad\x07ctrl.blt",
            "bad\0nul.blt",
            "",
        ] {
            assert!(
                validate_cli_path(bad).is_err(),
                "expected validate_cli_path to reject `{bad}`"
            );
        }

        // Verify RAII TempFileGuard removes temp file on drop (e.g. spawn failure).
        let p = std::env::temp_dir().join(format!("billet_guard_test_{}.tmp", std::process::id()));
        assert!(fs::write(&p, b"guard").is_ok());
        assert!(p.exists());
        {
            let _guard = TempFileGuard(p.clone());
        }
        assert!(
            !p.exists(),
            "TempFileGuard failed to remove temp file on drop"
        );
    }

    #[test]
    fn cli_soname_validation_and_parsing() {
        assert_eq!(
            validate_soname("libbillet_rt.so").as_deref(),
            Ok("libbillet_rt.so")
        );
        assert_eq!(validate_soname("libfoo.so.1").as_deref(), Ok("libfoo.so.1"));

        for bad in [
            "",
            "dir/libfoo.so",
            "dir\\libfoo.so",
            "../libfoo.so",
            "lib..foo.so",
            "lib\0foo.so",
            "lib\x07foo.so",
            "lib\x7ffoo.so",
        ] {
            assert!(
                validate_soname(bad).is_err(),
                "expected validate_soname to reject `{bad}`"
            );
        }

        // Duplicate or missing --soname must fail closed.
        let dup_args = vec![
            "build".into(),
            "--soname".into(),
            "a.so".into(),
            "--soname".into(),
            "b.so".into(),
            "in.blt".into(),
        ];
        assert!(run_cli(&dup_args).is_err());

        let missing_args = vec!["build".into(), "--soname".into()];
        assert!(run_cli(&missing_args).is_err());

        let invalid_args = vec![
            "build".into(),
            "--soname".into(),
            "../evil.so".into(),
            "in.blt".into(),
        ];
        assert!(run_cli(&invalid_args).is_err());

        // End-to-end --emit shared --soname embeds the requested SONAME into ELF64 .dynstr.
        let tmp = std::env::temp_dir();
        let src_path = tmp.join(format!("billet_soname_test_{}.blt", std::process::id()));
        let out_path = tmp.join(format!("billet_soname_out_{}.so", std::process::id()));
        let _src_guard = TempFileGuard(src_path.clone());
        let _out_guard = TempFileGuard(out_path.clone());
        assert!(fs::write(&src_path, "export proc add1(x: i64) -> i64 { ret x + 1 }\n").is_ok());
        let build_args = vec![
            "build".into(),
            "--target".into(),
            "linux-x64".into(),
            "--emit".into(),
            "shared".into(),
            "--soname".into(),
            "libcustom_soname_test.so".into(),
            src_path.display().to_string(),
            "-o".into(),
            out_path.display().to_string(),
        ];
        assert_eq!(run_cli(&build_args), Ok(ExitCode::SUCCESS));
        let elf = fs::read(&out_path).unwrap_or_default();
        assert!(
            elf.windows(b"libcustom_soname_test.so".len())
                .any(|w| w == b"libcustom_soname_test.so"),
            "expected ELF64 shared library to contain custom DT_SONAME"
        );

        // Algorithm #21: hidden POSIX path `/.config/billet/foo.blt` is allowed;
        // `..` is rejected; implicit soname from `-o` with bad chars is rejected.
        assert!(
            validate_cli_path("/.config/billet/foo.blt").is_ok(),
            "hidden POSIX path must be allowed"
        );
        assert!(validate_cli_path("/home/user/.cache/foo.blt").is_ok());
        assert!(validate_cli_path("../evil.blt").is_err());

        let bad_out = tmp.join("bad;soname.so");
        let _bad_guard = TempFileGuard(bad_out.clone());
        let bad_soname_args = vec![
            "build".into(),
            "--target".into(),
            "linux-x64".into(),
            "--emit".into(),
            "shared".into(),
            src_path.display().to_string(),
            "-o".into(),
            bad_out.display().to_string(),
        ];
        assert!(
            run_cli(&bad_soname_args).is_err(),
            "implicit soname derived from `-o` with `;` must be rejected"
        );
    }
}
