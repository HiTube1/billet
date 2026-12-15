#![forbid(unsafe_code)]

mod archive;
mod manifest;
mod safe_path;
mod sha256;

use archive::{build_tar, extract_archive_safe};
use manifest::{render_lockfile, DepSpec, LockEntry, Manifest, PkgKind};
use safe_path::{
    confine_under_root, is_symlink_or_reparse, read_file_capped, validate_cli_path,
    validate_pkg_name, validate_rel_path,
};
use sha256::{bytes_to_hex, sha256_hex, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn find_billet_bin() -> PathBuf {
    if let Ok(explicit) = env::var("BILLET_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return p;
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let name = if cfg!(windows) {
                "billet.exe"
            } else {
                "billet"
            };
            let sibling = dir.join(name);
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from(if cfg!(windows) {
        "billet.exe"
    } else {
        "billet"
    })
}

fn find_project_root() -> Result<PathBuf, String> {
    let cwd = env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
    let mut cur = cwd.as_path();
    loop {
        if cur.join("billet.toml").is_file() {
            return Ok(cur.to_path_buf());
        }
        let Some(parent) = cur.parent() else {
            return Err("no `billet.toml` found in current directory or any parent".into());
        };
        cur = parent;
    }
}

fn load_manifest(root: &Path) -> Result<Manifest, String> {
    let path = root.join("billet.toml");
    let bytes = read_file_capped(&path)?;
    let src = String::from_utf8(bytes).map_err(|_| "billet.toml is not valid UTF-8".to_owned())?;
    Manifest::parse(&src)
}

fn collect_include_dirs(root: &Path, manifest: &Manifest) -> Result<Vec<PathBuf>, String> {
    let mut dirs = Vec::new();
    let inc = root.join("include");
    if inc.is_dir() {
        dirs.push(inc);
    }
    for dep_name in manifest.dependencies.keys() {
        validate_pkg_name(dep_name)?;
        let dep_inc = root.join("libs").join(dep_name).join("include");
        if dep_inc.is_dir() {
            dirs.push(dep_inc);
        } else {
            let dep_root = root.join("libs").join(dep_name);
            if dep_root.is_dir() {
                dirs.push(dep_root);
            }
        }
    }
    Ok(dirs)
}

fn hash_dir_deterministic(dir: &Path) -> Result<String, String> {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    collect_files_rec(dir, dir, &mut files)?;
    let mut hasher = Sha256::new();
    for (rel, data) in &files {
        hasher.update(rel.as_bytes());
        hasher.update(&[0]);
        hasher.update(&(data.len() as u64).to_le_bytes());
        hasher.update(data);
    }
    Ok(bytes_to_hex(&hasher.finalize()))
}

fn collect_files_rec(
    base: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let entries = fs::read_dir(cur)
        .map_err(|e| format!("failed to read directory `{}`: {e}", cur.display()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("dir entry error: {e}"))?;
        let p = entry.path();
        if is_symlink_or_reparse(&p) {
            return Err(format!(
                "symlink forbidden inside package: `{}`",
                p.display()
            ));
        }
        let fname = entry.file_name();
        let fstr = fname.to_string_lossy();
        if fstr == ".git" || fstr == "target" {
            continue;
        }
        if p.is_dir() {
            collect_files_rec(base, &p, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(base)
                .map_err(|e| format!("strip_prefix error: {e}"))?
                .to_string_lossy()
                .replace('\\', "/");
            let data = read_file_capped(&p)?;
            out.insert(rel, data);
        }
    }
    Ok(())
}

fn copy_dir_safe(src: &Path, dst: &Path) -> Result<(), String> {
    let mut files = BTreeMap::new();
    collect_files_rec(src, src, &mut files)?;
    fs::create_dir_all(dst).map_err(|e| format!("failed to create `{}`: {e}", dst.display()))?;
    for (rel_str, data) in &files {
        let rel = validate_rel_path(rel_str)?;
        let out_path = confine_under_root(dst, &rel)?;
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir `{}` failed: {e}", parent.display()))?;
        }
        fs::write(&out_path, data)
            .map_err(|e| format!("write `{}` failed: {e}", out_path.display()))?;
    }
    Ok(())
}

fn write_lockfile(root: &Path, manifest: &Manifest) -> Result<(), String> {
    let mut entries = Vec::new();
    for (dep_name, spec) in &manifest.dependencies {
        let dep_dir = root.join("libs").join(dep_name);
        let digest = if dep_dir.is_dir() {
            hash_dir_deterministic(&dep_dir)?
        } else {
            spec.sha256.clone().unwrap_or_default()
        };
        let source = spec
            .path
            .as_ref()
            .map(|p| format!("path:{p}"))
            .or_else(|| spec.archive.as_ref().map(|a| format!("archive:{a}")))
            .unwrap_or_else(|| "local".to_owned());
        entries.push(LockEntry {
            name: dep_name.clone(),
            source,
            sha256: digest,
        });
    }
    let text = render_lockfile(&entries);
    fs::write(root.join("anvil.lock"), text).map_err(|e| format!("failed to write anvil.lock: {e}"))
}

fn scaffold_project(
    dir: &Path,
    name: &str,
    kind: PkgKind,
    allow_existing: bool,
) -> Result<(), String> {
    validate_pkg_name(name)?;
    if !allow_existing && dir.exists() {
        return Err(format!("directory `{}` already exists", dir.display()));
    }
    fs::create_dir_all(dir.join("src")).map_err(|e| format!("failed to create src/: {e}"))?;
    fs::create_dir_all(dir.join("include"))
        .map_err(|e| format!("failed to create include/: {e}"))?;
    fs::create_dir_all(dir.join("tests")).map_err(|e| format!("failed to create tests/: {e}"))?;

    let entry = match kind {
        PkgKind::Bin => "src/main.blt".to_owned(),
        PkgKind::Lib | PkgKind::Shared => format!("src/{name}.blt"),
    };
    let manifest = Manifest {
        name: name.to_owned(),
        version: "0.1.0".to_owned(),
        kind,
        entry: entry.clone(),
        opt: "O2".to_owned(),
        target: None,
        dependencies: BTreeMap::new(),
    };
    let toml_path = dir.join("billet.toml");
    if !toml_path.exists() {
        fs::write(&toml_path, manifest.render())
            .map_err(|e| format!("failed to write billet.toml: {e}"))?;
    }

    match kind {
        PkgKind::Bin => {
            let main_p = dir.join("src").join("main.blt");
            if !main_p.exists() {
                fs::write(
                    &main_p,
                    "use std.io\n\nproc main() : i32 {\n    io.println(\"Hello from Billet + Anvil!\")\n    ret 0\n}\n",
                )
                .map_err(|e| format!("failed to write src/main.blt: {e}"))?;
            }
        }
        PkgKind::Lib | PkgKind::Shared => {
            let bltl_p = dir.join("include").join(format!("{name}.bltl"));
            if !bltl_p.exists() {
                fs::write(
                    &bltl_p,
                    format!("lib {name}\n\nexport proc add(a: i64, b: i64) -> i64\n"),
                )
                .map_err(|e| format!("failed to write .bltl: {e}"))?;
            }
            let blt_p = dir.join("src").join(format!("{name}.blt"));
            if !blt_p.exists() {
                fs::write(
                    &blt_p,
                    "export proc add(a: i64, b: i64) -> i64 {\n    ret a + b\n}\n",
                )
                .map_err(|e| format!("failed to write .blt: {e}"))?;
            }
        }
    }

    let test_p = dir.join("tests").join("smoke.blt");
    if !test_p.exists() {
        fs::write(
            &test_p,
            "use std.math\n\nproc main() : i32 {\n    if math.clamp(15, 0, 10) != 10 {\n        ret 1\n    }\n    ret 0\n}\n",
        )
        .map_err(|e| format!("failed to write tests/smoke.blt: {e}"))?;
    }

    let gi_p = dir.join(".gitignore");
    if !gi_p.exists() {
        fs::write(&gi_p, "/target/\n").map_err(|e| format!("failed to write .gitignore: {e}"))?;
    }
    write_lockfile(dir, &manifest)?;
    Ok(())
}

fn cmd_new(args: &[String]) -> Result<ExitCode, String> {
    let mut name: Option<String> = None;
    let mut kind = PkgKind::Bin;
    for a in args {
        match a.as_str() {
            "--lib" => kind = PkgKind::Lib,
            "--shared" => kind = PkgKind::Shared,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag `{flag}` for `anvil new`"));
            }
            raw => {
                if name.is_some() {
                    return Err(format!("unexpected extra argument `{raw}`"));
                }
                name = Some(raw.to_owned());
            }
        }
    }
    let pkg = name.ok_or_else(|| "usage: anvil new <name> [--lib|--shared]".to_owned())?;
    validate_pkg_name(&pkg)?;
    let cwd = env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
    let target_dir = cwd.join(&pkg);
    scaffold_project(&target_dir, &pkg, kind, false)?;
    println!("Created Billet {} project `{pkg}`", kind.as_str());
    Ok(ExitCode::SUCCESS)
}

fn cmd_init(args: &[String]) -> Result<ExitCode, String> {
    let mut kind = PkgKind::Bin;
    for a in args {
        match a.as_str() {
            "--lib" => kind = PkgKind::Lib,
            "--shared" => kind = PkgKind::Shared,
            flag => return Err(format!("unknown flag `{flag}` for `anvil init`")),
        }
    }
    let cwd = env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
    let raw_name = cwd
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("billet_app")
        .to_ascii_lowercase();
    let clean_name: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let pkg = if clean_name
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_lowercase)
    {
        clean_name
    } else {
        format!("pkg_{clean_name}")
    };
    scaffold_project(&cwd, &pkg, kind, true)?;
    println!("Initialized Billet {} project `{pkg}`", kind.as_str());
    Ok(ExitCode::SUCCESS)
}

fn cmd_add(args: &[String]) -> Result<ExitCode, String> {
    let root = find_project_root()?;
    let mut manifest = load_manifest(&root)?;
    let mut dep_name: Option<String> = None;
    let mut src_path: Option<PathBuf> = None;
    let mut archive_path: Option<PathBuf> = None;
    let mut expected_sha: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let Some(a) = args.get(i).map(String::as_str) else {
            break;
        };
        match a {
            "--path" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing path after `--path`".into());
                };
                src_path = Some(validate_cli_path(v)?);
                i += 2;
            }
            "--archive" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing file after `--archive`".into());
                };
                archive_path = Some(validate_cli_path(v)?);
                i += 2;
            }
            "--sha256" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing digest after `--sha256`".into());
                };
                if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("invalid sha256 digest `{v}`"));
                }
                expected_sha = Some(v.to_ascii_lowercase());
                i += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag `{flag}` for `anvil add`"));
            }
            raw => {
                if dep_name.is_some() {
                    return Err(format!("unexpected extra argument `{raw}`"));
                }
                validate_pkg_name(raw)?;
                dep_name = Some(raw.to_owned());
                i += 1;
            }
        }
    }

    let name = dep_name
        .ok_or_else(|| "usage: anvil add <name> (--path <dir> | --archive <file>)".to_owned())?;
    let libs_dir = root.join("libs");
    fs::create_dir_all(&libs_dir).map_err(|e| format!("mkdir libs/ failed: {e}"))?;
    let rel_dest = validate_rel_path(&format!("libs/{name}"))?;
    let dest_dir = confine_under_root(&root, &rel_dest)?;
    if dest_dir.exists() {
        fs::remove_dir_all(&dest_dir)
            .map_err(|e| format!("failed to replace existing dep `{name}`: {e}"))?;
    }

    let spec = if let Some(arch) = archive_path {
        let bytes = read_file_capped(&arch)?;
        let actual_sha = sha256_hex(&bytes);
        if let Some(ref want) = expected_sha {
            if &actual_sha != want {
                return Err(format!(
                    "SHA-256 mismatch for `{}`: expected {want}, got {actual_sha}",
                    arch.display()
                ));
            }
        }
        let _ = extract_archive_safe(&bytes, &dest_dir)?;
        DepSpec {
            path: Some(format!("libs/{name}")),
            archive: None,
            sha256: Some(actual_sha),
        }
    } else if let Some(p) = src_path {
        if !p.is_dir() {
            return Err(format!(
                "dependency path `{}` is not a directory",
                p.display()
            ));
        }
        copy_dir_safe(&p, &dest_dir)?;
        let digest = hash_dir_deterministic(&dest_dir)?;
        if let Some(ref want) = expected_sha {
            if &digest != want {
                let _ = fs::remove_dir_all(&dest_dir);
                return Err(format!(
                    "SHA-256 mismatch for `{name}`: expected {want}, got {digest}"
                ));
            }
        }
        DepSpec {
            path: Some(format!("libs/{name}")),
            archive: None,
            sha256: Some(digest),
        }
    } else {
        return Err("specify either `--path <dir>` or `--archive <file>`".into());
    };

    manifest.dependencies.insert(name.clone(), spec);
    fs::write(root.join("billet.toml"), manifest.render())
        .map_err(|e| format!("failed to update billet.toml: {e}"))?;
    write_lockfile(&root, &manifest)?;
    println!("Added dependency `{name}`");
    Ok(ExitCode::SUCCESS)
}

fn cmd_remove(args: &[String]) -> Result<ExitCode, String> {
    let Some(name) = args.first().map(String::as_str) else {
        return Err("usage: anvil remove <name>".into());
    };
    validate_pkg_name(name)?;
    let root = find_project_root()?;
    let mut manifest = load_manifest(&root)?;
    if manifest.dependencies.remove(name).is_none() {
        return Err(format!("dependency `{name}` not found in billet.toml"));
    }
    let rel_dest = validate_rel_path(&format!("libs/{name}"))?;
    let dest_dir = confine_under_root(&root, &rel_dest)?;
    if dest_dir.exists() {
        fs::remove_dir_all(&dest_dir)
            .map_err(|e| format!("failed to remove `{}`: {e}", dest_dir.display()))?;
    }
    fs::write(root.join("billet.toml"), manifest.render())
        .map_err(|e| format!("failed to update billet.toml: {e}"))?;
    write_lockfile(&root, &manifest)?;
    println!("Removed dependency `{name}`");
    Ok(ExitCode::SUCCESS)
}

fn build_project(
    root: &Path,
    manifest: &Manifest,
    opt_override: Option<&str>,
    target_override: Option<&str>,
) -> Result<PathBuf, String> {
    let entry_rel = validate_rel_path(&manifest.entry)?;
    let entry_path = confine_under_root(root, &entry_rel)?;
    let includes = collect_include_dirs(root, manifest)?;
    let target_dir = root.join("target");
    fs::create_dir_all(&target_dir).map_err(|e| format!("mkdir target/ failed: {e}"))?;

    let target = target_override
        .or(manifest.target.as_deref())
        .unwrap_or(if cfg!(windows) { "win64" } else { "linux-x64" });
    let opt = opt_override.unwrap_or(manifest.opt.as_str());

    let out_name = match (target, manifest.kind) {
        ("win64", PkgKind::Shared) => format!("{}.dll", manifest.name),
        ("linux-x64", PkgKind::Shared) => format!("lib{}.so", manifest.name),
        ("win64", _) => format!("{}.exe", manifest.name),
        _ => manifest.name.clone(),
    };
    let out_path = target_dir.join(out_name);

    let mut cmd = Command::new(find_billet_bin());
    cmd.arg("build")
        .arg(format!("-{opt}"))
        .args(["--target", target]);
    if manifest.kind == PkgKind::Shared {
        cmd.args(["--emit", "shared"]);
    }
    for inc in &includes {
        cmd.arg("-I").arg(inc);
    }
    cmd.arg(&entry_path).arg("-o").arg(&out_path);

    let status = cmd
        .status()
        .map_err(|e| format!("failed to invoke billet compiler: {e}"))?;
    if !status.success() {
        return Err(format!("billet build failed with status {status}"));
    }
    Ok(out_path)
}

fn cmd_check() -> Result<ExitCode, String> {
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    let entry_rel = validate_rel_path(&manifest.entry)?;
    let entry_path = confine_under_root(&root, &entry_rel)?;
    let includes = collect_include_dirs(&root, &manifest)?;

    let mut cmd = Command::new(find_billet_bin());
    cmd.arg("check").arg(format!("-{}", manifest.opt));
    for inc in &includes {
        cmd.arg("-I").arg(inc);
    }
    cmd.arg(&entry_path);

    let status = cmd
        .status()
        .map_err(|e| format!("failed to invoke billet check: {e}"))?;
    if !status.success() {
        return Err(format!("billet check failed with status {status}"));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_build(args: &[String]) -> Result<ExitCode, String> {
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    let mut opt_override: Option<String> = None;
    let mut target_override: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let Some(a) = args.get(i).map(String::as_str) else {
            break;
        };
        match a {
            "--release" | "-O2" => {
                opt_override = Some("O2".to_owned());
                i += 1;
            }
            "-O0" => {
                opt_override = Some("O0".to_owned());
                i += 1;
            }
            "--target" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing value after `--target`".into());
                };
                target_override = Some(v.clone());
                i += 2;
            }
            other => return Err(format!("unknown flag `{other}` for `anvil build`")),
        }
    }

    let out = build_project(
        &root,
        &manifest,
        opt_override.as_deref(),
        target_override.as_deref(),
    )?;
    println!("Built {}", out.display());
    Ok(ExitCode::SUCCESS)
}

fn cmd_run(args: &[String]) -> Result<ExitCode, String> {
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    if manifest.kind != PkgKind::Bin {
        return Err("`anvil run` requires a binary package (`kind = \"bin\"`)".into());
    }
    let mut prog_args: Vec<String> = Vec::new();
    let mut opt_override: Option<String> = None;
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
            "-O0" => {
                opt_override = Some("O0".to_owned());
                i += 1;
            }
            "-O2" | "--release" => {
                opt_override = Some("O2".to_owned());
                i += 1;
            }
            other => return Err(format!("unknown flag `{other}` for `anvil run`")),
        }
    }
    let exe = build_project(&root, &manifest, opt_override.as_deref(), None)?;
    let status = Command::new(&exe)
        .args(&prog_args)
        .status()
        .map_err(|e| format!("failed to run `{}`: {e}", exe.display()))?;
    let code = status.code().unwrap_or(1);
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

fn cmd_test() -> Result<ExitCode, String> {
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    let includes = collect_include_dirs(&root, &manifest)?;
    let tests_dir = root.join("tests");
    if !tests_dir.is_dir() {
        println!("No `tests/` directory found (0 tests).");
        return Ok(ExitCode::SUCCESS);
    }
    let mut test_files: Vec<PathBuf> = Vec::new();
    let rd = fs::read_dir(&tests_dir).map_err(|e| format!("failed to read tests/: {e}"))?;
    for ent in rd {
        let ent = ent.map_err(|e| format!("tests/ dir entry error: {e}"))?;
        let p = ent.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("blt") {
            test_files.push(p);
        }
    }
    test_files.sort();
    let mut passed = 0usize;
    let mut failed = 0usize;
    for tf in &test_files {
        let mut cmd = Command::new(find_billet_bin());
        cmd.arg("run").arg(format!("-{}", manifest.opt));
        for inc in &includes {
            cmd.arg("-I").arg(inc);
        }
        cmd.arg(tf);
        let status = cmd
            .status()
            .map_err(|e| format!("failed to execute test `{}`: {e}", tf.display()))?;
        let label = tf.file_name().and_then(|s| s.to_str()).unwrap_or("test");
        if status.success() {
            println!("  test {label} ... ok");
            passed += 1;
        } else {
            println!("  test {label} ... FAILED");
            failed += 1;
        }
    }
    println!("anvil test result: {passed} passed; {failed} failed");
    if failed > 0 {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_pkg(args: &[String]) -> Result<ExitCode, String> {
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    let mut out_opt: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        let Some(a) = args.get(i).map(String::as_str) else {
            break;
        };
        match a {
            "-o" | "--output" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing path after `-o`".into());
                };
                out_opt = Some(validate_cli_path(v)?);
                i += 2;
            }
            other => return Err(format!("unknown flag `{other}` for `anvil pkg`")),
        }
    }
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for top in ["billet.toml", "anvil.lock", "README.md"] {
        let p = root.join(top);
        if p.is_file() {
            files.insert(top.to_owned(), read_file_capped(&p)?);
        }
    }
    for sub in ["include", "src"] {
        let p = root.join(sub);
        if p.is_dir() {
            collect_files_rec(&root, &p, &mut files)?;
        }
    }
    let tar_bytes = build_tar(&files)?;
    let digest = sha256_hex(&tar_bytes);
    let out_path = out_opt.unwrap_or_else(|| {
        let tdir = root.join("target");
        let _ = fs::create_dir_all(&tdir);
        tdir.join(format!("{}-{}.tar", manifest.name, manifest.version))
    });
    if let Some(parent) = out_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&out_path, &tar_bytes)
        .map_err(|e| format!("failed to write package `{}`: {e}", out_path.display()))?;
    println!("Packaged {} (sha256: {digest})", out_path.display());
    Ok(ExitCode::SUCCESS)
}

fn print_help() {
    println!(
        "Anvil {VERSION} — Billet Package Manager & Build Tool\n\n\
         USAGE:\n\
           anvil new <name> [--lib|--shared]\n\
           anvil init [--lib|--shared]\n\
           anvil add <name> (--path <dir> | --archive <file>) [--sha256 <hex>]\n\
           anvil remove <name>\n\
           anvil check\n\
           anvil build [-O0|-O2|--release] [--target <win64|linux-x64>]\n\
           anvil run [-- <args...>]\n\
           anvil test\n\
           anvil pkg [-o <out.tar>]\n\
           anvil --version | --help"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return ExitCode::SUCCESS;
    };
    let rest = args.get(1..).unwrap_or(&[]);
    let res = match cmd {
        "--version" | "-V" | "version" => {
            println!("anvil {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        "--help" | "-h" | "help" => {
            print_help();
            Ok(ExitCode::SUCCESS)
        }
        "new" => cmd_new(rest),
        "init" => cmd_init(rest),
        "add" => cmd_add(rest),
        "remove" => cmd_remove(rest),
        "check" => cmd_check(),
        "build" => cmd_build(rest),
        "run" => cmd_run(rest),
        "test" => cmd_test(),
        "pkg" => cmd_pkg(rest),
        other => Err(format!(
            "unknown command `{other}` (run `anvil --help` for usage)"
        )),
    };
    match res {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("anvil: error: {msg}");
            ExitCode::FAILURE
        }
    }
}
