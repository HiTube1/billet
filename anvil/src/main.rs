#![forbid(unsafe_code)]

mod archive;
mod manifest;
mod safe_path;
mod sha256;

use archive::{build_tar, build_zip_stored, extract_archive_safe};
use manifest::{parse_seal, render_seal, DepSpec, Manifest, PkgKind, SealEntry};
use safe_path::{
    confine_under_root, is_symlink_or_reparse, read_file_capped, validate_cli_path,
    validate_pkg_name, validate_rel_path,
};
use sha256::{bytes_to_hex, sha256_hex, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("BILLET_VERSION");

fn write_stdout_safe(text: &str) {
    use std::io;
    let mut out = io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        if e.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("anvil: stdout write error: {e}");
        std::process::exit(1);
    }
}

fn unique_nonce() -> u128 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    nanos ^ u128::from(std::process::id())
}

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
        if cur.join("anvil.spec").is_file() || cur.join("billet.toml").is_file() {
            return Ok(cur.to_path_buf());
        }
        let Some(parent) = cur.parent() else {
            return Err("no `anvil.spec` found in current directory or any parent".into());
        };
        cur = parent;
    }
}

fn load_manifest(root: &Path) -> Result<Manifest, String> {
    let spec_path = root.join("anvil.spec");
    let path = if spec_path.is_file() {
        spec_path
    } else {
        let legacy = root.join("billet.toml");
        if legacy.is_file() {
            eprintln!("anvil: warning: using legacy `billet.toml`; migrate to `anvil.spec`");
            legacy
        } else {
            return Err("no `anvil.spec` found in project root".into());
        }
    };
    let bytes = read_file_capped(&path)?;
    let src =
        String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    Manifest::parse(&src)
}

fn resolve_dep_dir(root: &Path, dep_name: &str, spec: &DepSpec) -> Result<PathBuf, String> {
    validate_pkg_name(dep_name)?;
    let rel_str = spec
        .path
        .clone()
        .unwrap_or_else(|| format!("libs/{dep_name}"));
    let rel = validate_rel_path(&rel_str)?;
    confine_under_root(root, &rel)
}

fn collect_include_dirs(root: &Path, manifest: &Manifest) -> Result<Vec<PathBuf>, String> {
    let mut dirs = Vec::new();
    let inc = root.join("include");
    if inc.is_dir() {
        dirs.push(inc);
    }
    for (dep_name, spec) in &manifest.dependencies {
        let dep_root = resolve_dep_dir(root, dep_name, spec)?;
        let dep_inc = dep_root.join("include");
        if dep_inc.is_dir() {
            dirs.push(dep_inc);
        } else if dep_root.is_dir() {
            dirs.push(dep_root);
        }
    }
    Ok(dirs)
}

fn hash_dir_deterministic(
    dir: &Path,
    include_all_entries: bool,
) -> Result<(String, usize), String> {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    collect_files_rec(dir, dir, &mut files, include_all_entries)?;
    let mut hasher = Sha256::new();
    for (rel, data) in &files {
        hasher.update(rel.as_bytes());
        hasher.update(&[0]);
        hasher.update(&(data.len() as u64).to_le_bytes());
        hasher.update(data);
    }
    Ok((bytes_to_hex(&hasher.finalize()), files.len()))
}

fn collect_files_rec(
    base: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
    include_all_entries: bool,
) -> Result<(), String> {
    let entries = fs::read_dir(cur)
        .map_err(|e| format!("failed to read directory `{}`: {e}", cur.display()))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("metadata error for `{}`: {e}", path.display()))?;
        if is_symlink_or_reparse(&path) {
            return Err(format!(
                "refusing symlink or reparse point inside package: `{}`",
                path.display()
            ));
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !include_all_entries
            && (matches!(name, "out" | "target" | ".git" | ".anvil-tmp")
                || name.starts_with(".staging-"))
        {
            continue;
        }
        if meta.is_dir() {
            collect_files_rec(base, &path, out, include_all_entries)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|_| "failed to compute relative path".to_owned())?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let _ = validate_rel_path(&rel_str)?;
            let data = read_file_capped(&path)?;
            out.insert(rel_str, data);
        }
    }
    Ok(())
}

fn copy_dir_safe(src: &Path, dst: &Path) -> Result<usize, String> {
    let mut files = BTreeMap::new();
    collect_files_rec(src, src, &mut files, false)?;
    fs::create_dir_all(dst).map_err(|e| format!("failed to create `{}`: {e}", dst.display()))?;
    for (rel, data) in &files {
        let rel_path = validate_rel_path(rel)?;
        let target = confine_under_root(dst, &rel_path)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        fs::write(&target, data)
            .map_err(|e| format!("failed to write `{}`: {e}", target.display()))?;
    }
    Ok(files.len())
}

fn write_atomic_file(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if fs::symlink_metadata(dest).is_ok() && is_symlink_or_reparse(dest) {
        return Err(format!(
            "refusing to overwrite symlink destination `{}`",
            dest.display()
        ));
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create parent dir `{}`: {e}", parent.display()))?;
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("anvil_out");
    let tmp_path = parent.join(format!(".{fname}.tmp-{}", unique_nonce()));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp file `{}`: {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed to write temp file `{}`: {e}", tmp_path.display()))?;
        let _ = f.sync_all();
    }
    #[cfg(unix)]
    {
        fs::rename(&tmp_path, dest).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("failed to atomically replace `{}`: {e}", dest.display())
        })?;
    }
    #[cfg(not(unix))]
    {
        if fs::rename(&tmp_path, dest).is_err() {
            let bak_path = parent.join(format!(".{fname}.bak-{}", unique_nonce()));
            let had_dest = fs::symlink_metadata(dest).is_ok();
            if had_dest {
                fs::rename(dest, &bak_path).map_err(|e| {
                    let _ = fs::remove_file(&tmp_path);
                    format!("failed to back up `{}`: {e}", dest.display())
                })?;
            }
            if let Err(e) = fs::rename(&tmp_path, dest) {
                if had_dest {
                    let _ = fs::rename(&bak_path, dest);
                }
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "failed to move temp file into `{}`: {e}",
                    dest.display()
                ));
            }
            if had_dest {
                let _ = fs::remove_file(&bak_path);
            }
        }
    }
    Ok(())
}

fn write_seal(root: &Path, manifest: &Manifest) -> Result<usize, String> {
    let mut entries = Vec::new();
    for (name, spec) in &manifest.dependencies {
        let dep_dir = resolve_dep_dir(root, name, spec)?;
        if !dep_dir.is_dir() {
            return Err(format!(
                "dependency `{name}` missing at `{}`",
                dep_dir.display()
            ));
        }
        let (digest, file_count) = hash_dir_deterministic(&dep_dir, true)?;
        let source = spec
            .archive
            .clone()
            .or_else(|| spec.path.clone())
            .unwrap_or_else(|| format!("libs/{name}"));
        entries.push(SealEntry {
            name: name.clone(),
            source,
            sha256: digest,
            archive_sha256: spec.archive_sha256.clone(),
            files: file_count,
        });
    }
    let seal_text = render_seal(&entries);
    write_atomic_file(&root.join("anvil.seal"), seal_text.as_bytes())?;
    Ok(entries.len())
}

/// Strictly verifies `anvil.seal` against `manifest.dependencies` and on-disk dependency contents.
fn verify_seal_strict(root: &Path, manifest: &Manifest) -> Result<(), String> {
    if manifest.dependencies.is_empty() {
        return Ok(());
    }
    let seal_path = root.join("anvil.seal");
    if !seal_path.is_file() {
        return Err(
            "missing `anvil.seal` for project with dependencies; run `anvil seal` or `anvil add`"
                .into(),
        );
    }
    let bytes = read_file_capped(&seal_path)?;
    let src = String::from_utf8(bytes).map_err(|_| "anvil.seal is not valid UTF-8".to_owned())?;
    let sealed = parse_seal(&src)?;

    for (name, spec) in &manifest.dependencies {
        let dep_dir = resolve_dep_dir(root, name, spec)?;
        let Some(entry) = sealed.get(name) else {
            return Err(format!(
                "dependency `{name}` is declared in `anvil.spec` but missing from `anvil.seal`"
            ));
        };
        if !dep_dir.is_dir() {
            return Err(format!(
                "sealed dependency `{name}` directory missing at `{}`",
                dep_dir.display()
            ));
        }
        if is_symlink_or_reparse(&dep_dir) {
            return Err(format!(
                "refusing symlink dependency directory `{}`",
                dep_dir.display()
            ));
        }
        let (actual_hash, actual_files) = hash_dir_deterministic(&dep_dir, true)?;
        if actual_hash != entry.sha256 {
            return Err(format!(
                "seal verification FAILED for dependency `{name}`: expected sha256 {}, found {} (tampering or unsealed edits detected)",
                entry.sha256, actual_hash
            ));
        }
        if let Some(spec_sha) = &spec.sha256 {
            if &actual_hash != spec_sha || &entry.sha256 != spec_sha {
                return Err(format!(
                    "seal verification FAILED for dependency `{name}`: anvil.spec sha256 ({spec_sha}) disagrees with sealed/on-disk digest ({actual_hash})"
                ));
            }
        }
        let expected_source = spec
            .archive
            .as_deref()
            .or(spec.path.as_deref())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("libs/{name}"));
        if entry.source != expected_source {
            return Err(format!(
                "seal verification FAILED for dependency `{name}`: anvil.spec source (`{expected_source}`) disagrees with anvil.seal source (`{}`)",
                entry.source
            ));
        }
        if spec.archive_sha256 != entry.archive_sha256 {
            return Err(format!(
                "seal verification FAILED for dependency `{name}`: anvil.spec archive_sha256 ({:?}) disagrees with anvil.seal archive_sha256 ({:?})",
                spec.archive_sha256, entry.archive_sha256
            ));
        }
        if actual_files != entry.files {
            return Err(format!(
                "seal verification FAILED for dependency `{name}`: expected {} files, found {}",
                entry.files, actual_files
            ));
        }
    }
    Ok(())
}

fn scaffold_project(dir: &Path, name: &str, kind: PkgKind) -> Result<(), String> {
    validate_pkg_name(name)?;
    fs::create_dir_all(dir.join("src")).map_err(|e| format!("mkdir src failed: {e}"))?;
    fs::create_dir_all(dir.join("libs")).map_err(|e| format!("mkdir libs failed: {e}"))?;
    fs::create_dir_all(dir.join("tests")).map_err(|e| format!("mkdir tests failed: {e}"))?;

    let entry = match kind {
        PkgKind::App => "src/main.blt".to_owned(),
        PkgKind::Bltl | PkgKind::Dylib => "src/lib.blt".to_owned(),
    };
    let manifest = Manifest {
        name: name.to_owned(),
        version: "0.1.0".to_owned(),
        kind,
        entry,
        opt: "O2".to_owned(),
        target: None,
        dependencies: BTreeMap::new(),
    };
    fs::write(dir.join("anvil.spec"), manifest.render())
        .map_err(|e| format!("failed to write anvil.spec: {e}"))?;
    fs::write(dir.join(".gitignore"), "out/\n*.exe\n*.dll\n*.so\n")
        .map_err(|e| format!("failed to write .gitignore: {e}"))?;

    match kind {
        PkgKind::App => {
            let main_src = format!(
                "use std.io\n\nproc main() -> i32 {{\n    io.println(\"Hello from {name}!\")\n    ret 0\n}}\n"
            );
            fs::write(dir.join("src").join("main.blt"), main_src)
                .map_err(|e| format!("failed to write src/main.blt: {e}"))?;
            let test_src = "use std.math\n\nproc main() -> i32 {\n    if math.clamp(15, 0, 10) == 10 {\n        ret 0\n    }\n    ret 1\n}\n";
            fs::write(dir.join("tests").join("smoke.blt"), test_src)
                .map_err(|e| format!("failed to write tests/smoke.blt: {e}"))?;
        }
        PkgKind::Bltl => {
            let ident = safe_path::pkg_name_to_ident(name);
            fs::create_dir_all(dir.join("include"))
                .map_err(|e| format!("mkdir include failed: {e}"))?;
            let bltl_src = format!("lib {ident}\n\nexport proc add(a: i64, b: i64) -> i64\n");
            let blt_src = "export proc add(a: i64, b: i64) -> i64 {\n    ret a + b\n}\n";
            fs::write(dir.join("include").join(format!("{ident}.bltl")), bltl_src)
                .map_err(|e| format!("failed to write include/{ident}.bltl: {e}"))?;
            fs::write(dir.join("src").join("lib.blt"), blt_src)
                .map_err(|e| format!("failed to write src/lib.blt: {e}"))?;
            let test_src = format!(
                "use {ident}\n\nproc main() -> i32 {{\n    if {ident}.add(20, 22) == 42 {{\n        ret 0\n    }}\n    ret 1\n}}\n"
            );
            fs::write(dir.join("tests").join("smoke.blt"), test_src)
                .map_err(|e| format!("failed to write tests/smoke.blt: {e}"))?;
        }
        PkgKind::Dylib => {
            let ident = safe_path::pkg_name_to_ident(name);
            fs::create_dir_all(dir.join("include"))
                .map_err(|e| format!("mkdir include failed: {e}"))?;
            let bltl_src = format!(
                "lib {ident}\n\nextern \"C\" (\"{name}.dll\", \"lib{name}.so\") {{\n    export raw proc add(a: i64, b: i64) -> i64 as \"{ident}_add\"\n}}\n"
            );
            let blt_src =
                format!("export proc {ident}_add(a: i64, b: i64) -> i64 {{\n    ret a + b\n}}\n");
            fs::write(dir.join("include").join(format!("{ident}.bltl")), bltl_src)
                .map_err(|e| format!("failed to write include/{ident}.bltl: {e}"))?;
            fs::write(dir.join("src").join("lib.blt"), blt_src)
                .map_err(|e| format!("failed to write src/lib.blt: {e}"))?;
        }
    }
    Ok(())
}

fn cmd_new(args: &[String]) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut kind = PkgKind::App;
    let mut i = 0usize;
    while i < args.len() {
        match args.get(i).map(String::as_str).unwrap_or("") {
            "--kind" => {
                i += 1;
                let k = args
                    .get(i)
                    .ok_or_else(|| "missing value after --kind".to_owned())?;
                kind = PkgKind::parse_str(k)?;
            }
            "--lib" => kind = PkgKind::Bltl,
            "--shared" | "--dylib" => kind = PkgKind::Dylib,
            s if s.starts_with('-') => return Err(format!("unknown flag `{s}` for `anvil new`")),
            s => {
                if name.is_some() {
                    return Err("unexpected extra positional argument to `anvil new`".into());
                }
                name = Some(s.to_owned());
            }
        }
        i += 1;
    }
    let name = name.ok_or_else(|| "usage: anvil new <name> [--kind app|bltl|dylib]".to_owned())?;
    validate_pkg_name(&name)?;
    let dir = PathBuf::from(&name);
    if dir.exists() {
        return Err(format!("directory `{name}` already exists"));
    }
    scaffold_project(&dir, &name, kind)?;
    write_stdout_safe(&format!(
        "[anvil] created {} project `{name}`\n",
        kind.as_str()
    ));
    Ok(())
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let mut kind = PkgKind::App;
    let mut i = 0usize;
    while i < args.len() {
        match args.get(i).map(String::as_str).unwrap_or("") {
            "--kind" => {
                i += 1;
                let k = args
                    .get(i)
                    .ok_or_else(|| "missing value after --kind".to_owned())?;
                kind = PkgKind::parse_str(k)?;
            }
            "--lib" => kind = PkgKind::Bltl,
            "--shared" | "--dylib" => kind = PkgKind::Dylib,
            s => return Err(format!("unknown argument `{s}` for `anvil init`")),
        }
        i += 1;
    }
    let cwd = env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
    if cwd.join("anvil.spec").exists() {
        return Err("`anvil.spec` already exists in current directory".into());
    }
    let name = cwd
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("billet_pkg")
        .to_owned();
    scaffold_project(&cwd, &name, kind)?;
    write_stdout_safe(&format!(
        "[anvil] initialized {} project `{name}`\n",
        kind.as_str()
    ));
    Ok(())
}

fn cmd_add(args: &[String]) -> Result<(), String> {
    let root = find_project_root()?;
    let mut manifest = load_manifest(&root)?;
    let mut dep_name: Option<String> = None;
    let mut src_path: Option<String> = None;
    let mut archive_path: Option<String> = None;
    let mut expected_sha: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args.get(i).map(String::as_str).unwrap_or("") {
            "--name" => {
                i += 1;
                dep_name = Some(
                    args.get(i)
                        .ok_or_else(|| "missing value after --name".to_owned())?
                        .clone(),
                );
            }
            "--path" => {
                i += 1;
                src_path = Some(
                    args.get(i)
                        .ok_or_else(|| "missing value after --path".to_owned())?
                        .clone(),
                );
            }
            "--archive" => {
                i += 1;
                archive_path = Some(
                    args.get(i)
                        .ok_or_else(|| "missing value after --archive".to_owned())?
                        .clone(),
                );
            }
            "--sha256" => {
                i += 1;
                let h = args
                    .get(i)
                    .ok_or_else(|| "missing value after --sha256".to_owned())?
                    .to_ascii_lowercase();
                if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("--sha256 must be 64 hexadecimal characters".into());
                }
                expected_sha = Some(h);
            }
            s if s.starts_with('-') => return Err(format!("unknown flag `{s}` for `anvil add`")),
            s => {
                // Positional `<path|archive.zip>` or legacy `<name> --path ...`
                if src_path.is_none() && archive_path.is_none() {
                    let p = Path::new(s);
                    if s.ends_with(".zip") || s.ends_with(".tar") || p.is_file() {
                        archive_path = Some(s.to_owned());
                    } else if p.is_dir() {
                        src_path = Some(s.to_owned());
                    } else if dep_name.is_none() {
                        dep_name = Some(s.to_owned());
                    } else {
                        return Err(format!("path `{s}` does not exist"));
                    }
                } else if dep_name.is_none() {
                    dep_name = Some(s.to_owned());
                } else {
                    return Err(format!("unexpected extra argument `{s}` to `anvil add`"));
                }
            }
        }
        i += 1;
    }

    // Derive dependency name if not explicitly provided
    let dep_name = match dep_name {
        Some(n) => n,
        None => {
            let from_src = archive_path
                .as_deref()
                .or(src_path.as_deref())
                .and_then(|s| Path::new(s).file_stem().and_then(|st| st.to_str()))
                .ok_or_else(|| {
                    "usage: anvil add <path|archive.zip> [--name <id>] [--sha256 <hex>]".to_owned()
                })?;
            from_src.to_owned()
        }
    };
    validate_pkg_name(&dep_name)?;

    let libs_dir = root.join("libs");
    fs::create_dir_all(&libs_dir).map_err(|e| format!("mkdir libs failed: {e}"))?;
    let dest_dir = libs_dir.join(&dep_name);
    let staging_dir = libs_dir.join(format!(".staging-{dep_name}-{}", unique_nonce()));
    fs::create_dir_all(&staging_dir).map_err(|e| format!("failed to create staging dir: {e}"))?;

    let stage_result: Result<DepSpec, String> = (|| {
        if let Some(arch) = &archive_path {
            let arch_p = validate_cli_path(arch)?;
            let bytes = read_file_capped(&arch_p)?;
            let actual_sha = sha256_hex(&bytes);
            if let Some(exp) = &expected_sha {
                if &actual_sha != exp {
                    return Err(format!(
                        "SHA-256 verification failed for `{arch}`: expected {exp}, got {actual_sha}"
                    ));
                }
            }
            let _ = extract_archive_safe(&bytes, &staging_dir)?;
            let (tree_sha, _) = hash_dir_deterministic(&staging_dir, true)?;
            Ok(DepSpec {
                path: Some(format!("libs/{dep_name}")),
                archive: None,
                sha256: Some(tree_sha),
                archive_sha256: Some(actual_sha),
            })
        } else if let Some(sp) = &src_path {
            let src_p = validate_cli_path(sp)?;
            if !src_p.is_dir() {
                return Err(format!("dependency path `{sp}` is not a directory"));
            }
            let _ = copy_dir_safe(&src_p, &staging_dir)?;
            let (actual_sha, _) = hash_dir_deterministic(&staging_dir, true)?;
            if let Some(exp) = &expected_sha {
                if &actual_sha != exp {
                    return Err(format!(
                        "SHA-256 verification failed for `{sp}`: expected {exp}, got {actual_sha}"
                    ));
                }
            }
            Ok(DepSpec {
                path: Some(format!("libs/{dep_name}")),
                archive: None,
                sha256: Some(actual_sha),
                archive_sha256: None,
            })
        } else {
            Err("usage: anvil add <path|archive.zip> [--name <id>] [--sha256 <hex>]".into())
        }
    })();

    let dep_spec = match stage_result {
        Ok(spec) => spec,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(e);
        }
    };

    // Atomic swap: move old `libs/<dep>` to backup, move staging to `libs/<dep>`, remove backup.
    let backup_dir = libs_dir.join(format!(".backup-{dep_name}-{}", unique_nonce()));
    let had_existing = fs::symlink_metadata(&dest_dir).is_ok();
    if had_existing && is_symlink_or_reparse(&dest_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(format!(
            "refusing symlink or reparse point at destination `{}`",
            dest_dir.display()
        ));
    }
    if had_existing {
        fs::rename(&dest_dir, &backup_dir).map_err(|e| {
            let _ = fs::remove_dir_all(&staging_dir);
            format!("failed to back up existing dependency `{dep_name}`: {e}")
        })?;
    }
    if let Err(e) = fs::rename(&staging_dir, &dest_dir) {
        if had_existing {
            let _ = fs::rename(&backup_dir, &dest_dir);
        }
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(format!("failed to activate dependency `{dep_name}`: {e}"));
    }
    if had_existing {
        let _ = fs::remove_dir_all(&backup_dir);
    }

    manifest.dependencies.insert(dep_name.clone(), dep_spec);
    write_atomic_file(&root.join("anvil.spec"), manifest.render().as_bytes())?;
    let _ = write_seal(&root, &manifest)?;
    write_stdout_safe(&format!(
        "[anvil] added and sealed dependency `{dep_name}`\n"
    ));
    Ok(())
}

fn host_target_name() -> &'static str {
    if cfg!(windows) {
        "win64"
    } else {
        "linux-x64"
    }
}

fn resolve_target(manifest: &Manifest, override_target: Option<&str>) -> String {
    if let Some(t) = override_target {
        return t.to_owned();
    }
    if let Some(t) = &manifest.target {
        return t.clone();
    }
    host_target_name().to_owned()
}

fn build_project(
    root: &Path,
    manifest: &Manifest,
    release: bool,
    override_target: Option<&str>,
) -> Result<PathBuf, String> {
    verify_seal_strict(root, manifest)?;

    let billet = find_billet_bin();
    let inc_dirs = collect_include_dirs(root, manifest)?;
    let target = resolve_target(manifest, override_target);
    let profile = if release { "release" } else { "debug" };
    let opt = if release { "O2" } else { manifest.opt.as_str() };

    let out_dir = root.join("out").join(profile);
    fs::create_dir_all(&out_dir).map_err(|e| format!("failed to create out dir: {e}"))?;

    match manifest.kind {
        PkgKind::App => {
            let entry_rel = validate_rel_path(&manifest.entry)?;
            let entry = confine_under_root(root, &entry_rel)?;
            let bin_name = if target == "win64" {
                format!("{}.exe", manifest.name)
            } else {
                manifest.name.clone()
            };
            let out_bin = out_dir.join(bin_name);
            let mut cmd = Command::new(&billet);
            cmd.arg("build")
                .arg(&entry)
                .arg("-o")
                .arg(&out_bin)
                .arg(format!("-{opt}"))
                .arg("--target")
                .arg(&target);
            for inc in &inc_dirs {
                cmd.arg("-I").arg(inc);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("failed to execute `{}`: {e}", billet.display()))?;
            if !status.success() {
                return Err(format!("billet build failed with {status}"));
            }
            Ok(out_bin)
        }
        PkgKind::Bltl => {
            // Verify `.bltl` header + companion `.blt` 1-to-1 contract via a synthetic check harness
            let ident = safe_path::pkg_name_to_ident(&manifest.name);
            let bltl_path = root.join("include").join(format!("{ident}.bltl"));
            if !bltl_path.is_file() {
                return Err(format!(
                    "bltl library missing interface file `{}`",
                    bltl_path.display()
                ));
            }
            let tmp_check = out_dir.join(format!(".check_{ident}.blt"));
            let harness = format!("use {ident}\nproc main() -> i32 {{ ret 0 }}\n");
            fs::write(&tmp_check, harness)
                .map_err(|e| format!("failed to write check harness: {e}"))?;
            let mut cmd = Command::new(&billet);
            cmd.arg("check").arg(&tmp_check);
            for inc in &inc_dirs {
                cmd.arg("-I").arg(inc);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("failed to execute `{}`: {e}", billet.display()))?;
            let _ = fs::remove_file(&tmp_check);
            if !status.success() {
                return Err(format!(
                    "billet check failed for bltl library `{}`",
                    manifest.name
                ));
            }
            Ok(bltl_path)
        }
        PkgKind::Dylib => {
            let entry_rel = validate_rel_path(&manifest.entry)?;
            let entry = confine_under_root(root, &entry_rel)?;
            let lib_name = if target == "win64" {
                format!("{}.dll", manifest.name)
            } else {
                format!("lib{}.so", manifest.name)
            };
            let out_lib = out_dir.join(lib_name);
            let mut cmd = Command::new(&billet);
            cmd.arg("build")
                .arg(&entry)
                .arg("--emit")
                .arg("shared")
                .arg("-o")
                .arg(&out_lib)
                .arg(format!("-{opt}"))
                .arg("--target")
                .arg(&target);
            for inc in &inc_dirs {
                cmd.arg("-I").arg(inc);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("failed to execute `{}`: {e}", billet.display()))?;
            if !status.success() {
                return Err(format!("billet build --emit shared failed with {status}"));
            }
            Ok(out_lib)
        }
    }
}

fn cmd_build(args: &[String]) -> Result<(), String> {
    let mut release = false;
    let mut target: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args.get(i).map(String::as_str).unwrap_or("") {
            "--release" => release = true,
            "--target" => {
                i += 1;
                let t = args
                    .get(i)
                    .ok_or_else(|| "missing value after --target".to_owned())?;
                if !matches!(t.as_str(), "win64" | "linux-x64") {
                    return Err(format!("unsupported target `{t}`"));
                }
                target = Some(t.clone());
            }
            s => return Err(format!("unknown argument `{s}` for `anvil build`")),
        }
        i += 1;
    }
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    let t0 = Instant::now();
    let out = build_project(&root, &manifest, release, target.as_deref())?;
    let ms = t0.elapsed().as_millis();
    write_stdout_safe(&format!(
        "[anvil] built {} `{}` -> {} ({ms}ms)\n",
        manifest.kind.as_str(),
        manifest.name,
        out.display()
    ));
    Ok(())
}

fn cmd_run(args: &[String]) -> Result<(), String> {
    let mut release = false;
    let mut run_args = Vec::new();
    let mut after_sep = false;
    for arg in args {
        if !after_sep && arg == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep && arg == "--release" {
            release = true;
            continue;
        }
        if !after_sep && arg.starts_with('-') {
            return Err(format!("unknown flag `{arg}` for `anvil run`"));
        }
        run_args.push(arg.clone());
    }
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    if manifest.kind != PkgKind::App {
        return Err(format!(
            "cannot `anvil run` project `{}` with kind `{}` (only `kind = \"app\"` can be run)",
            manifest.name,
            manifest.kind.as_str()
        ));
    }
    let effective_target = resolve_target(&manifest, None);
    if effective_target != host_target_name() {
        return Err(format!(
            "cannot execute cross-target binary: manifest targets `{effective_target}`, host is `{}`",
            host_target_name()
        ));
    }
    let out_bin = build_project(&root, &manifest, release, None)?;
    let status = Command::new(&out_bin)
        .args(&run_args)
        .status()
        .map_err(|e| format!("failed to run `{}`: {e}", out_bin.display()))?;
    if !status.success() {
        return Err(format!("program exited with {status}"));
    }
    Ok(())
}

fn cmd_test(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!(
            "unexpected argument `{}` for `anvil test`",
            args.first().map(String::as_str).unwrap_or("")
        ));
    }
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    verify_seal_strict(&root, &manifest)?;

    let billet = find_billet_bin();
    let inc_dirs = collect_include_dirs(&root, &manifest)?;
    let tests_dir = root.join("tests");
    if !tests_dir.is_dir() {
        write_stdout_safe("[anvil] PASS 0/0 (0ms)\n");
        return Ok(());
    }
    if is_symlink_or_reparse(&tests_dir) {
        return Err(format!(
            "refusing symlink or reparse point at tests directory `{}`",
            tests_dir.display()
        ));
    }
    let _ = confine_under_root(&root, Path::new("tests"))?;
    let mut test_files = Vec::new();
    for entry in fs::read_dir(&tests_dir).map_err(|e| format!("read tests dir failed: {e}"))? {
        let entry = entry.map_err(|e| format!("test dir entry error: {e}"))?;
        let p = entry.path();
        if is_symlink_or_reparse(&p) {
            return Err(format!(
                "refusing symlink or reparse point inside tests directory: `{}`",
                p.display()
            ));
        }
        let fname = entry.file_name();
        let confined = confine_under_root(&root, &Path::new("tests").join(&fname))?;
        if confined.is_file() && confined.extension().and_then(|e| e.to_str()) == Some("blt") {
            test_files.push(confined);
        }
    }
    test_files.sort();
    let out_tests = root.join("out").join("tests");
    fs::create_dir_all(&out_tests).map_err(|e| format!("mkdir out/tests failed: {e}"))?;

    let t0 = Instant::now();
    let mut passed = 0usize;
    let total = test_files.len();
    for tf in &test_files {
        let stem = tf.file_stem().and_then(|s| s.to_str()).unwrap_or("test");
        let bin_name = if cfg!(windows) {
            format!("{stem}.exe")
        } else {
            stem.to_owned()
        };
        let out_bin = out_tests.join(bin_name);
        let mut cmd = Command::new(&billet);
        cmd.arg("build").arg(tf).arg("-o").arg(&out_bin);
        for inc in &inc_dirs {
            cmd.arg("-I").arg(inc);
        }
        let build_st = cmd
            .status()
            .map_err(|e| format!("failed to run billet: {e}"))?;
        if !build_st.success() {
            let ms = t0.elapsed().as_millis();
            write_stdout_safe(&format!("[anvil] FAIL {passed}/{total} ({ms}ms)\n"));
            return Err(format!("test `{stem}` failed to compile"));
        }
        let run_st = Command::new(&out_bin)
            .status()
            .map_err(|e| format!("failed to execute test `{stem}`: {e}"))?;
        if !run_st.success() {
            let ms = t0.elapsed().as_millis();
            write_stdout_safe(&format!("[anvil] FAIL {passed}/{total} ({ms}ms)\n"));
            return Err(format!("test `{stem}` failed with {run_st}"));
        }
        passed += 1;
    }
    let ms = t0.elapsed().as_millis();
    write_stdout_safe(&format!("[anvil] PASS {passed}/{total} ({ms}ms)\n"));
    Ok(())
}

fn cmd_pkg(args: &[String]) -> Result<(), String> {
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args.get(i).map(String::as_str).unwrap_or("") {
            "-o" | "--output" => {
                i += 1;
                let p = args
                    .get(i)
                    .ok_or_else(|| "missing value after -o".to_owned())?;
                out_path = Some(validate_cli_path(p)?);
            }
            s => return Err(format!("unknown argument `{s}` for `anvil pkg`")),
        }
        i += 1;
    }
    let dest = match out_path {
        Some(p) => p,
        None => {
            let out_dir = root.join("out");
            fs::create_dir_all(&out_dir)
                .map_err(|e| format!("failed to create `{}`: {e}", out_dir.display()))?;
            let pkg_file = format!("{}-{}.zip", manifest.name, manifest.version);
            confine_under_root(&out_dir, Path::new(&pkg_file))?
        }
    };
    let mut files = BTreeMap::new();
    collect_files_rec(&root, &root, &mut files, false)?;
    let archive_bytes = if dest.extension().and_then(|e| e.to_str()) == Some("tar") {
        build_tar(&files)?
    } else {
        build_zip_stored(&files)?
    };
    let digest = sha256_hex(&archive_bytes);
    write_atomic_file(&dest, &archive_bytes)?;
    write_stdout_safe(&format!(
        "[anvil] packaged {} files -> {} (sha256: {digest})\n",
        files.len(),
        dest.display()
    ));
    Ok(())
}

fn cmd_seal(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!(
            "unexpected argument `{}` for `anvil seal`",
            args.first().map(String::as_str).unwrap_or("")
        ));
    }
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    let count = write_seal(&root, &manifest)?;
    write_stdout_safe(&format!(
        "[anvil] sealed {count} dependencies into anvil.seal\n"
    ));
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!(
            "unexpected argument `{}` for `anvil verify`",
            args.first().map(String::as_str).unwrap_or("")
        ));
    }
    let root = find_project_root()?;
    let manifest = load_manifest(&root)?;
    verify_seal_strict(&root, &manifest)?;
    write_stdout_safe(&format!(
        "[anvil] verified {} dependencies in anvil.seal\n",
        manifest.dependencies.len()
    ));
    Ok(())
}

fn cmd_clean(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!(
            "unexpected argument `{}` for `anvil clean`",
            args.first().map(String::as_str).unwrap_or("")
        ));
    }
    let root = find_project_root()?;
    let out_dir = root.join("out");
    if fs::symlink_metadata(&out_dir).is_ok() {
        if is_symlink_or_reparse(&out_dir) {
            return Err("refusing to remove symlink `out/`".into());
        }
        fs::remove_dir_all(&out_dir)
            .map_err(|e| format!("failed to remove `{}`: {e}", out_dir.display()))?;
    }
    write_stdout_safe("[anvil] cleaned out/\n");
    Ok(())
}

fn print_help() {
    write_stdout_safe(&format!(
        "Anvil {VERSION} — Billet Package & Project Manager\n\n\
USAGE:\n\
    anvil <command> [options]\n\n\
COMMANDS:\n\
    new <name> [--kind app|bltl|dylib]               Create a new Billet project\n\
    init [--kind app|bltl|dylib]                     Initialize project in current dir\n\
    build [--release] [--target win64|linux-x64]     Verify anvil.seal and build to out/\n\
    run [--release] [-- <args...>]                   Build and run an `app` project\n\
    test                                             Verify anvil.seal and run tests/\n\
    add <path|archive.zip> [--name id] [--sha256 h]  Stage, verify, and seal dependency\n\
    seal                                             Regenerate anvil.seal\n\
    verify                                           Strictly verify anvil.seal\n\
    pkg [-o <archive.zip|.tar>]                      Package project deterministically\n\
    clean                                            Remove out/ safely\n\
    --version                                        Print version\n\
    --help                                           Print this help\n"
    ));
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return ExitCode::SUCCESS;
    };
    let rest = args.get(1..).unwrap_or(&[]);
    let res = match cmd {
        "-V" | "--version" | "version" => {
            write_stdout_safe(&format!("anvil {VERSION}\n"));
            Ok(())
        }
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        "new" => cmd_new(rest),
        "init" => cmd_init(rest),
        "add" => cmd_add(rest),
        "build" => cmd_build(rest),
        "run" => cmd_run(rest),
        "test" => cmd_test(rest),
        "pkg" => cmd_pkg(rest),
        "seal" => cmd_seal(rest),
        "verify" => cmd_verify(rest),
        "clean" => cmd_clean(rest),
        other => Err(format!(
            "unknown command `{other}`; run `anvil --help` for usage"
        )),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("anvil: error: {msg}");
            ExitCode::FAILURE
        }
    }
}
