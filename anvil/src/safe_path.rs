use std::fs;
use std::io::Read as _;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf, Prefix};

pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB

pub fn is_windows_reserved_device_name(name: &str) -> bool {
    let base = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches([' ', '.']);
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Returns true if `s` is a Billet language keyword (cannot be used as module/package identifier).
#[must_use]
pub fn is_billet_keyword(s: &str) -> bool {
    matches!(
        s,
        "inc"
            | "use"
            | "lib"
            | "export"
            | "const"
            | "extern"
            | "as"
            | "data"
            | "flag"
            | "proc"
            | "val"
            | "var"
            | "mut"
            | "if"
            | "else"
            | "rep"
            | "in"
            | "break"
            | "continue"
            | "cmp"
            | "ret"
            | "at_ret"
            | "trap"
            | "catch"
            | "zone"
            | "raw"
            | "zero"
            | "true"
            | "false"
            | "_"
    )
}

#[must_use]
fn is_builtin_type_name(s: &str) -> bool {
    matches!(
        s,
        "void"
            | "bool"
            | "byte"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "f32"
            | "f64"
    )
}

/// Shared Billet identifier validator (`[A-Za-z_][A-Za-z0-9_]*` and not a keyword or built-in type).
#[must_use]
pub fn is_valid_billet_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    !is_billet_keyword(s) && !is_builtin_type_name(s)
}

/// Normalizes a validated package name (e.g. `my-lib`) into a valid Billet module identifier (`my_lib`).
#[must_use]
pub fn pkg_name_to_ident(name: &str) -> String {
    name.replace('-', "_")
}

pub fn validate_pkg_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!(
            "invalid package name `{name}`: length must be 1..=64"
        ));
    }
    let bytes = name.as_bytes();
    let first = *bytes.first().ok_or_else(|| "empty name".to_owned())?;
    if !first.is_ascii_lowercase() {
        return Err(format!(
            "invalid package name `{name}`: must start with lowercase ASCII letter"
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "invalid package name `{name}`: only `[a-z0-9_-]` allowed"
        ));
    }
    if is_windows_reserved_device_name(name) {
        return Err(format!(
            "invalid package name `{name}`: Windows reserved device name forbidden"
        ));
    }
    let ident = pkg_name_to_ident(name);
    if !is_valid_billet_ident(&ident) {
        return Err(format!(
            "invalid package name `{name}`: collides with Billet keyword `{ident}`"
        ));
    }
    Ok(())
}

/// Validates a relative path strictly confined under a root directory.
/// Rejects `..`, leading `/` or `\`, drive letters, UNC/device prefixes, NUL/control chars,
/// NTFS ADS (`:`), and Windows reserved device names.
pub fn validate_rel_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("empty relative path is forbidden".into());
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!(
            "control character or NUL forbidden in path `{raw}`"
        ));
    }
    let norm = raw.replace('\\', "/");
    if norm.starts_with('/') || norm.starts_with("//") || norm.contains(':') {
        return Err(format!(
            "absolute, drive-prefixed, or ADS path forbidden: `{raw}`"
        ));
    }
    let mut out = PathBuf::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("path traversal `..` forbidden in `{raw}`"));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(format!(
                "trailing dot or space forbidden in path component `{seg}`"
            ));
        }
        if is_windows_reserved_device_name(seg) {
            return Err(format!(
                "Windows reserved device name `{seg}` forbidden in `{raw}`"
            ));
        }
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        return Err(format!("path `{raw}` resolves to empty relative path"));
    }
    Ok(out)
}

pub fn validate_cli_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("empty path is forbidden".into());
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!(
            "control character or NUL forbidden in path `{raw}`"
        ));
    }
    let norm = raw.replace('/', "\\");
    if norm.starts_with("\\\\")
        || norm.starts_with("\\?\\")
        || norm.starts_with("\\.\\")
        || norm == "\\?"
        || norm == "\\."
    {
        return Err(format!(
            "UNC or Windows device namespace path forbidden: `{raw}`"
        ));
    }
    let p = Path::new(raw);
    for comp in p.components() {
        match comp {
            Component::ParentDir => {
                return Err(format!(
                    "parent directory traversal `..` forbidden in `{raw}`"
                ));
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') {
                    return Err(format!("NTFS alternate data stream forbidden in `{raw}`"));
                }
                if is_windows_reserved_device_name(&s) {
                    return Err(format!(
                        "Windows reserved device name `{s}` forbidden in `{raw}`"
                    ));
                }
            }
            Component::Prefix(pref) => match pref.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
                _ => {
                    return Err(format!(
                        "non-disk Windows path prefix (UNC/DeviceNS) forbidden in `{raw}`"
                    ));
                }
            },
            Component::RootDir | Component::CurDir => {}
        }
    }
    Ok(p.to_path_buf())
}

pub fn is_symlink_or_reparse(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| is_link(&meta))
}
fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

pub fn confine_under_root(root: &Path, rel: &Path) -> Result<PathBuf, String> {
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("failed to canonicalize root `{}`: {e}", root.display()))?;
    // Walk every component using symlink_metadata so dangling symlinks and NTFS junctions are caught.
    let mut cur = canon_root.clone();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = match fs::symlink_metadata(&cur) {
                    Ok(meta) => meta,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(format!("cannot inspect {}: {e}", cur.display())),
                };
                if is_link(&meta) {
                    return Err(format!("symlink escape forbidden at `{}`", cur.display()));
                }
                let c = fs::canonicalize(&cur)
                    .map_err(|e| format!("failed to canonicalize `{}`: {e}", cur.display()))?;
                if !c.starts_with(&canon_root) {
                    return Err(format!(
                        "path `{}` escapes project root `{}`",
                        cur.display(),
                        canon_root.display()
                    ));
                }
            }
            Component::CurDir => {}
            _ => {
                return Err(format!(
                    "non-relative component forbidden in `{}`",
                    rel.display()
                ));
            }
        }
    }
    Ok(root.join(rel))
}

pub fn read_file_capped(path: &Path) -> Result<Vec<u8>, String> {
    if is_symlink_or_reparse(path) {
        return Err(format!("refusing to read symlink `{}`", path.display()));
    }
    let meta =
        fs::metadata(path).map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("`{}` is not a regular file", path.display()));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!(
            "file `{}` exceeds {MAX_FILE_BYTES} byte limit",
            path.display()
        ));
    }
    let f =
        fs::File::open(path).map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(format!(
            "file `{}` exceeded {MAX_FILE_BYTES} byte limit during read",
            path.display()
        ));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alg8_windows_reserved_device_name_matrix() {
        for bad in [
            "CON",
            "CON ",
            "NUL.",
            "COM1 .txt",
            "LPT9.blt",
            "prn..txt",
            "aux   ",
            "\\\\?\\C:\\evil",
            "\\\\.\\PhysicalDrive0",
            "\\\\server\\share\\pkg",
        ] {
            assert!(
                validate_rel_path(bad).is_err(),
                "expected validate_rel_path to reject `{bad}`"
            );
        }
        assert!(validate_rel_path("src/main.blt").is_ok());
        assert!(validate_rel_path("include/con_helper.bltl").is_ok());
    }

    #[test]
    fn alg6_confinement_rejects_escape_and_non_relative() {
        let tmp = std::env::temp_dir().join(format!("billet_alg6_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        assert!(fs::create_dir_all(tmp.join("sub")).is_ok());
        assert!(confine_under_root(&tmp, Path::new("sub/ok.blt")).is_ok());
        assert!(confine_under_root(&tmp, Path::new("../escape")).is_err());
        assert!(confine_under_root(&tmp, Path::new("/abs/escape")).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn v023_bug8_keyword_sync_rejects_var_zero_continue_underscore() {
        for kw in [
            "var", "zero", "continue", "_", "inc", "use", "lib", "export",
        ] {
            assert!(
                is_billet_keyword(kw),
                "expected is_billet_keyword({kw:?}) == true"
            );
            assert!(
                !is_valid_billet_ident(kw),
                "expected is_valid_billet_ident({kw:?}) == false"
            );
        }
        assert!(is_valid_billet_ident("my_var"));
        assert!(!is_valid_billet_ident("u64"));
    }
}

#[test]
fn v024_bug19_validate_cli_path_allows_posix_hidden_dirs_blocks_device_ns() {
    for path in ["/.cache/dep.zip", "/.config/a"] {
        assert!(validate_cli_path(path).is_ok());
    }
    for path in [r"\\?\C:\a", r"\\.\nul", r"\?\a", r"\.\a", r"\?", r"\."] {
        assert!(validate_cli_path(path).is_err());
    }
}
