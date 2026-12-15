use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB

pub fn is_windows_reserved_device_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name);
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
    if norm.starts_with("\\\\") || norm.starts_with("\\?") || norm.starts_with("\\.") {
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
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    Ok(p.to_path_buf())
}

pub fn is_symlink_or_reparse(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type().is_symlink(),
        Err(_) => false,
    }
}

pub fn confine_under_root(root: &Path, rel: &Path) -> Result<PathBuf, String> {
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("failed to canonicalize root `{}`: {e}", root.display()))?;
    // Walk existing prefix to ensure no symlink escapes root
    let mut cur = canon_root.clone();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                if cur.exists() {
                    if is_symlink_or_reparse(&cur) {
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
