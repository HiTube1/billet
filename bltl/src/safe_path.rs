use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

fn next_nonce() -> u64 {
    let seq = TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        u64::try_from(d.as_nanos() & u128::from(u64::MAX)).unwrap_or(0)
    });
    nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

pub const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PathError {
    Empty,
    IllegalChars,
    TraversalOrAbsolute,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafeRelPath(PathBuf);

#[must_use]
pub fn is_windows_reserved_device_name(seg: &str) -> bool {
    let trimmed = seg.trim_end_matches(['.', ' ']);
    let stem = trimmed.split('.').next().unwrap_or("");
    let upper = stem.to_ascii_uppercase();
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

impl SafeRelPath {
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        if raw.is_empty() {
            return Err(PathError::Empty);
        }
        if raw.bytes().any(|b| b < 0x20 || b == 0x7F || b == b':') {
            return Err(PathError::IllegalChars);
        }
        let norm = raw.replace('\\', "/");
        if norm.starts_with('/') {
            return Err(PathError::TraversalOrAbsolute);
        }
        let mut clean = PathBuf::new();
        for seg in norm.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(PathError::TraversalOrAbsolute);
            }
            if seg.ends_with(['.', ' ']) || is_windows_reserved_device_name(seg) {
                return Err(PathError::IllegalChars);
            }
            clean.push(seg);
        }
        if clean.as_os_str().is_empty() {
            return Err(PathError::Empty);
        }
        Ok(Self(clean))
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

#[must_use]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub fn read_source_capped(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "refusing to read symlink or reparse point `{}`",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "refusing to read non-regular file `{}`",
            path.display()
        ));
    }
    if meta.len() > u64::try_from(MAX_SOURCE_BYTES).unwrap_or(u64::MAX) {
        return Err(format!(
            "source file `{}` exceeds 16 MiB limit",
            path.display()
        ));
    }
    let file =
        fs::File::open(path).map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to inspect opened file `{}`: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!(
            "refusing to read non-regular file `{}`",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_SOURCE_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    if buf.len() > MAX_SOURCE_BYTES {
        return Err(format!(
            "source file `{}` exceeds 16 MiB limit",
            path.display()
        ));
    }
    Ok(buf)
}

pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "refusing to overwrite symlink or reparse point `{}`",
                path.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "output path is a directory; refusing to overwrite `{}`",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "refusing to overwrite non-regular file `{}`",
                path.display()
            ));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
        }
    }
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("billet_out");

    let mut tmp_path = PathBuf::new();
    let mut created_file = None;
    for _ in 0..16 {
        let nonce = next_nonce();
        let candidate = path.with_file_name(format!("{file_name}.tmp.{pid}.{nonce:016x}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = candidate;
                created_file = Some(f);
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create temp output `{}`: {e}",
                    candidate.display()
                ));
            }
        }
    }
    let mut file = created_file.ok_or_else(|| {
        format!(
            "failed to allocate unique temp output next to `{}`",
            path.display()
        )
    })?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp output `{}`: {e}",
            tmp_path.display()
        ));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to set executable permissions on `{}`: {e}",
                tmp_path.display()
            ));
        }
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        // On Windows, rename over an existing file can fail. Move existing destination to a
        // unique sibling backup before swapping so destination is never lost on failure.
        if let Ok(meta) = fs::symlink_metadata(path) {
            if is_symlink_or_reparse(&meta) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "refusing to overwrite symlink or reparse point `{}`",
                    path.display()
                ));
            }
            if meta.is_dir() {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "output path is a directory; refusing to overwrite `{}`",
                    path.display()
                ));
            }
            if !meta.is_file() {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "refusing to overwrite non-regular file `{}`",
                    path.display()
                ));
            }
        }
        let bak_nonce = next_nonce();
        let bak_path = path.with_file_name(format!("{file_name}.bak.{pid}.{bak_nonce:016x}"));
        let moved_bak = fs::rename(path, &bak_path).is_ok();
        match fs::rename(&tmp_path, path) {
            Ok(()) => {
                if moved_bak {
                    let _ = fs::remove_file(&bak_path);
                }
            }
            Err(e2) => {
                if moved_bak {
                    let _ = fs::rename(&bak_path, path);
                }
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "failed to atomically move `{}` to `{}`: {e} / {e2}",
                    tmp_path.display(),
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

/// Atomically creates a brand-new unique temporary executable file using `O_CREAT | O_EXCL`
/// (`OpenOptions::create_new(true)`) with PID + high-resolution nonce to prevent temp-file
/// symlink/TOCTOU races.
pub fn write_unique_temp_exe(prefix: &str, ext: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..16 {
        let nonce = next_nonce();
        let candidate = dir.join(format!("{prefix}_{pid}_{nonce:016x}.{ext}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut f) => {
                if let Err(e) = f.write_all(bytes) {
                    drop(f);
                    let _ = fs::remove_file(&candidate);
                    return Err(format!(
                        "failed to write temporary executable `{}`: {e}",
                        candidate.display()
                    ));
                }
                drop(f);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    if let Err(e) =
                        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700))
                    {
                        let _ = fs::remove_file(&candidate);
                        return Err(format!(
                            "failed to set owner-only permissions on temporary executable `{}`: {e}",
                            candidate.display()
                        ));
                    }
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create temporary executable `{}`: {e}",
                    candidate.display()
                ));
            }
        }
    }
    Err("failed to allocate unique temporary executable path after 16 attempts".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_ads_drive_unc_and_control_chars() {
        assert_eq!(
            SafeRelPath::parse("../evil.blt"),
            Err(PathError::TraversalOrAbsolute)
        );
        assert_eq!(
            SafeRelPath::parse("a/../../b.blt"),
            Err(PathError::TraversalOrAbsolute)
        );
        assert_eq!(
            SafeRelPath::parse("file.blt:ads"),
            Err(PathError::IllegalChars)
        );
        assert_eq!(
            SafeRelPath::parse("C:\\evil.blt"),
            Err(PathError::IllegalChars)
        );
        assert_eq!(
            SafeRelPath::parse("\\\\server\\share\\x"),
            Err(PathError::TraversalOrAbsolute)
        );
        assert_eq!(
            SafeRelPath::parse("bad\x07.blt"),
            Err(PathError::IllegalChars)
        );
        assert!(SafeRelPath::parse("examples/port_parser.blt").is_ok());
    }
}

#[test]
fn v024_bug20_safe_rel_path_rejects_backslash_traversal_and_trailing_dot_on_all_os() {
    for path in [
        r"..\evil.blt",
        r"a\..\x",
        "foo./x",
        "foo ",
        r"a\NUL.txt",
        r"\root",
    ] {
        assert!(SafeRelPath::parse(path).is_err(), "{path}");
    }
    assert_eq!(
        SafeRelPath::parse(r"a\b").map(|p| p.0),
        Ok(Path::new("a").join("b"))
    );
}
