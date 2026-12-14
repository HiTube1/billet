use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

pub const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PathError {
    Empty,
    IllegalChars,
    TraversalOrAbsolute,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafeRelPath(PathBuf);

impl SafeRelPath {
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        if raw.is_empty() {
            return Err(PathError::Empty);
        }
        if raw.bytes().any(|b| b < 0x20 || b == 0x7F || b == b':') {
            return Err(PathError::IllegalChars);
        }
        if raw.starts_with("\\\\") || raw.starts_with("//") {
            return Err(PathError::TraversalOrAbsolute);
        }
        let mut clean = PathBuf::new();
        for comp in Path::new(raw).components() {
            match comp {
                Component::Normal(seg) => clean.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(PathError::TraversalOrAbsolute);
                }
            }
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
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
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
    if meta.len() > u64::try_from(MAX_SOURCE_BYTES).unwrap_or(u64::MAX) {
        return Err(format!(
            "source file `{}` exceeds 16 MiB limit",
            path.display()
        ));
    }
    let file =
        fs::File::open(path).map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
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
    let tmp_name = format!("{file_name}.tmp.{pid}");
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, bytes)
        .map_err(|e| format!("failed to write temp output `{}`: {e}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        // On Windows, rename over existing file can fail; remove destination then rename
        let _ = fs::remove_file(path);
        fs::rename(&tmp_path, path).map_err(|e2| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "failed to atomically move `{}` to `{}`: {e} / {e2}",
                tmp_path.display(),
                path.display()
            )
        })?;
    }
    Ok(())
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
