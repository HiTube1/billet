use crate::safe_path::{confine_under_root, validate_rel_path, MAX_FILE_BYTES};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const MAX_ARCHIVE_ENTRIES: usize = 4096;
pub const MAX_ARCHIVE_TOTAL_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

/// Creates a deterministic POSIX USTAR `.tar` archive from `(rel_path, contents)` pairs.
pub fn build_tar(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, String> {
    if files.len() > MAX_ARCHIVE_ENTRIES {
        return Err(format!(
            "archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})"
        ));
    }
    let mut total_bytes = 0u64;
    let mut out = Vec::new();
    for (rel, data) in files {
        let _ = validate_rel_path(rel)?;
        let len = u64::try_from(data.len()).map_err(|_| "file size overflow".to_owned())?;
        if len > MAX_FILE_BYTES {
            return Err(format!("entry `{rel}` exceeds {MAX_FILE_BYTES} byte limit"));
        }
        total_bytes = total_bytes
            .checked_add(len)
            .ok_or_else(|| "archive size overflow".to_owned())?;
        if total_bytes > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(format!(
                "archive exceeds {MAX_ARCHIVE_TOTAL_BYTES} byte total limit"
            ));
        }

        let name_bytes = rel.as_bytes();
        if name_bytes.len() > 100 {
            return Err(format!(
                "tar entry path `{rel}` exceeds 100-byte USTAR name field"
            ));
        }
        let mut hdr = [0u8; 512];
        if let Some(slot) = hdr.get_mut(..name_bytes.len()) {
            slot.copy_from_slice(name_bytes);
        }
        write_octal(&mut hdr, 100, 8, 0o644); // mode
        write_octal(&mut hdr, 108, 8, 0); // uid
        write_octal(&mut hdr, 116, 8, 0); // gid
        write_octal(&mut hdr, 124, 12, len); // size
        write_octal(&mut hdr, 136, 12, 0); // mtime = 0 (deterministic)
        if let Some(chk) = hdr.get_mut(148..156) {
            chk.fill(b' ');
        }
        if let Some(tf) = hdr.get_mut(156) {
            *tf = b'0'; // regular file
        }
        if let Some(magic) = hdr.get_mut(257..263) {
            magic.copy_from_slice(b"ustar\0");
        }
        if let Some(ver) = hdr.get_mut(263..265) {
            ver.copy_from_slice(b"00");
        }
        let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        write_octal(&mut hdr, 148, 7, sum);
        if let Some(sp) = hdr.get_mut(155) {
            *sp = b' ';
        }

        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        if pad > 0 {
            out.resize(out.len().saturating_add(pad), 0);
        }
    }
    // Two 512-byte zero blocks mark end-of-archive
    out.resize(out.len().saturating_add(1024), 0);
    Ok(out)
}

/// Safely extracts a `.tar` or stored `.zip` archive into `dest_root`.
/// Enforces zip-slip/tar-slip prevention, no symlinks/hardlinks, entry cap, and byte cap.
pub fn extract_archive_safe(bytes: &[u8], dest_root: &Path) -> Result<usize, String> {
    if bytes.len() >= 4 && bytes.get(0..4) == Some(&[0x50, 0x4B, 0x03, 0x04]) {
        extract_zip_stored_safe(bytes, dest_root)
    } else {
        extract_tar_safe(bytes, dest_root)
    }
}

pub fn extract_tar_safe(bytes: &[u8], dest_root: &Path) -> Result<usize, String> {
    fs::create_dir_all(dest_root)
        .map_err(|e| format!("failed to create `{}`: {e}", dest_root.display()))?;
    let mut offset = 0usize;
    let mut count = 0usize;
    let mut total_bytes = 0u64;

    while offset + 512 <= bytes.len() {
        let Some(hdr) = bytes.get(offset..offset + 512) else {
            break;
        };
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(format!(
                "tar archive exceeds max entry count ({MAX_ARCHIVE_ENTRIES})"
            ));
        }

        // Verify header checksum
        let expected_sum = parse_octal(hdr.get(148..156).unwrap_or(&[]))?;
        let mut actual_sum = 0u64;
        for (i, &b) in hdr.iter().enumerate() {
            if (148..156).contains(&i) {
                actual_sum += u64::from(b' ');
            } else {
                actual_sum += u64::from(b);
            }
        }
        if actual_sum != expected_sum {
            return Err("corrupt tar header checksum".into());
        }

        let typeflag = hdr.get(156).copied().unwrap_or(0);
        if typeflag == b'1' || typeflag == b'2' {
            return Err("security policy forbids symlinks and hardlinks in archives".into());
        }
        if !matches!(typeflag, 0 | b'0' | b'5') {
            return Err(format!("unsupported tar entry typeflag `{typeflag}`"));
        }

        let name_raw = read_cstr(hdr.get(0..100).unwrap_or(&[]));
        let prefix_raw = read_cstr(hdr.get(345..500).unwrap_or(&[]));
        let full_name = if prefix_raw.is_empty() {
            name_raw
        } else {
            format!("{prefix_raw}/{name_raw}")
        };
        let size = parse_octal(hdr.get(124..136).unwrap_or(&[]))?;
        if size > MAX_FILE_BYTES {
            return Err(format!(
                "tar entry `{full_name}` exceeds {MAX_FILE_BYTES} byte limit"
            ));
        }
        total_bytes = total_bytes
            .checked_add(size)
            .ok_or_else(|| "tar total size overflow".to_owned())?;
        if total_bytes > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(format!(
                "tar archive exceeds {MAX_ARCHIVE_TOTAL_BYTES} byte uncompressed limit"
            ));
        }

        let data_start = offset + 512;
        let size_usize = usize::try_from(size).map_err(|_| "tar entry size overflow".to_owned())?;
        let data_end = data_start
            .checked_add(size_usize)
            .ok_or_else(|| "tar offset overflow".to_owned())?;
        let Some(data) = bytes.get(data_start..data_end) else {
            return Err("truncated tar entry payload".into());
        };

        let rel = validate_rel_path(&full_name)?;
        let out_path = confine_under_root(dest_root, &rel)?;
        if typeflag == b'5' {
            fs::create_dir_all(&out_path)
                .map_err(|e| format!("mkdir `{}` failed: {e}", out_path.display()))?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir `{}` failed: {e}", parent.display()))?;
            }
            fs::write(&out_path, data)
                .map_err(|e| format!("write `{}` failed: {e}", out_path.display()))?;
        }

        let padded = (size_usize
            .checked_add(511)
            .ok_or_else(|| "tar pad overflow".to_owned())?)
            & !511usize;
        offset = data_start
            .checked_add(padded)
            .ok_or_else(|| "tar offset overflow".to_owned())?;
    }
    Ok(count)
}

/// Safe pure-std ZIP reader supporting stored (method 0) entries with strict zip-slip & symlink guards.
pub fn extract_zip_stored_safe(bytes: &[u8], dest_root: &Path) -> Result<usize, String> {
    fs::create_dir_all(dest_root)
        .map_err(|e| format!("failed to create `{}`: {e}", dest_root.display()))?;
    let mut off = 0usize;
    let mut count = 0usize;
    let mut total_bytes = 0u64;

    while off + 30 <= bytes.len() {
        let sig = bytes.get(off..off + 4);
        if sig == Some(&[0x50, 0x4B, 0x01, 0x02]) || sig == Some(&[0x50, 0x4B, 0x05, 0x06]) {
            break; // Central directory or EOCD
        }
        if sig != Some(&[0x50, 0x4B, 0x03, 0x04]) {
            return Err("invalid ZIP local file header signature".into());
        }
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(format!(
                "ZIP archive exceeds max entry count ({MAX_ARCHIVE_ENTRIES})"
            ));
        }

        let method = read_u16_le(bytes, off + 8)?;
        if method != 0 {
            return Err(format!(
                "unsupported ZIP compression method `{method}` (only stored/uncompressed ZIP or .tar supported in std-only mode)"
            ));
        }
        let comp_size = u64::from(read_u32_le(bytes, off + 18)?);
        let uncomp_size = u64::from(read_u32_le(bytes, off + 22)?);
        if comp_size != uncomp_size {
            return Err("malformed stored ZIP entry: size mismatch".into());
        }
        if uncomp_size > MAX_FILE_BYTES {
            return Err(format!("ZIP entry exceeds {MAX_FILE_BYTES} byte limit"));
        }
        total_bytes = total_bytes
            .checked_add(uncomp_size)
            .ok_or_else(|| "ZIP total size overflow".to_owned())?;
        if total_bytes > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(format!(
                "ZIP archive exceeds {MAX_ARCHIVE_TOTAL_BYTES} byte uncompressed limit"
            ));
        }

        let name_len = usize::from(read_u16_le(bytes, off + 26)?);
        let extra_len = usize::from(read_u16_le(bytes, off + 28)?);
        let name_start = off + 30;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| "ZIP name overflow".to_owned())?;
        let Some(name_bytes) = bytes.get(name_start..name_end) else {
            return Err("truncated ZIP filename".into());
        };
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| "non-UTF8 filename in ZIP archive".to_owned())?;

        let data_start = name_end
            .checked_add(extra_len)
            .ok_or_else(|| "ZIP extra overflow".to_owned())?;
        let data_len =
            usize::try_from(comp_size).map_err(|_| "ZIP entry size overflow".to_owned())?;
        let data_end = data_start
            .checked_add(data_len)
            .ok_or_else(|| "ZIP payload overflow".to_owned())?;
        let Some(data) = bytes.get(data_start..data_end) else {
            return Err("truncated ZIP entry payload".into());
        };

        let is_dir = name.ends_with('/') || name.ends_with('\\');
        let rel = validate_rel_path(name)?;
        let out_path = confine_under_root(dest_root, &rel)?;
        if is_dir {
            fs::create_dir_all(&out_path)
                .map_err(|e| format!("mkdir `{}` failed: {e}", out_path.display()))?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir `{}` failed: {e}", parent.display()))?;
            }
            fs::write(&out_path, data)
                .map_err(|e| format!("write `{}` failed: {e}", out_path.display()))?;
        }

        off = data_end;
    }
    Ok(count)
}

fn write_octal(hdr: &mut [u8; 512], off: usize, width: usize, val: u64) {
    let digits = width.saturating_sub(1);
    let mut v = val;
    for i in (0..digits).rev() {
        let ch = b'0' + u8::try_from(v & 7).unwrap_or(0);
        if let Some(slot) = hdr.get_mut(off + i) {
            *slot = ch;
        }
        v >>= 3;
    }
    if let Some(nul) = hdr.get_mut(off + digits) {
        *nul = 0;
    }
}

fn parse_octal(slice: &[u8]) -> Result<u64, String> {
    let s = std::str::from_utf8(slice)
        .map_err(|_| "non-UTF8 octal field in tar header".to_owned())?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid octal field `{s}` in tar header"))
}

fn read_cstr(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(slice.get(..end).unwrap_or(&[])).into_owned()
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    let s = buf
        .get(off..off + 2)
        .ok_or_else(|| "truncated ZIP u16".to_owned())?;
    Ok(u16::from_le_bytes([
        s.first().copied().unwrap_or(0),
        s.get(1).copied().unwrap_or(0),
    ]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| "truncated ZIP u32".to_owned())?;
    Ok(u32::from_le_bytes([
        s.first().copied().unwrap_or(0),
        s.get(1).copied().unwrap_or(0),
        s.get(2).copied().unwrap_or(0),
        s.get(3).copied().unwrap_or(0),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_roundtrip_and_rejects_tar_slip_and_symlinks() {
        let mut files = BTreeMap::new();
        files.insert("include/mylib.bltl".to_owned(), b"lib mylib\n".to_vec());
        files.insert(
            "src/mylib.blt".to_owned(),
            b"export proc f() -> i64 { ret 1 }\n".to_vec(),
        );
        let Ok(tar) = build_tar(&files) else {
            panic!("build_tar failed");
        };

        let scratch = std::env::temp_dir().join(format!("anvil_tar_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&scratch);
        let Ok(n) = extract_tar_safe(&tar, &scratch) else {
            panic!("extract_tar_safe failed");
        };
        assert_eq!(n, 2);
        assert!(scratch.join("include").join("mylib.bltl").exists());

        // Craft malicious tar-slip entry `../escape.txt`
        let mut evil = [0u8; 1536];
        let evil_name = b"../escape.txt";
        if let Some(s) = evil.get_mut(..evil_name.len()) {
            s.copy_from_slice(evil_name);
        }
        if let Some(chk) = evil.get_mut(148..156) {
            chk.fill(b' ');
        }
        if let Some(tf) = evil.get_mut(156) {
            *tf = b'0';
        }
        let sum: u64 = evil
            .get(..512)
            .unwrap_or(&[])
            .iter()
            .map(|&b| u64::from(b))
            .sum();
        let mut hdr = [0u8; 512];
        if let Some(s) = evil.get(..512) {
            hdr.copy_from_slice(s);
        }
        write_octal(&mut hdr, 148, 7, sum);
        if let Some(sp) = hdr.get_mut(155) {
            *sp = b' ';
        }
        if let Some(dst) = evil.get_mut(..512) {
            dst.copy_from_slice(&hdr);
        }
        assert!(extract_tar_safe(&evil, &scratch).is_err());

        // Craft malicious symlink entry (typeflag = '2')
        let mut sym = [0u8; 1536];
        let sym_name = b"link.blt";
        if let Some(s) = sym.get_mut(..sym_name.len()) {
            s.copy_from_slice(sym_name);
        }
        if let Some(chk) = sym.get_mut(148..156) {
            chk.fill(b' ');
        }
        if let Some(tf) = sym.get_mut(156) {
            *tf = b'2';
        }
        let ssum: u64 = sym
            .get(..512)
            .unwrap_or(&[])
            .iter()
            .map(|&b| u64::from(b))
            .sum();
        let mut shdr = [0u8; 512];
        if let Some(s) = sym.get(..512) {
            shdr.copy_from_slice(s);
        }
        write_octal(&mut shdr, 148, 7, ssum);
        if let Some(sp) = shdr.get_mut(155) {
            *sp = b' ';
        }
        if let Some(dst) = sym.get_mut(..512) {
            dst.copy_from_slice(&shdr);
        }
        assert!(extract_tar_safe(&sym, &scratch).is_err());

        let _ = fs::remove_dir_all(&scratch);
    }
}
