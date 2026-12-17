use crate::safe_path::{confine_under_root, validate_rel_path, MAX_FILE_BYTES};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const MAX_ARCHIVE_ENTRIES: usize = 4096;
pub const MAX_ARCHIVE_TOTAL_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

/// Standard IEEE 802.3 CRC-32 checksum (used by ZIP).
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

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

/// Creates a deterministic `.zip` archive (Stored method 0, mtime 0, mode 0644, IEEE CRC-32).
pub fn build_zip_stored(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, String> {
    if files.len() > MAX_ARCHIVE_ENTRIES {
        return Err(format!(
            "archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})"
        ));
    }
    let mut total_bytes = 0u64;
    let mut out = Vec::new();
    let mut central = Vec::new();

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
        let name_len =
            u16::try_from(name_bytes.len()).map_err(|_| format!("zip path too long: `{rel}`"))?;
        let data_len =
            u32::try_from(data.len()).map_err(|_| format!("zip entry too large: `{rel}`"))?;
        let local_off =
            u32::try_from(out.len()).map_err(|_| "zip archive offset overflow".to_owned())?;
        let crc = crc32(data);

        // Local File Header
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method = 0 (Stored)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central Directory Header
        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // Unix + v2.0
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // method = 0
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&data_len.to_le_bytes());
        central.extend_from_slice(&data_len.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        let unix_mode: u32 = 0o100644 << 16;
        central.extend_from_slice(&unix_mode.to_le_bytes());
        central.extend_from_slice(&local_off.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_off =
        u32::try_from(out.len()).map_err(|_| "zip central dir offset overflow".to_owned())?;
    let cd_size =
        u32::try_from(central.len()).map_err(|_| "zip central dir size overflow".to_owned())?;
    let count = u16::try_from(files.len()).map_err(|_| "zip entry count overflow".to_owned())?;
    out.extend_from_slice(&central);

    // End of Central Directory Record
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    Ok(out)
}

/// Safely extracts a `.tar` or `.zip` (Stored method 0 and DEFLATE method 8) archive into `dest_root`.
/// Enforces zip-slip/tar-slip prevention, no symlinks/hardlinks, entry cap, byte cap, and CRC-32.
pub fn extract_archive_safe(bytes: &[u8], dest_root: &Path) -> Result<usize, String> {
    if bytes.len() >= 4
        && matches!(
            bytes.get(0..4),
            Some(&[0x50, 0x4B, 0x03, 0x04] | &[0x50, 0x4B, 0x05, 0x06] | &[0x50, 0x4B, 0x07, 0x08])
        )
    {
        extract_zip_safe(bytes, dest_root)
    } else {
        extract_tar_safe(bytes, dest_root)
    }
}

pub fn extract_tar_safe(bytes: &[u8], dest_root: &Path) -> Result<usize, String> {
    if bytes.len() < 512 {
        return Err(format!(
            "invalid or truncated tar archive ({} bytes < 512-byte header)",
            bytes.len()
        ));
    }
    fs::create_dir_all(dest_root).map_err(|e| {
        format!(
            "failed to create extract dir `{}`: {e}",
            dest_root.display()
        )
    })?;
    let mut off = 0usize;
    let mut count = 0usize;
    let mut total_bytes = 0u64;
    let mut seen_lower = std::collections::BTreeSet::new();

    let mut entries_seen = 0usize;
    while off + 512 <= bytes.len() {
        let Some(hdr) = bytes.get(off..off + 512) else {
            break;
        };
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        off += 512;

        // Verify header checksum
        let expected_sum = parse_octal(hdr.get(148..156).unwrap_or(&[]))?;
        let mut actual_sum = 0u64;
        for (i, &b) in hdr.iter().enumerate() {
            actual_sum += if (148..156).contains(&i) {
                u64::from(b' ')
            } else {
                u64::from(b)
            };
        }
        if actual_sum != expected_sum {
            return Err("corrupted tar header checksum".into());
        }

        let typeflag = hdr.get(156).copied().unwrap_or(0);
        if typeflag == b'1' || typeflag == b'2' {
            return Err("archive contains forbidden symlink or hardlink entry".into());
        }
        let name = cstr_utf8(hdr.get(0..100).unwrap_or(&[]))?;
        let prefix = cstr_utf8(hdr.get(345..500).unwrap_or(&[]))?;
        let full_name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let size = parse_octal(hdr.get(124..136).unwrap_or(&[]))?;
        let size_usize = usize::try_from(size).map_err(|_| "tar entry size overflow".to_owned())?;
        if size > MAX_FILE_BYTES {
            return Err(format!(
                "archive entry `{full_name}` exceeds {MAX_FILE_BYTES} byte limit"
            ));
        }

        let data_end = off
            .checked_add(size_usize)
            .ok_or_else(|| "tar entry end offset overflow".to_owned())?;
        let data = bytes
            .get(off..data_end)
            .ok_or_else(|| format!("truncated tar entry `{full_name}`"))?;
        let padded = size_usize
            .checked_add((512 - (size_usize % 512)) % 512)
            .ok_or_else(|| "tar offset overflow".to_owned())?;
        off = off
            .checked_add(padded)
            .ok_or_else(|| "tar offset overflow".to_owned())?;

        entries_seen += 1;
        if entries_seen > MAX_ARCHIVE_ENTRIES {
            return Err(format!(
                "archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})"
            ));
        }
        if typeflag == b'5' {
            if !full_name.is_empty() && full_name != "." && full_name != "./" {
                let rel = validate_rel_path(full_name.trim_end_matches('/'))?;
                let target = confine_under_root(dest_root, &rel)?;
                fs::create_dir_all(&target).map_err(|e| format!("mkdir failed: {e}"))?;
            }
            continue;
        }
        if typeflag != b'0' && typeflag != 0 {
            return Err(format!(
                "archive contains unsupported tar entry type `{}`",
                typeflag as char
            ));
        }

        let rel = validate_rel_path(&full_name)?;
        let norm_lower = rel
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        if !seen_lower.insert(norm_lower) {
            return Err(format!(
                "tar archive contains duplicate or case-colliding entry `{full_name}`"
            ));
        }

        count += 1;

        total_bytes = total_bytes
            .checked_add(size)
            .ok_or_else(|| "archive byte count overflow".to_owned())?;
        if total_bytes > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(format!(
                "archive exceeds {MAX_ARCHIVE_TOTAL_BYTES} byte extraction limit"
            ));
        }

        let target = confine_under_root(dest_root, &rel)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        fs::write(&target, data)
            .map_err(|e| format!("failed to extract `{}`: {e}", target.display()))?;
    }
    if count == 0 {
        return Err("tar archive contains no extractable files".into());
    }
    Ok(count)
}

struct ZipCdEntry {
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    comp_size: usize,
    uncomp_size: usize,
    local_header_off: usize,
}

fn parse_zip_central_directory(bytes: &[u8]) -> Result<Vec<ZipCdEntry>, String> {
    // Locate EOCD scanning backwards up to 65557 bytes and verifying comment length matches EOF.
    let min_pos = bytes.len().saturating_sub(65557);
    let mut eocd_pos = None;
    if bytes.len() >= 22 {
        let mut p = bytes.len() - 22;
        loop {
            if read_u32_le(bytes, p).ok() == Some(0x0605_4B50) {
                let comment_len = usize::from(read_u16_le(bytes, p + 20)?);
                if p.checked_add(22).and_then(|v| v.checked_add(comment_len)) == Some(bytes.len()) {
                    eocd_pos = Some(p);
                    break;
                }
            }
            if p == min_pos {
                break;
            }
            p -= 1;
        }
    }
    let Some(eocd) = eocd_pos else {
        return Err("zip archive missing valid End of Central Directory (EOCD)".into());
    };
    let disk_num = read_u16_le(bytes, eocd + 4)?;
    let cd_disk = read_u16_le(bytes, eocd + 6)?;
    let cd_entries_disk = read_u16_le(bytes, eocd + 8)?;
    let cd_entries_total = read_u16_le(bytes, eocd + 10)?;
    if disk_num != 0 || cd_disk != 0 || cd_entries_disk != cd_entries_total {
        return Err("multi-disk zip archives are not supported".into());
    }
    let cd_size = read_u32_le(bytes, eocd + 12)? as usize;
    let cd_off = read_u32_le(bytes, eocd + 16)? as usize;
    if cd_entries_total == 0 || cd_size == 0 {
        return Err("zip archive has empty central directory".into());
    }
    if usize::from(cd_entries_total) > MAX_ARCHIVE_ENTRIES {
        return Err(format!(
            "zip archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})"
        ));
    }
    let cd_end = cd_off
        .checked_add(cd_size)
        .ok_or_else(|| "zip central directory offset overflow".to_owned())?;
    if cd_end > eocd {
        return Err("truncated or overlapping zip central directory".into());
    }

    let mut entries = Vec::with_capacity(usize::from(cd_entries_total));
    let mut seen_lower = std::collections::BTreeSet::new();
    let mut pos = cd_off;
    for _ in 0..cd_entries_total {
        if pos.checked_add(46).is_none_or(|end| end > cd_end) {
            return Err("truncated zip central directory entry".into());
        }
        if read_u32_le(bytes, pos)? != 0x0201_4B50 {
            return Err("invalid zip central directory signature".into());
        }
        let version_made_by = read_u16_le(bytes, pos + 4)?;
        let flags = read_u16_le(bytes, pos + 8)?;
        let method = read_u16_le(bytes, pos + 10)?;
        if (flags & 0x0001) != 0 {
            return Err("encrypted zip archives are not supported".into());
        }
        if (flags & 0x0008) != 0 {
            return Err("streaming zip data descriptors are not supported".into());
        }
        let crc = read_u32_le(bytes, pos + 16)?;
        let comp_size = read_u32_le(bytes, pos + 20)? as usize;
        let uncomp_size = read_u32_le(bytes, pos + 24)? as usize;
        let name_len = usize::from(read_u16_le(bytes, pos + 28)?);
        let extra_len = usize::from(read_u16_le(bytes, pos + 30)?);
        let comment_len = usize::from(read_u16_le(bytes, pos + 32)?);
        let ext_attr = read_u32_le(bytes, pos + 38)?;
        let local_header_off = read_u32_le(bytes, pos + 42)? as usize;

        let creator_os = version_made_by >> 8;
        if creator_os == 3 || creator_os == 19 {
            let unix_mode = (ext_attr >> 16) & 0o170000;
            if !matches!(unix_mode, 0 | 0o100000 | 0o040000) {
                return Err(format!(
                    "zip archive contains forbidden symlink or special file mode 0o{unix_mode:o}"
                ));
            }
        }

        let name_start = pos
            .checked_add(46)
            .ok_or_else(|| "zip central dir name offset overflow".to_owned())?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| "zip central dir name end overflow".to_owned())?;
        let next_pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| "zip central directory entry overflow".to_owned())?;
        if next_pos > cd_end {
            return Err("truncated zip central directory entry payload".into());
        }
        let name_bytes = bytes
            .get(name_start..name_end)
            .ok_or_else(|| "truncated zip central dir entry name".to_owned())?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| "zip entry name is not valid UTF-8".to_owned())?
            .to_owned();
        if !name.ends_with('/') {
            let rel = validate_rel_path(&name)?;
            let norm_lower = rel
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase();
            if !seen_lower.insert(norm_lower) {
                return Err(format!(
                    "zip archive contains duplicate or case-colliding entry `{name}`"
                ));
            }
        }
        entries.push(ZipCdEntry {
            name,
            flags,
            method,
            crc,
            comp_size,
            uncomp_size,
            local_header_off,
        });
        pos = next_pos;
    }
    if pos != cd_end {
        return Err("zip central directory contains trailing unindexed bytes".into());
    }
    Ok(entries)
}

/// Extracts `.zip` archives strictly driven by the Central Directory (EOCD -> CD -> LFH cross-check),
/// supporting Stored (`method 0`) and RFC 1951 DEFLATE (`method 8`) with strict zip-bomb caps,
/// symlink rejection, duplicate/case-collision rejection, path-traversal confinement, and CRC-32.
pub fn extract_zip_safe(bytes: &[u8], dest_root: &Path) -> Result<usize, String> {
    let entries = parse_zip_central_directory(bytes)?;
    fs::create_dir_all(dest_root).map_err(|e| {
        format!(
            "failed to create extract dir `{}`: {e}",
            dest_root.display()
        )
    })?;

    let mut count = 0usize;
    let mut total_bytes = 0u64;

    for entry in &entries {
        let off = entry.local_header_off;
        if off.checked_add(30).is_none_or(|end| end > bytes.len()) {
            return Err(format!(
                "zip local header out of bounds for `{}`",
                entry.name
            ));
        }
        if read_u32_le(bytes, off)? != 0x0403_4B50 {
            return Err(format!(
                "invalid zip local header signature at offset {off} for `{}`",
                entry.name
            ));
        }
        let lfh_flags = read_u16_le(bytes, off + 6)?;
        let lfh_method = read_u16_le(bytes, off + 8)?;
        if (lfh_flags & 0x0001) != 0 {
            return Err("encrypted zip archives are not supported".into());
        }
        if (lfh_flags & 0x0008) != 0 {
            return Err("streaming zip data descriptors are not supported".into());
        }
        let lfh_crc = read_u32_le(bytes, off + 14)?;
        let lfh_comp_size = read_u32_le(bytes, off + 18)? as usize;
        let lfh_uncomp_size = read_u32_le(bytes, off + 22)? as usize;
        let lfh_name_len = usize::from(read_u16_le(bytes, off + 26)?);
        let lfh_extra_len = usize::from(read_u16_le(bytes, off + 28)?);

        let name_start = off
            .checked_add(30)
            .ok_or_else(|| "zip local header offset overflow".to_owned())?;
        let name_end = name_start
            .checked_add(lfh_name_len)
            .ok_or_else(|| "zip name offset overflow".to_owned())?;
        let data_start = name_end
            .checked_add(lfh_extra_len)
            .ok_or_else(|| "zip data offset overflow".to_owned())?;
        let data_end = data_start
            .checked_add(lfh_comp_size)
            .ok_or_else(|| "zip data end overflow".to_owned())?;

        let lfh_name_bytes = bytes
            .get(name_start..name_end)
            .ok_or_else(|| "truncated zip local entry name".to_owned())?;
        let lfh_name = std::str::from_utf8(lfh_name_bytes)
            .map_err(|_| "zip local entry name is not valid UTF-8".to_owned())?;

        // Cross-check Central Directory vs Local File Header
        if lfh_name != entry.name
            || lfh_flags != entry.flags
            || lfh_method != entry.method
            || lfh_crc != entry.crc
            || lfh_comp_size != entry.comp_size
            || lfh_uncomp_size != entry.uncomp_size
        {
            return Err(format!(
                "zip Central Directory vs Local File Header mismatch for `{}`",
                entry.name
            ));
        }

        let raw_data = bytes
            .get(data_start..data_end)
            .ok_or_else(|| format!("truncated zip entry `{}`", entry.name))?;

        if entry.name.ends_with('/') {
            let trimmed = entry.name.trim_end_matches('/');
            if !trimmed.is_empty() {
                let rel = validate_rel_path(trimmed)?;
                let target = confine_under_root(dest_root, &rel)?;
                fs::create_dir_all(&target).map_err(|e| format!("mkdir failed: {e}"))?;
            }
            continue;
        }

        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(format!(
                "zip archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})"
            ));
        }

        let declared_u64 =
            u64::try_from(entry.uncomp_size).map_err(|_| "zip entry size overflow".to_owned())?;
        if declared_u64 > MAX_FILE_BYTES {
            return Err(format!(
                "zip entry `{}` exceeds {MAX_FILE_BYTES} byte limit",
                entry.name
            ));
        }
        let max_allowed_for_entry = MAX_ARCHIVE_TOTAL_BYTES
            .saturating_sub(total_bytes)
            .min(MAX_FILE_BYTES);
        let cap_usize = usize::try_from(max_allowed_for_entry).unwrap_or(usize::MAX);

        let decoded: Vec<u8> = match entry.method {
            0 => {
                if entry.comp_size != entry.uncomp_size {
                    return Err(format!(
                        "zip stored entry `{}` has mismatched compressed/uncompressed sizes",
                        entry.name
                    ));
                }
                if raw_data.len() > cap_usize {
                    return Err(format!(
                        "zip archive exceeds {MAX_ARCHIVE_TOTAL_BYTES} byte extraction limit"
                    ));
                }
                raw_data.to_vec()
            }
            8 => {
                let out = inflate_rfc1951(raw_data, cap_usize)
                    .map_err(|e| format!("DEFLATE decode failed for `{}`: {e}", entry.name))?;
                if out.len() != entry.uncomp_size {
                    return Err(format!(
                        "zip entry `{}` decompressed length {} does not match header {}",
                        entry.name,
                        out.len(),
                        entry.uncomp_size
                    ));
                }
                out
            }
            m => {
                return Err(format!(
                    "unsupported zip compression method {m} in `{}` (supported: 0=Stored, 8=DEFLATE)",
                    entry.name
                ));
            }
        };

        let actual_crc = crc32(&decoded);
        if actual_crc != entry.crc {
            return Err(format!(
                "CRC-32 mismatch for zip entry `{}` (expected {:#010x}, got {actual_crc:#010x})",
                entry.name, entry.crc
            ));
        }

        let entry_len = u64::try_from(decoded.len()).map_err(|_| "zip size overflow".to_owned())?;
        total_bytes = total_bytes
            .checked_add(entry_len)
            .ok_or_else(|| "zip byte count overflow".to_owned())?;
        if total_bytes > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(format!(
                "zip archive exceeds {MAX_ARCHIVE_TOTAL_BYTES} byte extraction limit"
            ));
        }

        let rel = validate_rel_path(&entry.name)?;
        let target = confine_under_root(dest_root, &rel)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        fs::write(&target, &decoded)
            .map_err(|e| format!("failed to extract `{}`: {e}", target.display()))?;
    }
    if count == 0 {
        return Err("zip archive contains no extractable files".into());
    }
    Ok(count)
}

// =============================================================================
// Pure-std RFC 1951 DEFLATE Inflate Decoder (zero unsafe, zero panics)
// =============================================================================

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn refill(&mut self) {
        while self.bit_cnt <= 56 {
            let Some(&b) = self.data.get(self.byte_pos) else {
                break;
            };
            self.bit_buf |= u64::from(b) << self.bit_cnt;
            self.bit_cnt += 8;
            self.byte_pos += 1;
        }
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_cnt < n {
            self.refill();
        }
        if self.bit_cnt < n {
            return Err("unexpected EOF in DEFLATE bitstream".into());
        }
        let mask = (1u64 << n) - 1;
        let val = u32::try_from(self.bit_buf & mask)
            .map_err(|_| "DEFLATE bitfield exceeds u32".to_owned())?;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bit_cnt % 8;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
    }

    fn read_aligned_u16(&mut self) -> Result<u16, String> {
        let lo = u16::try_from(self.read_bits(8)?).map_err(|_| "byte overflow".to_owned())?;
        let hi = u16::try_from(self.read_bits(8)?).map_err(|_| "byte overflow".to_owned())?;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_bytes(
        &mut self,
        len: usize,
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> Result<(), String> {
        if out.len().saturating_add(len) > max_out {
            return Err("DEFLATE output exceeds maximum size cap (zip bomb protection)".into());
        }
        for _ in 0..len {
            let b = u8::try_from(self.read_bits(8)?).map_err(|_| "byte overflow".to_owned())?;
            out.push(b);
        }
        Ok(())
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err("Huffman code length > 15".into());
            }
            if len > 0 {
                let slot = counts
                    .get_mut(usize::from(len))
                    .ok_or_else(|| "Huffman length index out of range".to_owned())?;
                *slot = slot
                    .checked_add(1)
                    .ok_or_else(|| "Huffman count overflow".to_owned())?;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..=15 {
            if let Some(slot) = offsets.get_mut(bits) {
                *slot = total;
            }
            let c = counts.get(bits).copied().unwrap_or(0);
            total = total
                .checked_add(c)
                .ok_or_else(|| "Huffman total overflow".to_owned())?;
        }
        let mut symbols = vec![0u16; usize::from(total)];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let Some(off_slot) = offsets.get_mut(usize::from(len)) else {
                    return Err("Huffman length offset out of range".into());
                };
                let idx = usize::from(*off_slot);
                *off_slot = off_slot
                    .checked_add(1)
                    .ok_or_else(|| "Huffman offset overflow".to_owned())?;
                if let Some(slot) = symbols.get_mut(idx) {
                    *slot = u16::try_from(sym).map_err(|_| "Huffman symbol overflow".to_owned())?;
                }
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=15 {
            let bit = i32::try_from(br.read_bits(1)?).unwrap_or(0);
            code = (code << 1) | bit;
            let count = i32::from(self.counts.get(len).copied().unwrap_or(0));
            if code - count < first {
                let sym_idx = usize::try_from(index + (code - first))
                    .map_err(|_| "invalid Huffman symbol index".to_owned())?;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or_else(|| "Huffman symbol table out of bounds".to_owned());
            }
            index += count;
            first = (first + count) << 1;
        }
        Err("invalid Huffman code in DEFLATE stream".into())
    }
}

fn fixed_huffman_tables() -> Result<(HuffTable, HuffTable), String> {
    let mut lit_lens = [0u8; 288];
    for (i, slot) in lit_lens.iter_mut().enumerate() {
        *slot = if i <= 143 {
            8
        } else if i <= 255 {
            9
        } else if i <= 279 {
            7
        } else {
            8
        };
    }
    let dist_lens = [5u8; 32];
    Ok((
        HuffTable::from_lengths(&lit_lens)?,
        HuffTable::from_lengths(&dist_lens)?,
    ))
}

fn dynamic_huffman_tables(br: &mut BitReader<'_>) -> Result<(HuffTable, HuffTable), String> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 {
        return Err("invalid dynamic Huffman header counts".into());
    }
    let mut cl_lens = [0u8; 19];
    for &idx in ORDER.iter().take(hclen) {
        if let Some(slot) = cl_lens.get_mut(idx) {
            *slot = u8::try_from(br.read_bits(3)?).map_err(|_| "cl len overflow".to_owned())?;
        }
    }
    let cl_table = HuffTable::from_lengths(&cl_lens)?;
    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(br)?;
        match sym {
            0..=15 => lengths.push(u8::try_from(sym).map_err(|_| "sym overflow".to_owned())?),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or_else(|| "DEFLATE repeat code 16 with no previous length".to_owned())?;
                let rep = br.read_bits(2)? as usize + 3;
                if lengths.len() + rep > total {
                    return Err("DEFLATE code length table overflow".into());
                }
                for _ in 0..rep {
                    lengths.push(prev);
                }
            }
            17 => {
                let rep = br.read_bits(3)? as usize + 3;
                if lengths.len() + rep > total {
                    return Err("DEFLATE code length table overflow".into());
                }
                lengths.resize(lengths.len() + rep, 0);
            }
            18 => {
                let rep = br.read_bits(7)? as usize + 11;
                if lengths.len() + rep > total {
                    return Err("DEFLATE code length table overflow".into());
                }
                lengths.resize(lengths.len() + rep, 0);
            }
            _ => return Err("invalid code length symbol in dynamic Huffman".into()),
        }
    }
    let lit_slice = lengths
        .get(..hlit)
        .ok_or_else(|| "dynamic litlen slice error".to_owned())?;
    let dist_slice = lengths
        .get(hlit..total)
        .ok_or_else(|| "dynamic dist slice error".to_owned())?;
    Ok((
        HuffTable::from_lengths(lit_slice)?,
        HuffTable::from_lengths(dist_slice)?,
    ))
}

/// Decodes a raw RFC 1951 DEFLATE stream with a hard output size cap.
pub fn inflate_rfc1951(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut br = BitReader::new(input);
    let mut out = Vec::new();

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                // Stored block
                br.align_byte();
                let len = br.read_aligned_u16()?;
                let nlen = br.read_aligned_u16()?;
                if len != !nlen {
                    return Err("corrupted DEFLATE stored block length complement".into());
                }
                br.read_aligned_bytes(usize::from(len), &mut out, max_out)?;
            }
            1 | 2 => {
                let (lit_tbl, dist_tbl) = if btype == 1 {
                    fixed_huffman_tables()?
                } else {
                    dynamic_huffman_tables(&mut br)?
                };
                loop {
                    let sym = lit_tbl.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err("DEFLATE output exceeds maximum size cap".into());
                        }
                        out.push(u8::try_from(sym).map_err(|_| "literal overflow".to_owned())?);
                    } else if sym == 256 {
                        break;
                    } else {
                        let li = usize::from(sym - 257);
                        let Some(&base_len) = LEN_BASE.get(li) else {
                            return Err("invalid DEFLATE length symbol".into());
                        };
                        let extra_l = LEN_EXTRA.get(li).copied().unwrap_or(0);
                        let length =
                            usize::from(base_len) + br.read_bits(u32::from(extra_l))? as usize;

                        let dsym = usize::from(dist_tbl.decode(&mut br)?);
                        let Some(&base_dist) = DIST_BASE.get(dsym) else {
                            return Err("invalid DEFLATE distance symbol".into());
                        };
                        let extra_d = DIST_EXTRA.get(dsym).copied().unwrap_or(0);
                        let dist =
                            usize::from(base_dist) + br.read_bits(u32::from(extra_d))? as usize;

                        if dist == 0 || dist > out.len() {
                            return Err("DEFLATE back-reference distance out of range".into());
                        }
                        if out.len().saturating_add(length) > max_out {
                            return Err(
                                "DEFLATE output exceeds maximum size cap (zip bomb protection)"
                                    .into(),
                            );
                        }
                        for _ in 0..length {
                            let src_idx = out.len() - dist;
                            let b = *out
                                .get(src_idx)
                                .ok_or_else(|| "DEFLATE sliding window bounds error".to_owned())?;
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err("reserved DEFLATE block type 3".into()),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, String> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or_else(|| format!("truncated u16 at offset {off}"))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| format!("invalid u16 slice at offset {off}"))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, String> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| format!("truncated u32 at offset {off}"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| format!("invalid u32 slice at offset {off}"))?;
    Ok(u32::from_le_bytes(arr))
}

fn write_octal(hdr: &mut [u8], off: usize, width: usize, val: u64) {
    let s = format!("{val:0>w$o}", w = width.saturating_sub(1));
    let bytes = s.as_bytes();
    let start = bytes.len().saturating_sub(width.saturating_sub(1));
    if let Some(dst) = hdr.get_mut(off..off + width.saturating_sub(1)) {
        if let Some(src) = bytes.get(start..) {
            let copy_len = dst.len().min(src.len());
            if let (Some(d), Some(s)) = (dst.get_mut(..copy_len), src.get(..copy_len)) {
                d.copy_from_slice(s);
            }
        }
    }
    if let Some(nul) = hdr.get_mut(off + width.saturating_sub(1)) {
        *nul = 0;
    }
}

fn parse_octal(field: &[u8]) -> Result<u64, String> {
    let s = std::str::from_utf8(field)
        .map_err(|_| "invalid UTF-8 in tar octal field".to_owned())?
        .trim_matches(|c| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid tar octal value `{s}`"))
}

fn cstr_utf8(field: &[u8]) -> Result<String, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let slice = field.get(..end).unwrap_or(&[]);
    let s = std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 in tar path".to_owned())?;
    Ok(s.to_owned())
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    #[test]
    fn v024_bug14_tar_dir_entries_enforced_by_max_archive_entries() {
        let mut hdr = [0u8; 512];
        hdr[0] = b'.';
        hdr[156] = b'5';
        hdr[148..156].fill(b' ');
        write_octal(&mut hdr, 124, 12, 0);
        let sum = hdr.iter().map(|&b| u64::from(b)).sum();
        write_octal(&mut hdr, 148, 7, sum);
        let file = build_tar(&BTreeMap::from([("empty".to_owned(), vec![])])).expect("build tar");
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../target/tar-{}", std::process::id()));
        fs::create_dir(&dir).expect("create");
        let mut tar = hdr.repeat(MAX_ARCHIVE_ENTRIES);
        assert!(extract_tar_safe(&tar, &dir).is_err());
        tar.extend_from_slice(&file);
        assert!(extract_tar_safe(&tar, &dir)
            .expect_err("entry limit")
            .contains("maximum entry count"));
        assert_eq!(extract_tar_safe(&tar[512..], &dir), Ok(1));
        fs::remove_dir_all(dir).expect("cleanup");
    }
    #[test]
    fn tar_roundtrip_and_rejects_tar_slip_and_symlinks() {
        let mut files = BTreeMap::new();
        files.insert("include/foo.bltl".to_owned(), b"lib foo\n".to_vec());
        files.insert("src/foo.blt".to_owned(), b"proc hi() -> void {}\n".to_vec());
        let tar = build_tar(&files).expect("build tar");

        let tmp = std::env::temp_dir().join(format!("anvil_tar_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let n = extract_archive_safe(&tar, &tmp).expect("extract tar");
        assert_eq!(n, 2);
        assert!(tmp.join("include").join("foo.bltl").is_file());
        let _ = fs::remove_dir_all(&tmp);

        // Craft malicious symlink tar entry
        let mut bad = tar.clone();
        bad[156] = b'2'; // symlink
        bad[148..156].fill(b' ');
        let sum: u64 = bad[..512].iter().map(|&b| u64::from(b)).sum();
        write_octal(&mut bad, 148, 7, sum);
        bad[155] = b' ';
        let tmp2 = std::env::temp_dir().join(format!("anvil_tar_bad_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp2);
        assert!(extract_archive_safe(&bad, &tmp2).is_err());
        let _ = fs::remove_dir_all(&tmp2);
    }

    #[test]
    fn zip_stored_and_deflate_roundtrip_and_crc_check() {
        // 1. Stored ZIP roundtrip
        let mut files = BTreeMap::new();
        files.insert("include/bar.bltl".to_owned(), b"lib bar\n".to_vec());
        files.insert(
            "src/bar.blt".to_owned(),
            b"export proc f() -> i64 { ret 7 }\n".to_vec(),
        );
        let zip = build_zip_stored(&files).expect("build zip");
        let tmp = std::env::temp_dir().join(format!("anvil_zip_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let n = extract_archive_safe(&zip, &tmp).expect("extract stored zip");
        assert_eq!(n, 2);
        assert_eq!(
            fs::read(tmp.join("include").join("bar.bltl")).expect("read"),
            b"lib bar\n"
        );
        let _ = fs::remove_dir_all(&tmp);

        // 2. RFC 1951 DEFLATE (fixed Huffman) stream for "Hello, Billet DEFLATE!"
        // Known valid raw DEFLATE stream for "Hello, Billet!" (fixed Huffman, BFINAL=1, BTYPE=01):
        // Verify with stored-block DEFLATE (BFINAL=1, BTYPE=00) AND fixed-Huffman DEFLATE.
        let payload = b"Billet DEFLATE test payload 1234567890!";
        let mut stored_deflate = Vec::new();
        stored_deflate.push(0x01); // BFINAL=1, BTYPE=00
        let len = payload.len() as u16;
        stored_deflate.extend_from_slice(&len.to_le_bytes());
        stored_deflate.extend_from_slice(&(!len).to_le_bytes());
        stored_deflate.extend_from_slice(payload);
        assert_eq!(
            inflate_rfc1951(&stored_deflate, 1024).expect("stored deflate"),
            payload
        );

        // Fixed Huffman DEFLATE stream for "AAAAAA" (literal 'A', then len=5 dist=1, then EOB=256):
        // 'A' = 65 -> 8-bit fixed code 00110000+65 = 113 = 0b01110001 -> reversed: 10001110
        // Let's also test real zlib-compatible raw DEFLATE bytes for "hello hello hello":
        // python3 -c "import zlib; c=zlib.compressobj(9,zlib.DEFLATED,-15); print(list(c.compress(b'hello hello hello')+c.flush()))"
        // Standard raw deflate of "hello": [0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00]
        let hello_deflate: &[u8] = &[0xCB, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00];
        let dec = inflate_rfc1951(hello_deflate, 1024).expect("fixed huffman deflate");
        assert_eq!(dec, b"hello");

        // Wrap `hello_deflate` inside a real ZIP entry (method = 8) and verify CRC-32 + extraction!
        let crc = crc32(b"hello");
        let name = b"hello.txt";
        let mut dzip = Vec::new();
        dzip.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        dzip.extend_from_slice(&20u16.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&8u16.to_le_bytes()); // DEFLATE
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&crc.to_le_bytes());
        dzip.extend_from_slice(&(hello_deflate.len() as u32).to_le_bytes());
        dzip.extend_from_slice(&5u32.to_le_bytes());
        dzip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(name);
        dzip.extend_from_slice(hello_deflate);

        // Algorithm #7: ZIP without EOCD must be rejected!
        let tmp_noeocd = std::env::temp_dir().join(format!("anvil_noeocd_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_noeocd);
        assert!(extract_archive_safe(&dzip, &tmp_noeocd).is_err());
        let _ = fs::remove_dir_all(&tmp_noeocd);

        // Append valid Central Directory + EOCD
        let cd_off = dzip.len() as u32;
        dzip.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        dzip.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // Unix
        dzip.extend_from_slice(&20u16.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&8u16.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&crc.to_le_bytes());
        dzip.extend_from_slice(&(hello_deflate.len() as u32).to_le_bytes());
        dzip.extend_from_slice(&5u32.to_le_bytes());
        dzip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        dzip.extend_from_slice(&0u32.to_le_bytes());
        dzip.extend_from_slice(name);
        let cd_size = (dzip.len() as u32) - cd_off;
        dzip.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());
        dzip.extend_from_slice(&1u16.to_le_bytes());
        dzip.extend_from_slice(&1u16.to_le_bytes());
        dzip.extend_from_slice(&cd_size.to_le_bytes());
        dzip.extend_from_slice(&cd_off.to_le_bytes());
        dzip.extend_from_slice(&0u16.to_le_bytes());

        let tmp3 = std::env::temp_dir().join(format!("anvil_dzip_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp3);
        let n3 = extract_archive_safe(&dzip, &tmp3).expect("extract deflate zip");
        assert_eq!(n3, 1);
        assert_eq!(fs::read(tmp3.join("hello.txt")).expect("read"), b"hello");
        let _ = fs::remove_dir_all(&tmp3);

        // Algorithm #7: macOS (19) symlink and Unix FIFO must be rejected
        let mut macos_sym = dzip.clone();
        let cd = cd_off as usize;
        macos_sym[cd + 4..cd + 6].copy_from_slice(&((19u16 << 8) | 20u16).to_le_bytes());
        macos_sym[cd + 38..cd + 42].copy_from_slice(&(0o120777u32 << 16).to_le_bytes());
        assert!(parse_zip_central_directory(&macos_sym).is_err());

        let mut unix_fifo = dzip.clone();
        unix_fifo[cd + 38..cd + 42].copy_from_slice(&(0o010644u32 << 16).to_le_bytes());
        assert!(parse_zip_central_directory(&unix_fifo).is_err());

        // Corrupt 1 bit of CRC and assert failure
        let mut bad_crc_zip = dzip;
        bad_crc_zip[14] ^= 0x01;
        let tmp4 = std::env::temp_dir().join(format!("anvil_badcrc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp4);
        assert!(extract_archive_safe(&bad_crc_zip, &tmp4).is_err());
        let _ = fs::remove_dir_all(&tmp4);
    }
}
