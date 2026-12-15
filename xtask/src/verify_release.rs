use crate::png_codec::{decode_png, encode_png_rgba, png_ihdr_dimensions, resize_rgba_box};
use crate::verify_bin::verify_elf64;
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

/// Writes a spec-compliant multi-frame Vista+ PNG-in-ICO file containing 16x16, 32x32,
/// 48x48, and 256x256 downscaled RGBA PNG frames (every frame <= 256x256).
fn write_png_in_ico(png_path: &Path, ico_path: &Path) -> Result<usize, String> {
    let png_bytes =
        fs::read(png_path).map_err(|e| format!("failed to read {}: {e}", png_path.display()))?;
    let src = decode_png(&png_bytes)
        .map_err(|e| format!("failed to decode {}: {e}", png_path.display()))?;

    let sizes: [u32; 4] = [16, 32, 48, 256];
    let mut frames: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for sz in sizes {
        let resized = resize_rgba_box(&src, sz, sz);
        let encoded = encode_png_rgba(&resized);
        frames.push((sz, encoded));
    }

    let count = u16::try_from(frames.len()).map_err(|_| "frame count overflow".to_string())?;
    let header_size = 6usize + frames.len() * 16;
    let total_payload: usize = frames.iter().map(|(_, b)| b.len()).sum();
    let mut ico = Vec::with_capacity(header_size + total_payload);

    // ICONDIR (6 bytes)
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type = 1 (ICO)
    ico.extend_from_slice(&count.to_le_bytes()); // image count = 4

    // ICONDIRENTRY table (16 bytes each)
    let mut offset =
        u32::try_from(header_size).map_err(|_| "ICO header offset overflow".to_string())?;
    for (sz, frame_bytes) in &frames {
        let dim_byte = if *sz >= 256 {
            0u8
        } else {
            u8::try_from(*sz).map_err(|_| "icon dim overflow".to_string())?
        };
        let frame_len =
            u32::try_from(frame_bytes.len()).map_err(|_| "ICO frame exceeds u32".to_string())?;
        ico.push(dim_byte); // width (0 = 256)
        ico.push(dim_byte); // height (0 = 256)
        ico.push(0); // color count
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // color planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        ico.extend_from_slice(&frame_len.to_le_bytes()); // image size
        ico.extend_from_slice(&offset.to_le_bytes()); // image offset
        offset = offset
            .checked_add(frame_len)
            .ok_or_else(|| "ICO offset overflow".to_string())?;
    }

    for (_, frame_bytes) in &frames {
        ico.extend_from_slice(frame_bytes);
    }

    if let Some(parent) = ico_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(ico_path, &ico)
        .map_err(|e| format!("failed to write {}: {e}", ico_path.display()))?;
    Ok(ico.len())
}

fn write_png_256(src_path: &Path, dst_path: &Path) -> Result<usize, String> {
    let png_bytes =
        fs::read(src_path).map_err(|e| format!("failed to read {}: {e}", src_path.display()))?;
    let src = decode_png(&png_bytes)
        .map_err(|e| format!("failed to decode {}: {e}", src_path.display()))?;
    let resized = resize_rgba_box(&src, 256, 256);
    let encoded = encode_png_rgba(&resized);
    if let Some(parent) = dst_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(dst_path, &encoded)
        .map_err(|e| format!("failed to write {}: {e}", dst_path.display()))?;
    Ok(encoded.len())
}

/// Pure-Rust 24-bit uncompressed Windows BMP writer for WiX UI banners/dialogs.
fn write_bmp_24(
    path: &Path,
    width: u32,
    height: u32,
    pixel_fn: impl Fn(u32, u32) -> (u8, u8, u8),
) -> Result<usize, String> {
    let row_bytes = width
        .checked_mul(3)
        .ok_or_else(|| "BMP width overflow".to_owned())?;
    let padded_row = (row_bytes + 3) & !3;
    let img_size = padded_row
        .checked_mul(height)
        .ok_or_else(|| "BMP size overflow".to_owned())?;
    let file_size = 54u32
        .checked_add(img_size)
        .ok_or_else(|| "BMP file size overflow".to_owned())?;

    let mut bmp = Vec::with_capacity(usize::try_from(file_size).unwrap_or(0));
    // BITMAPFILEHEADER (14 bytes)
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&file_size.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes)
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&width.to_le_bytes());
    bmp.extend_from_slice(&height.to_le_bytes()); // positive = bottom-up
    bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
    bmp.extend_from_slice(&24u16.to_le_bytes()); // bpp
    bmp.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    bmp.extend_from_slice(&img_size.to_le_bytes());
    bmp.extend_from_slice(&2835u32.to_le_bytes()); // 72 DPI
    bmp.extend_from_slice(&2835u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());

    let pad = (padded_row - row_bytes) as usize;
    for row in 0..height {
        let y = height - 1 - row;
        for x in 0..width {
            let (r, g, b) = pixel_fn(x, y);
            bmp.push(b);
            bmp.push(g);
            bmp.push(r);
        }
        bmp.resize(bmp.len().saturating_add(pad), 0);
    }

    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(path, &bmp).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(bmp.len())
}

/// Pure-Rust Vista+ `.ico` & WiX UI `.bmp` generator (zero external image tools).
pub fn run_gen_ico() -> ExitCode {
    let icon_pairs = [
        (
            "assets/billet-icon.png",
            "packaging/windows/icons/billet.ico",
        ),
        ("assets/anvil-icon.png", "packaging/windows/icons/anvil.ico"),
        ("assets/bltl-icon.png", "packaging/windows/icons/bltl.ico"),
    ];
    for (src, dst) in icon_pairs {
        match write_png_in_ico(Path::new(src), Path::new(dst)) {
            Ok(sz) => println!("xtask gen-ico: wrote {dst} ({sz} bytes, PNG-in-ICO)"),
            Err(e) => {
                eprintln!("xtask gen-ico FAIL: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    // WiX UI top banner (493x58): crisp light header with forged-steel right badge & ember/cobalt accent rule
    let banner_path = Path::new("packaging/windows/icons/wix_banner.bmp");
    match write_bmp_24(banner_path, 493, 58, |x, y| {
        if y >= 55 {
            // Bottom accent bar: cobalt blue transitioning to ember orange
            if x < 340 {
                (37, 99, 235)
            } else {
                (232, 93, 4)
            }
        } else if x >= 435 {
            // Forged-steel geometric emblem strip on the far right (keeps left WiX title dark-on-light readable)
            let shade = u8::try_from((x - 435) / 4).unwrap_or(255);
            (20 + shade, 26 + shade, 36 + shade)
        } else {
            (248, 250, 252)
        }
    }) {
        Ok(sz) => println!(
            "xtask gen-ico: wrote {} ({sz} bytes, 493x58 BMP)",
            banner_path.display()
        ),
        Err(e) => {
            eprintln!("xtask gen-ico FAIL: {e}");
            return ExitCode::FAILURE;
        }
    }

    // WiX UI welcome/finish dialog (493x312): forged-steel left panel (164px) + clean white text area
    let dialog_path = Path::new("packaging/windows/icons/wix_dialog.bmp");
    match write_bmp_24(dialog_path, 493, 312, |x, y| {
        if x < 160 {
            // Deep forged-steel gradient with subtle diagonal metallic facets
            let base_r = 18u32 + (y * 12) / 312;
            let base_g = 23u32 + (y * 14) / 312;
            let base_b = 32u32 + (y * 20) / 312;
            let diag = (x + y) % 48;
            if diag < 2 {
                (
                    u8::try_from(base_r + 14).unwrap_or(255),
                    u8::try_from(base_g + 18).unwrap_or(255),
                    u8::try_from(base_b + 24).unwrap_or(255),
                )
            } else {
                (
                    u8::try_from(base_r).unwrap_or(255),
                    u8::try_from(base_g).unwrap_or(255),
                    u8::try_from(base_b).unwrap_or(255),
                )
            }
        } else if x < 164 {
            // Vertical ember-orange + cobalt divider stripe
            if y < 156 {
                (232, 93, 4)
            } else {
                (37, 99, 235)
            }
        } else {
            (255, 255, 255)
        }
    }) {
        Ok(sz) => println!(
            "xtask gen-ico: wrote {} ({sz} bytes, 493x312 BMP)",
            dialog_path.display()
        ),
        Err(e) => {
            eprintln!("xtask gen-ico FAIL: {e}");
            return ExitCode::FAILURE;
        }
    }

    // Generate exact 256x256 PNGs for Linux FreeDesktop hicolor/256x256/mimetypes.
    let linux_icons = [
        (
            "assets/billet-icon.png",
            "packaging/linux/icons/text-x-billet.png",
        ),
        (
            "assets/bltl-icon.png",
            "packaging/linux/icons/text-x-billet-library.png",
        ),
    ];
    for (src, dst) in linux_icons {
        match write_png_256(Path::new(src), Path::new(dst)) {
            Ok(sz) => println!("xtask gen-ico: wrote {dst} ({sz} bytes, 256x256 PNG)"),
            Err(e) => {
                eprintln!("xtask gen-ico FAIL: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}

fn verify_ico_file(path: &Path, failures: &mut Vec<String>) {
    match fs::read(path) {
        Ok(bytes) => {
            if bytes.len() < 22 || &bytes[0..4] != b"\x00\x00\x01\x00" {
                failures.push(format!("{} has invalid ICO header", path.display()));
                return;
            }
            let count = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
            if count < 4 || bytes.len() < 6 + count * 16 {
                failures.push(format!(
                    "{}: expected >= 4 multi-size frames (16/32/48/256), got {count}",
                    path.display()
                ));
                return;
            }
            let mut found_sizes: Vec<u32> = Vec::new();
            for i in 0..count {
                let ent = 6 + i * 16;
                let w_byte = bytes[ent];
                let h_byte = bytes[ent + 1];
                let expected_w = if w_byte == 0 { 256 } else { u32::from(w_byte) };
                let expected_h = if h_byte == 0 { 256 } else { u32::from(h_byte) };
                let img_sz = u32::from_le_bytes([
                    bytes[ent + 8],
                    bytes[ent + 9],
                    bytes[ent + 10],
                    bytes[ent + 11],
                ]) as usize;
                let img_off = u32::from_le_bytes([
                    bytes[ent + 12],
                    bytes[ent + 13],
                    bytes[ent + 14],
                    bytes[ent + 15],
                ]) as usize;
                let Some(slice) = bytes.get(img_off..img_off.saturating_add(img_sz)) else {
                    failures.push(format!(
                        "{}: frame {i} offset/size out of bounds",
                        path.display()
                    ));
                    continue;
                };
                match png_ihdr_dimensions(slice) {
                    Some((w, h)) => {
                        if w > 256 || h > 256 || w != expected_w || h != expected_h {
                            failures.push(format!(
                                "{}: frame {i} PNG IHDR {w}x{h} violates <=256x256 or entry {expected_w}x{expected_h}",
                                path.display()
                            ));
                        } else {
                            found_sizes.push(w);
                        }
                    }
                    None => {
                        failures.push(format!("{}: frame {i} is not a valid PNG", path.display()))
                    }
                }
            }
            for req in [16u32, 32, 48, 256] {
                if !found_sizes.contains(&req) {
                    failures.push(format!(
                        "{}: missing required {req}x{req} frame",
                        path.display()
                    ));
                }
            }
        }
        Err(e) => failures.push(format!("missing {}: {e}", path.display())),
    }
}

fn verify_png_exact_256(path: &Path, failures: &mut Vec<String>) {
    match fs::read(path) {
        Ok(bytes) => match png_ihdr_dimensions(&bytes) {
            Some((256, 256)) => {}
            Some((w, h)) => failures.push(format!(
                "{}: expected exact 256x256 PNG for FreeDesktop hicolor, got {w}x{h}",
                path.display()
            )),
            None => failures.push(format!("{} is not a valid PNG", path.display())),
        },
        Err(e) => failures.push(format!("missing {}: {e}", path.display())),
    }
}

fn verify_bmp_file(path: &Path, expected_w: u32, expected_h: u32, failures: &mut Vec<String>) {
    match fs::read(path) {
        Ok(bytes) if bytes.len() >= 54 && &bytes[0..2] == b"BM" => {
            let w = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
            let h = u32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
            if w != expected_w || h != expected_h {
                failures.push(format!(
                    "{}: expected {}x{} BMP, got {}x{}",
                    path.display(),
                    expected_w,
                    expected_h,
                    w,
                    h
                ));
            }
        }
        Ok(_) => failures.push(format!("{} is not a valid BMP", path.display())),
        Err(e) => failures.push(format!("missing {}: {e}", path.display())),
    }
}

/// Checks that a Windows PE32/PE32+ executable contains a non-empty `.rsrc` Resource Directory
/// (confirming embedded `.ico` icon resources).
fn pe_has_nonempty_rsrc(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return false;
    }
    let e_lfanew =
        u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if bytes.len() < e_lfanew + 24 || &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return false;
    }
    let opt_off = e_lfanew + 24;
    if bytes.len() < opt_off + 2 {
        return false;
    }
    let magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
    // DataDirectory[2] = Resource Table (offset 96 for PE32, 112 for PE32+, entry 2 is +16)
    let dd_rsrc = match magic {
        0x010B => opt_off + 96 + 16,
        0x020B => opt_off + 112 + 16,
        _ => return false,
    };
    if bytes.len() < dd_rsrc + 8 {
        return false;
    }
    let rva = u32::from_le_bytes([
        bytes[dd_rsrc],
        bytes[dd_rsrc + 1],
        bytes[dd_rsrc + 2],
        bytes[dd_rsrc + 3],
    ]);
    let size = u32::from_le_bytes([
        bytes[dd_rsrc + 4],
        bytes[dd_rsrc + 5],
        bytes[dd_rsrc + 6],
        bytes[dd_rsrc + 7],
    ]);
    rva != 0 && size > 0
}

/// Algorithm #9 + #11: Release Artifact, Packaging Hygiene & Clean-Room Installer Gate.
pub fn run_verify_release(dist_dir: Option<&str>) -> ExitCode {
    let mut failures: Vec<String> = Vec::new();

    // 1. Verify packaging/linux/install.sh is fail-closed and supports lifecycle flags.
    let install_sh = Path::new("packaging/linux/install.sh");
    match fs::read_to_string(install_sh) {
        Ok(text) => {
            for req in [
                "SHA256SUMS.txt",
                "--allow-unverified",
                "sha256sum",
                "--uninstall",
                "--no-path",
                "--reinstall",
                "--run-check",
                "billet-uninstall",
            ] {
                if !text.contains(req) {
                    failures.push(format!("install.sh missing required feature `{req}`"));
                }
            }
        }
        Err(e) => failures.push(format!("failed to read {}: {e}", install_sh.display())),
    }

    // 2. Verify all 3 official multi-frame `.ico` icons, 2 exact 256x256 Linux PNGs, and 2 WiX `.bmp` banners.
    for ico in [
        "packaging/windows/icons/billet.ico",
        "packaging/windows/icons/anvil.ico",
        "packaging/windows/icons/bltl.ico",
    ] {
        verify_ico_file(Path::new(ico), &mut failures);
    }
    for linux_png in [
        "packaging/linux/icons/text-x-billet.png",
        "packaging/linux/icons/text-x-billet-library.png",
    ] {
        verify_png_exact_256(Path::new(linux_png), &mut failures);
    }
    verify_bmp_file(
        Path::new("packaging/windows/icons/wix_banner.bmp"),
        493,
        58,
        &mut failures,
    );
    verify_bmp_file(
        Path::new("packaging/windows/icons/wix_dialog.bmp"),
        493,
        312,
        &mut failures,
    );

    // 3. Verify FreeDesktop MIME XML + .deb + .rpm + WiX templates.
    let mime_xml = Path::new("packaging/linux/mime/billet.xml");
    match fs::read_to_string(mime_xml) {
        Ok(text) => {
            for req in ["text/x-billet", "text/x-billet-library", "*.blt", "*.bltl"] {
                if !text.contains(req) {
                    failures.push(format!("billet.xml missing required MIME entry `{req}`"));
                }
            }
        }
        Err(e) => failures.push(format!("missing {}: {e}", mime_xml.display())),
    }

    let deb_sh = Path::new("packaging/linux/deb/build-deb.sh");
    match fs::read_to_string(deb_sh) {
        Ok(text) => {
            for req in [
                "chmod 0755",
                "/usr/bin",
                "/usr/lib/billet",
                "/etc/ld.so.conf.d/billet.conf",
                "/usr/share/mime/packages/billet.xml",
                "text-x-billet.png",
                "text-x-billet-library.png",
                "ldconfig",
                "update-mime-database",
                "postinst",
                "postrm",
            ] {
                if !text.contains(req) {
                    failures.push(format!(
                        "build-deb.sh missing required FHS/MIME entry `{req}`"
                    ));
                }
            }
            if text.contains("/usr/lib/billet/assets") {
                failures.push(
                    "build-deb.sh must not dump loose assets/ into /usr/lib/billet/assets".into(),
                );
            }
        }
        Err(e) => failures.push(format!("missing {}: {e}", deb_sh.display())),
    }

    let rpm_spec = Path::new("packaging/linux/rpm/billet.spec");
    match fs::read_to_string(rpm_spec) {
        Ok(text) => {
            for req in [
                "/usr/lib/billet/lib/runtime/*",
                "/etc/ld.so.conf.d/billet.conf",
                "/usr/share/mime/packages/billet.xml",
                "text-x-billet.png",
                "text-x-billet-library.png",
                "ldconfig",
                "LICENSE-MIT",
                "LICENSE-APACHE",
            ] {
                if !text.contains(req) {
                    failures.push(format!("billet.spec missing required entry `{req}`"));
                }
            }
            if text.contains("/usr/lib/billet/assets") {
                failures.push(
                    "billet.spec must not dump loose assets/ into /usr/lib/billet/assets".into(),
                );
            }
        }
        Err(e) => failures.push(format!("missing {}: {e}", rpm_spec.display())),
    }

    let wxs = Path::new("packaging/windows/billet.wxs");
    match fs::read_to_string(wxs) {
        Ok(text) => {
            for req in [
                "billet.exe",
                "anvil.exe",
                "BILLET_HOME",
                "billet.ico",
                "bltl.ico",
                "WixUI_FeatureTree",
                "WixUIBannerBmp",
                "WixUIDialogBmp",
                "CoreFeature",
                "PathEnvFeature",
                "FileAssocFeature",
                "DocsExamplesFeature",
                "StartMenuFeature",
                "LICENSE-MIT",
                "LICENSE-APACHE",
                "Id=\"bltl\"",
            ] {
                if !text.contains(req) {
                    failures.push(format!("billet.wxs missing required entry `{req}`"));
                }
            }
            if text.contains("\\assets\\") {
                failures.push("billet.wxs must not bundle loose assets/ PNG/README clutter".into());
            }
        }
        Err(e) => failures.push(format!("missing {}: {e}", wxs.display())),
    }

    // 4. Verify local built Windows binaries have embedded `.rsrc` icons if present.
    #[cfg(windows)]
    for bin_name in ["billet.exe", "anvil.exe"] {
        for profile in ["release", "debug"] {
            let p = Path::new("target").join(profile).join(bin_name);
            if p.is_file() {
                match fs::read(&p) {
                    Ok(bytes) => {
                        if !pe_has_nonempty_rsrc(&bytes) {
                            failures.push(format!(
                                "{} missing embedded `.rsrc` resource directory (icon not embedded)",
                                p.display()
                            ));
                        }
                    }
                    Err(e) => failures.push(format!("failed to read {}: {e}", p.display())),
                }
                break;
            }
        }
    }

    // Algorithm #5: MSI ICE57 (no HKCU KeyPath inside perMachine) & DevPrompt PATH guard.
    let wxs_path = Path::new("packaging/windows/billet.wxs");
    match fs::read_to_string(wxs_path) {
        Ok(wxs) => {
            if wxs.contains("Scope=\"perMachine\"") && wxs.contains("Root=\"HKCU\"") {
                failures.push(
                    "billet.wxs violates MSI ICE57: Root=\"HKCU\" used inside Scope=\"perMachine\""
                        .into(),
                );
            }
            if !wxs.contains("set &quot;PATH=[INSTALLFOLDER]bin;%PATH%&quot;")
                && !wxs.contains("set \"PATH=[INSTALLFOLDER]bin;%PATH%\"")
            {
                failures.push(
                    "billet.wxs DevPrompt must quote `set \"PATH=[INSTALLFOLDER]bin;%PATH%\"` for PathEnvFeature-off installs"
                        .into(),
                );
            }
            if !wxs.contains("set &quot;BILLET_HOME=[INSTALLFOLDER]&quot;")
                && !wxs.contains("set \"BILLET_HOME=[INSTALLFOLDER]\"")
            {
                failures
                    .push("billet.wxs DevPrompt must export `BILLET_HOME=[INSTALLFOLDER]`".into());
            }
        }
        Err(e) => failures.push(format!("missing {}: {e}", wxs_path.display())),
    }

    // 5. If a dist directory is provided, inspect staged binaries, `.deb` permissions, and archives.
    if let Some(dir_str) = dist_dir {
        let dir = Path::new(dir_str);
        if !dir.is_dir() {
            failures.push(format!("dist directory `{dir_str}` does not exist"));
        } else {
            match fs::read_dir(dir) {
                Ok(entries) => {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if !p.is_file() {
                            continue;
                        }
                        let name = p
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or_default()
                            .to_owned();
                        if name.ends_with(".deb") {
                            verify_deb_archive(&p, &name, &mut failures);
                        } else if name.ends_with(".rpm") {
                            verify_rpm_archive(&p, &name, &mut failures);
                        } else if name.ends_with(".exe") {
                            match fs::read(&p) {
                                Ok(bytes) => {
                                    if !pe_has_nonempty_rsrc(&bytes) {
                                        failures.push(format!(
                                            "{name}: Windows release executable missing embedded `.rsrc` icon"
                                        ));
                                    }
                                }
                                Err(e) => failures.push(format!("failed to read {name}: {e}")),
                            }
                        } else {
                            match fs::read(&p) {
                                Ok(bytes) => {
                                    if bytes.starts_with(b"\x7FELF") {
                                        if bytes.windows(6).any(|w| w == b"GLIBC_") {
                                            failures.push(format!(
                                                "{name}: Linux release ELF contains forbidden `GLIBC_` dependency (must be musl)"
                                            ));
                                        }
                                        if name.ends_with(".so") {
                                            if let Err(e) = verify_elf64(&bytes, &name) {
                                                failures.push(e);
                                            }
                                        }
                                    }
                                }
                                Err(e) => failures.push(format!("failed to read {name}: {e}")),
                            }
                        }
                    }
                }
                Err(e) => failures.push(format!("cannot read dist directory `{dir_str}`: {e}")),
            }
        }
    }

    if failures.is_empty() {
        println!(
            "xtask verify-release: PASS (install.sh fail-closed/lifecycle, 3 .ico + 2 .bmp valid, .deb/.rpm/MIME/.wxs verified)"
        );
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("xtask verify-release FAIL: {f}");
        }
        ExitCode::FAILURE
    }
}

fn verify_rpm_archive(path: &Path, name: &str, failures: &mut Vec<String>) {
    match fs::read(path) {
        Ok(bytes) => {
            if bytes.len() < 96 || &bytes[0..4] != b"\xED\xAB\xEE\xDB" {
                failures.push(format!(
                    "{name}: invalid RPM lead magic (expected 0xEDABEEDB)"
                ));
                return;
            }
        }
        Err(e) => {
            failures.push(format!("{name}: cannot read RPM archive: {e}"));
            return;
        }
    }

    let out = match Command::new("rpm").args(["-qlpv"]).arg(path).output() {
        Ok(o) => o,
        Err(e) => {
            if cfg!(target_os = "linux") {
                failures.push(format!("{name}: `rpm` is required on Linux ({e})"));
            }
            return;
        }
    };
    if !out.status.success() {
        failures.push(format!(
            "{name}: rpm -qlpv failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
        return;
    }

    let is_x86_64 = name.contains("x86_64");
    let listing = String::from_utf8_lossy(&out.stdout);
    let mut saw_mime = false;
    let mut saw_icon = false;
    for line in listing.lines() {
        if line.contains("/usr/lib/billet/assets") || line.contains("assets/README.md") {
            failures.push(format!(
                "{name}: loose assets clutter leaked into RPM: {line}"
            ));
        }
        if !is_x86_64
            && (line.contains("libbillet_rt.so") || line.contains("/etc/ld.so.conf.d/billet.conf"))
        {
            failures.push(format!(
                "{name}: non-x86_64 .rpm must not ship x86_64 libbillet_rt.so: {line}"
            ));
        }
        if line.contains("billet.toml") {
            failures.push(format!("{name}: legacy billet.toml found in RPM: {line}"));
        }
        if line.contains("/usr/share/mime/packages/billet.xml") {
            saw_mime = true;
        }
        if line.contains("text-x-billet.png") {
            saw_icon = true;
        }
    }
    if !saw_mime || !saw_icon {
        failures.push(format!(
            "{name}: RPM missing FreeDesktop MIME/icons (mime={saw_mime}, icon={saw_icon})"
        ));
    }
}

fn verify_deb_archive(path: &Path, name: &str, failures: &mut Vec<String>) {
    let out = match Command::new("dpkg-deb").arg("-c").arg(path).output() {
        Ok(o) => o,
        Err(e) => {
            if cfg!(target_os = "linux") {
                failures.push(format!("{name}: `dpkg-deb` is required on Linux ({e})"));
            }
            return;
        }
    };
    if !out.status.success() {
        failures.push(format!(
            "{name}: dpkg-deb -c failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
        return;
    }
    let is_amd64 = name.contains("_amd64.deb");
    let expected_e_machine: Option<u16> = if name.contains("_amd64.deb") {
        Some(62) // EM_X86_64
    } else if name.contains("_i386.deb") {
        Some(3) // EM_386
    } else if name.contains("_arm64.deb") {
        Some(183) // EM_AARCH64
    } else {
        None
    };

    let listing = String::from_utf8_lossy(&out.stdout);
    let mut saw_mime = false;
    let mut saw_icon = false;
    for line in listing.lines() {
        let mut parts = line.split_whitespace();
        let Some(mode) = parts.next() else {
            continue;
        };
        if mode.starts_with('d') && mode != "drwxr-xr-x" {
            failures.push(format!(
                "{name}: forbidden directory permissions `{mode}` in entry: {line}"
            ));
        }
        if line.contains("/usr/lib/billet/assets") || line.contains("assets/README.md") {
            failures.push(format!(
                "{name}: loose assets clutter leaked into package: {line}"
            ));
        }
        if !is_amd64
            && (line.contains("libbillet_rt.so") || line.contains("/etc/ld.so.conf.d/billet.conf"))
        {
            failures.push(format!(
                "{name}: non-amd64 .deb must not ship x86_64 libbillet_rt.so or ld.so.conf.d: {line}"
            ));
        }
        if line.contains("billet.toml") {
            failures.push(format!(
                "{name}: legacy billet.toml found in package: {line}"
            ));
        }
        if line.contains("/usr/share/mime/packages/billet.xml") {
            saw_mime = true;
        }
        if line.contains("text-x-billet.png") {
            saw_icon = true;
        }
    }
    if !saw_mime || !saw_icon {
        failures.push(format!(
            "{name}: missing FreeDesktop MIME/icons (mime={saw_mime}, icon={saw_icon})"
        ));
    }

    // Verify ELF e_machine & exact 256x256 icon PNGs inside the .deb archive (fail-closed).
    if let Some(want_em) = expected_e_machine {
        match crate::util::create_private_temp_dir("billet_deb_check") {
            Ok(tmp_dir) => {
                match Command::new("dpkg-deb")
                    .arg("-x")
                    .arg(path)
                    .arg(&tmp_dir)
                    .status()
                {
                    Ok(ex) if ex.success() => {
                        for bin_rel in ["usr/bin/billet", "usr/bin/anvil"] {
                            let bp = tmp_dir.join(bin_rel);
                            match fs::read(&bp) {
                                Ok(bytes) => {
                                    if bytes.len() >= 20 && &bytes[0..4] == b"\x7FELF" {
                                        let em = u16::from_le_bytes([bytes[18], bytes[19]]);
                                        if em != want_em {
                                            failures.push(format!(
                                                "{name}: {bin_rel} ELF e_machine={em}, expected {want_em}"
                                            ));
                                        }
                                    } else {
                                        failures
                                            .push(format!("{name}: {bin_rel} is not a valid ELF"));
                                    }
                                }
                                Err(e) => {
                                    failures.push(format!(
                                        "{name}: missing expected binary {bin_rel}: {e}"
                                    ));
                                }
                            }
                        }
                        for icon_rel in [
                            "usr/share/icons/hicolor/256x256/mimetypes/text-x-billet.png",
                            "usr/share/icons/hicolor/256x256/mimetypes/text-x-billet-library.png",
                        ] {
                            verify_png_exact_256(&tmp_dir.join(icon_rel), failures);
                        }
                    }
                    Ok(ex) => {
                        failures.push(format!("{name}: dpkg-deb -x failed with status {ex}"));
                    }
                    Err(e) => {
                        failures.push(format!("{name}: failed to invoke dpkg-deb -x: {e}"));
                    }
                }
                let _ = fs::remove_dir_all(&tmp_dir);
            }
            Err(e) => {
                failures.push(format!(
                    "{name}: failed to create private temp dir for deb check: {e}"
                ));
            }
        }
    }
}
