#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn read_workspace_version(root: &Path) -> String {
    let raw = fs::read_to_string(root.join("VERSION")).unwrap_or_else(|_| "0.2.1".to_string());
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "0.2.1".to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_win_fileversion_csv(version: &str) -> String {
    let core = version.split('-').next().unwrap_or(version);
    let mut parts: [u16; 4] = [0; 4];
    for (idx, seg) in core.split('.').take(4).enumerate() {
        if let Ok(n) = seg.parse::<u16>() {
            if let Some(slot) = parts.get_mut(idx) {
                *slot = n;
            }
        }
    }
    format!("{},{},{},{}", parts[0], parts[1], parts[2], parts[3])
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    // Always run the HOST x64 (or x86) rc.exe — `.res` files are target-arch-independent
    // and arm64\rc.exe cannot execute on an x86_64 build host.
    let kits_root = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_root) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        for dir in versions.into_iter().rev() {
            for host_arch in ["x64", "x86"] {
                let cand = dir.join(host_arch).join("rc.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=../../VERSION");
    println!("cargo:rerun-if-changed=../../packaging/windows/icons/billet.ico");
    println!("cargo:rerun-if-changed=build.rs");

    let Ok(manifest_dir) = env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let repo_root = PathBuf::from(&manifest_dir).join("..").join("..");
    let version = read_workspace_version(&repo_root);
    println!("cargo:rustc-env=BILLET_VERSION={version}");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let Ok(out_dir) = env::var("OUT_DIR") else {
        return;
    };

    let ico_path = repo_root
        .join("packaging")
        .join("windows")
        .join("icons")
        .join("billet.ico");
    if !ico_path.is_file() {
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=rc.exe not found; billet.exe icon resource skipped");
        return;
    };

    let fv_csv = format_win_fileversion_csv(&version);
    let ico_escaped = ico_path.to_string_lossy().replace('\\', "\\\\");
    let rc_content = format!(
        "1 ICON \"{ico_escaped}\"\r\n\
1 VERSIONINFO\r\n\
FILEVERSION {fv_csv}\r\n\
PRODUCTVERSION {fv_csv}\r\n\
FILEOS 0x40004\r\n\
FILETYPE 0x1\r\n\
BEGIN\r\n\
  BLOCK \"StringFileInfo\"\r\n\
  BEGIN\r\n\
    BLOCK \"040904b0\"\r\n\
    BEGIN\r\n\
      VALUE \"CompanyName\", \"Billet Contributors\\0\"\r\n\
      VALUE \"FileDescription\", \"Billet Systems Programming Language Compiler\\0\"\r\n\
      VALUE \"FileVersion\", \"{version}\\0\"\r\n\
      VALUE \"InternalName\", \"billet.exe\\0\"\r\n\
      VALUE \"LegalCopyright\", \"MIT OR Apache-2.0\\0\"\r\n\
      VALUE \"OriginalFilename\", \"billet.exe\\0\"\r\n\
      VALUE \"ProductName\", \"Billet Compiler\\0\"\r\n\
      VALUE \"ProductVersion\", \"{version}\\0\"\r\n\
    END\r\n\
  END\r\n\
  BLOCK \"VarFileInfo\"\r\n\
  BEGIN\r\n\
    VALUE \"Translation\", 0x0409, 1200\r\n\
  END\r\n\
END\r\n"
    );

    let out_path = PathBuf::from(&out_dir);
    let rc_file = out_path.join("billet.rc");
    let res_file = out_path.join("billet.res");
    if fs::write(&rc_file, rc_content).is_err() {
        return;
    }

    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status();
    if let Ok(st) = status {
        if st.success() && res_file.is_file() {
            println!("cargo:rustc-link-arg-bins={}", res_file.display());
        }
    }
}
