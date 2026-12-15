#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe(arch_dir: &str) -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let kits_root = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_root) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        for dir in versions.into_iter().rev() {
            let cand = dir.join(arch_dir).join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
            let fallback = dir.join("x64").join("rc.exe");
            if fallback.is_file() {
                return Some(fallback);
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/icons/billet.ico");
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let Ok(manifest_dir) = env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let Ok(out_dir) = env::var("OUT_DIR") else {
        return;
    };

    let ico_path = PathBuf::from(&manifest_dir)
        .join("..")
        .join("..")
        .join("packaging")
        .join("windows")
        .join("icons")
        .join("billet.ico");
    if !ico_path.is_file() {
        return;
    }

    let arch_dir = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "x86",
        Ok("aarch64") => "arm64",
        _ => "x64",
    };
    let Some(rc_exe) = find_rc_exe(arch_dir) else {
        println!("cargo:warning=rc.exe not found; billet.exe icon resource skipped");
        return;
    };

    let ico_escaped = ico_path.to_string_lossy().replace('\\', "\\\\");
    let rc_content = format!(
        "1 ICON \"{ico_escaped}\"\r\n\
1 VERSIONINFO\r\n\
FILEVERSION 0,2,0,98\r\n\
PRODUCTVERSION 0,2,0,98\r\n\
FILEOS 0x40004\r\n\
FILETYPE 0x1\r\n\
BEGIN\r\n\
  BLOCK \"StringFileInfo\"\r\n\
  BEGIN\r\n\
    BLOCK \"040904b0\"\r\n\
    BEGIN\r\n\
      VALUE \"CompanyName\", \"Billet Contributors\\0\"\r\n\
      VALUE \"FileDescription\", \"Billet Systems Programming Language Compiler\\0\"\r\n\
      VALUE \"FileVersion\", \"0.2.0.98\\0\"\r\n\
      VALUE \"InternalName\", \"billet.exe\\0\"\r\n\
      VALUE \"LegalCopyright\", \"MIT OR Apache-2.0\\0\"\r\n\
      VALUE \"OriginalFilename\", \"billet.exe\\0\"\r\n\
      VALUE \"ProductName\", \"Billet Compiler\\0\"\r\n\
      VALUE \"ProductVersion\", \"0.2.0.98\\0\"\r\n\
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
