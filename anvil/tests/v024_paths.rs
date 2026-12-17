#![forbid(unsafe_code)]
use std::{fs, path::Path, process::Command};

#[test]
fn v024_bug16_anvil_add_rejects_symlink_libs_dir() -> std::io::Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| std::io::Error::other("workspace missing"))?
        .join("target")
        .join(format!("anvil-links-{}", std::process::id()));
    fs::create_dir(&base)?;
    let root = base.join("proj");
    let outside = base.join("outside");
    fs::create_dir(&outside)?;
    fs::create_dir(&root)?;
    fs::write(
        root.join("anvil.spec"),
        "spec 1\nproject {\nname=\"app\"\n}\n",
    )?;
    fs::create_dir(root.join("dep"))?;
    fs::write(root.join("dep/data"), "ok")?;
    for (name, args) in [
        ("libs", &["add", "--path", "dep", "--name", "foo"][..]),
        ("out", &["pkg"][..]),
    ] {
        let link = root.join(name);
        #[cfg(windows)]
        assert!(Command::new("cmd")
            .current_dir(&root)
            .args(["/d", "/c", "mklink", "/J", name, r"..\outside"])
            .status()?
            .success());
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &link)?;
        let result = Command::new(env!("CARGO_BIN_EXE_anvil"))
            .current_dir(&root)
            .args(args)
            .output()?;
        let err = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success() && err.contains("symlink"), "{err}");
        assert!(fs::read_dir(&outside)?.next().is_none());
        #[cfg(windows)]
        fs::remove_dir(link)?;
        #[cfg(unix)]
        fs::remove_file(link)?;
    }
    fs::remove_dir_all(base)
}
