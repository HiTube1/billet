use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn anvil_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_anvil"))
}

fn billet_bin() -> PathBuf {
    let exe = anvil_bin();
    let dir = exe.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = if cfg!(windows) {
        "billet.exe"
    } else {
        "billet"
    };
    dir.join(name)
}

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(std::path::Path::parent)
        .map_or_else(|| manifest_dir.clone(), std::path::Path::to_path_buf)
}

#[test]
fn anvil_full_project_pkg_add_build_run_test_and_security_flow() {
    let scratch = env::temp_dir().join(format!("anvil_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    if let Err(e) = fs::create_dir_all(&scratch) {
        panic!("mkdir scratch: {e}");
    }
    let root = repo_root();
    let billet = billet_bin();

    // 1. Create a library project `geom` and package it into a deterministic `.tar`
    let st = Command::new(anvil_bin())
        .args(["new", "geom", "--lib"])
        .current_dir(&scratch)
        .output();
    let Ok(out) = st else {
        panic!("anvil new geom failed");
    };
    assert!(
        out.status.success(),
        "anvil new geom stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let geom_dir = scratch.join("geom");
    let tar_path = scratch.join("geom-0.1.0.tar");
    let pkg = Command::new(anvil_bin())
        .args(["pkg", "-o"])
        .arg(&tar_path)
        .current_dir(&geom_dir)
        .output();
    let Ok(pkg_out) = pkg else {
        panic!("anvil pkg failed");
    };
    assert!(
        pkg_out.status.success(),
        "anvil pkg stderr: {}",
        String::from_utf8_lossy(&pkg_out.stderr)
    );
    assert!(tar_path.is_file());

    // 2. Create binary app `demo_app`, add `geom` from `.tar`, use it in `src/main.blt`, run & test!
    let new_app = Command::new(anvil_bin())
        .args(["new", "demo_app"])
        .current_dir(&scratch)
        .output();
    let Ok(app_out) = new_app else {
        panic!("anvil new demo_app failed");
    };
    assert!(app_out.status.success());
    let app_dir = scratch.join("demo_app");

    // Reject wrong SHA-256
    let bad_sha = Command::new(anvil_bin())
        .args(["add", "geom", "--archive"])
        .arg(&tar_path)
        .args([
            "--sha256",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .current_dir(&app_dir)
        .output();
    let Ok(bad_sha_out) = bad_sha else {
        panic!("anvil add bad sha failed");
    };
    assert!(!bad_sha_out.status.success());

    // Valid add from archive
    let add_ok = Command::new(anvil_bin())
        .args(["add", "geom", "--archive"])
        .arg(&tar_path)
        .current_dir(&app_dir)
        .output();
    let Ok(add_out) = add_ok else {
        panic!("anvil add geom failed");
    };
    assert!(
        add_out.status.success(),
        "anvil add stderr: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    assert!(app_dir.join("anvil.lock").is_file());

    // Update src/main.blt to call `geom.add(20, 22)` and print result
    let _ = fs::write(
        app_dir.join("src").join("main.blt"),
        "use std.io\nuse geom\n\nproc main() : i32 {\n    val r: i64 = geom.add(20, 22)\n    if r != 42 {\n        ret 1\n    }\n    io.println(\"anvil-e2e-ok\")\n    ret 0\n}\n",
    );

    // Ensure `billet` binary is built and passed via BILLET_BIN + BILLET_HOME
    let run_out = Command::new(anvil_bin())
        .args(["run"])
        .env("BILLET_BIN", &billet)
        .env("BILLET_HOME", &root)
        .current_dir(&app_dir)
        .output();
    let Ok(ro) = run_out else {
        panic!("anvil run failed");
    };
    assert!(
        ro.status.success(),
        "anvil run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ro.stdout),
        String::from_utf8_lossy(&ro.stderr)
    );
    assert!(String::from_utf8_lossy(&ro.stdout).contains("anvil-e2e-ok"));

    // Run `anvil test`
    let test_out = Command::new(anvil_bin())
        .args(["test"])
        .env("BILLET_BIN", &billet)
        .env("BILLET_HOME", &root)
        .current_dir(&app_dir)
        .output();
    let Ok(to) = test_out else {
        panic!("anvil test failed");
    };
    assert!(
        to.status.success(),
        "anvil test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&to.stdout),
        String::from_utf8_lossy(&to.stderr)
    );

    // Remove dependency
    let rm_out = Command::new(anvil_bin())
        .args(["remove", "geom"])
        .current_dir(&app_dir)
        .output();
    let Ok(rmo) = rm_out else {
        panic!("anvil remove failed");
    };
    assert!(rmo.status.success());
    assert!(!app_dir.join("libs").join("geom").exists());

    let _ = fs::remove_dir_all(&scratch);
}
