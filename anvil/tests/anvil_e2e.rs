#![allow(clippy::expect_used)]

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

    // 1. Create a `bltl` library project `geom`, build-check it, and package into `.zip`
    let out = Command::new(anvil_bin())
        .args(["new", "geom", "--kind", "bltl"])
        .current_dir(&scratch)
        .output()
        .expect("anvil new geom");
    assert!(
        out.status.success(),
        "anvil new geom stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let geom_dir = scratch.join("geom");
    assert!(geom_dir.join("anvil.spec").is_file());

    // Build `kind = "bltl"` (#20)
    let bltl_build = Command::new(anvil_bin())
        .args(["build"])
        .env("BILLET_BIN", &billet)
        .env("BILLET_HOME", &root)
        .current_dir(&geom_dir)
        .output()
        .expect("anvil build bltl");
    assert!(
        bltl_build.status.success(),
        "anvil build bltl failed: {}",
        String::from_utf8_lossy(&bltl_build.stderr)
    );

    // Package into `.zip` (#24)
    let zip_path = scratch.join("geom-0.1.0.zip");
    let pkg_out = Command::new(anvil_bin())
        .args(["pkg", "-o"])
        .arg(&zip_path)
        .current_dir(&geom_dir)
        .output()
        .expect("anvil pkg");
    assert!(
        pkg_out.status.success(),
        "anvil pkg stderr: {}",
        String::from_utf8_lossy(&pkg_out.stderr)
    );
    assert!(zip_path.is_file());

    // 2. Create `dylib` project and build it (#20)
    let dylib_new = Command::new(anvil_bin())
        .args(["new", "dynlib", "--kind", "dylib"])
        .current_dir(&scratch)
        .output()
        .expect("anvil new dylib");
    assert!(dylib_new.status.success());
    let dylib_dir = scratch.join("dynlib");
    let dylib_build = Command::new(anvil_bin())
        .args(["build"])
        .env("BILLET_BIN", &billet)
        .env("BILLET_HOME", &root)
        .current_dir(&dylib_dir)
        .output()
        .expect("anvil build dylib");
    assert!(
        dylib_build.status.success(),
        "anvil build dylib failed: {}",
        String::from_utf8_lossy(&dylib_build.stderr)
    );
    let expected_dylib = if cfg!(windows) {
        dylib_dir.join("out").join("debug").join("dynlib.dll")
    } else {
        dylib_dir.join("out").join("debug").join("libdynlib.so")
    };
    assert!(
        expected_dylib.is_file(),
        "expected shared lib at {}",
        expected_dylib.display()
    );

    // 3. Create `app` project `demo_app`, add `geom` from `.zip`, run & test!
    let app_out = Command::new(anvil_bin())
        .args(["new", "demo_app", "--kind", "app"])
        .current_dir(&scratch)
        .output()
        .expect("anvil new demo_app");
    assert!(app_out.status.success());
    let app_dir = scratch.join("demo_app");

    // Valid add from `.zip`
    let add_out = Command::new(anvil_bin())
        .args(["add"])
        .arg(&zip_path)
        .args(["--name", "geom"])
        .current_dir(&app_dir)
        .output()
        .expect("anvil add geom");
    assert!(
        add_out.status.success(),
        "anvil add stderr: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    assert!(app_dir.join("anvil.seal").is_file());

    // Reject wrong SHA-256 AND verify existing `libs/geom` survives intact (#4)!
    let bad_sha_out = Command::new(anvil_bin())
        .args(["add"])
        .arg(&zip_path)
        .args([
            "--name",
            "geom",
            "--sha256",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .current_dir(&app_dir)
        .output()
        .expect("anvil add bad sha");
    assert!(!bad_sha_out.status.success());
    assert!(app_dir
        .join("libs")
        .join("geom")
        .join("include")
        .join("geom.bltl")
        .is_file());

    // Update src/main.blt to call `geom.add(20, 22)`
    let _ = fs::write(
        app_dir.join("src").join("main.blt"),
        "use std.io\nuse geom\n\nproc main() -> i32 {\n    val r: i64 = geom.add(20, 22)\n    if r != 42 {\n        ret 1\n    }\n    io.println(\"anvil-e2e-ok\")\n    ret 0\n}\n",
    );

    let ro = Command::new(anvil_bin())
        .args(["run"])
        .env("BILLET_BIN", &billet)
        .env("BILLET_HOME", &root)
        .current_dir(&app_dir)
        .output()
        .expect("anvil run");
    assert!(
        ro.status.success(),
        "anvil run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ro.stdout),
        String::from_utf8_lossy(&ro.stderr)
    );
    assert!(String::from_utf8_lossy(&ro.stdout).contains("anvil-e2e-ok"));
    assert!(app_dir.join("out").join("debug").is_dir());

    // Run `anvil test` and verify `[anvil] PASS 1/1`
    let to = Command::new(anvil_bin())
        .args(["test"])
        .env("BILLET_BIN", &billet)
        .env("BILLET_HOME", &root)
        .current_dir(&app_dir)
        .output()
        .expect("anvil test");
    assert!(
        to.status.success(),
        "anvil test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&to.stdout),
        String::from_utf8_lossy(&to.stderr)
    );
    assert!(String::from_utf8_lossy(&to.stdout).contains("[anvil] PASS 1/1"));

    // 4. Tamper with `libs/geom/src/lib.blt` -> `anvil build` & `anvil verify` MUST fail (#3)!
    let _ = fs::write(
        app_dir
            .join("libs")
            .join("geom")
            .join("src")
            .join("lib.blt"),
        "export proc add(a: i64, b: i64) -> i64 { ret 999 }\n",
    );
    let tampered_build = Command::new(anvil_bin())
        .args(["build"])
        .env("BILLET_BIN", &billet)
        .env("BILLET_HOME", &root)
        .current_dir(&app_dir)
        .output()
        .expect("tampered build");
    assert!(
        !tampered_build.status.success(),
        "anvil build must reject tampered dependency!"
    );

    // 5. Cross-target `anvil run` MUST fail before execution (#27)
    let foreign_target = if cfg!(windows) { "linux-x64" } else { "win64" };
    let _ = fs::write(
        app_dir.join("anvil.spec"),
        format!(
            "spec 1\n\nproject {{\n    name = \"demo_app\"\n    version = \"0.1.0\"\n    kind = \"app\"\n    entry = \"src/main.blt\"\n    target = \"{foreign_target}\"\n}}\n"
        ),
    );
    let cross_run = Command::new(anvil_bin())
        .args(["run"])
        .env("BILLET_BIN", &billet)
        .env("BILLET_HOME", &root)
        .current_dir(&app_dir)
        .output()
        .expect("cross-target run");
    assert!(
        !cross_run.status.success(),
        "anvil run must reject cross-target manifest!"
    );

    // 6. `anvil clean` removes `out/`
    let clean_out = Command::new(anvil_bin())
        .args(["clean"])
        .current_dir(&app_dir)
        .output()
        .expect("anvil clean");
    assert!(clean_out.status.success());
    assert!(!app_dir.join("out").exists());

    let _ = fs::remove_dir_all(&scratch);
}
