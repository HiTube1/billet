use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

fn billet_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_billet"))
}

fn build_and_run(blt_rel: &str, opt_flag: &str, tag: &str) -> String {
    let root = workspace_root();
    let src = root.join(blt_rel);
    let ext = if cfg!(windows) { "exe" } else { "bin" };
    let out = env::temp_dir().join(format!(
        "billet_e2e_{tag}_{opt_flag}_{}.{ext}",
        std::process::id()
    ));

    let status = Command::new(billet_bin())
        .arg("build")
        .arg(opt_flag)
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status();
    let Ok(st) = status else {
        panic!("failed to spawn billet build for {blt_rel}");
    };
    assert!(st.success(), "billet build {opt_flag} failed for {blt_rel}");

    let output = Command::new(&out).output();
    let _ = fs::remove_file(&out);
    let Ok(res) = output else {
        panic!("failed to run compiled binary for {blt_rel}");
    };
    assert!(
        res.status.success(),
        "compiled binary exited with {:?} for {blt_rel}",
        res.status.code()
    );
    String::from_utf8_lossy(&res.stdout).into_owned()
}

#[test]
fn examples_and_pass_tests_match_o0_and_o2() {
    let cases = [
        ("examples/hello.blt", "Hello from Billet v0.1!\n", "hello"),
        ("examples/math_loop.blt", "sum_squares(10) = 385\n", "math"),
        ("examples/abi_struct.blt", "S3=33 S7=8 S16=1337\n", "abi"),
        ("examples/port_parser.blt", "port = 8080\n", "port"),
        (
            "examples/mmio_raw.blt",
            "mmio=3405691582 size=4 align=4\n",
            "mmio",
        ),
        (
            "tests/pass/mem_and_errors.blt",
            "copied=4 eq=true a=42 b=99\n",
            "mem_err",
        ),
    ];

    for (path, expected, tag) in cases {
        let out_o0 = build_and_run(path, "-O0", tag);
        let out_o2 = build_and_run(path, "-O2", tag);
        assert_eq!(out_o0, expected, "-O0 mismatch for {path}");
        assert_eq!(out_o2, expected, "-O2 mismatch for {path}");
        assert_eq!(out_o0, out_o2, "-O0 vs -O2 mismatch for {path}");
    }
}

#[test]
fn abi_torture_1_to_32_byte_structs_and_lifo_at_ret() {
    let expected = "\
defer-2
defer-1
1=1 2=5 3=12
4=400 5=14 6=17 7=20
8=8000 16=210 32=46
d3=7,8,9
";
    let out_o0 = build_and_run("tests/abi/structs_and_at_ret.blt", "-O0", "torture");
    let out_o2 = build_and_run("tests/abi/structs_and_at_ret.blt", "-O2", "torture");
    assert_eq!(out_o0, expected);
    assert_eq!(out_o2, expected);
}

#[test]
fn negative_fail_tests_return_exact_diagnostics() {
    let root = workspace_root();
    let cases = [
        ("tests/fail/raw_violation.blt", "E0205"),
        ("tests/fail/circular_data.blt", "E0201"),
    ];
    for (rel, code) in cases {
        let path = root.join(rel);
        let Ok(out) = Command::new(billet_bin()).arg("check").arg(&path).output() else {
            panic!("failed to run billet check on {rel}");
        };
        assert!(!out.status.success(), "{rel} should have failed");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(code),
            "expected {code} in stderr for {rel}, got:\n{stderr}"
        );
    }
}

#[test]
fn cross_target_deterministic_win64_pe_and_linux_elf64() {
    let root = workspace_root();
    let src = root.join("examples/port_parser.blt");
    let pid = std::process::id();

    let win1 = env::temp_dir().join(format!("billet_det_w1_{pid}.exe"));
    let win2 = env::temp_dir().join(format!("billet_det_w2_{pid}.exe"));
    let lin1 = env::temp_dir().join(format!("billet_det_l1_{pid}.elf"));
    let lin2 = env::temp_dir().join(format!("billet_det_l2_{pid}.elf"));

    for (tgt, out) in [
        ("win64", &win1),
        ("win64", &win2),
        ("linux-x64", &lin1),
        ("linux-x64", &lin2),
    ] {
        let Ok(st) = Command::new(billet_bin())
            .arg("build")
            .arg("--target")
            .arg(tgt)
            .arg("-O2")
            .arg("-o")
            .arg(out)
            .arg(&src)
            .status()
        else {
            panic!("failed to spawn billet build for {tgt}");
        };
        assert!(st.success(), "billet build --target {tgt} failed");
    }

    let Ok(wb1) = fs::read(&win1) else {
        panic!("read win1")
    };
    let Ok(wb2) = fs::read(&win2) else {
        panic!("read win2")
    };
    let Ok(lb1) = fs::read(&lin1) else {
        panic!("read lin1")
    };
    let Ok(lb2) = fs::read(&lin2) else {
        panic!("read lin2")
    };
    for p in [&win1, &win2, &lin1, &lin2] {
        let _ = fs::remove_file(p);
    }

    assert_eq!(wb1, wb2, "win64 PE32+ output is non-deterministic");
    assert_eq!(lb1, lb2, "linux-x64 ELF64 output is non-deterministic");
    assert_eq!(wb1.get(0..2), Some(&b"MZ"[..]));
    assert_eq!(wb1.get(0x80..0x84), Some(&b"PE\0\0"[..]));
    assert_eq!(lb1.get(0..4), Some(&[0x7F, b'E', b'L', b'F'][..]));
    assert_eq!(lb1.get(16..18), Some(&2u16.to_le_bytes()[..])); // ET_EXEC
    assert_eq!(lb1.get(18..20), Some(&62u16.to_le_bytes()[..])); // EM_X86_64
}
