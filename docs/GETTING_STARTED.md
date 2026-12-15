<p align="center">
  <img src="../assets/billet-banner.png" alt="Billet" width="100%" />
</p>

# Getting Started with Billet v0.2.0.98

## 1. Installing Prebuilt Releases

Download the installer or archive for your platform from [GitHub Releases](https://github.com/HiTube1/billet/releases):

> **Architecture note:** `x86_64` covers **both Intel 64-bit and AMD64**, `x86` covers **32-bit Intel/AMD**, and `arm64` covers **64-bit ARM**. The `billet` and `anvil` CLI tools run natively on all listed host architectures; Billet's native code generator emits x86-64 PE32+ and ELF64 binaries.

### Windows (`.msi` or `.zip`)
- **Interactive `.msi` installer (`x86_64` / `x86`):** Double-click `billet-v0.2.0.98-windows-x86_64.msi` (or `x86.msi`) to choose your install directory (default `C:\Program Files\Billet`), toggle `PATH` + `BILLET_HOME`, `.blt`/`.bltl` Explorer file icons, Docs/Examples, and the *Billet Developer Prompt* Start Menu shortcut. Re-running the `.msi` opens Change / Repair / Uninstall mode.
- **Portable `.zip` (`x86_64` / `x86` / `arm64`):** Extract and add `bin\` to your `PATH`.

### Linux (`.deb`, `.rpm`, or `install.sh` + `.tar.gz`)
- **Debian / Ubuntu (`.deb` for `amd64`, `i386`, `arm64`):** `sudo apt install ./billet_0.2.0.98_amd64.deb`
- **Fedora / RHEL (`.rpm` for `x86_64`):** `sudo dnf install ./billet-0.2.0.98-1.x86_64.rpm`
- **Universal static musl installer (`x86_64`, `x86`, `arm64`):**
  ```bash
  bash packaging/linux/install.sh \
    --archive billet-v0.2.0.98-linux-x86_64-musl.tar.gz \
    --checksums SHA256SUMS.txt
  ```
  Supports interactive TTY prompts (`Upgrade / Reinstall / Uninstall / Change path`), `--prefix <DIR>`, `--no-path`, `--run-check`, and clean removal via `billet-uninstall` or `--uninstall`.

## 2. Building from Source

Billet has **zero external crates.io dependencies** and requires only a stable Rust toolchain (`rustc` + `cargo`):

```bash
git clone https://github.com/HiTube1/billet.git
cd billet
cargo build --release --bin billet --bin anvil -j 2
```

Add `target/release` to your `PATH` and optionally set `BILLET_HOME` to the repository root so `billet` finds `lib/std/`.

## 3. Your First Program

Create a project with Anvil:

```bash
anvil new hello_world
cd hello_world
anvil run
anvil test
```

Or compile a single `.blt` file directly with `billet`:

```bash
billet build -O2 examples/hello.blt -o hello.exe
./hello.exe
```

## 4. Cross-Compilation (Zero External Linkers)

Billet includes native PE32+ and ELF64 linkers, so you can cross-compile between Windows and Linux from either host:

```bash
# Build a static-PIE Linux x86-64 ELF64 binary on Windows
billet build --target linux-x64 -O2 examples/hello.blt -o hello_linux

# Build a Windows x86-64 PE32+ binary on Linux
billet build --target win64 -O2 examples/hello.blt -o hello.exe
```
