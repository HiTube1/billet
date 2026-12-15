<p align="center">
  <img src="../assets/billet-banner.png" alt="Billet" width="100%" />
</p>

# Getting Started with Billet v0.2.0

## 1. Building from Source

Billet has **zero external crates.io dependencies** and requires only a stable Rust toolchain (`rustc` + `cargo`):

```bash
git clone https://github.com/HiTube1/billet.git
cd billet
cargo build --release --bin billet --bin anvil -j 2
```

Add `target/release` to your `PATH` and optionally set `BILLET_HOME` to the repository root so `billet` finds `lib/std/`.

## 2. Your First Program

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

## 3. Cross-Compilation (Zero External Linkers)

Billet includes native PE32+ and ELF64 linkers, so you can cross-compile between Windows and Linux from either host:

```bash
# Build a static-PIE Linux x86-64 ELF64 binary on Windows
billet build --target linux-x64 -O2 examples/hello.blt -o hello_linux

# Build a Windows x86-64 PE32+ binary on Linux
billet build --target win64 -O2 examples/hello.blt -o hello.exe
```
