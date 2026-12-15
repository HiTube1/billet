<p align="center">
  <img src="assets/billet-banner.png" alt="Billet Systems Programming Language" width="880">
</p>

<p align="center">
  <a href="docs/GETTING_STARTED.md">Getting Started</a> &nbsp;|&nbsp;
  <a href="docs/bltL.md">bltL Spec</a> &nbsp;|&nbsp;
  <a href="docs/ANVIL.md">Anvil Manager</a> &nbsp;|&nbsp;
  <a href="docs/FFI.md">FFI Guide</a> &nbsp;|&nbsp;
  <a href="docs/STDLIB.md">Stdlib</a> &nbsp;|&nbsp;
  <a href="docs/SECURITY_MODEL.md">Security</a> &nbsp;|&nbsp;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <a href="https://github.com/HiTube1/billet/actions/workflows/ci.yml">
    <img src="https://github.com/HiTube1/billet/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <a href="https://github.com/HiTube1/billet/releases">
    <img src="https://img.shields.io/github/v/release/HiTube1/billet?include_prereleases&label=release&color=E85D04" alt="Release" />
  </a>
  <a href="Cargo.toml">
    <img src="https://img.shields.io/badge/Rust-std--only%20%7C%20zero%20deps-000000?logo=rust&logoColor=white" alt="Pure Rust Zero Dependencies" />
  </a>
  <a href="LICENSE-MIT">
    <img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2563EB" alt="License: MIT / Apache-2.0" />
  </a>
</p>

> [!WARNING]
> **Current Pre-Release (`v0.2.0.98` — Beta / Unverified)**
> `v0.2.0.98` adds interactive Windows `.msi` and Linux `install.sh` installers, embedded native `.ico` icons (`billet.exe`/`anvil.exe`), multi-architecture host builds (`x86_64`, `x86`, `arm64`), FreeDesktop MIME/icon registration, and hardened `.deb`/`.rpm` packaging. For the last verified stable release, see [v0.1.5.848](https://github.com/HiTube1/billet/releases/tag/v0.1.5.848).

**Billet** is a cleanroom, zero-dependency, memory-safe x86-64 systems programming language built entirely in `#![forbid(unsafe_code)]` Rust (`std`-only, zero `crates.io` dependencies). It compiles directly to native Windows PE32+ (`.exe`, `.dll`) and Linux ELF64 (static/dynamic executables and `.so` shared libraries) without LLVM, GCC, or external linkers.

## Why Billet?

- **Zero External Dependencies**: Both the `billet` compiler and the `anvil` package manager are 100% pure Rust `std` with `#![forbid(unsafe_code)]` and zero panics in production code.
- **Memory Safety Without Garbage Collection**: Compile-time escape analysis prevents stack Use-After-Return (CWE-562), bounds-checked slices (`buf[start..end]`) trap with source file/line diagnostics (`__billet_trap_bounds`), and `raw { ... }` isolates low-level pointers and C FFI.
- **Deterministic Native Binaries**: Identical byte-for-byte PE32+ and ELF64 outputs across working directories, with Win64 SEH `.pdata` + ASLR/DEP and Linux `W^X` + `PT_GNU_RELRO` + `DF_BIND_NOW`.
- **Real Layered Standard Library**: `lib/sys/` wraps native OS primitives (`kernel32.dll` / Linux x86-64 `syscall`) and `lib/std/` (`io`, `fs`, `mem`, `str`, `math`, `os`) is written cleanly in Billet using `use sys.*`.

## Quick Start

```bash
# Check compiler and package manager versions
billet --version
anvil --version

# Create, build, test, and run a new Billet application
anvil new hello
cd hello
anvil build
anvil test
anvil run
```

---

## `bltL` — Native Typed Library Interface Format

<p align="center">
  <a href="docs/bltL.md">
    <img src="assets/bltl-banner.png" alt="bltL Library Interface Format" width="760">
  </a>
</p>

`bltL` (`.bltl`) is Billet's first-class, preprocessor-free library interface format (`bltl/` crate). Every `export proc` in `<mod>.bltl` is verified 1-to-1 against its `<mod>.blt` implementation (`E0222`), with 3-color DFS cycle detection (`E0220`), strict `safe_path` root confinement, and per-module lexical alias scoping.

Read the full specification in **[docs/bltL.md](docs/bltL.md)**.

---

## `Anvil` — Supply-Chain-Hardened Package Manager

<p align="center">
  <a href="docs/ANVIL.md">
    <img src="assets/anvil-banner.png" alt="Anvil Package Manager" width="760">
  </a>
</p>

`Anvil` (`anvil/` crate) uses Billet's own `anvil.spec` manifest, cryptographic `anvil.seal` lockfile, and `out/` build directory. It enforces zero post-install scripts, mandatory SHA-256 verification on every `anvil build`/`run`/`test`, pure-`std` Stored + DEFLATE `.zip` and `.tar` extraction with zip-slip/symlink rejection, atomic staging on `anvil add` and `anvil pkg`, and native support for `kind = "app" | "bltl" | "dylib"`.

Read the full guide in **[docs/ANVIL.md](docs/ANVIL.md)**.

## Workspace Layout

```text
billet/
├── crates/     # Core compiler crates (span, diag, ast, lexer, parser, sema, ir, codegen_x64, linker, cli)
├── bltl/       # Standalone bltL (.bltl) module loader, signature verifier & path confinement
├── anvil/      # Standalone Anvil package manager (anvil.spec, anvil.seal, archive, SHA-256)
├── lib/        # Native Billet libraries: lib/sys/ (OS wrappers), lib/std/ (stdlib), lib/runtime/
├── xtask/      # 10-algorithm automated verification, fuzzing, FFI matrix & release audit suite
├── packaging/  # Windows WiX MSI (.wxs + .ico) and Linux FHS (.deb, .rpm, fail-closed install.sh)
├── assets/     # Official Billet, bltL, and Anvil brand assets
└── docs/       # Specifications, architecture, FFI, stdlib, and security model
```

## License

Dual-licensed under either **[MIT](LICENSE-MIT)** or **[Apache-2.0](LICENSE-APACHE)** at your option.
