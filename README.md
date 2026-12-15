<p align="center">
  <img src="assets/billet-banner.png" alt="Billet Systems Programming Language" width="100%" />
</p>

<p align="center">
  <img src="assets/billet-icon.png" alt="Billet Mascot" width="96" />
  <img src="assets/bltl-icon.png" alt="bltL Library Interface" width="96" />
  <img src="assets/anvil-icon.png" alt="Anvil Package Manager" width="96" />
</p>

# Billet v0.2.0

**Billet** is a cleanroom, zero-dependency, memory-safe-by-default systems programming language written in pure Rust (`std`-only, `#![forbid(unsafe_code)]`) that compiles directly to native x86-64 **PE32+** (Windows `.exe` & `.dll`) and **ELF64** (Linux static-PIE, dynamic executables, and `.so` shared libraries) without LLVM, GCC, or external linkers.

---

## Ecosystem Highlights (v0.2.0)

| Component | Description | Documentation |
| --- | --- | --- |
| **`billet` Compiler** | Native x86-64 compiler + PE32+/ELF64 linker with bounds checks, escape analysis, Win64 SEH `.pdata`/`.xdata`, ASLR, DEP/W^X, and `sys.fs`/`sys.os` primitives | [Getting Started](docs/GETTING_STARTED.md) |
| **`bltL` (`.bltl`)** | Typed, preprocessor-free library interface format with strict 1-to-1 `.bltl` ↔ `.blt` verification (`E0222`), cycle detection (`E0220`), and a 6-module standard library (`std.io`, `std.fs`, `std.mem`, `std.str`, `std.math`, `std.os`) | [`bltL` Specification](docs/bltL.md) |
| **C FFI & `.dll`/`.so`** | Real `extern "C"` multi-DLL / ELF64 `.plt`/`.got.plt` dynamic linking + `--emit shared` to produce native `.dll` and `.so` libraries (`billet_rt.dll` / `libbillet_rt.so`) | [FFI Guide](docs/FFI.md) |
| **`Anvil` (`anvil`)** | Zero-dependency package manager & build tool with strict `billet.toml` security (zero shell hooks), deterministic `anvil.lock`, SHA-256 verification, and safe TAR/ZIP extraction | [Anvil Manual](docs/ANVIL.md) |

---

## Quick Start

```bash
# Build the toolchain (pure Rust std, zero crates.io dependencies)
cargo build --release --bin billet --bin anvil -j 2

# Create and run a new Billet project with Anvil
anvil new hello_billet
cd hello_billet
anvil run
anvil test
```

### Example: Using `bltL` Standard Library & Safe Sub-Slicing

```billet
use std.io
use std.math
use std.str

proc main() : i32 {
    val clamped: i64 = math.clamp(120, 0, 100)
    var buf: byte[32] = zero
    val n: u64 = str.format_i64(clamped, buf) catch e {
        ret 1
    }
    io.println(buf[0..n])
    ret 0
}
```

### Example: Native C FFI (`extern "C"`) & Building a Shared Library

```bash
# Compile Billet runtime library into a native DLL (Windows) or .so (Linux)
billet build --target win64 --emit shared -O2 lib/runtime/billet_rt.blt -o billet_rt.dll
billet build --target linux-x64 --emit shared -O2 lib/runtime/billet_rt.blt -o libbillet_rt.so
```

---

## Security & Cleanroom Guarantees

- **Zero `unsafe` in Toolchain**: `#![forbid(unsafe_code)]` across every crate in the workspace.
- **Zero External Dependencies**: 100% pure Rust `std` — zero `crates.io` supply-chain surface.
- **Zero Panics**: Enforced via `cargo xtask audit` and Clippy `-D warnings` (`unwrap_used`, `expect_used`, `indexing_slicing`).
- **Binary Hardening**: Win64 `DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT | TERMINAL_SERVER_AWARE` + valid SEH `.pdata`/`.xdata`; Linux `ET_DYN` PIE + non-executable `PT_GNU_STACK` + strict W^X.
- **Supply-Chain Hardening**: `anvil` rejects `post_install`/shell hooks, path traversal, symlinks/hardlinks in archives, zip-slip/tar-slip, and verifies SHA-256 digests.

See [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) and [SECURITY.md](SECURITY.md) for full details.

---

## Documentation

- [Getting Started](docs/GETTING_STARTED.md)
- [`bltL` Interface Format](docs/bltL.md)
- [`Anvil` Package Manager](docs/ANVIL.md)
- [Standard Library (`lib/std/`)](docs/STDLIB.md)
- [C FFI & Shared Libraries](docs/FFI.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Compiler Architecture](docs/ARCHITECTURE.md)
- [Language Specification](docs/SPEC.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
