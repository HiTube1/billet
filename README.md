# Billet

[![CI](https://img.shields.io/github/actions/workflow/status/HiTube1/billet/ci.yml?label=CI)](https://github.com/HiTube1/billet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.97%2B%20std--only-orange.svg)](Cargo.toml)
[![Targets](https://img.shields.io/badge/Targets-Win64%20PE32%2B%20%7C%20Linux%20ELF64-green.svg)](docs/SPEC.md)

**Billet** (`.blt`) is a standalone, zero-dependency systems programming language and native x86-64 compiler written in pure Rust (`std` only — zero `crates.io` dependencies, zero LLVM, zero `clang`/`gcc`/`link.exe`).

Billet pairs **memory-safe high-level ergonomics** (`val`/`var`, exact-width integers, SSE2 `f32`/`f64`, bounds-checked fat slices `T[]`, explicit error unions `T!E` with `trap`/`catch`, LIFO `at_ret`) with **explicit low-level hardware control** (`raw { ... }`, pointer arithmetic, `ld.vol`/`st.vol` volatile MMIO, `@size_of`/`@align_of`) in one clean block-structured syntax.

## Implementation Status

### Implemented in v0.1.5+155
- **Type-level `.rdata` & slice mutability (`T[]` vs `mut T[]`)**: Read-only slices `T[]` (string literals, immutable views, `val T[N]` coercions) and mutable slices `mut T[]` (only constructible from mutable `var T[N]` or another `mut T[]`) are distinct types. `mut T[]` implicitly coerces to `T[]`, while `T[]` and `val T[N]` never coerce to `mut T[]` (`E0217`). Mutating slice elements (`s[i] = ...`) and mutating intrinsics (`mem.copy` dst, `mem.zero`, `io.read`, `io.clear`) require `mut T[]`, eliminating `.rdata` `SIGSEGV` and `val`-immutability bypasses by construction across loops, `at_ret`, structs, and nested slices.
- **Fixed-point, alias-aware stack-escape analysis (`E0216`)**: 2-phase monotonic fixed-point analysis tracks pointer/slice backing locals across loop backedges (`rep`), `at_ret`, and slice/pointer aliasing (`var ps: mut i64*[] = out; ps[0] = &x; ret out[0]`) with zero wildcard AST matches.
- **Core language & memory safety**: `val`/`var`, `bool` (canonical `0`/`1`), `byte`/`u8`/`i8`/`u16`/`i16`/`u32`/`i32`/`u64`/`i64`, hardware SSE2 `f32`/`f64` with saturating float-to-unsigned casts, `data` structs, non-empty `flag` enums (`E0221`), fixed arrays `T[N]`, error unions `T!E` (`trap`/`catch`), LIFO `at_ret` with pre-defer aggregate tail snapshotting in `cmp`/`catch` blocks, single-gate `void`/const checks (`E0207`), exhaustive definite-return & `break` control-flow analysis (`E0219`), `cmp` exhaustiveness, and `raw` pointer/MMIO blocks.
- **Native x86-64 backend, linkers & CLI**: Linear Scan register allocation with loop-backedge liveness, cycle-safe SSA block-parameter moves, native XMM float calling convention (`XMM0..XMM3` Win64 / `XMM0..XMM7` SysV), `memmove`-safe `mem.copy`, deterministic Windows PE32+ `.exe` (`kernel32.dll` only, jump-free prologs, out-of-line `__billet_chkstk`, SEH-verified `.pdata`/`.xdata` `UNWIND_INFO` v1, ASLR + NX), static-PIE Linux ELF64 (`ET_DYN`, `PT_GNU_STACK`, strict `W^X`, zero `libc`), symlink/reparse-checked `billet test` with RAII temp cleanup, Unix signal propagation (`128 + sig`) in `billet run`, and single-error UTF-8 char literal recovery (`E0007`).
- **Verification engine & diagnostics**: Source-location runtime traps (`billet runtime trap at file.blt:line: reason`), poisoned IR interpreter with per-byte `init` & pointer-provenance tracking (`Interp == -O0 == -O2` differential oracle), Cartesian grammar-matrix & adversarial aliasing/ABI/UTF-8 fuzzers with automatic delta-shrinking, `cargo xtask audit`, `cargo xtask verify-bin`, `cargo xtask fuzz`, and `--emit-tokens`/`--emit-ast`/`--emit-ir`/`--emit-asm`.

### Planned for v0.2
- Optional types (`T?` with `some`/`none` constructors and `?` unwrapping) — currently rejected with `E0215`.
- User-defined multi-file module imports and package manager (`billet.toml`).
- Arena `zone` allocators with lexical escape analysis.
- DWARF / PDB debug symbols and ARM64 backend.

## Quick Example

```text
inc sys.io

flag ParseErr { Overflow, BadToken }

proc parse_port(text: byte[]) : u16!ParseErr {
    var acc: u32 = 0
    rep b in text {
        if b < '0' || b > '9' { trap ParseErr.BadToken }
        acc = acc * 10 + u32(b - '0')
        if acc > 65535 { trap ParseErr.Overflow }
    }
    ret u16(acc)
}

proc main() : i32 {
    var buf: byte[64] = zero
    at_ret io.clear(buf)

    val port = parse_port("8080") catch e {
        cmp e {
            ParseErr.Overflow : 80
            ParseErr.BadToken : 0
        }
    }

    io.out("port = ", port)
    ret 0
}
```

## Cross-Platform Native Targets

Any host (Windows, Ubuntu, Arch Linux) compiles `.blt` directly to both targets with deterministic byte-for-byte output:

| Target Flag | Binary Format | Runtime Dependencies | Calling Convention |
|---|---|---|---|
| `--target win64` | Windows x86-64 PE32+ `.exe` | `kernel32.dll` only | Microsoft x64 (`RCX, RDX, R8, R9` + 32B shadow + `.pdata`/`.xdata`) |
| `--target linux-x64` | Static Linux x86-64 ELF64 (`ET_EXEC`) | None (direct `syscall`, zero `glibc`/`libc`) | System V AMD64 (`RDI, RSI, RDX, RCX, R8, R9`) |

## Quickstart

```sh
# Build the compiler (pure Rust std, zero external crates)
cargo build --release -j 2

# Check syntax and types (with optional compiler debugger dumps)
billet check examples/port_parser.blt
billet check --emit-ir --emit-asm examples/float_sse2.blt

# Compile and run natively
billet run examples/port_parser.blt

# Cross-compile to standalone Windows PE32+ and static Linux ELF64
billet build --target win64 -O2 -o port_parser.exe examples/port_parser.blt
billet build --target linux-x64 -O2 -o port_parser examples/port_parser.blt

# Run full CI suite and cleanroom policy audit
cargo xtask ci
cargo xtask audit
```

## Documentation

- [Language & ABI Specification](docs/SPEC.md)
- [Compiler Architecture](docs/ARCHITECTURE.md)
- [Changelog](CHANGELOG.md)
