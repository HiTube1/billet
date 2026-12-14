# Billet

[![CI](https://img.shields.io/github/actions/workflow/status/HiTube1/billet/ci.yml?label=CI)](https://github.com/HiTube1/billet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.97%2B%20std--only-orange.svg)](Cargo.toml)
[![Targets](https://img.shields.io/badge/Targets-Win64%20PE32%2B%20%7C%20Linux%20ELF64-green.svg)](docs/SPEC.md)

**Billet** (`.blt`) is a standalone, zero-dependency systems programming language and native x86-64 compiler written in pure Rust (`std` only — zero `crates.io` dependencies, zero LLVM, zero `clang`/`gcc`/`link.exe`).

Billet pairs **memory-safe high-level ergonomics** (`val`/`var`, bounds-checked fat slices `T[]`, optionals `T?`, explicit error unions `T!E` with `trap`/`catch`, LIFO `at_ret`, arena `zone`s) with **explicit low-level hardware control** (`raw { ... }`, pointer arithmetic, `ld.vol`/`st.vol` volatile MMIO, `@size_of`/`@align_of`) in one clean block-structured syntax.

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
| `--target win64` | Windows x86-64 PE32+ `.exe` | `kernel32.dll` only | Microsoft x64 (`RCX, RDX, R8, R9` + 32B shadow + `.pdata`) |
| `--target linux-x64` | Static Linux x86-64 ELF64 (`ET_EXEC`) | None (direct `syscall`, zero `glibc`/`libc`) | System V AMD64 (`RDI, RSI, RDX, RCX, R8, R9`) |

## Quickstart

```sh
# Build the compiler (pure Rust std, zero external crates)
cargo build --release -j 2

# Check syntax and types
billet check examples/port_parser.blt

# Compile and run natively
billet run examples/port_parser.blt

# Cross-compile to standalone Windows PE32+ and static Linux ELF64
billet build --target win64 -O2 -o port_parser.exe examples/port_parser.blt
billet build --target linux-x64 -O2 -o port_parser examples/port_parser.blt

# Run compiler test suite
cargo xtask ci
```

## Documentation

- [Language & ABI Specification](docs/SPEC.md)
- [Compiler Architecture](docs/ARCHITECTURE.md)
- [Changelog](CHANGELOG.md)
