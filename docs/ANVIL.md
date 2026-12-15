<p align="center">
  <img src="../assets/anvil-banner.png" alt="Anvil Package Manager" width="100%" />
</p>

<p align="center">
  <img src="../assets/anvil-icon.png" alt="Anvil Icon" width="84" />
</p>

# `Anvil` — Official Billet Package Manager & Build Tool

`anvil` is Billet's zero-dependency, security-hardened package manager and project runner written in pure Rust `std` (`#![forbid(unsafe_code)]`).

## Commands

| Command | Description |
| --- | --- |
| `anvil new <name> [--lib\|--shared]` | Scaffold a new binary, `bltL` library, or shared `.dll`/`.so` project |
| `anvil init [--lib\|--shared]` | Initialize `billet.toml` in the current directory |
| `anvil add <name> --path <dir> [--sha256 <hex>]` | Vendor a local dependency into `libs/<name>/` and lock its SHA-256 |
| `anvil add <name> --archive <file> [--sha256 <hex>]` | Safely extract a `.tar` or stored `.zip` package with zip-slip/tar-slip guards |
| `anvil remove <name>` | Remove a dependency from `billet.toml`, `anvil.lock`, and `libs/` |
| `anvil check` | Typecheck the project with all include paths |
| `anvil build [-O0\|-O2\|--release] [--target <win64\|linux-x64>]` | Build into `target/` (auto-emits `.dll`/`.so` for `kind = "shared"`) |
| `anvil run [-- <args...>]` | Build and execute binary targets |
| `anvil test` | Run all `tests/*.blt` test suites |
| `anvil pkg [-o <out.tar>]` | Create a deterministic USTAR `.tar` archive and print its SHA-256 |

## `billet.toml` Format

```toml
[package]
name = "hello_app"
version = "0.1.0"
kind = "bin"
entry = "src/main.blt"

[build]
opt = "O2"

[dependencies]
geom = { path = "libs/geom", sha256 = "..." }
```

## Supply-Chain Security Invariants

- **Zero Arbitrary Code Execution**: `billet.toml` explicitly forbids `post_install`, `pre_install`, `build_script`, `hook`, `exec`, `cmd`, and `shell` keys/sections.
- **Path Confinement**: Rejects `..`, NUL/control characters, UNC/device namespaces, Windows reserved names (`CON`, `NUL`, `COM1..9`, etc.), and escaping symlinks.
- **Archive Safety**: Rejects tar-slip/zip-slip, symlinks/hardlinks inside archives, files `> 16 MiB`, archives `> 64 MiB`, and `> 4096` entries.
- **Cryptographic Integrity**: Pure-`std` FIPS 180-4 SHA-256 verification on archives and deterministic `anvil.lock` digests.
