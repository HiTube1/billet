# Billet Security Model

Billet is engineered from the ground up as a cleanroom, memory-safe-by-default systems toolchain.

## 1. Toolchain Cleanroom Invariants

- `#![forbid(unsafe_code)]` across every Rust crate in the workspace.
- Zero external `crates.io` dependencies (`std`-only).
- Zero panics in production paths (audited by `cargo xtask audit` and Clippy `-D warnings`).
- Exhaustive Sema AST walkers (zero `_ =>` catch-all wildcards).

## 2. Language Memory Safety

- **Bounds Checking**: All array/slice indexing (`a[i]`) and sub-slicing (`a[start..end]`) emit runtime bounds checks that trap cleanly (exit code 101) on out-of-bounds access.
- **Escape Analysis (`E0216`)**: Local arrays and sub-slices of local arrays cannot escape their defining function via return values, caller-escaping `mut T[]`/`T*` parameters, or compound struct/array/call expressions.
- **Explicit `raw` Quarantine (`E0205`)**: Pointer dereference, pointer arithmetic, and `extern "C"` FFI calls are restricted to `raw { ... }` blocks or `raw proc`.
- **Bounded OS Path Buffers**: `sys.fs` copies `byte[]` paths into a bounded 4096-byte stack NUL-terminated buffer and rejects embedded `\0` or length `>= 4096` with `FsErr.InvalidPath` before invoking any OS API.

## 3. Binary & Supply-Chain Hardening

- **Windows PE32+**: `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE`, 100% RIP-relative ASLR, valid Win64 SEH `.pdata`/`.xdata`, and `___chkstk_ms` stack probing for frames `>= 4096` bytes.
- **Linux ELF64**: `ET_DYN` PIE, non-executable `PT_GNU_STACK`, and strict W^X enforcement across all `PT_LOAD` segments (both static-PIE and dynamic `.plt`/`.so` binaries).
- **Anvil Package Manager**: Strict `safe_path` confinement, zero install/build shell hooks, deterministic SHA-256 `anvil.lock`, and zip-slip/tar-slip/symlink-proof archive extraction.
