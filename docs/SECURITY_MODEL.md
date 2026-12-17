# Billet Security Model

Billet checks safe code at compile time and emits runtime checks for dynamic bounds. Native programs run with the permissions of the invoking user. Use OS isolation to run untrusted programs.

## 1. Toolchain Cleanroom Invariants

- `#![forbid(unsafe_code)]` across every Rust crate in the workspace.
- Zero external `crates.io` dependencies (`std`-only).
- Source checks for panic-prone constructs in production code run in `cargo xtask audit` and Clippy with `-D warnings`.
- Exhaustive Sema AST walkers (zero `_ =>` catch-all wildcards).

## 2. Language Memory Safety

- **Bounds Checking**: All array/slice indexing (`a[i]`) and sub-slicing (`a[start..end]`) emit runtime bounds checks that trap cleanly (exit code 101) on out-of-bounds access.
- **Escape Analysis (`E0216`)**: Local arrays and sub-slices of local arrays cannot escape their defining function via return values, caller-escaping `mut T[]`/`T*` parameters, or compound struct/array/call expressions.
- **Explicit `raw` Quarantine (`E0205`)**: Pointer dereference, pointer arithmetic, and `extern "C"` FFI calls are restricted to `raw { ... }` blocks or `raw proc`.
- **Bounded OS Path Buffers**: `sys.fs` copies `byte[]` paths into a bounded 4096-byte stack NUL-terminated buffer and rejects embedded `\0` or length `>= 4096` with `FsErr.InvalidPath` before invoking any OS API.

### Limits and trust boundaries

- The parser applies its 96-level nesting limit to recursive syntax and operator chains (`E0102`). Postfix types retain the separate 256-level type limit (`E0204`).
- The escape checker conservatively assumes that a procedure accepting reference-bearing mutable storage may store another reference argument there. This includes arrays borrowed as mutable slices. A call may therefore lead to `E0216` even if the implementation happens to avoid the write.
- The IR verifier checks entry and procedure IDs, virtual register bounds, stack slot layout, scalar cast widths and result contracts before optimization or execution.
- The reference interpreter charges instructions and block terminators against the step budget. It limits live guest stack data to 64 MiB across up to 262,144 slots, and combined guest stdout and stderr to 16 MiB. Runtime trap diagnostics are separate. Returned frames release their buffers without reusing allocation IDs. Dynamic memory copies retain pointer tags.
- These limits apply to guest resources in the interpreter. They do not bound total host memory, wall time, compiler resources or native execution. Host file and environment access are disabled by default in the interpreter. Review `raw` code, foreign libraries and calls to OS services separately.

## 3. Binary & Supply-Chain Hardening

- **Windows PE32+**: `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE`, 100% RIP-relative ASLR, valid Win64 SEH `.pdata`/`.xdata`, and `___chkstk_ms` stack probing for frames `>= 4096` bytes.
- **Linux ELF64**: `ET_DYN` PIE, non-executable `PT_GNU_STACK`, and strict W^X enforcement across all `PT_LOAD` segments (both static-PIE and dynamic `.plt`/`.so` binaries).
- **Anvil Package Manager**: Anvil checks managed paths, rejects archive traversal and links, and records SHA-256 digests in `anvil.seal`. Keep the project directory under trusted control during operations. Path checks cannot prevent concurrent replacement by another writer.
