# Changelog

All notable changes to Billet will be documented in this file.

## [0.1.2] - 2026-12-14

### Added — Self-Defending Verification Engine
- **Strict reference IR interpreter & differential oracle (`crates/billet_ir/src/interp.rs`)**: Pure-`std` interpreter enforcing per-slot bounds, read-only `.rdata`, use-after-return detection, exact narrow-integer widths, IEEE-754 floats, and `file:line` trap diagnostics; verifies exact `(exit_code, stdout, stderr)` equality across `Interp == Native -O0 == Native -O2`.
- **Pure-Rust in-process fuzzer & Mini-Csmith (`cargo xtask fuzz [--seed N] [--iters N]`)**: Deterministic `SplitMix64` mutation fuzzer + typed random Billet program generator (1–10 mixed scalar/float/struct parameters, nested `if`/`else`, `rep`, `cmp`, `at_ret`, `trap`/`catch`, narrow ints, SSE2 floats, arrays/slices) verified against the native differential oracle.
- **`verify_ir` v2 & binary verifier (`cargo xtask verify-bin`)**: Cooper–Harvey–Kennedy CFG dominator verification + intra-block def-before-use, call signature and load/store width checks; full PE32+ (ASLR/DEP, zero `Abs64` relocs, `.pdata`/`UNWIND_INFO` v1 canonical order, jump-free Win64 prologs, Windows SEH `RtlLookupFunctionEntry` check) and ELF64 (`W^X`, `PT_GNU_STACK`) verifier.
- **Hardened `cargo xtask audit`**: Brace-tracked `#[cfg(test)]` exclusion, string-literal-aware comment stripping, ban on fail-open `.unwrap_or(...)` in `codegen_x64`/`linker`/`lexer`, and active `E0xxx` negative-test coverage check.
- **Negative safety matrix (`tests/fail/*.blt`) & source-location traps**: 35+ `// expect-error: E0xxx` tests wired into `cargo test` and `xtask ci`; runtime traps now report `billet runtime trap at <file>:<line>: <reason>`.

### Fixed — Memory Safety, Type System, ABI, Runtime & CI Hardening
- **Memory safety (`billet_sema`)**: Conservative stack escape analysis (`E0216`), read-only `.rdata` string-slice provenance (`E0217`), `val`/RO mutability enforcement on `io.clear`/`io.read`/`mem.zero`/`mem.copy` (`E0212`/`E0217`), `&rvalue` rejection (`E0218`).
- **Type & control-flow soundness (`billet_sema`)**: Centralized type capability helpers (`is_numeric`, `is_signed_int`, `is_ordered`, `is_equatable`, `is_printable`); rejected non-numeric binary ops, unprintable `io.out` aggregates, aggregate `==`/`<` address comparisons, float `%=/<<=/&=` compound assigns, unsigned unary `-`, `trap` inside `at_ret` (`E0209`), missing returns (`E0219`), duplicate parameters/struct fields (`E0202`), invalid `main` signatures (`E0220`), `flag > 65536` variants (`E0221`), and checked array/struct size overflows (`E0203`).
- **IR, optimizer & codegen (`billet_ir`, `billet_codegen_x64`)**: Canonical `bool(x) -> x != 0` normalization; width-aware `IrOp::Unary` folding; cycle-safe parallel moves for SSA block parameters; narrow signed division overflow traps (`i8`/`i16`/`i32`/`i64::MIN / -1`); saturating `F32ToUInt`/`F64ToUInt` casts; scientific/decimal `__billet_write_float` avoiding `cvttsd2si` overflow (`1e20`, `1e-10`, `-0.0`, `Inf`, `NaN`); Linux `EINTR`/partial-write I/O loop and Win64 `<= 0x7FFF_FFFF` chunked `WriteFile`/`ReadFile` `BOOL` check; `memmove`-safe overlapping `__billet_mem_copy`; out-of-line `__billet_chkstk` and canonical jump-free Win64 prolog `UNWIND_INFO`; XMM float calling convention (`XMM0..XMM3` Win64 positional / `XMM0..XMM7` SysV, return in `XMM0`); split `codegen_x64` and `runtime` into focused `<= 450 LOC` submodules; removed fail-open `.unwrap_or` in backend/linker/lexer.
- **Parser, linker, CLI, diagnostics & CI**: Lowered `MAX_PARSE_DEPTH` to `96` to prevent Windows 1 MiB stack overflows before `E0102`; allowed `.zero` after `.` so `mem.zero(...)` parses cleanly; added ELF64 `PT_GNU_STACK` (`PF_R | PF_W`); fixed UTF-8/Cyrillic diagnostic column alignment; hardened `validate_cli_path` against `..` and NTFS ADS `:` in absolute paths; made CLI stdout `BrokenPipe`-safe; fixed Windows smoke test output paths in `.github/workflows/ci.yml`.

## [0.1.1] - 2026-12-14

### Fixed
- **Narrow integer width semantics (`u8`/`i8`/`u16`/`i16`/`u32`/`i32`)**: Added bit-width tracking (`width: u8`) to IR binary operations, width-normalized arithmetic/comparisons/casts in IR lowering and constant folding, ensuring identical wrapping and sign-extension behavior at `-O0` and `-O2`.
- **SSE2 hardware floating-point (`f32`/`f64`)**: Replaced integer placeholders with real SSE2 scalar instructions (`addsd`/`subsd`/`mulsd`/`divsd`/`ucomisd`, `addss`/`subss`/`mulss`/`divss`/`ucomiss`, `cvtsi2sd`/`cvttsd2si`/`cvtss2sd`/`cvtsd2ss`), IEEE-754 `NaN` comparison semantics (`NaN == NaN` is `false`, `NaN != NaN` is `true`), and decimal float formatting in `io.out`.
- **Variable shift bounds trap**: Guarded all `<<` and `>>` operations against shift counts `>= bit_width` (`8/16/32/64`), trapping cleanly instead of silently masking modulo 64.
- **Win64 `_chkstk` final page probe**: Emitted mandatory `test [rsp], rax` after the final `sub rsp, rax`, fixing exact 4096-byte stack frames on Windows.
- **Win64 `UNWIND_INFO` v1 compliance**: Recorded exact prolog unwind operations (`UWOP_PUSH_NONVOL`, `UWOP_SET_FPREG`, `UWOP_ALLOC_SMALL`, `UWOP_ALLOC_LARGE`) in reverse prolog order with 4-byte padded `UNWIND_CODE[]` arrays in `.xdata`.
- **Linear Scan loop-backedge liveness**: Added fixpoint interval extension across CFG backedges in `billet_codegen_x64::regalloc`, preventing register clobbering across loops.
- **Win32 `WriteFile` short-write loop**: Added loop handling for partial writes in `sys.io`.
- **Sema safety & honesty**: Enforced `raw` gate on casts to raw pointers, rejected bitwise/shift/remainder operators on floats (`E0207`), and rejected unconstructible `T?` optional types (`E0215`, planned for v0.2).
- **CLI temp-file TOCTOU hardening**: Switched `billet run`, `billet test`, and atomic writes to `OpenOptions::create_new(true)` with PID + high-resolution nonce.
- **Linux release packaging**: Switched GitHub Actions Linux release target to static `x86_64-unknown-linux-musl`.

### Added
- **Built-in compiler debugger**: `--emit-tokens`, `--emit-ast`, `--emit-ir`, and `--emit-asm` flags on `billet check` and `billet build`.
- **Descriptive runtime trap diagnostics**: Distinct stderr messages before exit code `101` for division by zero, `i64::MIN / -1` overflow, slice out-of-bounds, and shift count out-of-range.
- **`cargo xtask audit`**: Automated cleanroom policy checker (0 `unsafe`, 0 `todo!`/`unimplemented!`, 0 non-test `.unwrap()`, 0 external `crates.io` dependencies).
- **Linker security invariants**: Explicit PE32+ ASLR RIP-relative-only verification and ELF64 strict `W^X` (`PT_LOAD` never `RWX`) verification.
- **Example & regression suite**: Added `examples/float_sse2.blt` and E2E tests for narrow ints, SSE2 floats/`NaN`, all 4 runtime traps, `io.out` edge cases (`i64::MIN`, `u64::MAX`, `0`, `""`), `4096`/`8192`/`16384`-byte `_chkstk` frames, and `--emit-*` flags.
- **Modularization**: Split `billet_sema` and `billet_ir::lower` into focused submodules.

## [0.1.0] - 2026-12-14

### Added
- Complete standalone, zero-dependency cleanroom Rust compiler workspace (`billet`).
- Lexical analyzer (`billet_lexer`) with NUL rejection, nested block comments, strict escape validation, and checked integer literal parsing.
- Resilient Pratt parser (`billet_parser`) with SoA AST arenas (`billet_ast`), 4-byte `NonZeroU32` niche handles, and recursion depth limit (`MAX_PARSE_DEPTH = 256`).
- Semantic analyzer (`billet_sema`) with lexical `ScopeStack`, explicit bit-width types, `AbiClass`, `raw` safety gate, 3-color cycle DFS, and `cmp` exhaustiveness checking.
- Block-parameter SSA IR (`billet_ir`) with mandatory `VerifiedIr` typestate verifier, LIFO `at_ret` lowering after `ret` evaluation, bounds-checked slicing, `trap`/`catch`, and sound `-O2` optimizer.
- Native x86-64 backend (`billet_codegen_x64`) with Linear Scan register allocation, safe ModRM/SIB encoding, Win64 `_chkstk` & `.pdata`/`.xdata` unwind metadata, and zero-CRT `sys.io`/`sys.mem`/`sys.os`/`ld.vol`/`st.vol` intrinsics.
- Deterministic native binary linkers (`billet_linker`) emitting standalone Windows x86-64 PE32+ `.exe` (importing only `kernel32.dll`) and static standalone Linux x86-64 ELF64 (`ET_EXEC`, zero `libc` dependency).
- CLI driver (`billet_cli`) supporting `build`, `run`, `check`, `test`, `--version`, and `--target win64|linux-x64` with `SafeRelPath` hardening and atomic output writes.
