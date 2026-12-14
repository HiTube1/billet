# Changelog

All notable changes to Billet will be documented in this file.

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
