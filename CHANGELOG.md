# Changelog

All notable changes to Billet will be documented in this file.

## [0.1.3] - 2026-12-14

### Added — 6-Layer Automated Verification & Bug-Hunting Engine
- **Layer 1 — Poisoned IR Interpreter (`crates/billet_ir/src/interp.rs`)**: Per-byte `init: Vec<bool>` tracking on every stack/local slot (`InterpError::UninitRead` on uninitialized reads, with padding-preserving `Memcpy`), pointer provenance tracking (`InterpError::PointerLeak` on printing pointer addresses), narrow signed division overflow guards, and `CVTT*2SI` parity (`i64::MIN` on `NaN`/`Inf`/out-of-range float-to-signed-int casts). Immediately caught and eliminated an uninitialized stack-padding leak in `ErrorUnion` `ret`/`trap` lowering.
- **Layer 2 — Full-Grammar Fuzzer, Metamorphic Testing & Negative Security Fuzzer (`xtask/src/fuzz.rs`)**: Expanded Mini-Csmith generator covering `cmp` (negative patterns, expressions), `catch`, `rep x in ...`, `at_ret`, `ArrayLit`, `Index`, `Cast`, `ld.vol`/`st.vol`, `flag`, `struct` (1–32B), `f32`/`f64` (`NaN`/`Inf` casts + scientific notation), zero-sized structs/arrays, and raw pointer `==`/`!=`. Added semantics-preserving metamorphic equivalence tests (`at_ret`, dead `if false`, `cmp` wrappers, `proc main() : void` exit code 0) and a 14-case automated negative security fuzzer.
- **Layer 3 — LLVM Coverage Helper (`cargo xtask coverage`)**: Added `xtask/src/cov.rs` to run coverage instrumentation (`RUSTFLAGS="-C instrument-coverage"`) when `llvm-profdata`/`llvm-cov` are installed, or print setup instructions gracefully.
- **Layer 4 — Strict Binary Verifier (`xtask/src/verify_bin.rs`)**: Removed silent 1-byte fallback in Win64 prolog verification (fails hard on any unknown opcode); verifies 100% `.pdata` coverage for every non-leaf `.text` symbol (all user procs + all non-leaf `__billet_*` runtime helpers); verifies Linux ELF64 outputs are static-PIE `ET_DYN` (`e_type == 3`, `BASE_VADDR == 0`, `PT_GNU_STACK` `PF_R | PF_W`, `W^X`).
- **Layer 5 — Expanded Static Invariant Audit & Regression Suite (`xtask/src/audit.rs`, `tests/fail/v013_*.blt`, `tests/pass/v013_hardening.blt`)**: Extended `xtask audit` to ban fail-open `.unwrap_or(0)` in `billet_ir/src/lower/`, `billet_ir/src/opt.rs`, and `billet_sema/src/ty.rs`, `saturating_add` in `codegen_x64`/`linker`, and `unreachable!()` in `billet_ir/src/lower/`. Added 16 new negative regression tests, `tests/pass/v013_hardening.blt`, and dedicated CLI security unit tests.
- **Layer 6 — Cross-Platform Deterministic CI (`.github/workflows/ci.yml`)**: Added deterministic dual-build SHA-256 verification for both `win64` PE32+ and `linux-x64` ELF64 on `[windows-latest, ubuntu-latest]` alongside `fmt`, `clippy -D warnings`, `test`, `audit`, `verify-bin`, and `fuzz --seeds 200`.

### Fixed — 35 Hardening & Soundness Fixes
- **CI & Workspace (Items 1–2)**: Fixed Linux unused-import warning on `Command` in `xtask/src/verify_bin.rs` (`#[cfg(windows)]`); removed unused `repository` field from workspace `Cargo.toml`.
- **ABI, Codegen & Linker (Items 3, 13, 20, 21, 28, 35)**: Zeroed `EAX` on `Terminator::Ret(None)` in `proc main() : void`; converted `allocate_regs` to checked arithmetic returning `Result`; emitted Win64 `.pdata` unwind metadata for every non-leaf runtime helper (`_start`, `__billet_os_exit`, `__billet_trap_*`, `__billet_mem_zero`, `__billet_mem_copy`); enabled `normalize_narrow_ret` on both `Win64` and `LinuxX64`; switched Linux ELF64 backend to static-PIE `ET_DYN` (`BASE_VADDR = 0`); guarded `emit_memmove_body` overlap check against pointer wraparound; generalized signed-div overflow trap message for narrow types.
- **Type System, Memory Safety & Control Flow (Items 5–11, 14–19, 26, 29, 33)**: Rejected non-diverging `void` `catch` handlers on non-`void` ok types; restricted safe casts to scalar-to-scalar and `ld.vol`/`st.vol` to 1/2/4/8B scalars; enforced `cmp` arm type compatibility, duplicate arm detection (`E0208`), range checks, and exhaustiveness in return analysis; added flow-sensitive union join of stack/RO-slice taint across `if`/`rep`/`cmp`, `rep x in` bindings, field/index assignments, `trap` expressions, and `ArrayLit`/`Index`/`StructLit`; range-checked integer literals and `-IntLit`; capped array lengths (`<= 1 << 24`) and validated all deferred array/union layouts via `checked_abi_of`; marked all cycle members in `dfs_cycle`; banned `void` locals; traversed `CmpExpr`/`Catch` in `stmt_contains_break`; assigned `flag` variant tags post-dedup.
- **Frontend, IR Lowering & Optimizer (Items 4, 22–25, 30–32, 34, 35)**: Fixed raw pointer `==`/`!=` lowering; used `TrapAbort` on `cmp` expression fallthrough; added `lowering_defer` re-entrancy guard; eliminated silent `Memcpy` skips, `unreachable!()`, and `.unwrap_or(0)` in lowering and optimizer; evaluated receiver side effects on `arr.len`; handled zero-sized structs/arrays cleanly in `ForIn`, indexing, and `ArrayLit`; zeroed `ErrorUnion` slots before storing tag/payload to eliminate stack-padding leaks; supported negative integer `cmp` patterns (`Pattern::IntLit(i128)`), scientific float notation (`1e12`, `1.5e-4`, `2E+3`), and safe `\x` escape recovery; normalized narrow-width ops in `fold_binop`, made `resolve_copy` cycle-safe without a 16-step cap, and saved/restored `cur_trap_loc` across nested expressions.
- **CLI Security & Reliability (Items 12, 27)**: Validated all CLI paths against UNC, DeviceNS, control chars, `..`, and NTFS ADS; added RAII `TempFileGuard` cleanup and Windows exit-code `> 255` preservation in `billet run`; hardened `write_file_atomic` with `sync_all()` and backup-swap replacement.

### Planned for v0.2
- Interprocedural `.rdata` read-only slice provenance tracking across procedure parameter copies.
- Interprocedural stack escape analysis across helper calls returning parameter slices (e.g., `id(local)`).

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
