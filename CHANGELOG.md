# Changelog

All notable changes to Billet will be documented in this file.

## [0.2.4] - 2026-12-17 (Nearly Stable)

### Additional safety checks
- Track local references written through mutable output arguments, including aliases and implicit array-to-slice conversions.
- Apply the parser nesting limit to operator chains, postfix types and else-if chains.
- Validate IR identifiers, slot alignment, cast widths, entry-block parameters and results of void calls.
- Charge control transfers against the interpreter step budget. Bound guest stack and output, reclaim expired frames, and preserve pointer tags across dynamic copies. See [interpreter limits](docs/SECURITY_MODEL.md#limits-and-trust-boundaries).

### Compiler and modules
- Accept the full u64 literal range for explicit f32 and f64 casts (#1).
- Skip a leading UTF-8 BOM in sources and interfaces while preserving byte offsets and visible columns (#8).
- Reject chained error unions (#12), refresh E0215 for optional types (#13) and diagnose overflowing f32 literals in values and constants (#15).
- Compare constant initializers across interfaces and implementations (#6) and diagnose undeclared exported constants, data and flags (#7).
- Validate both path separators, device names and trailing dots or spaces on every host (#20).

### Runtime and interpreter
- Return IoError on Win64 environment and working directory allocation failures (#2).
- Check memory lengths and clear validated regions in place in the interpreter (#17).
- Retry interrupted Linux openat calls in filesystem and procfs helpers (#18).

### Anvil
- Reject duplicate manifest sections, options and dependency fields (#9). Accept UTF-8 BOMs in manifests and seals (#10).
- Require one leading seal header and unique fields per dependency (#11).
- Include directories in the tar entry limit (#14), reject links in managed dependency and output paths (#16) and accept hidden POSIX paths (#19).

### Verification and packaging
- Reject incomplete SDK archives, unexpected links, unreadable source trees and missing release assets. Require both Billet and Anvil in the SDK bin directory.
- Build a Linux shared library for the large environment gate and run a multi-chunk probe on Linux (#3).
- Audit individual syscall retries and exercise Bash prefix and checksum validation. Reject duplicate checksum matches (#4).
- Check all xtask sources for silent skips and empty gates. Report failed test setup, corpus reads, compilation and linking (#5).

> [!CAUTION]
> Versions below are unstable except for the legacy `v0.1.5.848`. The notes describe each release at the time it shipped.

## [0.2.3] - 2026-12-15 (Unstable)

### Audited Cleanroom Release — 20 Confirmed Bug Fixes (`#1–#20`) & 50 New `xtask` Verification Algorithms (`#52–#101`)
- **Security & Supply Chain (`#1, #2, #3`):**
  - Added strict `validate_version` in `anvil/src/manifest.rs` and `confine_under_root` in `anvil pkg` preventing path traversal via `manifest.version`.
  - Added `allow_host_env: bool` (default `false`) to `billet_ir::interp::InterpConfig`, isolating `os.args_count`, `os.arg`, `os.env`, and `os.cwd` in sandboxed IR interpretation.
  - Hardened `packaging/linux/install.sh` to reject `\`/`<`/`>` in `validate_prefix` and re-validate `PREFIX` before writing shell RC `PATH_BLOCK`.
- **Compiler, Semantics, `bltL` & Stdlib (`#4, #5, #6, #7, #8`):**
  - Added raw `io.write_raw` / `io.err_raw` intrinsics for `sys.io.write_stdout` / `write_stderr` so `std.io.println` and `std.io.eprintln` emit exact single-newline bytes (`b"A\n"` instead of `b"A\n\n\n"`).
  - Enforced `dep_alias_owners` collision checks inside `bltl` dependencies (`E0220`).
  - Fixed explicit integer literal casts (`u8(256)`, `i64(18446744073709551615)`) in `billet_sema` using natural literal type before `IrOp::Cast`.
  - Rejected `void!E` in `data` fields, `proc` parameters, locals, arrays, and slices while preserving `-> void!E` return types.
  - Synchronized `anvil/src/safe_path.rs::is_billet_keyword` 1-to-1 with `crates/billet_lexer/src/lib.rs` (30 keywords including `var`, `zero`, `continue`, `_`).
- **x86-64 Runtime & CLI (`#9, #10, #11, #12, #13`):**
  - Added Linux `.so` `/proc/self/cmdline` streaming fallback for `os.args_count` and `os.arg`, and replaced the 16 KB stack buffer in `/proc/self/environ` with a 4096-byte streaming state machine supporting `> 32 KB` environments.
  - Fixed Win64 `os.env`/`os.cwd` and Linux `os.cwd` exact `out_len >= 4096` off-by-one `BufferTooSmall`.
  - Replaced all raw `println!` calls in `anvil/src/main.rs` and `billet test` with `write_stdout_safe` (zero `rc=101` panics on `EPIPE`/`ENOSPC`).
- **Packaging, Docs & `xtask` (`#14–#20` + Algorithms `#52–#101`):**
  - Anchored `SHA256SUMS.txt` lookup in `install.sh` with exact `awk -v f="${ARCHIVE_NAME}"`, synced `docs/ANVIL.md` and `docs/bltL.md`, and eliminated all stub/dead/fail-open checks across `xtask`.
  - Implemented 50 new specialized verification algorithms (`#52–#101`) across `verify_compiler_ext.rs`, `verify_bltl_ext.rs`, `verify_codegen_ext.rs`, `verify_runtime_ext.rs`, `verify_anvil_ext.rs`, and `verify_pkg_ext.rs`, bringing `cargo xtask verify-all` to `101/101`.

## [0.2.2] - 2026-12-15 (Unstable)

### Audited Cleanroom Release — 32 Confirmed Fixes (`#1–#32`), 7 Architectural Refactorings, 10 Proactive Defenses & 20 New `xtask` Verification Algorithms (`#32–#51`)
- **Release Hygiene & Packaging (`#5, #6, #7, #23, #24, #29, #30, #31, #32`):**
  - Restored release truth: removed `?include_prereleases` from README badge, marked `v0.2.0.98` and `v0.2.1` as `[UNSTABLE]` pre-releases, gated `Verified Stable Release` banner on `IS_STABLE == 1`, and required `billet-${VER}-1.x86_64.rpm` in release checks.
  - Gated `billet_rt.dll` staging strictly to `windows-x86_64` (never leaking x86_64 DLL into `x86`/`arm64` archives or MSIs).
  - Quoted `set "PATH=[INSTALLFOLDER]bin;%PATH%"` and `set "BILLET_HOME=[INSTALLFOLDER]"` in `billet.wxs` Developer Prompt; preserved `--archive` basename and quoted `PATH_BLOCK` in `install.sh`.
  - Added `%dir /usr/lib/billet` and `%config(noreplace) /etc/ld.so.conf.d/billet.conf` in `billet.spec`, `DEBIAN/conffiles` in `build-deb.sh`, and `examples/ffi_demo/anvil.spec` (with automatic `lib/runtime` SDK discovery in `bltl`).
- **Anvil Supply-Chain & Archive Security (`#1, #2, #3, #4, #22`):**
  - Rewrote ZIP extraction to Central-Directory-first (`EOCD -> CD -> LFH` cross-validation), rejecting `cd_size == 0`, duplicate/case-colliding entries, and Unix (`3`) / macOS (`19`) symlinks.
  - Hardened TAR extraction to reject `< 512`B files, empty ZIP `PK\x05\x06`, zero-file archives, duplicates, and case collisions.
  - Enforced strict `archive_sha256` verification in `verify_seal_strict`, symlink/reparse-point & root-confinement checks in `anvil test`, and unified `is_valid_billet_ident` / `pkg_name_to_ident` (`-` -> `_`).
- **Compiler Frontend, `bltl` & Sema (`#8, #9, #10, #13, #14, #15`):**
  - Replaced `bltl` mangling with injective length-prefixed `_B_<len><seg>...__`, added `E0220` for conflicting `use` aliases, and replaced flat local sets with full lexical `ScopeStack` in `AstCloner` and `rewrite_root_use_aliases`.
  - Fixed `u64` literals above `i64::MAX` in `Resolution::Cast`, unified `top_level_names` collision checks across `const`/`proc`/`data`/`flag`/`extern`, and enforced `TypeContext { Value, Return, Pointee }` rejecting `T!void`.
- **IR, Optimizer, x86-64 Codegen, Linker & Runtime (`#11, #12, #16, #17, #18, #19, #20, #21`):**
  - Added `IrOp::may_trap_or_side_effect()` preserving dead trapping ops across `-O0`/`-O2`; normalized narrow integers uniformly across `Cast`, `interp.rs` `eval_binop`/comparisons, `opt.rs`, `inst.rs`, and `abi.rs` call arguments.
  - Rejected empty/NUL symbol names (`LinkError::InvalidSymbolName`) and duplicate dynamic symbols in ELF; implemented `RelocKind::BssRipRel32` with 4th `.bss` section in PE32+.
  - Fixed Win64 `os.env`/`os.cwd` and Linux `os.cwd` exact-length (`L`) and empty-var (`""`) handling via 4096B scratch buffers, added Linux `.so` `/proc/self/environ` fallback when `envp == 0`, added `std.fs.read_all` 1-byte overflow probe, and propagated non-`BrokenPipe` stdout flush errors (`ENOSPC`/`EIO`) in `billet`.
- **Verification & Tooling (`#25, #26, #27, #28` + Algorithms `#32–#51`):**
  - Verified PNG chunk CRC-32 and zlib Adler-32 in `png_codec.rs`; added `bltl/src/safe_path.rs` to `xtask audit`; switched all `xtask` temp dirs to `create_private_temp_dir`; preserved `target/coverage/billet.profdata` in `cov.rs`.
  - Added 20 new `xtask` verification algorithms (`diff-ints`, `sema-matrix`, `bltl-scope`, `link-audit`, `rt-boundary`, `anvil-archive-fuzz`, `anvil-seal-mutate`, `anvil-e2e-names`, `verify-arch-matrix`, `sync-version`, `verify-installers`, `self-check`, `opt-trap-preserve`, `win64-stack-probe`, `bltl-graph-stress`, `manifest-roundtrip`, `repro-determinism`, `examples-gate`, `pkg-fhs-lint`, `release-truth-gate`) unified under `cargo xtask verify-all` (24 gates).

## [0.2.1] - 2026-12-15 (Unstable)

### Historical changes — 33 Confirmed Fixes (`#1–#33`) & 31 Automated Verification Algorithms
- **Single-Source Versioning (`VERSION` + `xtask version-check`):** Unified version `0.2.1` across `Cargo.toml`, `build.rs`, `billet`/`anvil`, `billet.wxs`, `billet.spec`, `README.md`, `CHANGELOG.md`, `docs/GETTING_STARTED.md`, and `examples/file_io`.
- **Block A — Installers, Packaging & Icons (`#1, #3, #4, #5, #8, #9, #11, #12`):**
  - Hardened `packaging/linux/install.sh` with prefix destruction guards, `printf '%q'` quoting, `.billet-install` marker + file-by-file uninstall, and symlink/mode-preserving shell RC updates.
  - Pure-`std` PNG decoder/box-downscaler (`xtask/src/png_codec.rs`) generating true multi-resolution `16/32/48/256` `.ico` icons and exact `256×256` Linux mimetype icons.
  - Fixed WiX v5 MSI ICE57 (`HKLM` KeyPath) and self-contained `Billet Developer Prompt` (`PATH=[INSTALLFOLDER]bin;%PATH%`).
  - Gated `libbillet_rt.so` and `ldconfig` in `.deb` to `amd64` only.
- **Block B — Anvil, Safe Paths, Archives & Seal (`#2, #6, #10, #13, #15, #29, #30`):**
  - Caught dangling symlinks (`symlink_metadata`) and Windows NTFS Junctions (`FILE_ATTRIBUTE_REPARSE_POINT`), hardened Windows reserved device name checks (`CON `, `NUL.`, `COM1 .txt`), and rejected non-disk prefixes.
  - Required ZIP EOCD, rejected macOS (`19`) symlinks/FIFOs/devices, and allowed valid RFC 1951 DEFLATE `HDIST <= 32`.
  - Replaced unlink-before-rename with atomic rename / backup-swap, enforced duplicate-key rejection, mandatory `files`, `spec.sha256` verification, full tree hashing (`out/`, `.staging-*`), and `archive_sha256` consistency.
- **Block C — `bltl`, Lexer & Sema (`#7, #18, #23, #25, #26, #28, #32, #33`):**
  - Scope-aware `bltl` rewriting across `zone` and `catch`; `st.vol`/`ld.vol` stack-escape `E0216`; raw `\r` rejected in string/char literals; `const CharLit` range check; `dfs_cycle` state cleanup; nested `rep`-in-`at_ret` loop depth counter; symmetric comparison type inference & `check_assignable` in `catch`; full `StVol.val` typechecking.
- **Block D — IR, Optimizer, Verifier, Interpreter & CLI (`#14, #20, #21, #27, #33`):**
  - Sandboxed IR interpreter (`allow_host_fs: false` by default); unified narrow signed/unsigned semantics across `opt.rs` and `inst.rs`; strict IR verifier (`SysCall` arity, `inst.dst` contract, `Ret` ↔ `ret_mode`, unreachable-block SSA); `lower_cmp` width-accurate loads with zero orphan blocks; `validate_cli_path` allowing POSIX hidden paths (`/.config/...`) and validating implicit `soname`.
- **Block E — x86-64 Codegen, ABI, Runtime & Stdlib (`#16, #17, #19, #22, #24, #31`):**
  - Win64 `os.env` `GetLastError() == 0` check; Linux `emit_fs_close` 16-byte stack alignment; overlap-safe `sys.mem.copy`; `std.math.checked_pow_i64` / `wrapping_pow_i64` / `gcd_u64`; FFI ABI narrow integer/bool normalization in `load_incoming_params` and `recv_ret_value`; Win64 `GetStdHandle` `NULL`/`INVALID_HANDLE_VALUE` guards for detached/GUI processes.

## [0.2.0.98] - 2026-12-15 (Unstable / Superseded by v0.2.1)

> [!WARNING]
> **Beta / Unverified Pre-Release**: Interactive installers, embedded native icons, multi-architecture host builds, and packaging hardening. For the last verified stable release, use `v0.1.5.848`.

### Installers, Embedded Icons, Multi-Arch & Packaging Hardening
- **P0 `.deb` Permissions Fix**: Fixed `packaging/linux/deb/build-deb.sh` creating `./` with `0700` permissions; now explicitly normalizes directories to `0755` and non-executable files to `0644`, verified automatically by `xtask verify-release`.
- **Examples & `anvil.spec` Migration**: Fixed `examples/file_io/src/main.blt`, migrated `examples/file_io` and `examples/custom_bltl_lib` from legacy `billet.toml` to `anvil.spec`, and added the automated `xtask test-examples` CI gate.
- **Embedded Native Icons & Zero Loose `assets/` Clutter**:
  - Extended `xtask gen-ico` (pure `std` Rust) to generate `packaging/windows/icons/{billet,anvil,bltl}.ico` plus `wix_banner.bmp` (`493x58`) and `wix_dialog.bmp` (`493x312`).
  - Added `crates/billet_cli/build.rs` and `anvil/build.rs` to embed native `.ico` icons and `VS_VERSION_INFO` (`0.2.0.98`) directly into `billet.exe` and `anvil.exe`, verified via PE `.rsrc` check in `xtask verify-release`.
  - Installed FreeDesktop MIME XML (`packaging/linux/mime/billet.xml`) and 256×256 mimetype icons on Linux `.deb`/`.rpm` and removed loose `assets/` PNG/README clutter from all installed packages.
- **Professional Interactive Installers**:
  - Upgraded `packaging/windows/billet.wxs` to WiX v5 `WixUI_FeatureTree` with custom install folder browser, selectable features (`Core`, `PATH + BILLET_HOME`, `.blt`/`.bltl` file associations, `Docs & Examples`, `Billet Developer Prompt` Start Menu shortcut), Maintenance/Repair/Uninstall mode, and optional ExitDialog launch checkbox.
  - Upgraded `packaging/linux/install.sh` with interactive TTY menu, CLI flags (`--prefix`, `--no-path`, `--uninstall`, `--reinstall`, `--run-check`), fail-closed `SHA256SUMS.txt` verification, multi-arch detection, and standalone `billet-uninstall`.
- **Multi-Architecture Distribution Matrix**: Added native host builds for Windows (`x86_64`, `x86`, `arm64`, `.zip` + `x86_64`/`x86` `.msi`) and static Linux musl (`x86_64`, `x86`, `arm64`, `.tar.gz` + `.deb` + `x86_64` `.rpm`).
- **Runtime ABI Clarity**: Documented `RT_VERSION = 200` in `lib/runtime/billet_rt.{bltl,blt}` as the runtime ABI version (`v0.2 ABI`).

## [0.2.0.54] - 2026-12-15 (Unstable / Superseded by v0.2.0.98)

> [!WARNING]
> **Beta / Unverified Pre-Release**: This release contains major security, compiler, `bltL`, and `Anvil` upgrades and has not yet completed independent final audit. For a verified stable release, use `v0.1.5.848`.

### Hardening, Architecture Refactor & 37 Verified Fixes (`#1–#37`)
- **Workspace Layout**: Extracted `bltl/` (`billet_bltl`) and `anvil/` (`anvil_cli`) to workspace root alongside `crates/` and `xtask/`.
- **P0 Compiler, Codegen & Memory Safety (`#1`, `#19`, `#21`, `#29`)**:
  - Fixed Linux `fs.read`/`fs.write` `SIGSEGV` by preserving `out_n_ptr` across `syscall` in callee-saved `R12` + added static **Syscall Clobber & Register Liveness Verifier** (`syscall_verify.rs`).
  - Added `NULL` guards for `envp`/`argv` in Linux `.so` shared libraries (`runtime/os.rs`).
  - Enforced fail-closed C-ABI struct validation (`1|2|4|8` byte integer/bool/ptr/flag structs only; `E0221` for unsupported aggregates).
  - Closed safe-code Stack Use-After-Return (CWE-562) bypass on rvalue/temporary array sub-slices (`[10, 20, 30][0..2]`).
- **Real `bltL` Library Stack (`#5`, `#6`, `#8`, `#10`, `#25`, `#26`)**:
  - Created real on-disk `lib/sys/{fs,io,os,mem}.{bltl,blt}` wrappers and removed all `inc sys.*` lines from `lib/std/*`.
  - Scoped `use` aliases lexically per module with local-shadowing awareness (eliminating transitive leaks and `sys.*` collisions); canonicalized and root-confined `find_companion_blt`.
  - Fixed `std.math.abs`/`gcd` for `i64::MIN`, `std.io.read_line` byte-by-byte loop with `\r` stripping, and Win64 `SetLastError(0)` + NUL buffer sizing for `os.env`/`os.cwd`.
- **Anvil Identity & Supply-Chain Hardening (`#3`, `#4`, `#7`, `#9`, `#20`, `#24`, `#27`)**:
  - Native `anvil.spec`, cryptographic `anvil.seal`, `out/` output directory, `kind = "app" | "bltl" | "dylib"`, and `[anvil] PASS X/Y (<ms>ms)` test runner.
  - Pure-`std` RFC 1951 DEFLATE (`method 8`) ZIP Inflate decoder with CRC-32 and zip-bomb caps, atomic `libs/.staging-*` swap on `anvil add`, atomic symlink-safe `anvil pkg -o`, strict `anvil.seal` verification on build/run/test, and foreign-target `anvil run` rejection.
- **Linker, IR, Sema & CLI (`#22`, `#23`, `#28`, `#30`, `#31`, `#32`, `#33`)**:
  - Added `PT_GNU_RELRO` + `DT_FLAGS(DF_BIND_NOW)` + `DT_FLAGS_1(DF_1_NOW)` to dynamic ELF64 executables and `.so` libraries.
  - Added `extern "C"` library/symbol name validation, `&val` immutability enforcement, narrow-integer folding normalization in `opt.rs`, `__billet_trap_bounds` on `Expr::Slice`, `IrOp::Load` DCE preservation, and `--emit shared` CLI `--help` parity.
- **10-Algorithm `xtask` Verification Suite (`#35`, `#36`, `#37`)**: Upgraded `audit`, `verify-bin`, `fuzz`, and added `stdlib-test`, `anvil-fuzz`, `ffi-matrix`, `verify-release`, and `gen-ico`.
- **Packaging, Licenses & Beta Release (`#2`, `#11–#18`, `#34`)**: Deleted redundant root `LICENSE`, restored complete verbatim Apache-2.0 `LICENSE-APACHE`, added `x86_64-unknown-linux-musl` static Linux builds, FHS `.deb`/`.rpm` with `ldconfig`, WiX v4/v5 `.msi` with `billet.ico`, and fail-closed `install.sh`.

## [0.2.0] - 2026-12-15

### Full Ecosystem Release: `sys.fs`/`sys.os`, `bltL`, Real `.dll`/`.so` FFI, `Anvil` & Packaging
- **Phase 1 — Native File I/O, OS APIs & Safe Sub-Slicing**: Added `sys.fs` (`open_read`, `open_write`, `read`, `write`, `close`, `exists`, `remove`, `mkdir`, `FsErr` with bounded stack NUL-buffer guards), `sys.os` (`args_count`, `arg`, `env`, `cwd`, `OsErr`, Linux `_start` `argc`/`argv`/`envp` capture in `.bss`), and bounds-checked `base[start..end]` range sub-slicing with full escape analysis.
- **Phase 2 — `bltL` (`.bltl`) Library Interface Format & Real Standard Library**: Added `lib`, `use`, `export`, `const`, `extern`, `as`, and `->` return syntax; deterministic module loader (`crates/billet_cli/src/module_loader.rs`) with `safe_path` confinement, 3-color DFS cycle detection (`E0220`), strict 1-to-1 `.bltl` ↔ `.blt` signature verification (`E0222`), and 6 real standard library modules in `lib/std/` (`io`, `fs`, `mem`, `str`, `math`, `os`).
- **Phase 3 — Real `.dll` / `.so` Dynamic Libraries & C FFI (`extern "C"`)**: Generalized Win64 PE32+ linker (`pe.rs`) for multi-DLL imports and DLL emission (`IMAGE_FILE_DLL` + sorted `.edata` export directory + `DllMain`); added dynamic ELF64 (`PT_INTERP`, `PT_DYNAMIC`, `.plt`, `.got.plt`, `.rela.plt`, `.dynsym`, `.dynstr`, `.hash`) and `ET_DYN` `.so` (`DT_SONAME`) emission in `elf.rs`; added `--emit shared` CLI flag and native `lib/runtime/billet_rt.{bltl,blt}`.
- **Phase 4 — `Anvil` (`crates/anvil_cli`) Package Manager**: Pure `std`-only package manager with `new`, `init`, `add`, `remove`, `check`, `build`, `run`, `test`, `pkg`, strict `billet.toml` security policy (zero shell/install hooks), FIPS 180-4 SHA-256 verification, deterministic `anvil.lock`, and zip-slip/tar-slip-proof TAR/ZIP extraction.
- **Phase 5 & 6 — Installers, CI/Release & Documentation**: Added WiX v4 MSI (`packaging/windows/billet.wxs`), Debian/RPM/POSIX installers (`packaging/linux/`), GitHub Actions CI & Release workflows, official visual assets, dual MIT/Apache-2.0 licensing, and full documentation (`docs/*.md`).

## [0.1.5+848] - 2026-12-14

### Complete `caller_escaping` Soundness Fix (Zero Compound-Expression UAR Bypasses)
- **Escape Analysis (`crates/billet_sema/src/escape.rs`)**: Seeded `state.backing_locals` with each caller-escaping `mut T[]`/`T*` parameter's own `LocalId` and replaced `expr_is_caller_escaping` with a 100% exhaustive recursive AST walker covering every `Expr` variant (`Ident`, `Unary`, `Binary`, `Call`, `Field`, `Index`, `StructLit`, `ArrayLit`, `Catch`, `CmpExpr`). Eliminates all safe-code UAR bypasses via `get_out(out)[0] = local_buf`, `OutWrap { dst: out }`, `[out]`, `cmp`, and wrapped helper calls (`E0216`).
- **Audit Gate (`xtask/src/audit.rs`)**: Added `fn expr_is_caller_escaping(` to `exhaustive_sema_fns` (7 exhaustive Sema AST functions with 0 `_ =>` wildcards).
- **Regression Suite**: Added 5 new negative tests (`tests/fail/v015_848_escape_out_*.blt`) verifying all compound `caller_escaping` bypass vectors are rejected with `E0216`.

## [0.1.5+844] - 2026-12-14

### Critical Soundness Fixes, Nested `at_ret`, CLI Hardening & 6-Stage Verification Matrix
- **BUG-01 (`.len` Write Memory Safety)**: `check_lvalue_mutable` (`crates/billet_sema/src/stmt.rs`) now requires `Expr::Field` receivers on assignment LHS to be `Ty::Data(_)` with a real field, rejecting `.len` writes on slices and arrays with `E0212`. `lower_lvalue_inner` (`crates/billet_ir/src/lower/expr.rs`) removed silent fallback-to-offset-0 (`baddr`) and now fails closed with `TrapAbort`.
- **BUG-02 & BUG-03 (Interprocedural UAR Escape Analysis)**: Extended `crates/billet_sema/src/escape.rs` to track `caller_escaping` storage seeded from `mut T[]` / `T*` parameters and reject direct (`out[0].s = buf`) and indirect (`store(out, buf)`) local-stack writes (`E0216`). Propagated `stack_derived` and `backing_locals` through ref-returning calls (`ret id(buf)`, `ret id_mut(buf)`, `val p = id(buf); ret p`, `ret wrap(id(buf))`).
- **BUG-05 (Zero False Positives on Scalar Value Returns)**: Added depth-bounded `ty_can_contain_ref` in `crates/billet_sema/src/escape.rs` so returning copyable scalars (`ret s.len`, `ret s[0]`, `ret buf[0]`, `ret s[0].count`) and POD structs from local arrays/slices compiles cleanly without false-positive `E0216`.
- **BUG-06 (Nested `at_ret` LIFO Execution)**: Replaced single `lowering_defer: bool` in `crates/billet_ir/src/lower/mod.rs` with depth-bounded (`MAX_DEFER_DEPTH = 32`) nested defer execution so `at_ret` blocks nested inside other `at_ret` blocks execute in strict LIFO order.
- **BUG-09 (Strict `cmp` Scrutinee & Unreachable Arms)**: `check_cmp` (`crates/billet_sema/src/stmt.rs`) now unconditionally validates scrutinees are `int`, `bool`, `byte`, or `flag` (`E0207`) and rejects unreachable arms after `_` (`E0208`); `lower_cmp` (`crates/billet_ir/src/lower/expr.rs`) fails closed on non-scalar scrutinees.
- **BUG-11 (ZST Pointer Arithmetic Consistency)**: Unified `p + n`, `p - n`, and `p[n]` in `crates/billet_ir/src/lower/expr.rs` to use exact `size_of(T) == 0` stride for zero-sized `data Empty {}` types, documented in `docs/SPEC.md`.
- **BUG-12 (Single-Error UTF-8 Char Literal Recovery)**: `lex_char` (`crates/billet_lexer/src/lib.rs`) now emits a recovery `TokenKind::CharLit` (`0`) token after reporting `E0007`, eliminating cascading parser `E0111` errors.
- **BUG-04, BUG-07, BUG-08, BUG-10 (CLI & Filesystem Hardening)**: `write_file_atomic` (`crates/billet_cli/src/safe_path.rs`) now rejects directories and non-regular files before any temp/backup creation; `read_source_capped` verifies `meta.is_file()` both before and after opening; `billet build` prevents overwriting the source file (`-o same` or extensionless inputs on Linux); `validate_cli_path` and `SafeRelPath::parse` reject Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`) across both relative and absolute path components.
- **AUDIT-13 (`xtask/src/audit.rs`)**: Expanded dependency audit to cover `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, and all `[target.*.dependencies]`/`[target.*.dev-dependencies]`/`[target.*.build-dependencies]` tables.
- **Regression & Differential Verification Suite**: Added 15 new negative tests (`tests/fail/v015_844_*.blt`), 3 new executable pass suites (`tests/pass/v015_844_*.blt`), full CLI adversarial tests in `crates/billet_cli/tests/e2e.rs`, and 3 new differential fuzz cases in `xtask/src/fuzz.rs`.

## [0.1.5+155] - 2026-12-14

### Total Soundness, `T[]` vs `mut T[]` Type Split & Zero-Escape Hardening
- **Type-Level `T[]` vs `mut T[]` Slice Split (`billet_lexer`, `billet_ast`, `billet_parser`, `billet_sema`)**: Added the `mut` keyword and `mut T[]` slice type syntax (`Ty::Slice { elem, is_mut }`). `mut T[]` implicitly coerces to read-only `T[]`; `T[]` and immutable `val T[N]` never coerce to `mut T[]` (`E0217`). Mutating slice elements (`s[i] = ...`) and mutating intrinsics (`mem.copy` dst, `mem.zero`, `io.read`, `io.clear`) require `mut T[]`. Deleted single-pass `cur_local_ro_slice` taint completely, eliminating all `.rdata` `SIGSEGV` and `val`-immutability bypasses across loops, `at_ret`, struct-slice aliasing, and slice-of-slices aliasing.
- **Fixed-Point, Alias-Aware Stack-Escape Analysis (`crates/billet_sema/src/escape.rs`)**: Replaced single-pass `cur_local_stack_derived` with a 2-phase monotonic fixed-point pass tracking `backing_locals` across `rep` loops, `at_ret`, `cmp`/`catch`, and writes through aliased slices/pointers (`ps[0] = &x` -> taints `out` -> `ret out[0]` rejected with `E0216`), with zero `_ =>` AST wildcards.
- **Pre-`at_ret` Tail Aggregate Snapshotting (`crates/billet_ir/src/lower/stmt.rs`)**: `FnLowerer::lower_block` now snapshots non-scalar tail values (structs, arrays, slices, error unions) into a fresh stack slot before running `emit_defers_down_to(defer_mark)`, preventing `at_ret` cleanups from corrupting aggregates returned from `cmp` or `catch` blocks.
- **Sema, Lexer & CLI Hardening**:
  - Rejected empty `flag Empty {}` declarations with `E0221` (`crates/billet_sema/src/decls.rs`).
  - Recovered cleanly in `lex_char` on multi-byte UTF-8 literals (e.g. `'я'`, `'😀'`) with a single `E0007` instead of a multi-error cascade (`crates/billet_lexer/src/lib.rs`).
  - Hardened `billet test` with `is_symlink_or_reparse` checks on root and `.blt` entries and RAII `TempFileGuard` cleanup (`crates/billet_cli/src/main.rs`).
  - Propagated Unix signal termination codes (`128 + sig`) in `billet run` (`crates/billet_cli/src/main.rs`).
- **Verification & Regression Suite**: Added 9 new negative tests (`tests/fail/v015_*.blt`), `tests/pass/v015_cmp_catch_at_ret_agg.blt`, lexer UTF-8 single-error unit test, and 4 new adversarial generators in `xtask/src/fuzz.rs` (control-flow + aliasing, aggregate + `at_ret`, struct ABI/self-aliasing, and UTF-8/lexer-parser fuzzing).

## [0.1.4] - 2026-12-14

### Architectural Bug-Class Elimination & Matrix Verification
- **Linux CI & Temp Executable Hardening (`crates/billet_cli/src/safe_path.rs`, `xtask/src/fuzz.rs`)**: Fixed Linux `clippy::needless_bool` in `is_symlink_or_reparse` via explicit `#[cfg(windows)]` / `#[cfg(not(windows))]` implementations; tightened Unix temporary executable permissions from `0o755` to `0o700` with full error propagation and cleanup on failure.
- **Zero-Wildcard Exhaustive Sema AST Analysis (`crates/billet_sema/src/{expr.rs, stmt.rs}`)**: Eliminated every `_ =>` catch-all wildcard across `stmt_contains_break`, `expr_contains_break`, `expr_is_stack_derived`, `expr_is_ro_slice`, `stmt_always_returns`, and `stmt_always_diverges`. Any new AST variant now causes a compile-time error until handled in every safety pass. Fixes `rep { val x = fail() catch _e { break } }` return-path bypass (`E0219`) and pointer-arithmetic stack escapes (`ret (&x) + 0`, `E0216`).
- **Single-Gate `void` & Constant-Range Validation (`crates/billet_sema/src/{lib.rs, decls.rs, cycles.rs, expr.rs, stmt.rs}`)**: Routed `data` fields, `T[N]` array elements, `proc` parameters, `val`/`var` bindings, and `ret <expr>` in `void` procs through a single `require_value_type` gate (`E0207`); routed `IntLit`, `-IntLit`, `CharLit`, `@size_of`, `@align_of`, and `Pattern::IntLit` through a single `check_const_fits(i128)` gate (`E0207`).
- **Whitelist-First `.rdata` Slice Protection (`crates/billet_sema/src/{lib.rs, expr.rs}`)**: Switched slice mutability from blacklist to conservative whitelist-first — `byte[]` parameters, call returns, `catch e` error bindings, `StrLit`, and `zero` slices are conservatively read-only (`E0217` on mutation), while slices derived from local mutable `var buf: byte[N]` remain writable.
- **CLI Path & Optimizer Soundness (`crates/billet_cli/src/main.rs`, `crates/billet_ir/src/opt.rs`)**: Normalized `/` to `\` before UNC/DeviceNS prefix checks in `validate_cli_path` and `SafeRelPath::parse` (blocking mixed-slash `\/server\share`, `/\server\share`, `/./NUL`, `/?/UNC/...`); removed forced `signed = false` normalization in `fold_binop` so narrow-width constant folding matches `interp.rs` and x86-64 codegen.
- **Cartesian Grammar-Matrix Fuzzer, Hard Safety Oracle & Delta-Shrinking (`xtask/src/fuzz.rs`)**: Added deterministic type × context Cartesian matrix testing with a Hard Safety Oracle (zero native signals/NTSTATUS crashes, zero `UninitRead`/`PointerLeak`, exact `Interp(O0) == Interp(O2) == Native -O0 == Native -O2` parity) and automatic line-level delta-shrinking on failure.
- **Verifier, Interpreter Provenance & Static Audit Upgrades (`xtask/src/verify_bin.rs`, `crates/billet_ir/src/interp.rs`, `xtask/src/audit.rs`)**: Hardened `verify_prolog_no_jumps` against truncated REX/opcode streams with negative unit tests; propagated `ptr_tag` pointer provenance across `Store`/`Load`/`Cast`/`Call`/`Jump`/`Branch`/`Ret` with a dedicated `PointerLeak` unit test; upgraded `xtask audit` to enforce zero `_ =>` wildcards in the 6 Sema AST functions, ban stale `v0.1.1`/`v0.1.2` version strings in active docs/Sema, and ban `0o755`/ignored `fs::set_permissions` on temp executables.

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
