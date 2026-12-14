# Changelog

All notable changes to Billet will be documented in this file.

## [0.1.0] - 2026-12-14

### Added
- Complete standalone, zero-dependency cleanroom Rust compiler workspace (`billet`).
- Lexical analyzer (`billet_lexer`) with NUL rejection, nested block comments, strict escape validation, and checked integer literal parsing.
- Resilient Pratt parser (`billet_parser`) with SoA AST arenas (`billet_ast`), 4-byte `NonZeroU32` niche handles, and recursion depth limit (`MAX_PARSE_DEPTH = 256`).
- Semantic analyzer (`billet_sema`) with lexical `ScopeStack`, explicit bit-width types (`void`, `bool`, `byte`/`u8`, `i8..i64`, `u16..u64`, `f32`/`f64`, `T*`, `T[N]`, `T[]`, `T?`, `T!E`, `data`, `flag`), `AbiClass`, `raw` safety gate, 3-color cycle DFS, and `cmp` exhaustiveness checking.
- Block-parameter SSA IR (`billet_ir`) with mandatory `VerifiedIr` typestate verifier, LIFO `at_ret` lowering after `ret` evaluation, bounds-checked slicing, `trap`/`catch`, and sound `-O2` optimizer.
- Native x86-64 backend (`billet_codegen_x64`) with Linear Scan register allocation, safe ModRM/SIB encoding, Win64 `_chkstk` & `.pdata`/`.xdata` unwind metadata, and zero-CRT `sys.io`/`sys.mem`/`sys.os`/`ld.vol`/`st.vol` intrinsics.
- Deterministic native binary linkers (`billet_linker`) emitting standalone Windows x86-64 PE32+ `.exe` (importing only `kernel32.dll`) and static standalone Linux x86-64 ELF64 (`ET_EXEC`, zero `libc` dependency).
- CLI driver (`billet_cli`) supporting `build`, `run`, `check`, `test`, `--version`, and `--target win64|linux-x64` with `SafeRelPath` hardening and atomic output writes.
