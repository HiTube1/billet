# Billet v0.1 Language & ABI Specification

## 1. Lexical Structure

- Source files are UTF-8 encoded `.blt` files. Embedded NUL (`\0`) bytes are rejected with a lexical error.
- Line comments start with `//` and run to the end of the line. Block comments `/* ... */` nest arbitrarily and must be closed.
- Dot `.` is used for module paths (`sys.io`), field access (`v.x`), and `flag` variants (`ParseErr.Overflow`).
- Keywords: `inc`, `data`, `flag`, `proc`, `val`, `var`, `if`, `else`, `rep`, `in`, `break`, `continue`, `cmp`, `ret`, `at_ret`, `trap`, `catch`, `zone`, `raw`, `zero`, `true`, `false`, `ld.vol`, `st.vol`.
- Integer literals support decimal (`42`, `1_000`), hex (`0xFF_00`), and binary (`0b1010_0101`), checked against `u64::MAX` and target scalar bounds. Empty prefixes (`0x`, `0x_`) are rejected. Float literals support decimal and scientific notation (`1e12`, `1.5e-4`, `2E+3`).
- String and char escapes permit only `\n`, `\r`, `\t`, `\\`, `\"`, `\'`, `\0`, `\xHH`, and `\u{...}`.
- Optional semicolons: newlines terminate statements unless the preceding token is a binary/assignment operator, `,`, `(`, `[`, `{`, `.`, `:`, or the next token is `else` or `catch`.

## 2. Type System & Memory Safety

Every type has an explicit bit width and deterministic layout:

| Type | Size (bytes) | Align (bytes) | Notes |
|---|---|---|---|
| `void` | 0 | 1 | Unit / no value |
| `bool` | 1 | 1 | `0` or `1` |
| `byte` / `u8` / `i8` | 1 | 1 | 8-bit integer |
| `u16` / `i16` | 2 | 2 | 16-bit integer |
| `u32` / `i32` | 4 | 4 | 32-bit integer |
| `u64` / `i64` | 8 | 8 | 64-bit integer |
| `f32` / `f64` | 4 / 8 | 4 / 8 | IEEE-754 hardware SSE2 float (`NaN == NaN` is `false`, `NaN != NaN` is `true`) |
| `T*` | 8 | 8 | Raw 64-bit pointer |
| `T[N]` | `N * size(T)` | `align(T)` | Fixed inline array |
| `T[]` | 16 | 8 | Fat slice `{ ptr: T*, len: u64 }`, bounds-checked |
| `T?` | — | — | Planned for v0.2 (rejected in v0.1 with `E0215`) |
| `T!E` | `align_up(1, A) + max(S, E)` | `A` | Tagged error union `{ tag: u8, payload }` |
| `flag` | 1 or 2 | 1 or 2 | `u8` (`<= 256` variants) or `u16` |
| `data` | C-compatible layout | max field align | Explicit field offsets |

### Safe vs `raw` Operations

- `val` bindings are immutable; `var` bindings are mutable. Mutating a `val` or read-only `.rdata` string slice via indexing or `io.clear`/`io.read`/`mem.zero`/`mem.copy` is rejected at compile time (`E0212` / `E0217`).
- Conservative stack escape analysis (`E0216`) prevents returning slices derived from local stack arrays.
- `mem.copy(dst, src)` provides `memmove` semantics (safe for overlapping slices).
- Narrow integer operations (`u8`/`i8`/`u16`/`i16`/`u32`/`i32`) wrap and sign-extend to their exact declared width at both `-O0` and `-O2`; `bool(x)` normalizes via `x != 0`.
- Float-to-unsigned casts (`u64(f)`, etc.) use saturating semantics (negative and `NaN` values clamp to `0`; values in `[2^63, 2^64)` convert accurately). Float-to-signed casts (`i64(f)`, etc.) follow x86-64 `CVTT*2SI` semantics (`NaN`, `Inf`, and out-of-range values yield `i64::MIN` before target width narrowing).
- Runtime traps include source location (`file:line`), write a descriptive message to `stderr`, and exit with code `101`:
  - `billet runtime trap at <file>:<line>: integer division or modulo by zero`
  - `billet runtime trap at <file>:<line>: signed integer division overflow` (all signed widths `i8`/`i16`/`i32`/`i64`)
  - `billet runtime trap at <file>:<line>: slice index out of bounds`
  - `billet runtime trap at <file>:<line>: shift count out of range (>= bit width)`
- Pointer dereferencing (`*p`), pointer arithmetic (`p + n`, `p - n`, `p[n]`), raw address casts (both to and from `T*`), and volatile MMIO (`ld.vol`, `st.vol`) are permitted **only** inside `raw { ... }` blocks or `raw proc`. Taking `&` of an rvalue is rejected (`E0218`). For zero-sized pointee types (`size_of(T) == 0`, e.g. `data Empty {}`), pointer stride is exact `0` bytes consistently across `p + n`, `p - n`, and `p[n]`.
- Synthetic properties such as `.len` on slices and arrays are strictly read-only (`E0212`).
- `cmp` scrutinees must be matchable scalars (`int`, `bool`, `byte`, or `flag`; rejected otherwise with `E0207`), and no arms may appear after a wildcard `_` arm (`E0208`).
- Explicit casts (`u16(x)`, `u32(x)`, `i64(x)`, `f32(x)`, `f64(x)`, `byte(x)`) are required; implicit narrowing is forbidden. Bitwise, shift, and `%` operators on floats, unary `-` on unsigned ints, and aggregate `==`/`<` comparisons are rejected (`E0207`).
- Floating-point arguments and returns follow platform x86-64 XMM conventions (`XMM0..XMM3` positional slots on Win64; `XMM0..XMM7` on System V Linux; return in `XMM0`).

## 3. Grammar

```ebnf
Module      := { TopItem } EOF
TopItem     := IncDecl | DataDecl | FlagDecl | ProcDecl
IncDecl     := "inc" Ident { "." Ident }
DataDecl    := "data" Ident "{" { Ident ":" Type [ "," ] } "}"
FlagDecl    := "flag" Ident "{" Ident { "," Ident } [ "," ] "}"
ProcDecl    := [ "raw" ] "proc" Ident "(" [ Param { "," Param } [ "," ] ] ")" [ ":" Type ] Block
Param       := Ident ":" Type
```

## 4. Dual-Target x86-64 ABI

- **Windows x64 (`--target win64`)**: PE32+ `.exe` importing only `kernel32.dll` (`ExitProcess`, `GetStdHandle`, `WriteFile`, `ReadFile`). Arguments in `RCX, RDX, R8, R9` with 32-byte shadow space, 16-byte stack alignment before `call`, `_chkstk` 4096-byte page-probe loop for frames `>= 4096` bytes, and sorted `.pdata`/`.xdata` unwind metadata.
- **Linux x64 (`--target linux-x64`)**: Static-PIE `ET_DYN` (`e_type = 3`, `BASE_VADDR = 0`) ELF64 with zero shared libraries, `PT_GNU_STACK` (`PF_R | PF_W`), and `W^X` segments. Arguments in `RDI, RSI, RDX, RCX, R8, R9`, 16-byte stack alignment before `call`, and direct `syscall` (`0=read`, `1=write`, `60=exit`).
- **Aggregates**: `{1, 2, 4, 8}`-byte scalars pass/return in registers; `3, 5, 6, 7`-byte and `> 8`-byte aggregates pass by pointer and return via hidden `sret` pointer (`RCX` on Win64, `RDI` on Linux) returned in `RAX`. Copies always use exact byte counts.
