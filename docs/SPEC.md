# Billet v0.1 Language & ABI Specification

## 1. Lexical Structure

- Source files are UTF-8 encoded `.blt` files. Embedded NUL (`\0`) bytes are rejected with a lexical error.
- Line comments start with `//` and run to the end of the line. Block comments `/* ... */` nest arbitrarily and must be closed.
- Dot `.` is used for module paths (`sys.io`), field access (`v.x`), and `flag` variants (`ParseErr.Overflow`).
- Keywords: `inc`, `data`, `flag`, `proc`, `val`, `var`, `if`, `else`, `rep`, `in`, `break`, `continue`, `cmp`, `ret`, `at_ret`, `trap`, `catch`, `zone`, `raw`, `zero`, `true`, `false`, `ld.vol`, `st.vol`.
- Integer literals support decimal (`42`, `1_000`), hex (`0xFF_00`), and binary (`0b1010_0101`), checked against `u64::MAX`. Empty prefixes (`0x`, `0x_`) are rejected.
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
| `f32` / `f64` | 4 / 8 | 4 / 8 | IEEE-754 float |
| `T*` | 8 | 8 | Raw 64-bit pointer |
| `T[N]` | `N * size(T)` | `align(T)` | Fixed inline array |
| `T[]` | 16 | 8 | Fat slice `{ ptr: T*, len: u64 }`, bounds-checked |
| `T?` | `align_up(1, A) + S` | `A` | Tagged optional `{ has_val: u8, val: T }` |
| `T!E` | `align_up(1, A) + max(S, E)` | `A` | Tagged error union `{ tag: u8, payload }` |
| `flag` | 1 or 2 | 1 or 2 | `u8` (`<= 256` variants) or `u16` |
| `data` | C-compatible layout | max field align | Explicit field offsets |

### Safe vs `raw` Operations

- `val` bindings are immutable; `var` bindings are mutable.
- Slice indexing `s[i]` performs mandatory runtime bounds checking (`i < s.len`).
- Pointer dereferencing (`*p`), pointer arithmetic, raw address casts, and volatile MMIO (`ld.vol`, `st.vol`) are permitted **only** inside `raw { ... }` blocks or `raw proc`.
- Explicit casts (`u16(x)`, `u32(x)`, `i64(x)`, `byte(x)`) are required; implicit narrowing is forbidden.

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
- **Linux x64 (`--target linux-x64`)**: Static `ET_EXEC` ELF64 with zero shared libraries. Arguments in `RDI, RSI, RDX, RCX, R8, R9`, 16-byte stack alignment before `call`, and direct `syscall` (`0=read`, `1=write`, `60=exit`).
- **Aggregates**: `{1, 2, 4, 8}`-byte scalars pass/return in registers; `3, 5, 6, 7`-byte and `> 8`-byte aggregates pass by pointer and return via hidden `sret` pointer (`RCX` on Win64, `RDI` on Linux) returned in `RAX`. Copies always use exact byte counts.
