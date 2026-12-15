# C FFI & Native Shared Libraries (`.dll` / `.so`)

Billet supports zero-dependency C-ABI interoperability on both Windows x86-64 (PE32+ multi-DLL IAT) and Linux x86-64 (ELF64 `PT_DYNAMIC` + `.plt`/`.got.plt`).

## Importing Native `.dll` and `.so` Symbols

```billet
extern "C" ("kernel32.dll", "libc.so.6") {
    export raw proc get_tick_ms() -> u64 as "GetTickCount64" / "time"
}
```

### Type & Safety Rules

- Every `extern "C"` procedure is implicitly `raw proc` and can only be invoked inside a `raw { ... }` block or `raw proc` (`E0205` otherwise).
- Only C-ABI-safe types may cross `extern "C"`: fixed-width integers (`i8..u64`), floats (`f32`, `f64`), `bool`, raw pointers (`T*`), `void`, and C-layout `data` structs. Slices (`T[]`) and error unions (`T!E`) are rejected with `E0221`.

## Emitting Shared Libraries (`--emit shared`)

Compile any `.blt` file with `export proc` definitions into a native shared library:

```bash
# Windows PE32+ DLL (sets IMAGE_FILE_DLL, generates sorted .edata Export Directory & DllMain)
billet build --target win64 --emit shared -O2 lib/runtime/billet_rt.blt -o billet_rt.dll

# Linux ELF64 ET_DYN .so (emits DT_SONAME, SysV .hash & exported .dynsym, strict W^X)
billet build --target linux-x64 --emit shared -O2 lib/runtime/billet_rt.blt -o libbillet_rt.so
```
