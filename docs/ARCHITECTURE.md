# Billet Compiler Architecture

## Crate Dependency DAG

All core crates are pure, zero-IO libraries operating on `&[u8]` and in-memory structures. Only `billet_cli` performs filesystem and process I/O. Zero external `crates.io` dependencies are used anywhere in the workspace.

```text
billet_span
  └── billet_diag
        ├── billet_lexer
        ├── billet_ast
        │     └── billet_parser (depends on billet_lexer, billet_ast, billet_diag, billet_span)
        │           └── billet_sema
        │                 └── billet_ir
        │                       └── billet_codegen_x64
        │                             └── billet_linker
        │                                   └── billet_cli
```

## Typestate Pipeline

1. `SourceBytes (&[u8])` -> `billet_lexer::lex()` -> `TokenStream`
2. `TokenStream` -> `billet_parser::parse()` -> `AstModule` (SoA arenas, `NonZeroU32` 4-byte niche handles)
3. `AstModule` -> `billet_sema::check()` -> `TypedHir` (`TyId`, `ScopeStack`, `AbiClass`, `raw` gate, cycle check, `cmp` exhaustiveness)
4. `TypedHir` -> `billet_ir::lower()` -> `IrModule` -> `verify_ir()` -> `VerifiedIr` -> `optimize()` -> `VerifiedIr`
5. `VerifiedIr` -> `billet_codegen_x64::compile()` -> `ObjModule` (x86-64 machine code, relocations, `.pdata`/`.xdata`, `sys.*` intrinsics)
6. `ObjModule` -> `billet_linker::link_pe()` / `link_elf()` -> deterministic `Vec<u8>` binary image

## Key Invariants

- **Compile-time size checks**: `size_of::<Option<ExprId>>() == 4`, `size_of::<Token>() <= 16`, `size_of::<IrInst>() <= 32`.
- **Recursion limits**: `MAX_PARSE_DEPTH = 256`, `MAX_TYPE_DEPTH = 256`.
- **Determinism**: `BTreeMap`/`Vec` only in symbol, import, and section emission; `TimeDateStamp = 0`.
- **Security**: `SafeRelPath::parse` blocks traversal, drive prefixes, UNC paths, NTFS ADS (`:`), control bytes, symlinks, and Windows reparse points; atomic temp-file + rename writes; zero shell invocation.
