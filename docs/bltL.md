<p align="center">
  <img src="../assets/bltl-banner.png" alt="bltL Library Interface" width="100%" />
</p>

<p align="center">
  <img src="../assets/bltl-icon.png" alt="bltL Icon" width="84" />
</p>

# `bltL` (`.bltl`) — Billet Library Interface Specification

`bltL` is Billet's first-class, preprocessor-free library interface format—Billet's memory-safe counterpart to C/C++ `.h` headers.

## Syntax

```billet
lib std.math

export const PI_MILLIS: i64 = 3141

export flag MathErr {
    DomainError,
    Overflow,
}

export data Vec2 {
    x: f64,
    y: f64,
}

export proc clamp(v: i64, lo: i64, hi: i64) -> i64
```

## Deterministic Search Order

When a file declares `use foo.bar`, `billet` resolves `foo/bar.bltl` in deterministic order (every path verified via `safe_path`):

1. Active Anvil project `include/` and `libs/<dep>/include/`
2. Sibling directory of the importing file
3. Explicit CLI `-I <dir>` directories
4. SDK standard library (`<sdk_root>/lib/std/`, resolved via `BILLET_HOME` or relative to the `billet` binary)

## Verification Guarantees

- **Strict 1-to-1 `.bltl` ↔ `.blt` Pairing (`E0222`)**: Every non-`extern` `export proc` in `<mod>.bltl` must match its implementation in `<mod>.blt` with identical parameter count, types, mutability, return type, `raw` modifier, and error union.
- **Cycle Detection (`E0220`)**: Transitive `use` graphs are topologically sorted with 3-color DFS; circular imports fail immediately with `E0220`.
- **Duplicate Export Prevention (`E0202`)**: Duplicate exported symbols in the same `.bltl` are rejected.
- **Zero Preprocessor**: No textual `#include` macros or token pasting—full AST-level type and escape-analysis safety across module boundaries.
