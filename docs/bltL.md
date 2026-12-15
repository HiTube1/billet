<p align="center">
  <img src="../assets/bltl-banner.png" alt="bltL Library Interface Format" width="760">
</p>

# `bltL` — Billet Library Interface Specification (`v0.2.0.54`)

`bltL` (`.bltl`) is Billet's native, memory-safe library interface format implemented in the standalone `bltl/` workspace crate (`billet_bltl`). Unlike C/C++ textual `.h` headers, `.bltl` files are parsed into typed ASTs with zero preprocessor macros and verified strictly against their companion `.blt` implementations.

## Syntax Overview

```billet
lib std.math

export const PI_MILLIS: i64 = 3141

export data Vec2 {
    x: f64,
    y: f64,
}

export proc abs(x: i64) -> i64
export proc abs_u64(x: i64) -> u64
export proc gcd(a: i64, b: i64) -> i64
export proc vec2_dot(a: Vec2, b: Vec2) -> f64

extern "C" ("billet_rt.dll", "libbillet_rt.so") {
    export raw proc rt_add(a: i64, b: i64) -> i64 as "rt_add"
}
```

## Resolution & Security Guarantees

1. **Deterministic Search Order** (every directory and file validated via `safe_path`):
   - Active Anvil project `include/` and `libs/<dep>/include/` (detected via `anvil.spec` or legacy `billet.toml`)
   - Explicit CLI `-I <dir>` flags
   - `$BILLET_HOME/lib/`
   - Binary-relative `<exe_dir>/../lib/`
   - Linux FHS system path `/usr/lib/billet/lib/`
2. **Strict Companion Confinement**: `find_companion_blt` canonicalizes both the allowed root and the candidate `.blt` path, rejecting symlinks or paths escaping the root.
3. **1-to-1 Signature Parity (`E0222`)**: Every `export proc` declared in `<mod>.bltl` must match its `<mod>.blt` implementation in parameter count, parameter types, return type, and `raw` qualifier.
4. **Scoped Aliases & Zero Transitive Leaks**: `use` aliases are rewritten lexically per module with local-variable shadowing awareness, preventing private transitive imports from leaking or colliding with `inc sys.*` inside `lib/sys/`.
5. **Cycle Detection (`E0220`)**: 3-color DFS detects circular library imports deterministically.

## Layered Standard Library (`lib/sys/` → `lib/std/`)

- **`lib/sys/`** (`fs`, `io`, `os`, `mem`): Thin native `.bltl` + `.blt` wrappers around compiler OS primitives (`inc sys.*`).
- **`lib/std/`** (`io`, `fs`, `mem`, `str`, `math`, `os`): Pure Billet standard library modules built exclusively on `use sys.*` (zero `inc sys.*` lines in `lib/std/`, enforced by `cargo xtask audit`).
