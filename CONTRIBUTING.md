# Contributing to Billet

Thank you for your interest in contributing to **Billet**!

## Non-Negotiable Engineering Rules

Before opening a Pull Request, every change must satisfy all cleanroom invariants:

1. **Zero `unsafe` Code**: All crates maintain `#![forbid(unsafe_code)]`.
2. **Zero External Dependencies**: The workspace is strictly `std`-only (0 `crates.io` crates).
3. **Zero Panics in Production Paths**: Never use `.unwrap()`, `.expect()`, `todo!()`, `unimplemented!()`, `unreachable!()`, or unchecked indexing outside tests.
4. **Exhaustive Sema Walkers**: Never add `_ =>` catch-all wildcards in `billet_sema` AST walkers.
5. **Strict Path & Archive Confinement**: All filesystem paths must pass through `safe_path`.

## Mandatory Local Verification Gate

Run all 6 checks before submitting a PR:

```bash
cargo fmt --all -- --check
cargo xtask audit
cargo clippy --workspace --all-targets -j 2 -- -D warnings
cargo test --workspace -j 2
cargo xtask verify-bin
cargo xtask fuzz --iters 500
```

## Licensing

By contributing to Billet, you agree that your contributions will be dual-licensed under **MIT OR Apache-2.0**.
