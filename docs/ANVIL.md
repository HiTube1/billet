<p align="center">
  <img src="../assets/anvil-banner.png" alt="Anvil Package Manager" width="760">
</p>

# `Anvil` — Billet Package Manager (`v0.2.0.54`)

`Anvil` (standalone `anvil/` workspace crate) is Billet's zero-dependency, supply-chain-hardened project and package manager. It uses Billet's native **`anvil.spec`** manifest, cryptographic **`anvil.seal`** lockfile, and **`out/`** output directory.

## Project Manifest (`anvil.spec`)

```text
spec 1

project {
    name = "hello"
    version = "0.1.0"
    kind = "app"        # "app" | "bltl" | "dylib"
    entry = "src/main.blt"
    edition = "2026"
}

libs {
    geom = { path = "libs/geom", sha256 = "<64-hex>" }
}

build {
    opt = "O2"
    target = "host"
}
```

## Cryptographic Lockfile (`anvil.seal`)

```text
seal 1

dep "geom" {
    path = "libs/geom"
    sha256 = "<64-hex>"
    files = 4
}
```

Every `anvil build`, `anvil run`, and `anvil test` recomputes the canonical SHA-256 of every dependency under `libs/` and aborts immediately if any file is missing, added, or modified since the last seal.

## CLI Reference

| Command | Description |
| --- | --- |
| `anvil new <name> [--kind app\|bltl\|dylib]` | Scaffolds `anvil.spec`, `src/`, `libs/`, `tests/`, `.gitignore` (ignoring `out/`). |
| `anvil init [--kind app\|bltl\|dylib]` | Initializes an Anvil project in the current directory. |
| `anvil build [--release]` | Verifies `anvil.seal`, builds `app` (`.exe`/ELF), `bltl` (interface check), or `dylib` (`.dll`/`.so`) into `out/`. |
| `anvil run [--release]` | Rejects foreign cross-target manifests before execution, builds and runs `app`. |
| `anvil test` | Verifies `anvil.seal`, executes `tests/*.blt`, prints `[anvil] PASS X/Y (<ms>ms)` or `[anvil] FAIL X/Y`. |
| `anvil add <path\|archive.zip> [--name <id>] [--sha256 <hex>]` | Stages into `libs/.staging-*`, verifies SHA-256 + safe archive extraction (Stored & DEFLATE `.zip` + `.tar`), atomically swaps into `libs/<id>`, and updates `anvil.spec` + `anvil.seal`. |
| `anvil seal` / `anvil verify` | Regenerates or strictly verifies `anvil.seal` against `libs/`. |
| `anvil pkg -o <archive.zip>` | Symlink-safe, atomic deterministic `.zip` packaging. |
| `anvil clean` | Safely removes `out/` (refuses symlinks). |

## Supply-Chain Security Invariants

- **Zero Install Scripts**: `anvil.spec` rejects any `[scripts]`, `post_install`, `build_script`, or shell hook directives.
- **Atomic Staging & Rollback**: A failed `anvil add` (e.g. bad `--sha256` or zip-slip entry) leaves any existing `libs/<name>` completely untouched.
- **Safe Archives**: Pure-`std` RFC 1951 DEFLATE & Stored ZIP + TAR extractors enforce CRC-32 checks, zip-bomb output caps, and reject `..`, symlinks, hardlinks, and absolute paths.
