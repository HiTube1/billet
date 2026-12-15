# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `< 0.2.0` | No (please upgrade to `0.2.0`) |

## Reporting a Vulnerability

If you discover a security vulnerability in the Billet compiler, linker, standard library, or Anvil package manager (such as memory-safety soundness bypasses, escape-analysis escapes, path traversal, zip-slip/tar-slip, or binary W^X/ASLR regressions):

1. **Do not** open a public issue with exploit details.
2. Use GitHub Private Security Advisories on `https://github.com/HiTube1/billet/security/advisories/new`.
3. Include a minimal `.blt`, `.bltl`, or `billet.toml` reproducer and the exact `billet --version` / `anvil --version`.

We aim to acknowledge reports within 72 hours and ship a verified regression test alongside every fix.
