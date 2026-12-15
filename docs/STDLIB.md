# Billet Standard Library (`lib/std/`)

All standard library modules are written in pure Billet using `.bltl` interfaces paired 1-to-1 with `.blt` implementations and built on native `sys.io`, `sys.fs`, and `sys.os` primitives.

| Module | Import | Key Exports |
| --- | --- | --- |
| **`std.io`** | `use std.io` | `print`, `println`, `eprint`, `eprintln` |
| **`std.fs`** | `use std.fs` | `read_all`, `write_all`, `copy_file` (with `at_ret` handle cleanup) |
| **`std.mem`** | `use std.mem` | `find_byte`, `starts_with`, `ends_with`, `cmp`, `fill` |
| **`std.str`** | `use std.str` | `parse_i64`, `format_i64`, `trim`, `eq_ignore_ascii_case`, `StrErr` |
| **`std.math`** | `use std.math` | `abs`, `min`, `max`, `clamp`, `pow_i64`, `gcd` |
| **`std.os`** | `use std.os` | `argc`, `arg`, `has_env`, `get_env`, `cwd` |

## Safe Range Sub-Slicing (`buf[start..end]`)

Standard library buffer APIs return byte counts `n: u64` that pair directly with bounds-checked sub-slices:

```billet
use std.fs
use std.io

proc main() : i32 {
    var buf: byte[4096] = zero
    val n: u64 = fs.read_all("README.md", buf) catch e {
        ret 1
    }
    io.println(buf[0..n])
    ret 0
}
```
