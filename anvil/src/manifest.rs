use crate::safe_path::{validate_pkg_name, validate_rel_path};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const FORBIDDEN_HOOK_KEYS: &[&str] = &[
    "post_install",
    "pre_install",
    "post_build",
    "pre_build",
    "build_script",
    "hook",
    "hooks",
    "exec",
    "shell",
    "cmd",
    "script",
    "scripts",
];

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PkgKind {
    App,
    Bltl,
    Dylib,
}

impl PkgKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Bltl => "bltl",
            Self::Dylib => "dylib",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, String> {
        match s {
            "app" | "bin" => Ok(Self::App),
            "bltl" | "lib" => Ok(Self::Bltl),
            "dylib" | "shared" => Ok(Self::Dylib),
            other => Err(format!(
                "invalid project kind `{other}` (expected \"app\", \"bltl\", or \"dylib\")"
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepSpec {
    pub path: Option<String>,
    pub archive: Option<String>,
    pub sha256: Option<String>,
    pub archive_sha256: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub kind: PkgKind,
    pub entry: String,
    pub opt: String,
    pub target: Option<String>,
    pub dependencies: BTreeMap<String, DepSpec>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealEntry {
    pub name: String,
    pub source: String,
    pub sha256: String,
    pub archive_sha256: Option<String>,
    pub files: usize,
}

impl Manifest {
    /// Parses `anvil.spec` (native block format) or legacy `billet.toml`.
    pub fn parse(src: &str) -> Result<Self, String> {
        let src = src.strip_prefix('\u{feff}').unwrap_or(src);
        let mut sections = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut section = String::new();
        let mut in_block = false;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut kind = PkgKind::App;
        let mut entry: Option<String> = None;
        let mut opt = "O2".to_owned();
        let mut target: Option<String> = None;
        let mut dependencies: BTreeMap<String, DepSpec> = BTreeMap::new();

        for (line_idx, raw_line) in src.lines().enumerate() {
            let line_no = line_idx + 1;
            let line = strip_comment_quote_aware(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            // `spec 1` header line in anvil.spec
            if !in_block && section.is_empty() && line.starts_with("spec ") {
                if !sections.is_empty() || !sections.insert("spec".to_owned()) {
                    return Err(format!(
                        "anvil.spec:{line_no}: duplicate or misplaced spec header"
                    ));
                }
                let ver = line.trim_start_matches("spec ").trim();
                if ver != "1" {
                    return Err(format!(
                        "anvil.spec:{line_no}: unsupported spec version `{ver}` (expected `spec 1`)"
                    ));
                }
                continue;
            }

            // Closing brace of a block
            if in_block && line == "}" {
                in_block = false;
                section.clear();
                continue;
            }

            // Native `anvil.spec` block opener: `project {`, `libs {`, `build {`
            if !in_block && line.ends_with('{') {
                let sec = line.trim_end_matches('{').trim();
                check_forbidden_section(sec, line_no)?;
                match sec {
                    "project" | "package" => section = "project".to_owned(),
                    "libs" | "dependencies" => section = "libs".to_owned(),
                    "build" => section = "build".to_owned(),
                    _ => {
                        return Err(format!(
                            "anvil.spec:{line_no}: unknown block `{sec}` (allowed: project, libs, build)"
                        ));
                    }
                }
                if !sections.insert(section.clone()) {
                    return Err(format!("anvil.spec:{line_no}: duplicate section {section}"));
                }
                in_block = true;
                continue;
            }

            // Legacy TOML section header: `[package]`, `[dependencies]`, `[build]`
            if !in_block && line.starts_with('[') && line.ends_with(']') {
                let sec = line
                    .get(1..line.len().saturating_sub(1))
                    .unwrap_or("")
                    .trim();
                check_forbidden_section(sec, line_no)?;
                match sec {
                    "package" | "project" => section = "project".to_owned(),
                    "dependencies" | "libs" => section = "libs".to_owned(),
                    "build" => section = "build".to_owned(),
                    _ => {
                        return Err(format!(
                            "anvil.spec:{line_no}: unknown section `[{sec}]` (allowed: project, libs, build)"
                        ));
                    }
                }
                if !sections.insert(section.clone()) {
                    return Err(format!("anvil.spec:{line_no}: duplicate section {section}"));
                }
                continue;
            }

            let Some((k_raw, v_raw)) = line.split_once('=') else {
                return Err(format!("anvil.spec:{line_no}: expected `key = value`"));
            };
            let key = k_raw.trim();
            let val = v_raw.trim();
            let key_lower = key.to_ascii_lowercase();
            if FORBIDDEN_HOOK_KEYS.contains(&key_lower.as_str()) {
                return Err(format!(
                    "anvil.spec:{line_no}: security policy forbids executable hook key `{key}`"
                ));
            }

            // Legacy project.opt/target and build.opt/target set the same options.
            if matches!(section.as_str(), "project" | "build") && !keys.insert(key.to_owned()) {
                return Err(format!("anvil.spec:{line_no}: duplicate key {key}"));
            }
            match section.as_str() {
                "project" => match key {
                    "name" => {
                        let s = parse_quoted_str(val, line_no)?;
                        validate_pkg_name(&s)?;
                        name = Some(s);
                    }
                    "version" => {
                        let s = parse_quoted_str(val, line_no)?;
                        validate_version(&s, line_no)?;
                        version = Some(s);
                    }
                    "kind" => {
                        let s = parse_quoted_str(val, line_no)?;
                        kind = PkgKind::parse_str(&s)
                            .map_err(|e| format!("anvil.spec:{line_no}: {e}"))?;
                    }
                    "entry" => {
                        let s = parse_quoted_str(val, line_no)?;
                        let _ = validate_rel_path(&s)?;
                        entry = Some(s);
                    }
                    "opt" => {
                        let s = parse_quoted_str(val, line_no)?;
                        if !matches!(s.as_str(), "O0" | "O1" | "O2") {
                            return Err(format!(
                                "anvil.spec:{line_no}: invalid opt `{s}` (expected O0, O1, or O2)"
                            ));
                        }
                        opt = s;
                    }
                    "target" => {
                        let s = parse_quoted_str(val, line_no)?;
                        if s == "host" {
                            target = None;
                        } else if matches!(s.as_str(), "win64" | "linux-x64") {
                            target = Some(s);
                        } else {
                            return Err(format!(
                                "anvil.spec:{line_no}: invalid target `{s}` (expected host, win64, or linux-x64)"
                            ));
                        }
                    }
                    _ => {
                        return Err(format!(
                            "anvil.spec:{line_no}: unknown key `{key}` in `project`"
                        ));
                    }
                },
                "build" => match key {
                    "opt" => {
                        let s = parse_quoted_str(val, line_no)?;
                        if !matches!(s.as_str(), "O0" | "O1" | "O2") {
                            return Err(format!(
                                "anvil.spec:{line_no}: invalid opt `{s}` (expected O0, O1, or O2)"
                            ));
                        }
                        opt = s;
                    }
                    "target" => {
                        let s = parse_quoted_str(val, line_no)?;
                        if s == "host" {
                            target = None;
                        } else if matches!(s.as_str(), "win64" | "linux-x64") {
                            target = Some(s);
                        } else {
                            return Err(format!(
                                "anvil.spec:{line_no}: invalid target `{s}` (expected host, win64, or linux-x64)"
                            ));
                        }
                    }
                    _ => {
                        return Err(format!(
                            "anvil.spec:{line_no}: unknown key `{key}` in `build`"
                        ));
                    }
                },
                "libs" => {
                    validate_pkg_name(key)?;
                    if dependencies.contains_key(key) {
                        return Err(format!(
                            "anvil.spec:{line_no}: duplicate dependency `{key}` in `libs`"
                        ));
                    }
                    let spec = parse_dep_inline_table(val, line_no)?;
                    dependencies.insert(key.to_owned(), spec);
                }
                _ => {
                    return Err(format!(
                        "anvil.spec:{line_no}: key `{key}` outside of any block"
                    ));
                }
            }
        }

        if in_block {
            return Err("anvil.spec: unclosed block (missing `}`)".into());
        }

        let name = name.ok_or_else(|| "anvil.spec: missing `project.name`".to_owned())?;
        let version = version.unwrap_or_else(|| "0.1.0".to_owned());
        let default_entry = match kind {
            PkgKind::App => "src/main.blt".to_owned(),
            PkgKind::Bltl | PkgKind::Dylib => "src/lib.blt".to_owned(),
        };
        let entry = entry.unwrap_or(default_entry);
        Ok(Self {
            name,
            version,
            kind,
            entry,
            opt,
            target,
            dependencies,
        })
    }

    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("spec 1\n\nproject {\n");
        let _ = writeln!(out, "    name    = {}", format_quoted_str(&self.name));
        let _ = writeln!(out, "    version = {}", format_quoted_str(&self.version));
        let _ = writeln!(
            out,
            "    kind    = {}",
            format_quoted_str(self.kind.as_str())
        );
        let _ = writeln!(out, "    entry   = {}", format_quoted_str(&self.entry));
        let target_str = self.target.as_deref().unwrap_or("host");
        let _ = writeln!(out, "    target  = {}", format_quoted_str(target_str));
        if self.opt != "O2" {
            let _ = writeln!(out, "    opt     = {}", format_quoted_str(&self.opt));
        }
        out.push_str("}\n");

        if !self.dependencies.is_empty() {
            out.push_str("\nlibs {\n");
            for (name, spec) in &self.dependencies {
                let mut parts = Vec::new();
                if let Some(p) = &spec.path {
                    parts.push(format!("path = {}", format_quoted_str(p)));
                }
                if let Some(a) = &spec.archive {
                    parts.push(format!("archive = {}", format_quoted_str(a)));
                }
                if let Some(h) = &spec.sha256 {
                    parts.push(format!("sha256 = {}", format_quoted_str(h)));
                }
                if let Some(ah) = &spec.archive_sha256 {
                    parts.push(format!("archive_sha256 = {}", format_quoted_str(ah)));
                }
                let _ = writeln!(out, "    {name} = {{ {} }}", parts.join(", "));
            }
            out.push_str("}\n");
        }
        out
    }
}

/// Renders a deterministic `anvil.seal` file.
#[must_use]
pub fn render_seal(entries: &[SealEntry]) -> String {
    let mut out = String::from("seal 1\n");
    for e in entries {
        out.push('\n');
        let _ = writeln!(out, "dep {} {{", format_quoted_str(&e.name));
        let _ = writeln!(out, "    source = {}", format_quoted_str(&e.source));
        let _ = writeln!(out, "    sha256 = {}", format_quoted_str(&e.sha256));
        if let Some(ah) = &e.archive_sha256 {
            let _ = writeln!(out, "    archive_sha256 = {}", format_quoted_str(ah));
        }
        let _ = writeln!(out, "    files  = {}", e.files);
        out.push_str("}\n");
    }
    out
}

/// Parses and validates an `anvil.seal` file.
pub fn parse_seal(src: &str) -> Result<BTreeMap<String, SealEntry>, String> {
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut header = false;
    let mut fields = BTreeSet::new();
    let mut entries = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    let mut cur_source: Option<String> = None;
    let mut cur_sha256: Option<String> = None;
    let mut cur_archive_sha256: Option<String> = None;
    let mut cur_files: Option<usize> = None;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment_quote_aware(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if !header {
            if line != "seal 1" {
                return Err(format!("anvil.seal:{line_no}: expected seal 1 header"));
            }
            header = true;
            continue;
        }
        if cur_name.is_none() && line.starts_with("dep ") && line.ends_with('{') {
            let inner = line.trim_start_matches("dep ").trim_end_matches('{').trim();
            let name = parse_quoted_str(inner, line_no)?;
            validate_pkg_name(&name)?;
            fields.clear();
            cur_name = Some(name);
            cur_source = None;
            cur_sha256 = None;
            cur_archive_sha256 = None;
            cur_files = None;
            continue;
        }
        if let Some(name) = cur_name.as_ref() {
            if line == "}" {
                let source = cur_source.take().ok_or_else(|| {
                    format!("anvil.seal:{line_no}: dep `{name}` missing `source`")
                })?;
                let sha256 = cur_sha256.take().ok_or_else(|| {
                    format!("anvil.seal:{line_no}: dep `{name}` missing `sha256`")
                })?;
                let files = cur_files
                    .take()
                    .ok_or_else(|| format!("anvil.seal:{line_no}: dep `{name}` missing `files`"))?;
                let name_owned = name.clone();
                cur_name = None;
                if entries.contains_key(&name_owned) {
                    return Err(format!(
                        "anvil.seal:{line_no}: duplicate dep entry `{name_owned}`"
                    ));
                }
                entries.insert(
                    name_owned.clone(),
                    SealEntry {
                        name: name_owned,
                        source,
                        sha256,
                        archive_sha256: cur_archive_sha256.take(),
                        files,
                    },
                );
                continue;
            }
            let Some((k_raw, v_raw)) = line.split_once('=') else {
                return Err(format!("anvil.seal:{line_no}: expected `key = value`"));
            };
            let k = k_raw.trim();
            if !fields.insert(k.to_owned()) {
                return Err(format!("anvil.seal:{line_no}: duplicate field {k}"));
            }
            let v = v_raw.trim();
            match k {
                "source" => cur_source = Some(parse_quoted_str(v, line_no)?),
                "sha256" => {
                    let h = parse_quoted_str(v, line_no)?;
                    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(format!("anvil.seal:{line_no}: invalid sha256 digest `{h}`"));
                    }
                    cur_sha256 = Some(h.to_ascii_lowercase());
                }
                "archive_sha256" => {
                    let h = parse_quoted_str(v, line_no)?;
                    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(format!(
                            "anvil.seal:{line_no}: invalid archive_sha256 digest `{h}`"
                        ));
                    }
                    cur_archive_sha256 = Some(h.to_ascii_lowercase());
                }
                "files" => {
                    let n = v.parse::<usize>().map_err(|_| {
                        format!("anvil.seal:{line_no}: invalid `files` count `{v}`")
                    })?;
                    cur_files = Some(n);
                }
                _ => {
                    return Err(format!("anvil.seal:{line_no}: unknown key `{k}`"));
                }
            }
        } else {
            return Err(format!("anvil.seal:{line_no}: unexpected line `{line}`"));
        }
    }

    if cur_name.is_some() {
        return Err("anvil.seal: unclosed `dep` block".into());
    }
    if !header {
        return Err("anvil.seal: missing seal 1 header".into());
    }
    Ok(entries)
}

fn check_forbidden_section(sec: &str, line_no: usize) -> Result<(), String> {
    let sec_lower = sec.to_ascii_lowercase();
    if FORBIDDEN_HOOK_KEYS
        .iter()
        .any(|&bad| sec_lower == bad || sec_lower.starts_with(&format!("{bad}.")))
    {
        return Err(format!(
            "anvil.spec:{line_no}: security policy forbids executable hook section `{sec}`"
        ));
    }
    Ok(())
}

/// Escapes a string for safe emission inside `"..."`.
#[must_use]
pub fn format_quoted_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parses a `"..."` string with full escape handling (`\"`, `\\`, `\n`, `\r`, `\t`).
fn validate_version(s: &str, line_no: usize) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 32
        || !s.as_bytes().first().is_some_and(u8::is_ascii_digit)
        || s.contains("..")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(format!("anvil.spec:{line_no}: invalid version `{s}`"));
    }
    Ok(())
}

pub fn parse_quoted_str(val: &str, line_no: usize) -> Result<String, String> {
    if !val.starts_with('"') || !val.ends_with('"') || val.len() < 2 {
        return Err(format!("anvil.spec:{line_no}: expected quoted string"));
    }
    let inner = val.get(1..val.len() - 1).unwrap_or("");
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(format!(
                        "anvil.spec:{line_no}: unsupported escape sequence `\\{other}`"
                    ));
                }
                None => {
                    return Err(format!(
                        "anvil.spec:{line_no}: trailing backslash in quoted string"
                    ));
                }
            }
        } else if c == '"' {
            return Err(format!(
                "anvil.spec:{line_no}: unescaped quote inside string literal"
            ));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// Quote-aware comma splitter so commas inside `"..."` never split inline tables or lists.
pub fn split_quote_aware(input: &str, delim: char) -> Result<Vec<String>, String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escape = false;
    for ch in input.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                cur.push(ch);
                escape = true;
            } else if ch == '"' {
                cur.push(ch);
                in_quotes = false;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            cur.push(ch);
            in_quotes = true;
        } else if ch == delim {
            parts.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if in_quotes {
        return Err("unterminated quoted string in inline list/table".into());
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_owned());
    }
    Ok(parts)
}

fn parse_dep_inline_table(val: &str, line_no: usize) -> Result<DepSpec, String> {
    if !val.starts_with('{') || !val.ends_with('}') {
        return Err(format!(
            "anvil.spec:{line_no}: dependency must be an inline table `{{ path = \"...\" }}`"
        ));
    }
    let inner = val.get(1..val.len() - 1).unwrap_or("").trim();
    let mut path = None;
    let mut archive = None;
    let mut sha256 = None;
    let mut archive_sha256 = None;
    let items = split_quote_aware(inner, ',').map_err(|e| format!("anvil.spec:{line_no}: {e}"))?;
    for part in items {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let Some((k, v)) = p.split_once('=') else {
            return Err(format!(
                "anvil.spec:{line_no}: invalid dependency entry `{p}`"
            ));
        };
        let k = k.trim();
        if (k == "sha256" && sha256.is_some())
            || (k == "archive_sha256" && archive_sha256.is_some())
        {
            return Err(format!(
                "anvil.spec:{line_no}: duplicate dependency field {k}"
            ));
        }
        let v = v.trim();
        if FORBIDDEN_HOOK_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
            return Err(format!(
                "anvil.spec:{line_no}: forbidden hook key `{k}` in dependency"
            ));
        }
        let s = parse_quoted_str(v, line_no)?;
        match k {
            "path" => {
                if path.is_some() {
                    return Err(format!("anvil.spec:{line_no}: duplicate `path` field"));
                }
                let _ = validate_rel_path(&s)?;
                path = Some(s);
            }
            "archive" => {
                if archive.is_some() {
                    return Err(format!("anvil.spec:{line_no}: duplicate `archive` field"));
                }
                let _ = validate_rel_path(&s)?;
                archive = Some(s);
            }
            "sha256" => {
                if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "anvil.spec:{line_no}: sha256 must be 64 hex characters"
                    ));
                }
                sha256 = Some(s.to_ascii_lowercase());
            }
            "archive_sha256" => {
                if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "anvil.spec:{line_no}: archive_sha256 must be 64 hex characters"
                    ));
                }
                archive_sha256 = Some(s.to_ascii_lowercase());
            }
            _ => {
                return Err(format!(
                    "anvil.spec:{line_no}: unknown dependency field `{k}`"
                ));
            }
        }
    }
    if path.is_some() && archive.is_some() {
        return Err(format!(
            "anvil.spec:{line_no}: dependency cannot specify both `path` and `archive`"
        ));
    }
    if path.is_none() && archive.is_none() {
        return Err(format!(
            "anvil.spec:{line_no}: dependency must specify `path` or `archive`"
        ));
    }
    Ok(DepSpec {
        path,
        archive,
        sha256,
        archive_sha256,
    })
}

fn strip_comment_quote_aware(line: &str) -> &str {
    let mut in_str = false;
    let mut escape = false;
    for (i, ch) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if ch == '\\' && in_str {
            escape = true;
            continue;
        }
        if ch == '"' {
            in_str = !in_str;
        } else if ch == '#' && !in_str {
            return line.get(..i).unwrap_or("");
        }
    }
    line
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn rejects_post_install_hooks_and_path_traversal() {
        let bad_hook = "spec 1\nproject {\nname = \"a\"\npost_install = \"evil\"\n}\n";
        assert!(Manifest::parse(bad_hook).is_err());

        let bad_path =
            "spec 1\nproject {\nname = \"a\"\n}\nlibs {\nx = { path = \"../escape\" }\n}\n";
        assert!(Manifest::parse(bad_path).is_err());
    }

    #[test]
    fn roundtrips_spec_with_commas_and_escapes_and_seal() {
        let mut deps = BTreeMap::new();
        deps.insert(
            "comma_lib".to_owned(),
            DepSpec {
                path: Some("libs/my, lib".to_owned()),
                archive: None,
                sha256: Some("a".repeat(64)),
                archive_sha256: None,
            },
        );
        let m = Manifest {
            name: "demo_app".to_owned(),
            version: "0.2.0".to_owned(),
            kind: PkgKind::Dylib,
            entry: "src/lib.blt".to_owned(),
            opt: "O2".to_owned(),
            target: Some("win64".to_owned()),
            dependencies: deps,
        };
        let rendered = m.render();
        let parsed = Manifest::parse(&rendered).expect("reparse spec");
        assert_eq!(parsed, m);

        let seal_text = render_seal(&[SealEntry {
            name: "comma_lib".to_owned(),
            source: "libs/my, lib".to_owned(),
            sha256: "b".repeat(64),
            archive_sha256: Some("c".repeat(64)),
            files: 3,
        }]);
        let seal = parse_seal(&seal_text).expect("parse seal");
        assert_eq!(seal.len(), 1);
        assert_eq!(seal["comma_lib"].files, 3);
        assert_eq!(seal["comma_lib"].source, "libs/my, lib");
    }

    #[test]
    fn v023_bug1_rejects_version_path_traversal() {
        for bad in [
            "1/../../../escaped",
            "../evil",
            "1.0\\evil",
            "1.0:evil",
            "v1.0.0",
            "1.0..2",
            "1.0 evil",
        ] {
            let spec = format!(
                "spec 1\n\nproject {{\n    name = \"demo\"\n    version = \"{bad}\"\n    kind = \"app\"\n    entry = \"src/main.blt\"\n}}\n"
            );
            assert!(
                Manifest::parse(&spec).is_err(),
                "expected Manifest::parse to reject traversal/invalid version `{bad}`"
            );
        }
        let ok_spec = "spec 1\n\nproject {\n    name = \"demo\"\n    version = \"0.2.3-rc1+build.4\"\n    kind = \"app\"\n    entry = \"src/main.blt\"\n}\n";
        assert!(Manifest::parse(ok_spec).is_ok());
    }
}

#[test]
fn v024_bug9_manifest_rejects_duplicate_keys_in_project_and_build() {
    let project = "project {\nname=\"demo\"\n}\n";
    for extra in [
        "build {\nopt=\"O0\"\nopt=\"O2\"\n}",
        "build {\n}\nbuild {\n}",
        "[package]\nname=\"other\"",
        "project {\nname=\"other\"\n}",
    ] {
        assert!(
            Manifest::parse(&format!("{project}{extra}")).is_err(),
            "{extra}"
        );
    }
    assert!(Manifest::parse("[project]\nname=\"a\"\nname=\"b\"").is_err());
    let hash = "a".repeat(64);
    for field in ["sha256", "archive_sha256"] {
        let dep = format!("{{path=\"libs/x\",{field}=\"{hash}\",{field}=\"{hash}\"}}");
        assert!(parse_dep_inline_table(&dep, 1).is_err());
    }
}
#[test]
fn v024_bug10_manifest_and_seal_accept_utf8_bom() {
    assert!(Manifest::parse("\u{feff}spec 1\nproject {\nname=\"demo\"\n}").is_ok());
    assert!(parse_seal("\u{feff}seal 1\n").is_ok());
}
#[test]
fn v024_bug11_seal_requires_header_and_rejects_duplicate_fields() {
    let hash = "a".repeat(64);
    let fields = [
        "source=\"libs/foo\"".to_owned(),
        format!("sha256=\"{hash}\""),
        format!("archive_sha256=\"{hash}\""),
        "files=1".to_owned(),
    ];
    let block = format!("dep \"foo\" {{\n{}\n", fields.join("\n"));
    let valid = format!("{block}}}\n");
    assert!(parse_seal(&format!("seal 1\n{valid}")).is_ok());
    for bad in ["", "seal 1\nseal 1", &valid, &format!("{valid}seal 1")] {
        assert!(parse_seal(bad).is_err());
    }
    for field in fields {
        assert!(parse_seal(&format!("seal 1\n{block}{field}\n}}")).is_err());
    }
}
