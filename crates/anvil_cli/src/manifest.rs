use crate::safe_path::{validate_pkg_name, validate_rel_path};
use std::collections::BTreeMap;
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
    Bin,
    Lib,
    Shared,
}

impl PkgKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bin => "bin",
            Self::Lib => "lib",
            Self::Shared => "shared",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepSpec {
    pub path: Option<String>,
    pub archive: Option<String>,
    pub sha256: Option<String>,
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

impl Manifest {
    pub fn parse(src: &str) -> Result<Self, String> {
        let mut section = String::new();
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut kind = PkgKind::Bin;
        let mut entry: Option<String> = None;
        let mut opt = "O2".to_owned();
        let mut target: Option<String> = None;
        let mut dependencies: BTreeMap<String, DepSpec> = BTreeMap::new();

        for (line_idx, raw_line) in src.lines().enumerate() {
            let line_no = line_idx + 1;
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = line
                    .get(1..line.len().saturating_sub(1))
                    .unwrap_or("")
                    .trim();
                let sec_lower = sec.to_ascii_lowercase();
                if FORBIDDEN_HOOK_KEYS
                    .iter()
                    .any(|&bad| sec_lower == bad || sec_lower.starts_with(&format!("{bad}.")))
                {
                    return Err(format!(
                        "billet.toml:{line_no}: security policy forbids executable hook section `[{sec}]`"
                    ));
                }
                if !matches!(sec, "package" | "dependencies" | "build") {
                    return Err(format!(
                        "billet.toml:{line_no}: unknown section `[{sec}]` (allowed: [package], [dependencies], [build])"
                    ));
                }
                section = sec.to_owned();
                continue;
            }

            let Some((k_raw, v_raw)) = line.split_once('=') else {
                return Err(format!("billet.toml:{line_no}: expected `key = value`"));
            };
            let key = k_raw.trim();
            let val = v_raw.trim();
            let key_lower = key.to_ascii_lowercase();
            if FORBIDDEN_HOOK_KEYS.contains(&key_lower.as_str()) {
                return Err(format!(
                    "billet.toml:{line_no}: security policy forbids executable hook key `{key}`"
                ));
            }

            match section.as_str() {
                "package" => match key {
                    "name" => {
                        let s = parse_quoted_str(val, line_no)?;
                        validate_pkg_name(&s)?;
                        name = Some(s);
                    }
                    "version" => {
                        let s = parse_quoted_str(val, line_no)?;
                        validate_semver(&s, line_no)?;
                        version = Some(s);
                    }
                    "kind" => {
                        let s = parse_quoted_str(val, line_no)?;
                        kind = match s.as_str() {
                            "bin" => PkgKind::Bin,
                            "lib" => PkgKind::Lib,
                            "shared" => PkgKind::Shared,
                            other => {
                                return Err(format!(
                                    "billet.toml:{line_no}: unsupported package kind `{other}` (expected bin, lib, or shared)"
                                ));
                            }
                        };
                    }
                    "entry" => {
                        let s = parse_quoted_str(val, line_no)?;
                        let _ = validate_rel_path(&s)?;
                        entry = Some(s);
                    }
                    "edition" => {
                        let _ = parse_quoted_str(val, line_no)?;
                    }
                    other => {
                        return Err(format!(
                            "billet.toml:{line_no}: unknown key `{other}` in [package]"
                        ));
                    }
                },
                "build" => match key {
                    "opt" => {
                        let s = parse_quoted_str(val, line_no)?;
                        if s != "O0" && s != "O2" {
                            return Err(format!(
                                "billet.toml:{line_no}: invalid opt `{s}` (expected O0 or O2)"
                            ));
                        }
                        opt = s;
                    }
                    "target" => {
                        let s = parse_quoted_str(val, line_no)?;
                        if s != "win64" && s != "linux-x64" {
                            return Err(format!(
                                "billet.toml:{line_no}: invalid target `{s}` (expected win64 or linux-x64)"
                            ));
                        }
                        target = Some(s);
                    }
                    other => {
                        return Err(format!(
                            "billet.toml:{line_no}: unknown key `{other}` in [build]"
                        ));
                    }
                },
                "dependencies" => {
                    validate_pkg_name(key)?;
                    let spec = parse_dep_table(val, line_no)?;
                    if dependencies.contains_key(key) {
                        return Err(format!(
                            "billet.toml:{line_no}: duplicate dependency `{key}`"
                        ));
                    }
                    dependencies.insert(key.to_owned(), spec);
                }
                _ => {
                    return Err(format!(
                        "billet.toml:{line_no}: key `{key}` found before any section header"
                    ));
                }
            }
        }

        let pkg_name = name.ok_or_else(|| "billet.toml: missing `[package].name`".to_owned())?;
        let pkg_ver =
            version.ok_or_else(|| "billet.toml: missing `[package].version`".to_owned())?;
        let pkg_entry = entry.unwrap_or_else(|| match kind {
            PkgKind::Bin => "src/main.blt".to_owned(),
            PkgKind::Lib | PkgKind::Shared => format!("src/{pkg_name}.blt"),
        });

        Ok(Self {
            name: pkg_name,
            version: pkg_ver,
            kind,
            entry: pkg_entry,
            opt,
            target,
            dependencies,
        })
    }

    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "[package]");
        let _ = writeln!(out, "name = \"{}\"", self.name);
        let _ = writeln!(out, "version = \"{}\"", self.version);
        let _ = writeln!(out, "kind = \"{}\"", self.kind.as_str());
        let _ = writeln!(out, "entry = \"{}\"", self.entry);
        let _ = writeln!(out);
        let _ = writeln!(out, "[build]");
        let _ = writeln!(out, "opt = \"{}\"", self.opt);
        if let Some(ref t) = self.target {
            let _ = writeln!(out, "target = \"{t}\"");
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "[dependencies]");
        for (dep_name, spec) in &self.dependencies {
            let mut parts: Vec<String> = Vec::new();
            if let Some(ref p) = spec.path {
                parts.push(format!("path = \"{p}\""));
            }
            if let Some(ref a) = spec.archive {
                parts.push(format!("archive = \"{a}\""));
            }
            if let Some(ref h) = spec.sha256 {
                parts.push(format!("sha256 = \"{h}\""));
            }
            let _ = writeln!(out, "{dep_name} = {{ {} }}", parts.join(", "));
        }
        out
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockEntry {
    pub name: String,
    pub source: String,
    pub sha256: String,
}

#[must_use]
pub fn render_lockfile(entries: &[LockEntry]) -> String {
    let mut sorted: Vec<&LockEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = String::from("# Generated by Anvil — do not edit manually\nversion = 1\n\n");
    for e in sorted {
        let _ = writeln!(out, "[[package]]");
        let _ = writeln!(out, "name = \"{}\"", e.name);
        let _ = writeln!(out, "source = \"{}\"", e.source);
        let _ = writeln!(out, "sha256 = \"{}\"", e.sha256);
        let _ = writeln!(out);
    }
    out
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_str {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_str = !in_str;
            continue;
        }
        if ch == '#' && !in_str {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

fn parse_quoted_str(val: &str, line_no: usize) -> Result<String, String> {
    let v = val.trim();
    if v.len() < 2 || !v.starts_with('"') || !v.ends_with('"') {
        return Err(format!(
            "billet.toml:{line_no}: expected quoted string, got `{v}`"
        ));
    }
    let inner = v.get(1..v.len() - 1).unwrap_or("");
    if inner.contains('\0') {
        return Err(format!("billet.toml:{line_no}: NUL byte forbidden"));
    }
    Ok(inner.to_owned())
}

fn validate_semver(ver: &str, line_no: usize) -> Result<(), String> {
    let parts: Vec<&str> = ver.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "billet.toml:{line_no}: invalid semver `{ver}` (expected MAJOR.MINOR.PATCH)"
        ));
    }
    Ok(())
}

fn parse_dep_table(val: &str, line_no: usize) -> Result<DepSpec, String> {
    let v = val.trim();
    if !v.starts_with('{') || !v.ends_with('}') {
        return Err(format!(
            "billet.toml:{line_no}: dependency must be an inline table `{{ path = \"...\", sha256 = \"...\" }}`"
        ));
    }
    let inner = v.get(1..v.len() - 1).unwrap_or("").trim();
    let mut path: Option<String> = None;
    let mut archive: Option<String> = None;
    let mut sha256: Option<String> = None;
    for field in inner.split(',') {
        let f = field.trim();
        if f.is_empty() {
            continue;
        }
        let Some((fk, fv)) = f.split_once('=') else {
            return Err(format!(
                "billet.toml:{line_no}: malformed dependency field `{f}`"
            ));
        };
        let fk = fk.trim();
        let fk_lower = fk.to_ascii_lowercase();
        if FORBIDDEN_HOOK_KEYS.contains(&fk_lower.as_str()) {
            return Err(format!(
                "billet.toml:{line_no}: security policy forbids `{fk}` in dependency table"
            ));
        }
        let s = parse_quoted_str(fv, line_no)?;
        match fk {
            "path" => {
                let _ = validate_rel_path(&s)?;
                path = Some(s);
            }
            "archive" => {
                let _ = validate_rel_path(&s)?;
                archive = Some(s);
            }
            "sha256" => {
                if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "billet.toml:{line_no}: invalid sha256 digest `{s}` (expected 64 hex chars)"
                    ));
                }
                sha256 = Some(s.to_ascii_lowercase());
            }
            other => {
                return Err(format!(
                    "billet.toml:{line_no}: unknown dependency key `{other}`"
                ));
            }
        }
    }
    if path.is_none() && archive.is_none() {
        return Err(format!(
            "billet.toml:{line_no}: dependency must specify `path` or `archive`"
        ));
    }
    Ok(DepSpec {
        path,
        archive,
        sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_post_install_hooks_and_path_traversal() {
        let hook_toml =
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\npost_install = \"calc.exe\"\n";
        assert!(Manifest::parse(hook_toml).is_err());

        let hook_sec = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[hooks]\nrun = \"sh\"\n";
        assert!(Manifest::parse(hook_sec).is_err());

        let trav_toml = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[dependencies]\nevil = { path = \"../outside\" }\n";
        assert!(Manifest::parse(trav_toml).is_err());
    }
}
