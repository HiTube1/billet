use std::collections::HashMap;
use std::num::NonZeroU32;

/// 4-byte niche-optimized handle identifying a source file.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct FileId(NonZeroU32);

impl FileId {
    pub const DUMMY: Self = Self(NonZeroU32::MIN);

    #[must_use]
    pub fn from_index(idx: usize) -> Option<Self> {
        u32::try_from(idx)
            .ok()?
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .map(Self)
    }

    #[must_use]
    pub const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0.get()
    }
}

/// 4-byte niche-optimized interned symbol handle.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct SymId(NonZeroU32);

impl SymId {
    #[must_use]
    pub fn from_index(idx: usize) -> Option<Self> {
        u32::try_from(idx)
            .ok()?
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .map(Self)
    }

    #[must_use]
    pub fn from_raw(raw: u32) -> Option<Self> {
        NonZeroU32::new(raw).map(Self)
    }

    #[must_use]
    pub const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0.get()
    }
}

/// Byte offset span within a specific source file.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct Span {
    pub file: FileId,
    pub start: u32,
    pub end: u32,
}

impl Span {
    #[must_use]
    pub const fn new(file: FileId, start: u32, end: u32) -> Self {
        Self { file, start, end }
    }

    #[must_use]
    pub const fn merge(self, other: Self) -> Self {
        let start = if self.start < other.start {
            self.start
        } else {
            other.start
        };
        let end = if self.end > other.end {
            self.end
        } else {
            other.end
        };
        Self {
            file: self.file,
            start,
            end,
        }
    }
}

const _: () = assert!(std::mem::size_of::<Option<FileId>>() == 4);
const _: () = assert!(std::mem::size_of::<Option<SymId>>() == 4);
const _: () = assert!(std::mem::size_of::<Span>() == 12);

/// Stored source file with precomputed line-start byte offsets.
#[derive(Clone, Debug)]
pub struct SourceFile {
    pub id: FileId,
    pub name: String,
    pub bytes: Vec<u8>,
    pub line_starts: Vec<u32>,
}

impl SourceFile {
    #[must_use]
    pub fn line_col(&self, byte_offset: u32) -> (u32, u32) {
        let idx = match self.line_starts.binary_search(&byte_offset) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = self.line_starts.get(idx).copied().unwrap_or(0);
        let line = u32::try_from(idx).unwrap_or(u32::MAX).saturating_add(1);
        let start_usize = usize::try_from(line_start).unwrap_or(0);
        let end_usize = usize::try_from(byte_offset)
            .unwrap_or(self.bytes.len())
            .min(self.bytes.len());
        let prefix = self.bytes.get(start_usize..end_usize).unwrap_or(&[]);
        let prefix = if idx == 0 {
            prefix.strip_prefix(b"\xef\xbb\xbf").unwrap_or(prefix)
        } else {
            prefix
        };
        let char_count = String::from_utf8_lossy(prefix).chars().count();
        let col = u32::try_from(char_count)
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        (line, col)
    }

    #[must_use]
    pub fn span_char_width(&self, start: u32, end: u32) -> usize {
        let s = usize::try_from(start).unwrap_or(0).min(self.bytes.len());
        let e = usize::try_from(end).unwrap_or(s).clamp(s, self.bytes.len());
        let slice = self.bytes.get(s..e).unwrap_or(&[]);
        String::from_utf8_lossy(slice).chars().count().clamp(1, 64)
    }

    #[must_use]
    pub fn line_bytes(&self, line_1based: u32) -> &[u8] {
        let idx = usize::try_from(line_1based.saturating_sub(1)).unwrap_or(0);
        let Some(&start_u32) = self.line_starts.get(idx) else {
            return &[];
        };
        let start = usize::try_from(start_u32).unwrap_or(0);
        let end = self
            .line_starts
            .get(idx.saturating_add(1))
            .and_then(|&v| usize::try_from(v).ok())
            .unwrap_or(self.bytes.len());
        let slice = self.bytes.get(start..end).unwrap_or(&[]);
        let slice = if idx == 0 {
            slice.strip_prefix(b"\xef\xbb\xbf").unwrap_or(slice)
        } else {
            slice
        };
        let slice = slice.strip_suffix(b"\n").unwrap_or(slice);
        slice.strip_suffix(b"\r").unwrap_or(slice)
    }
}

/// Pure in-memory registry of source files.
#[derive(Default, Debug)]
pub struct SourceMap {
    files: Vec<SourceFile>,
}

impl SourceMap {
    #[must_use]
    pub fn new() -> Self {
        Self { files: Vec::new() }
    }

    pub fn add_file(&mut self, name: impl Into<String>, bytes: Vec<u8>) -> Option<FileId> {
        let id = FileId::from_index(self.files.len())?;
        let mut line_starts = vec![0u32];
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                let next = u32::try_from(i.checked_add(1)?).ok()?;
                line_starts.push(next);
            }
        }
        self.files.push(SourceFile {
            id,
            name: name.into(),
            bytes,
            line_starts,
        });
        Some(id)
    }

    #[must_use]
    pub fn get(&self, id: FileId) -> Option<&SourceFile> {
        self.files.get(id.index())
    }
}

/// Append-only string interner producing 4-byte `SymId` handles.
#[derive(Debug)]
pub struct StringInterner {
    map: HashMap<String, SymId>,
    strings: Vec<String>,
}

impl Default for StringInterner {
    fn default() -> Self {
        Self::new()
    }
}

impl StringInterner {
    #[must_use]
    pub fn new() -> Self {
        let mut this = Self {
            map: HashMap::new(),
            strings: Vec::new(),
        };
        for builtin in [
            "FsErr",
            "NotFound",
            "PermissionDenied",
            "AlreadyExists",
            "InvalidPath",
            "IoError",
            "OsErr",
            "BufferTooSmall",
            "OutOfRange",
        ] {
            let _ = this.intern(builtin);
        }
        this
    }

    #[must_use]
    pub fn find(&self, text: &str) -> Option<SymId> {
        self.map.get(text).copied()
    }

    pub fn intern(&mut self, text: &str) -> Option<SymId> {
        if let Some(&id) = self.map.get(text) {
            return Some(id);
        }
        let id = SymId::from_index(self.strings.len())?;
        let owned = text.to_owned();
        self.strings.push(owned.clone());
        self.map.insert(owned, id);
        Some(id)
    }

    #[must_use]
    pub fn resolve(&self, id: SymId) -> &str {
        self.strings
            .get(id.index())
            .map(String::as_str)
            .unwrap_or("<invalid-sym>")
    }
}
