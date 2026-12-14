use billet_span::{Span, SymId};
use std::num::NonZeroU32;

macro_rules! define_sema_id {
    ($name:ident) => {
        #[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
        pub struct $name(NonZeroU32);

        impl $name {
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
        }

        const _: () = assert!(std::mem::size_of::<Option<$name>>() == 4);
    };
}

define_sema_id!(TyId);
define_sema_id!(DataId);
define_sema_id!(FlagId);
define_sema_id!(ProcId);
define_sema_id!(LocalId);

/// Storage-level ABI classification.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AbiClass {
    Void,
    Scalar {
        width: u8,
        signed: bool,
        is_float: bool,
    },
    Aggregate {
        size: u64,
        align: u64,
    },
}

/// Function call / return passing convention derived from `AbiClass`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PassMode {
    Void,
    DirectReg {
        width: u8,
        signed: bool,
        is_float: bool,
    },
    IndirectPtr {
        size: u64,
        align: u64,
    },
}

impl AbiClass {
    #[must_use]
    pub const fn size(self) -> u64 {
        match self {
            Self::Void => 0,
            Self::Scalar { width, .. } => width as u64,
            Self::Aggregate { size, .. } => size,
        }
    }

    #[must_use]
    pub const fn align(self) -> u64 {
        match self {
            Self::Void => 1,
            Self::Scalar { width, .. } => width as u64,
            Self::Aggregate { align, .. } => align,
        }
    }

    #[must_use]
    pub const fn pass_mode(self) -> PassMode {
        match self {
            Self::Void => PassMode::Void,
            Self::Scalar {
                width,
                signed,
                is_float,
            } => PassMode::DirectReg {
                width,
                signed,
                is_float,
            },
            Self::Aggregate { size: 0, .. } => PassMode::Void,
            Self::Aggregate { size, align } => match size {
                1 => PassMode::DirectReg {
                    width: 1,
                    signed: false,
                    is_float: false,
                },
                2 => PassMode::DirectReg {
                    width: 2,
                    signed: false,
                    is_float: false,
                },
                4 => PassMode::DirectReg {
                    width: 4,
                    signed: false,
                    is_float: false,
                },
                8 => PassMode::DirectReg {
                    width: 8,
                    signed: false,
                    is_float: false,
                },
                // 3, 5, 6, 7 bytes and >8 bytes MUST pass/return via indirect pointer / sret!
                _ => PassMode::IndirectPtr { size, align },
            },
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum IntWidth {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
}

impl IntWidth {
    #[must_use]
    pub const fn bytes(self) -> u8 {
        match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 => 4,
            Self::I64 | Self::U64 => 8,
        }
    }

    #[must_use]
    pub const fn is_signed(self) -> bool {
        matches!(self, Self::I8 | Self::I16 | Self::I32 | Self::I64)
    }

    #[must_use]
    pub const fn min_val(self) -> i128 {
        match self {
            Self::I8 => i8::MIN as i128,
            Self::U8 | Self::U16 | Self::U32 | Self::U64 => 0,
            Self::I16 => i16::MIN as i128,
            Self::I32 => i32::MIN as i128,
            Self::I64 => i64::MIN as i128,
        }
    }

    #[must_use]
    pub const fn max_val(self) -> i128 {
        match self {
            Self::I8 => i8::MAX as i128,
            Self::U8 => u8::MAX as i128,
            Self::I16 => i16::MAX as i128,
            Self::U16 => u16::MAX as i128,
            Self::I32 => i32::MAX as i128,
            Self::U32 => u32::MAX as i128,
            Self::I64 => i64::MAX as i128,
            Self::U64 => u64::MAX as i128,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum FloatWidth {
    F32,
    F64,
}

impl FloatWidth {
    #[must_use]
    pub const fn bytes(self) -> u8 {
        match self {
            Self::F32 => 4,
            Self::F64 => 8,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum Ty {
    Error,
    Void,
    Bool,
    Int(IntWidth),
    Float(FloatWidth),
    Ptr(TyId),
    Array { elem: TyId, len: u64 },
    Slice { elem: TyId, is_mut: bool },
    Optional(TyId),
    ErrorUnion { ok: TyId, err: TyId },
    Data(DataId),
    Flag(FlagId),
}

#[derive(Clone, Debug)]
pub struct FieldLayout {
    pub name: SymId,
    pub ty: TyId,
    pub offset: u64,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct DataInfo {
    pub id: DataId,
    pub name: SymId,
    pub fields: Vec<FieldLayout>,
    pub size: u64,
    pub align: u64,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct FlagInfo {
    pub id: FlagId,
    pub name: SymId,
    pub variants: Vec<(SymId, u16, Span)>,
    pub width: u8, // 1 or 2 bytes
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct TypeArena {
    tys: Vec<Ty>,
    pub datas: Vec<DataInfo>,
    pub flags: Vec<FlagInfo>,
    pub ty_error: TyId,
    pub ty_void: TyId,
    pub ty_bool: TyId,
    pub ty_u8: TyId,
    pub ty_i8: TyId,
    pub ty_u16: TyId,
    pub ty_i16: TyId,
    pub ty_u32: TyId,
    pub ty_i32: TyId,
    pub ty_u64: TyId,
    pub ty_i64: TyId,
    pub ty_f32: TyId,
    pub ty_f64: TyId,
    pub ty_byte_slice: TyId,
    pub ty_mut_byte_slice: TyId,
}

impl TypeArena {
    #[must_use]
    pub fn new() -> Self {
        let mut tys = Vec::with_capacity(32);
        let mut add = |t: Ty| -> TyId {
            let id = TyId::from_index(tys.len()).unwrap_or_else(|| unreachable!());
            tys.push(t);
            id
        };
        let ty_error = add(Ty::Error);
        let ty_void = add(Ty::Void);
        let ty_bool = add(Ty::Bool);
        let ty_u8 = add(Ty::Int(IntWidth::U8));
        let ty_i8 = add(Ty::Int(IntWidth::I8));
        let ty_u16 = add(Ty::Int(IntWidth::U16));
        let ty_i16 = add(Ty::Int(IntWidth::I16));
        let ty_u32 = add(Ty::Int(IntWidth::U32));
        let ty_i32 = add(Ty::Int(IntWidth::I32));
        let ty_u64 = add(Ty::Int(IntWidth::U64));
        let ty_i64 = add(Ty::Int(IntWidth::I64));
        let ty_f32 = add(Ty::Float(FloatWidth::F32));
        let ty_f64 = add(Ty::Float(FloatWidth::F64));
        let ty_byte_slice = add(Ty::Slice {
            elem: ty_u8,
            is_mut: false,
        });
        let ty_mut_byte_slice = add(Ty::Slice {
            elem: ty_u8,
            is_mut: true,
        });
        Self {
            tys,
            datas: Vec::new(),
            flags: Vec::new(),
            ty_error,
            ty_void,
            ty_bool,
            ty_u8,
            ty_i8,
            ty_u16,
            ty_i16,
            ty_u32,
            ty_i32,
            ty_u64,
            ty_i64,
            ty_f32,
            ty_f64,
            ty_byte_slice,
            ty_mut_byte_slice,
        }
    }

    pub fn intern(&mut self, ty: Ty) -> TyId {
        for (i, existing) in self.tys.iter().enumerate() {
            if *existing == ty {
                if let Some(id) = TyId::from_index(i) {
                    return id;
                }
            }
        }
        let id = TyId::from_index(self.tys.len()).unwrap_or(self.ty_error);
        self.tys.push(ty);
        id
    }

    #[must_use]
    pub fn get(&self, id: TyId) -> Ty {
        self.tys.get(id.index()).copied().unwrap_or(Ty::Error)
    }

    #[must_use]
    pub fn data(&self, id: DataId) -> Option<&DataInfo> {
        self.datas.get(id.index())
    }

    #[must_use]
    pub fn flag(&self, id: FlagId) -> Option<&FlagInfo> {
        self.flags.get(id.index())
    }

    #[must_use]
    pub fn is_int(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Int(_))
    }

    #[must_use]
    pub fn is_signed_int(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Int(w) if w.is_signed())
    }

    #[must_use]
    pub fn is_float(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Float(_))
    }

    #[must_use]
    pub fn is_numeric(&self, id: TyId) -> bool {
        self.is_int(id) || self.is_float(id)
    }

    #[must_use]
    pub fn is_ordered(&self, id: TyId) -> bool {
        self.is_numeric(id)
    }

    #[must_use]
    pub fn is_equatable(&self, id: TyId) -> bool {
        matches!(
            self.get(id),
            Ty::Int(_) | Ty::Float(_) | Ty::Bool | Ty::Flag(_) | Ty::Ptr(_)
        )
    }

    #[must_use]
    pub fn is_printable(&self, id: TyId) -> bool {
        match self.get(id) {
            Ty::Int(_) | Ty::Float(_) | Ty::Bool | Ty::Flag(_) => true,
            Ty::Slice { elem, .. } => elem == self.ty_u8,
            Ty::Array { elem, .. } => elem == self.ty_u8,
            _ => false,
        }
    }

    #[must_use]
    pub fn is_ptr(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Ptr(_))
    }

    #[must_use]
    pub fn abi_of(&self, id: TyId) -> AbiClass {
        match self.get(id) {
            Ty::Error | Ty::Void => AbiClass::Void,
            Ty::Bool => AbiClass::Scalar {
                width: 1,
                signed: false,
                is_float: false,
            },
            Ty::Int(w) => AbiClass::Scalar {
                width: w.bytes(),
                signed: w.is_signed(),
                is_float: false,
            },
            Ty::Float(w) => AbiClass::Scalar {
                width: w.bytes(),
                signed: true,
                is_float: true,
            },
            Ty::Ptr(_) => AbiClass::Scalar {
                width: 8,
                signed: false,
                is_float: false,
            },
            Ty::Flag(fid) => {
                let width = self.flag(fid).map_or(1, |f| f.width);
                AbiClass::Scalar {
                    width,
                    signed: false,
                    is_float: false,
                }
            }
            Ty::Slice { .. } => AbiClass::Aggregate { size: 16, align: 8 },
            Ty::Array { .. } | Ty::Optional(_) | Ty::ErrorUnion { .. } => {
                self.checked_abi_of(id).unwrap_or(AbiClass::Void)
            }
            Ty::Data(did) => {
                if let Some(d) = self.data(did) {
                    AbiClass::Aggregate {
                        size: d.size,
                        align: d.align,
                    }
                } else {
                    AbiClass::Void
                }
            }
        }
    }

    /// Checked layout calculation returning `None` on any size/offset/alignment overflow
    /// or if the total byte size exceeds the 1 GiB static layout limit.
    #[must_use]
    pub fn checked_abi_of(&self, id: TyId) -> Option<AbiClass> {
        const MAX_LAYOUT_BYTES: u64 = 1u64 << 30;
        match self.get(id) {
            Ty::Array { elem, len } => {
                let e = self.checked_abi_of(elem)?;
                let size = e.size().checked_mul(len)?;
                if size > MAX_LAYOUT_BYTES {
                    return None;
                }
                Some(AbiClass::Aggregate {
                    size,
                    align: e.align(),
                })
            }
            Ty::Optional(inner) => {
                let i = self.checked_abi_of(inner)?;
                let align = i.align().max(1);
                let val_off = align_up(1, align)?;
                let raw_end = val_off.checked_add(i.size())?;
                let size = align_up(raw_end, align)?;
                if size > MAX_LAYOUT_BYTES {
                    return None;
                }
                Some(AbiClass::Aggregate { size, align })
            }
            Ty::ErrorUnion { ok, err } => {
                let o = self.checked_abi_of(ok)?;
                let e = self.checked_abi_of(err)?;
                let align = o.align().max(e.align()).max(1);
                let payload_off = align_up(1, align)?;
                let payload_size = o.size().max(e.size());
                let raw_end = payload_off.checked_add(payload_size)?;
                let size = align_up(raw_end, align)?;
                if size > MAX_LAYOUT_BYTES {
                    return None;
                }
                Some(AbiClass::Aggregate { size, align })
            }
            _ => Some(self.abi_of(id)),
        }
    }

    #[must_use]
    pub fn error_union_payload_offset(&self, ok: TyId, err: TyId) -> u64 {
        self.abi_of(ok).align().max(self.abi_of(err).align()).max(1)
    }
}

impl Default for TypeArena {
    fn default() -> Self {
        Self::new()
    }
}

#[must_use]
pub fn align_up(val: u64, align: u64) -> Option<u64> {
    if align <= 1 {
        return Some(val);
    }
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}
