use billet_span::{Span, SymId};
use std::num::NonZeroU32;

/// Maximum type depth, counting the named base as one level.
pub const MAX_TYPE_DEPTH: usize = 256;

macro_rules! define_id {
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

define_id!(ExprId);
define_id!(StmtId);
define_id!(BlockId);
define_id!(TypeId);

#[derive(Clone, Debug)]
pub struct AstModule {
    pub lib_decl: Option<LibDecl>,
    pub incs: Vec<IncDecl>,
    pub consts: Vec<ConstDecl>,
    pub datas: Vec<DataDecl>,
    pub flags: Vec<FlagDecl>,
    pub procs: Vec<ProcDecl>,
    pub externs: Vec<ExternBlock>,
    pub mod_aliases: Vec<ModAlias>,
    // SoA arenas
    pub exprs: Vec<Expr>,
    pub expr_spans: Vec<Span>,
    pub stmts: Vec<Stmt>,
    pub stmt_spans: Vec<Span>,
    pub blocks: Vec<Block>,
    pub block_spans: Vec<Span>,
    pub types: Vec<TypeNode>,
    pub type_spans: Vec<Span>,
}

impl AstModule {
    #[must_use]
    pub fn new() -> Self {
        Self {
            lib_decl: None,
            incs: Vec::new(),
            consts: Vec::new(),
            datas: Vec::new(),
            flags: Vec::new(),
            procs: Vec::new(),
            externs: Vec::new(),
            mod_aliases: Vec::new(),
            exprs: Vec::new(),
            expr_spans: Vec::new(),
            stmts: Vec::new(),
            stmt_spans: Vec::new(),
            blocks: Vec::new(),
            block_spans: Vec::new(),
            types: Vec::new(),
            type_spans: Vec::new(),
        }
    }

    pub fn alloc_expr(&mut self, expr: Expr, span: Span) -> Option<ExprId> {
        let id = ExprId::from_index(self.exprs.len())?;
        self.exprs.push(expr);
        self.expr_spans.push(span);
        Some(id)
    }

    pub fn alloc_stmt(&mut self, stmt: Stmt, span: Span) -> Option<StmtId> {
        let id = StmtId::from_index(self.stmts.len())?;
        self.stmts.push(stmt);
        self.stmt_spans.push(span);
        Some(id)
    }

    pub fn alloc_block(&mut self, block: Block, span: Span) -> Option<BlockId> {
        let id = BlockId::from_index(self.blocks.len())?;
        self.blocks.push(block);
        self.block_spans.push(span);
        Some(id)
    }

    pub fn alloc_type(&mut self, ty: TypeNode, span: Span) -> Option<TypeId> {
        let id = TypeId::from_index(self.types.len())?;
        self.types.push(ty);
        self.type_spans.push(span);
        Some(id)
    }

    #[must_use]
    pub fn expr(&self, id: ExprId) -> Option<&Expr> {
        self.exprs.get(id.index())
    }

    #[must_use]
    pub fn expr_span(&self, id: ExprId) -> Option<Span> {
        self.expr_spans.get(id.index()).copied()
    }

    #[must_use]
    pub fn stmt(&self, id: StmtId) -> Option<&Stmt> {
        self.stmts.get(id.index())
    }

    #[must_use]
    pub fn stmt_span(&self, id: StmtId) -> Option<Span> {
        self.stmt_spans.get(id.index()).copied()
    }

    #[must_use]
    pub fn block(&self, id: BlockId) -> Option<&Block> {
        self.blocks.get(id.index())
    }

    #[must_use]
    pub fn block_span(&self, id: BlockId) -> Option<Span> {
        self.block_spans.get(id.index()).copied()
    }

    #[must_use]
    pub fn ty(&self, id: TypeId) -> Option<&TypeNode> {
        self.types.get(id.index())
    }

    #[must_use]
    pub fn type_span(&self, id: TypeId) -> Option<Span> {
        self.type_spans.get(id.index()).copied()
    }
}

impl Default for AstModule {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug)]
pub struct LibDecl {
    pub path: Vec<SymId>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct IncDecl {
    pub is_use: bool,
    pub path: Vec<SymId>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct ConstDecl {
    pub is_export: bool,
    pub name: SymId,
    pub ty: TypeId,
    pub init: ExprId,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct FieldDecl {
    pub name: SymId,
    pub ty: TypeId,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct DataDecl {
    pub is_export: bool,
    pub name: SymId,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct FlagVariant {
    pub name: SymId,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct FlagDecl {
    pub is_export: bool,
    pub name: SymId,
    pub variants: Vec<FlagVariant>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct Param {
    pub name: SymId,
    pub ty: TypeId,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct ProcDecl {
    pub is_export: bool,
    pub is_raw: bool,
    pub name: SymId,
    pub params: Vec<Param>,
    pub ret_ty: Option<TypeId>,
    pub body: Option<BlockId>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct ExternProcDecl {
    pub is_export: bool,
    pub name: SymId,
    pub params: Vec<Param>,
    pub ret_ty: Option<TypeId>,
    pub win_sym: Option<Vec<u8>>,
    pub linux_sym: Option<Vec<u8>>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct ExternBlock {
    pub abi: Vec<u8>,
    pub win_lib: Vec<u8>,
    pub linux_lib: Vec<u8>,
    pub procs: Vec<ExternProcDecl>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct ModAlias {
    pub alias: SymId,
    pub full_path: String,
    pub members: Vec<(SymId, SymId)>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub stmts: Vec<StmtId>,
}

#[derive(Clone, Debug)]
pub enum TypeNode {
    Named(SymId),
    Ptr(TypeId),
    Array { elem: TypeId, len: u64 },
    Slice { elem: TypeId, is_mut: bool },
    Optional(TypeId),
    ErrorUnion { ok: TypeId, err: TypeId },
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    RemAssign,
    BitAndAssign,
    BitOrAssign,
    BitXorAssign,
    ShlAssign,
    ShrAssign,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnaryOp {
    Neg,
    Not,
    BitNot,
    AddrOf,
    Deref,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BinaryOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    BitOr,
    BitXor,
    BitAnd,
    Shl,
    Shr,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Clone, Debug)]
pub enum ElseBranch {
    If(StmtId),
    Block(BlockId),
}

#[derive(Clone, Debug)]
pub enum RepKind {
    Forever,
    Cond(ExprId),
    ForIn { binding: SymId, iter: ExprId },
}

#[derive(Clone, Debug)]
pub enum Pattern {
    Wildcard(Span),
    IntLit(i128, Span),
    BoolLit(bool, Span),
    CharLit(u8, Span),
    FlagVariant {
        flag_name: SymId,
        variant: SymId,
        span: Span,
    },
}

#[derive(Clone, Debug)]
pub enum CmpArmBody {
    Block(BlockId),
    Expr(ExprId),
}

#[derive(Clone, Debug)]
pub struct CmpArm {
    pub pattern: Pattern,
    pub body: CmpArmBody,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub enum AtRetBody {
    Block(BlockId),
    Expr(ExprId),
}

#[derive(Clone, Debug)]
pub enum Stmt {
    Val {
        name: SymId,
        ty: Option<TypeId>,
        init: ExprId,
    },
    Var {
        name: SymId,
        ty: Option<TypeId>,
        init: ExprId,
    },
    If {
        cond: ExprId,
        then_blk: BlockId,
        else_branch: Option<ElseBranch>,
    },
    Rep {
        kind: RepKind,
        body: BlockId,
    },
    Cmp {
        scrutinee: ExprId,
        arms: Vec<CmpArm>,
    },
    Ret(Option<ExprId>),
    AtRet(AtRetBody),
    Trap(ExprId),
    Zone {
        name: SymId,
        body: BlockId,
    },
    Raw(BlockId),
    Break,
    Continue,
    Assign {
        target: ExprId,
        op: AssignOp,
        value: ExprId,
    },
    Expr(ExprId),
}

#[derive(Clone, Debug)]
pub enum Expr {
    IntLit(u64),
    FloatLit(f64),
    BoolLit(bool),
    CharLit(u8),
    StrLit(Vec<u8>),
    Zero,
    Ident(SymId),
    Unary {
        op: UnaryOp,
        operand: ExprId,
    },
    Binary {
        op: BinaryOp,
        lhs: ExprId,
        rhs: ExprId,
    },
    Call {
        callee: ExprId,
        args: Vec<ExprId>,
    },
    Index {
        base: ExprId,
        index: ExprId,
    },
    Slice {
        base: ExprId,
        start: ExprId,
        end: ExprId,
    },
    Field {
        base: ExprId,
        field: SymId,
    },
    StructLit {
        name: SymId,
        fields: Vec<(SymId, ExprId, Span)>,
    },
    ArrayLit(Vec<ExprId>),
    Catch {
        expr: ExprId,
        err_binding: SymId,
        handler: BlockId,
    },
    CmpExpr {
        scrutinee: ExprId,
        arms: Vec<CmpArm>,
    },
    LdVol(ExprId),
    StVol {
        ptr: ExprId,
        val: ExprId,
    },
    SizeOf(TypeId),
    AlignOf(TypeId),
}
