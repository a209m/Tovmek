use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Visibility {
    Public,
    Internal,
    Private,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum SymbolKind {
    Function,
    Method,
    Class,
    Struct,
    Enum,
    Trait,
    Interface,
    TypeAlias,
    Const,
    Test,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct Span {
    /// 1-indexed start line.
    pub start_line: usize,
    /// 1-indexed end line (inclusive).
    pub end_line: usize,
    /// 0-indexed start byte offset.
    pub start_byte: usize,
    /// 0-indexed end byte offset (exclusive).
    pub end_byte: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum ConditionKind {
    Guard,
    Branch,
    Return,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum LogicalOp {
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum CompareOp {
    Eq,
    NotEq,
    StrictEq,
    StrictNotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    In,
    NotIn,
    Is,
    IsNot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ConditionExpr {
    Not(Box<ConditionExpr>),
    Logical {
        op: LogicalOp,
        left: Box<ConditionExpr>,
        right: Box<ConditionExpr>,
    },
    Compare {
        op: CompareOp,
        left: Box<ConditionExpr>,
        right: Box<ConditionExpr>,
    },
    Number {
        raw: String,
        is_int: bool,
    },
    Bool(bool),
    MemberOrIdent(String),
    Other {
        normalized: String,
        refs: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConditionInfo {
    pub line: usize,
    pub end_line: usize,
    pub kind: ConditionKind,
    pub raw: String,
    pub action: String,
    pub consequence_hash: u64,
    pub alternative_hash: Option<u64>,
    pub fallthrough_hash: Option<u64>,
    pub has_trailing_sibling: bool,
    pub expr: ConditionExpr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum ArithOp {
    Add,
    Sub,
    Mul,
    Div,
    FloorDiv,
    Rem,
    Pow,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    UShr,
}

impl ArithOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::FloorDiv => "//",
            Self::Rem => "%",
            Self::Pow => "**",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::UShr => ">>>",
        }
    }

    pub fn is_commutative(self) -> bool {
        matches!(
            self,
            Self::Add | Self::Mul | Self::BitAnd | Self::BitOr | Self::BitXor
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ExprSlot {
    Return,
    Assign(Option<String>),
    Condition,
    CallArg,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArithTree {
    Leaf(String),
    Bin(u8, Vec<ArithTree>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArithOpInfo {
    pub line: usize,
    pub end_line: usize,
    pub op: ArithOp,
    pub left: String,
    pub right: String,
    pub raw: String,
    pub stmt_raw: String,
    pub slot: ExprSlot,
    pub is_compound: bool,
    pub target_name: Option<String>,
    #[serde(skip)]
    pub arith_tree: Option<ArithTree>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum SelectionKind {
    First,
    Last,
    Index,
    Min,
    Max,
    Sum,
    Average,
    Median,
    Reduce,
    ReduceRight,
    Find,
    FindLast,
    Filter,
    Some,
    Every,
    SortAsc,
    SortDesc,
}

impl SelectionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Last => "last",
            Self::Index => "index",
            Self::Min => "min",
            Self::Max => "max",
            Self::Sum => "sum",
            Self::Average => "average",
            Self::Median => "median",
            Self::Reduce => "reduce",
            Self::ReduceRight => "reduce_right",
            Self::Find => "find",
            Self::FindLast => "find_last",
            Self::Filter => "filter",
            Self::Some => "some",
            Self::Every => "every",
            Self::SortAsc => "sort_asc",
            Self::SortDesc => "sort_desc",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::First => "first element",
            Self::Last => "last element",
            Self::Index => "index access",
            Self::Min => "min",
            Self::Max => "max",
            Self::Sum => "sum",
            Self::Average => "average",
            Self::Median => "median",
            Self::Reduce => "reduce",
            Self::ReduceRight => "reduceRight",
            Self::Find => "find",
            Self::FindLast => "findLast",
            Self::Filter => "filter",
            Self::Some => "some",
            Self::Every => "every",
            Self::SortAsc => "ascending sort",
            Self::SortDesc => "descending sort",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelectionInfo {
    pub line: usize,
    pub end_line: usize,
    pub collection: String,
    pub kind: SelectionKind,
    pub raw: String,
    pub stmt_raw: String,
    pub slot: ExprSlot,
    pub target_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiProp {
    pub name: String,
    pub optional: bool,
    pub readonly: bool,
    pub type_text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub enum ParamPassMode {
    #[default]
    Positional,
    PositionalOrKeyword,
    KeywordOnly,
    VarPositional,
    VarKeyword,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiParam {
    pub name: String,
    pub optional: bool,
    pub type_text: String,
    pub object_props: Vec<ApiProp>,
    pub object_rest_hash: Option<u64>,
    pub pass_mode: ParamPassMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiReturnObject {
    pub wrappers: Vec<String>,
    pub props: Vec<ApiProp>,
    pub rest_hash: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ApiSurface {
    ObjectType {
        props: Vec<ApiProp>,
        rest_hash: u64,
    },
    Callable {
        params: Vec<ApiParam>,
        return_type: Option<String>,
        return_object: Option<ApiReturnObject>,
        type_params: Option<String>,
        is_async: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Symbol {
    pub name: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    pub visibility: Visibility,
    pub is_test: bool,
    pub span: Span,
    pub signature: String,
    pub sig_hash: u64,
    pub body_hash: u64,
    pub normalized_tokens: Vec<String>,
    pub assertion_count: u32,
    pub weak_assertion_count: u32,
    pub guard_count: u32,
    pub auth_guard_count: u16,
    pub error_handler_count: u32,
    #[serde(skip)]
    pub conditions: Vec<ConditionInfo>,
    #[serde(skip)]
    pub arith_ops: Vec<ArithOpInfo>,
    #[serde(skip)]
    pub selections: Vec<SelectionInfo>,
    #[serde(skip)]
    pub api_surface: Option<ApiSurface>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Import {
    pub source: String,
    pub names: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Export {
    pub name: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reexport {
    pub exported_name: String,
    pub orig_name: Option<String>,
    pub source: String,
    pub is_star: bool,
    pub is_namespace: bool,
    pub is_type: bool,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRef {
    pub source: String,
    pub exported_name: String,
    pub is_type: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum PrimitiveKind {
    EmptyErrorSwallow,
    LintSuppression,
    SkippedTest,
    ProdStub,
    TlsVerificationDisabled,
    CommandInjection,
    SqlInterpolation,
    DebugArtifact,
    AuthBypass,
    CorsWildcardCredentials,
    UnsafeHtmlSink,
    BlockingInAsync,
    UnsafeEval,
    UnsafeDeserialization,
}

impl PrimitiveKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmptyErrorSwallow => "empty_error_swallow",
            Self::LintSuppression => "lint_suppression",
            Self::SkippedTest => "skipped_test",
            Self::ProdStub => "prod_stub",
            Self::TlsVerificationDisabled => "tls_verification_disabled",
            Self::CommandInjection => "command_injection",
            Self::SqlInterpolation => "sql_interpolation",
            Self::DebugArtifact => "debug_artifact",
            Self::AuthBypass => "auth_bypass",
            Self::CorsWildcardCredentials => "cors_wildcard_credentials",
            Self::UnsafeHtmlSink => "unsafe_html_sink",
            Self::BlockingInAsync => "blocking_in_async",
            Self::UnsafeEval => "unsafe_eval",
            Self::UnsafeDeserialization => "unsafe_deserialization",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RiskPrimitive {
    pub kind: PrimitiveKind,
    pub fingerprint: u64,
    pub span: Span,
    pub in_test: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct ErrorSpan {
    pub start_line: usize,
    pub end_line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IgnoreDirective {
    pub line: usize,
    pub rule_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FileSemantics {
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub primitives: Vec<RiskPrimitive>,
    pub syntax_errors: Vec<ErrorSpan>,
    pub ignores: Vec<IgnoreDirective>,
    pub file_auth_guard_count: u16,
    #[serde(skip)]
    pub test_spans: Vec<(usize, usize)>,
    #[serde(skip)]
    pub reexports: Vec<Reexport>,
    #[serde(skip)]
    pub import_refs: Vec<ImportRef>,
    #[serde(skip)]
    pub default_export_spans: Vec<(usize, usize)>,
    #[serde(skip)]
    pub local_export_aliases: Vec<(usize, usize, String)>,
}

/// Deterministic FNV-1a 64-bit hash (stable across runs and platforms).
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

pub fn fnv1a_64_str(s: &str) -> u64 {
    fnv1a_64(s.as_bytes())
}

pub fn fnv1a_64_tokens(tokens: &[String]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for tok in tokens {
        for &b in tok.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

pub fn primitive_fingerprint(kind: PrimitiveKind, snippet: &str) -> u64 {
    let mut buf = Vec::with_capacity(kind.as_str().len() + 1 + snippet.len());
    buf.extend_from_slice(kind.as_str().as_bytes());
    buf.push(0);
    for tok in snippet.split_whitespace() {
        buf.extend_from_slice(tok.as_bytes());
        buf.push(b' ');
    }
    fnv1a_64(&buf)
}
