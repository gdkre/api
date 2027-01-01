//! Typed, serializable High IL AST contract for custom decompiler language plugins.
//!
//! When an analysis output provider declares [`crate::analysis_output::AnalysisDataRequirement::HighIl`]
//! in its manifest descriptor, the GDK host populates [`crate::analysis_output::AnalysisContextSnapshot::high_il`]
//! with a versioned [`HighIlSnapshot`] containing the function's recovered signature, parameters,
//! locals, structured control-flow AST, typed expressions, recovered type definitions,
//! symbol/string references, and native virtual address mappings.
//!
//! All types in this module are forward-compatible: unknown fields added in future schema
//! revisions are ignored during deserialization so existing plugins keep working across host upgrades.

use serde::{Deserialize, Serialize};

/// Current schema version for [`HighIlSnapshot`].
pub const HIGH_IL_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    HIGH_IL_SNAPSHOT_SCHEMA_VERSION
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Stable identifier for a variable within a [`HighIlFunction`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct HighIlVarId(pub u32);

/// Stable identifier for a CFG basic block within a [`HighIlFunction`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct HighIlBlockId(pub u32);

/// Lightweight reference to a variable (ID + display name) used in call outputs and targets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlVarRef {
    pub id: HighIlVarId,
    pub name: String,
}

/// Storage / semantic role of a [`HighIlVar`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HighIlVarKind {
    Parameter {
        position: u32,
    },
    #[default]
    Local,
    Global {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<u64>,
    },
    Temp,
}

/// Recovered variable (parameter, local, global, or temporary) in a [`HighIlFunction`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlVar {
    pub id: HighIlVarId,
    pub name: String,
    #[serde(default)]
    pub kind: HighIlVarKind,
    #[serde(default)]
    pub ty: HighIlType,
    #[serde(default)]
    pub width_bits: u16,
}

/// Member field of a recovered struct or aggregate type.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlStructField {
    pub offset: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub ty: HighIlType,
    #[serde(default)]
    pub size_bytes: u64,
}

/// Single variant of a recovered enum definition.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlEnumVariant {
    pub name: String,
    pub value: i64,
}

/// Language-agnostic recovered type in High IL.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HighIlType {
    /// Unconstrained or unrecovered type.
    #[default]
    Unknown,
    /// Unit / void return type.
    Void,
    /// 1-bit boolean.
    Bool,
    /// Integer primitive (`width_bits` = 8, 16, 32, 64, 128, etc.).
    Int {
        width_bits: u16,
        #[serde(default)]
        signed: bool,
    },
    /// IEEE 754 floating-point primitive (`width_bits` = 32, 64, etc.).
    Float { width_bits: u16 },
    /// SIMD vector register type (`v128`, `v256`, `v512`, or typed float lanes).
    SimdVector {
        width_bits: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lane_bits: Option<u16>,
        #[serde(default)]
        is_float: bool,
    },
    /// Pointer to `target`.
    Pointer {
        target: Box<HighIlType>,
        #[serde(default)]
        mutable: bool,
        #[serde(default)]
        width_bits: u16,
    },
    /// Contiguous array of `element` with optional fixed length.
    Array {
        element: Box<HighIlType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        count: Option<u64>,
    },
    /// Heterogeneous record / struct layout.
    Struct {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fields: Vec<HighIlStructField>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size_bytes: Option<u64>,
    },
    /// Enumerated integer type.
    Enum {
        name: String,
        #[serde(default)]
        underlying_width_bits: u16,
    },
    /// Function pointer / prototype signature.
    Function {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        convention: Option<String>,
        return_type: Box<HighIlType>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        parameters: Vec<HighIlType>,
        #[serde(default)]
        variadic: bool,
    },
    /// Forward or opaque named type reference.
    Named { name: String },
}

impl HighIlType {
    /// Bit-width of this type when statically known.
    #[must_use]
    pub fn width_bits(&self) -> Option<u16> {
        match self {
            Self::Bool => Some(1),
            Self::Int { width_bits, .. }
            | Self::Float { width_bits }
            | Self::SimdVector { width_bits, .. }
            | Self::Pointer { width_bits, .. } => Some(*width_bits),
            Self::Enum {
                underlying_width_bits,
                ..
            } => Some(*underlying_width_bits),
            _ => None,
        }
    }

    /// Concise language-neutral display representation (e.g. `i32`, `u64`, `*const u8`, `Foo`).
    #[must_use]
    pub fn display_name(&self) -> String {
        match self {
            Self::Unknown => "unknown".into(),
            Self::Void => "void".into(),
            Self::Bool => "bool".into(),
            Self::Int { width_bits, signed } => {
                if *signed {
                    format!("i{width_bits}")
                } else {
                    format!("u{width_bits}")
                }
            }
            Self::Float { width_bits } => format!("f{width_bits}"),
            Self::SimdVector {
                width_bits,
                lane_bits: Some(lane),
                is_float: true,
            } if *lane > 0 => {
                let lanes = width_bits / lane;
                format!("f{lane}x{lanes}")
            }
            Self::SimdVector { width_bits, .. } => format!("v{width_bits}"),
            Self::Pointer {
                target, mutable, ..
            } => {
                let qual = if *mutable { "*mut " } else { "*const " };
                format!("{qual}{}", target.display_name())
            }
            Self::Array { element, count } => match count {
                Some(n) => format!("[{}; {n}]", element.display_name()),
                None => format!("[{}]", element.display_name()),
            },
            Self::Struct {
                name: Some(name), ..
            } => name.clone(),
            Self::Struct { name: None, .. } => "struct".into(),
            Self::Enum { name, .. } | Self::Named { name } => name.clone(),
            Self::Function {
                return_type,
                parameters,
                variadic,
                ..
            } => {
                let mut params: Vec<String> = parameters.iter().map(Self::display_name).collect();
                if *variadic {
                    params.push("...".into());
                }
                format!(
                    "fn({}) -> {}",
                    params.join(", "),
                    return_type.display_name()
                )
            }
        }
    }
}

/// Top-level recovered type definition bundled in [`HighIlSnapshot::types`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HighIlTypeDef {
    Struct {
        name: String,
        #[serde(default)]
        size_bytes: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fields: Vec<HighIlStructField>,
    },
    Enum {
        name: String,
        #[serde(default)]
        underlying_width_bits: u16,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        variants: Vec<HighIlEnumVariant>,
    },
    Alias {
        name: String,
        target: HighIlType,
    },
}

impl HighIlTypeDef {
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Struct { name, .. } | Self::Enum { name, .. } | Self::Alias { name, .. } => {
                name.as_str()
            }
        }
    }
}

/// Recovered parameter entry in a [`HighIlSignature`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlParam {
    pub position: u32,
    pub name: String,
    #[serde(default)]
    pub ty: HighIlType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width_bits: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_type: Option<String>,
}

/// Reconciled function signature metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlSignature {
    #[serde(default)]
    pub return_type: HighIlType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_return_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<HighIlParam>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub variadic: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_return: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_declaration: Option<String>,
}

/// Symbol reference resolved at a virtual address within the snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlSymbolRef {
    pub address: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<String>,
}

/// Decoded string literal referenced at a virtual address within the snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlStringRef {
    pub address: u64,
    pub value: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_wide: bool,
}

/// Unary operator in [`HighIlExpr::Unary`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum HighIlUnaryOp {
    Negate,
    BitNot,
    LogicalNot,
    PopCount,
    CountLeadingZeros,
    CountTrailingZeros,
    FloatNeg,
    FloatAbs,
    FloatSqrt,
}

/// Binary arithmetic, bitwise, shift, or floating-point operator in [`HighIlExpr::Binary`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum HighIlBinaryOp {
    Add,
    Sub,
    Mul,
    MulWideU,
    MulWideS,
    DivU,
    DivS,
    RemU,
    RemS,
    And,
    Or,
    Xor,
    Shl,
    ShrLogical,
    ShrArithmetic,
    Rol,
    Ror,
    FloatAdd,
    FloatSub,
    FloatMul,
    FloatDiv,
}

/// Comparison operator in [`HighIlExpr::Compare`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum HighIlCompareOp {
    Equal,
    NotEqual,
    UnsignedLess,
    UnsignedLessEqual,
    UnsignedGreater,
    UnsignedGreaterEqual,
    SignedLess,
    SignedLessEqual,
    SignedGreater,
    SignedGreaterEqual,
    FloatEqual,
    FloatNotEqual,
    FloatLess,
    FloatLessEqual,
    FloatGreater,
    FloatGreaterEqual,
    FloatNan,
}

/// Conversion kind in [`HighIlExpr::Cast`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum HighIlCastKind {
    ZeroExtend,
    SignExtend,
    Truncate,
    Bitcast,
    IntToFloat,
    FloatToInt,
    FloatConvert,
}

/// Element lane interpretation for [`HighIlExpr::ConstVector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum HighIlVectorLaneKind {
    Float32,
    Float64,
    Int32,
    Int64,
    RawBits,
}

/// Source reason for [`HighIlExpr::Unknown`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum HighIlUnknownKind {
    RuntimeInput,
    Unspecified,
}

/// Typed High IL expression AST node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HighIlExpr {
    /// Reference to a recovered variable (parameter, local, global, or temp).
    Var {
        id: HighIlVarId,
        name: String,
        width_bits: u16,
    },
    /// Integer literal (up to 128-bit via `value` low bits + optional `high` bits).
    ConstInt {
        value: u64,
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        high: u64,
        width_bits: u16,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        signed: bool,
    },
    /// IEEE 754 floating-point constant stored as exact raw bits (`f32` in low 32 bits, `f64` in 64 bits).
    ConstFloat { bits: u64, width_bits: u16 },
    /// SIMD vector constant in little-endian lane-0-first byte order.
    ConstVector {
        bytes: Vec<u8>,
        lane_kind: HighIlVectorLaneKind,
        width_bits: u16,
    },
    /// Constant address / pointer literal with optional resolved symbol name.
    ConstPointer {
        address: u64,
        width_bits: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol_name: Option<String>,
    },
    /// Decoded string literal referencing an address in read-only data.
    StringLiteral {
        address: u64,
        value: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        is_wide: bool,
        width_bits: u16,
    },
    /// Address-of a variable (`&var`).
    AddressOf {
        var_id: HighIlVarId,
        var_name: String,
        width_bits: u16,
    },
    /// Memory load / pointer dereference (`*expr`).
    Deref {
        expr: Box<HighIlExpr>,
        width_bits: u16,
    },
    /// Indexed element access (`base[index]` with byte stride).
    ArrayIndex {
        base: Box<HighIlExpr>,
        index: Box<HighIlExpr>,
        stride: i64,
        width_bits: u16,
    },
    /// Struct or aggregate member access (`base.field_name` at byte `offset`).
    FieldAccess {
        base: Box<HighIlExpr>,
        field_name: String,
        offset: i64,
        width_bits: u16,
    },
    /// Unary operation.
    Unary {
        op: HighIlUnaryOp,
        expr: Box<HighIlExpr>,
        width_bits: u16,
    },
    /// Binary arithmetic / bitwise / shift / float operation.
    Binary {
        op: HighIlBinaryOp,
        left: Box<HighIlExpr>,
        right: Box<HighIlExpr>,
        width_bits: u16,
    },
    /// Binary comparison yielding a boolean/1-bit predicate.
    Compare {
        op: HighIlCompareOp,
        left: Box<HighIlExpr>,
        right: Box<HighIlExpr>,
        width_bits: u16,
    },
    /// Short-circuit logical AND (`left && right`).
    LogicalAnd {
        left: Box<HighIlExpr>,
        right: Box<HighIlExpr>,
        width_bits: u16,
    },
    /// Short-circuit logical OR (`left || right`).
    LogicalOr {
        left: Box<HighIlExpr>,
        right: Box<HighIlExpr>,
        width_bits: u16,
    },
    /// Type conversion / cast expression.
    Cast {
        cast_kind: HighIlCastKind,
        expr: Box<HighIlExpr>,
        target_type: HighIlType,
        width_bits: u16,
    },
    /// Ternary conditional select (`condition ? on_true : on_false`).
    Select {
        condition: Box<HighIlExpr>,
        on_true: Box<HighIlExpr>,
        on_false: Box<HighIlExpr>,
        width_bits: u16,
    },
    /// Value-producing function call expression.
    Call {
        target: Box<HighIlExpr>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        arguments: Vec<HighIlExpr>,
        width_bits: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        callee_address: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        callee_name: Option<String>,
    },
    /// Architecture or compiler intrinsic expression.
    Intrinsic {
        id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        arguments: Vec<HighIlExpr>,
        width_bits: u16,
    },
    /// Unknown or unmodeled value.
    Unknown {
        reason: HighIlUnknownKind,
        width_bits: u16,
    },
}

impl HighIlExpr {
    /// Result bit-width of this expression.
    #[must_use]
    pub fn width_bits(&self) -> u16 {
        match self {
            Self::Var { width_bits, .. }
            | Self::ConstInt { width_bits, .. }
            | Self::ConstFloat { width_bits, .. }
            | Self::ConstVector { width_bits, .. }
            | Self::ConstPointer { width_bits, .. }
            | Self::StringLiteral { width_bits, .. }
            | Self::AddressOf { width_bits, .. }
            | Self::Deref { width_bits, .. }
            | Self::ArrayIndex { width_bits, .. }
            | Self::FieldAccess { width_bits, .. }
            | Self::Unary { width_bits, .. }
            | Self::Binary { width_bits, .. }
            | Self::Compare { width_bits, .. }
            | Self::LogicalAnd { width_bits, .. }
            | Self::LogicalOr { width_bits, .. }
            | Self::Cast { width_bits, .. }
            | Self::Select { width_bits, .. }
            | Self::Call { width_bits, .. }
            | Self::Intrinsic { width_bits, .. }
            | Self::Unknown { width_bits, .. } => *width_bits,
        }
    }
}

/// One case arm in a [`HighIlStmtKind::Switch`] statement.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlSwitchCase {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body: Vec<HighIlStmt>,
}

/// One dispatch state in a [`HighIlStmtKind::StateMachine`] for irreducible CFGs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlStateMachineState {
    pub state_value: u64,
    pub block: HighIlBlockId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body: Vec<HighIlStmt>,
}

/// Exception-handling filter in [`HighIlStmtKind::TryExcept`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HighIlSehFilter {
    ExecuteHandler,
    ContinueSearch,
    FilterExpr { expr: HighIlExpr },
    FilterFunction { address: u64 },
}

/// Reason classification for [`HighIlStmtKind::EarlyExit`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HighIlEarlyExitKind {
    NonReturningCall {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        callee_name: Option<String>,
    },
    Abort,
    Trap {
        code: String,
    },
}

/// Structured statement or control-flow AST node with native VA provenance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlStmt {
    pub kind: HighIlStmtKind,
    /// Native virtual addresses (VAs) associated with this statement or control node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<u64>,
    /// Optional provenance or user comment attached to this statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl HighIlStmt {
    /// Construct a statement with no address annotations or comment.
    #[must_use]
    pub fn new(kind: HighIlStmtKind) -> Self {
        Self {
            kind,
            addresses: Vec::new(),
            comment: None,
        }
    }

    /// Attach virtual addresses to this statement.
    #[must_use]
    pub fn with_addresses(mut self, addresses: Vec<u64>) -> Self {
        self.addresses = addresses;
        self
    }

    /// Attach a comment to this statement.
    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// First native virtual address associated with this statement, if any.
    #[must_use]
    pub fn primary_address(&self) -> Option<u64> {
        self.addresses.first().copied()
    }

    /// Inclusive `(min_va, max_va)` span covering all addresses on this statement.
    #[must_use]
    pub fn address_range(&self) -> Option<(u64, u64)> {
        let mut iter = self.addresses.iter().copied();
        let first = iter.next()?;
        let (min_va, max_va) = iter.fold((first, first), |(lo, hi), va| (lo.min(va), hi.max(va)));
        Some((min_va, max_va.saturating_add(1)))
    }
}

/// Discriminated union of structured High IL statements and control-flow constructs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum HighIlStmtKind {
    /// Ordered lexical block of child statements.
    Block {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        statements: Vec<HighIlStmt>,
    },
    /// Conditional branch (`if (condition) { then_branch } else { else_branch }`).
    If {
        condition: HighIlExpr,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        then_branch: Vec<HighIlStmt>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        else_branch: Vec<HighIlStmt>,
    },
    /// Pre-tested loop (`while (condition) { body }`).
    While {
        condition: HighIlExpr,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        body: Vec<HighIlStmt>,
    },
    /// Post-tested loop (`do { body } while (condition)`).
    DoWhile {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        body: Vec<HighIlStmt>,
        condition: HighIlExpr,
    },
    /// Structured counting / iterator loop (`for (init; condition; step) { body }`).
    For {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        init: Option<Box<HighIlStmt>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        condition: Option<HighIlExpr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step: Option<Box<HighIlStmt>>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        body: Vec<HighIlStmt>,
    },
    /// Unconditional loop (`loop { body }`).
    Loop {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        body: Vec<HighIlStmt>,
    },
    /// Multi-way switch / match dispatch.
    Switch {
        selector: HighIlExpr,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        cases: Vec<HighIlSwitchCase>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        default: Vec<HighIlStmt>,
    },
    /// Break out of the innermost loop or switch.
    Break,
    /// Continue to the next iteration of the innermost loop.
    Continue,
    /// Return from the current function with zero or more values.
    Return {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        values: Vec<HighIlExpr>,
    },
    /// Variable assignment (`dest = value`).
    Assign {
        dest_id: HighIlVarId,
        dest_name: String,
        value: HighIlExpr,
    },
    /// Struct field assignment (`dest.field_name = value`).
    AssignField {
        dest_id: HighIlVarId,
        dest_name: String,
        field_name: String,
        offset: i64,
        value: HighIlExpr,
    },
    /// Indexed element assignment (`base[index] = value`).
    AssignIndex {
        base_id: HighIlVarId,
        base_name: String,
        index: HighIlExpr,
        value: HighIlExpr,
    },
    /// Memory store (`*(address) = value`).
    Store {
        address: HighIlExpr,
        value: HighIlExpr,
        width_bits: u16,
    },
    /// Statement-level call with optional result assignments.
    Call {
        target: HighIlExpr,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        arguments: Vec<HighIlExpr>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        results: Vec<HighIlVarRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        callee_address: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        callee_name: Option<String>,
    },
    /// Standalone expression evaluated for side effects.
    Expr { expr: HighIlExpr },
    /// Unconditional branch to a CFG label (residual unstructured jump).
    Goto { target_block: HighIlBlockId },
    /// Target label corresponding to a CFG basic block.
    Label { block: HighIlBlockId },
    /// Indirect jump to a computed address.
    JumpIndirect { target: HighIlExpr },
    /// Structured exception handling `try { ... } except (filter) { ... }`.
    TryExcept {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        try_body: Vec<HighIlStmt>,
        filter: HighIlSehFilter,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        catch_body: Vec<HighIlStmt>,
    },
    /// Structured exception handling `try { ... } finally { ... }`.
    TryFinally {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        try_body: Vec<HighIlStmt>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        finally_body: Vec<HighIlStmt>,
    },
    /// State-machine dispatch loop used for irreducible CFG regions.
    StateMachine {
        state_var: String,
        entry_state: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        states: Vec<HighIlStateMachineState>,
    },
    /// Non-returning call, abort, or trap exit.
    EarlyExit {
        statement: Box<HighIlStmt>,
        exit_kind: HighIlEarlyExitKind,
    },
    /// Residual unstructured CFG region referencing block IDs in [`HighIlFunction::blocks`].
    Unstructured {
        entry: HighIlBlockId,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        blocks: Vec<HighIlBlockId>,
    },
    /// Processor trap or exception terminator.
    Trap { code: String },
    /// Statement-level architecture/compiler intrinsic.
    Intrinsic {
        id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        arguments: Vec<HighIlExpr>,
    },
    /// Unmodeled or unsupported operation kept for provenance.
    Unsupported { reason: String },
    /// No-op placeholder.
    Nop,
}

/// Basic block in the CFG view of a [`HighIlFunction`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlBlock {
    pub id: HighIlBlockId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub predecessors: Vec<HighIlBlockId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub successors: Vec<HighIlBlockId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<HighIlStmt>,
}

/// Complete structured High IL representation of a single decompiled function.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlFunction {
    /// Entry virtual address of the function.
    pub address: u64,
    /// Resolved (or synthesized) function name.
    pub name: String,
    /// Calling convention (e.g. `"win64"`, `"sysv64"`, `"cdecl"`, `"aapcs64"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calling_convention: Option<String>,
    /// Reconciled return type and parameter signature.
    #[serde(default)]
    pub signature: HighIlSignature,
    /// Ordered function parameter variables.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<HighIlVar>,
    /// Local and temporary variables declared inside the function body.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locals: Vec<HighIlVar>,
    /// Global variables referenced by the function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globals: Vec<HighIlVar>,
    /// Structured top-level statement AST forming the function body.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body: Vec<HighIlStmt>,
    /// Optional CFG basic block view for graph views or unstructured regions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<HighIlBlock>,
}

impl HighIlFunction {
    /// Look up any variable (parameter, local, or global) by [`HighIlVarId`].
    #[must_use]
    pub fn var_by_id(&self, id: HighIlVarId) -> Option<&HighIlVar> {
        self.parameters
            .iter()
            .chain(self.locals.iter())
            .chain(self.globals.iter())
            .find(|v| v.id == id)
    }

    /// Look up a CFG basic block by [`HighIlBlockId`].
    #[must_use]
    pub fn block_by_id(&self, id: HighIlBlockId) -> Option<&HighIlBlock> {
        self.blocks.iter().find(|b| b.id == id)
    }
}

/// Versioned, self-contained High IL snapshot passed to custom decompiler language plugins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighIlSnapshot {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default)]
    pub pointer_width_bits: u16,
    #[serde(default)]
    pub image_base: u64,
    pub function: HighIlFunction,
    /// Recovered struct, enum, and alias definitions referenced by the function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<HighIlTypeDef>,
    /// Resolved symbol references (callees, globals, data symbols) referenced by the function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<HighIlSymbolRef>,
    /// Resolved string literals referenced by the function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<HighIlStringRef>,
    /// Non-fatal lowering notes or decompilation limitations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

impl Default for HighIlSnapshot {
    fn default() -> Self {
        Self {
            schema_version: HIGH_IL_SNAPSHOT_SCHEMA_VERSION,
            architecture: None,
            pointer_width_bits: 64,
            image_base: 0,
            function: HighIlFunction::default(),
            types: Vec::new(),
            symbols: Vec::new(),
            strings: Vec::new(),
            limitations: Vec::new(),
        }
    }
}

impl HighIlSnapshot {
    /// Look up a resolved symbol reference by virtual address.
    #[must_use]
    pub fn symbol_at(&self, address: u64) -> Option<&HighIlSymbolRef> {
        self.symbols.iter().find(|s| s.address == address)
    }

    /// Look up a resolved string literal by virtual address.
    #[must_use]
    pub fn string_at(&self, address: u64) -> Option<&HighIlStringRef> {
        self.strings.iter().find(|s| s.address == address)
    }

    /// Look up a recovered type definition by name.
    #[must_use]
    pub fn type_def(&self, name: &str) -> Option<&HighIlTypeDef> {
        self.types.iter().find(|t| t.name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn high_il_snapshot_roundtrips_json_and_ignores_unknown_fields() {
        let snap = HighIlSnapshot {
            schema_version: HIGH_IL_SNAPSHOT_SCHEMA_VERSION,
            architecture: Some("x64".into()),
            pointer_width_bits: 64,
            image_base: 0x140000000,
            function: HighIlFunction {
                address: 0x140001000,
                name: "compute".into(),
                calling_convention: Some("win64".into()),
                signature: HighIlSignature {
                    return_type: HighIlType::Int {
                        width_bits: 32,
                        signed: true,
                    },
                    parameters: vec![HighIlParam {
                        position: 0,
                        name: "count".into(),
                        ty: HighIlType::Int {
                            width_bits: 32,
                            signed: true,
                        },
                        width_bits: Some(32),
                        raw_type: Some("int".into()),
                    }],
                    ..Default::default()
                },
                parameters: vec![HighIlVar {
                    id: HighIlVarId(0),
                    name: "count".into(),
                    kind: HighIlVarKind::Parameter { position: 0 },
                    ty: HighIlType::Int {
                        width_bits: 32,
                        signed: true,
                    },
                    width_bits: 32,
                }],
                locals: vec![HighIlVar {
                    id: HighIlVarId(1),
                    name: "acc".into(),
                    kind: HighIlVarKind::Local,
                    ty: HighIlType::Int {
                        width_bits: 32,
                        signed: true,
                    },
                    width_bits: 32,
                }],
                globals: Vec::new(),
                body: vec![
                    HighIlStmt::new(HighIlStmtKind::Assign {
                        dest_id: HighIlVarId(1),
                        dest_name: "acc".into(),
                        value: HighIlExpr::ConstInt {
                            value: 0,
                            high: 0,
                            width_bits: 32,
                            signed: true,
                        },
                    })
                    .with_addresses(vec![0x140001004]),
                    HighIlStmt::new(HighIlStmtKind::While {
                        condition: HighIlExpr::Compare {
                            op: HighIlCompareOp::SignedGreater,
                            left: Box::new(HighIlExpr::Var {
                                id: HighIlVarId(0),
                                name: "count".into(),
                                width_bits: 32,
                            }),
                            right: Box::new(HighIlExpr::ConstInt {
                                value: 0,
                                high: 0,
                                width_bits: 32,
                                signed: true,
                            }),
                            width_bits: 1,
                        },
                        body: vec![HighIlStmt::new(HighIlStmtKind::Assign {
                            dest_id: HighIlVarId(1),
                            dest_name: "acc".into(),
                            value: HighIlExpr::Binary {
                                op: HighIlBinaryOp::Add,
                                left: Box::new(HighIlExpr::Var {
                                    id: HighIlVarId(1),
                                    name: "acc".into(),
                                    width_bits: 32,
                                }),
                                right: Box::new(HighIlExpr::Var {
                                    id: HighIlVarId(0),
                                    name: "count".into(),
                                    width_bits: 32,
                                }),
                                width_bits: 32,
                            },
                        })],
                    })
                    .with_addresses(vec![0x140001008, 0x140001010]),
                    HighIlStmt::new(HighIlStmtKind::Return {
                        values: vec![HighIlExpr::Var {
                            id: HighIlVarId(1),
                            name: "acc".into(),
                            width_bits: 32,
                        }],
                    })
                    .with_addresses(vec![0x140001018]),
                ],
                blocks: Vec::new(),
            },
            types: vec![HighIlTypeDef::Struct {
                name: "Point".into(),
                size_bytes: 8,
                fields: vec![
                    HighIlStructField {
                        offset: 0,
                        name: Some("x".into()),
                        ty: HighIlType::Int {
                            width_bits: 32,
                            signed: true,
                        },
                        size_bytes: 4,
                    },
                    HighIlStructField {
                        offset: 4,
                        name: Some("y".into()),
                        ty: HighIlType::Int {
                            width_bits: 32,
                            signed: true,
                        },
                        size_bytes: 4,
                    },
                ],
            }],
            symbols: vec![HighIlSymbolRef {
                address: 0x140002000,
                name: "helper".into(),
                kind: Some("function".into()),
                declaration: None,
            }],
            strings: vec![HighIlStringRef {
                address: 0x140003000,
                value: "done".into(),
                is_wide: false,
            }],
            limitations: Vec::new(),
        };

        let mut serialized = serde_json::to_value(&snap).expect("serialize snapshot");
        // Verify forward-compatibility: unknown future fields are ignored cleanly.
        serialized["futureMetadata"] = json!({ "experimental": true });
        serialized["function"]["futureFlag"] = json!(123);

        let decoded: HighIlSnapshot =
            serde_json::from_value(serialized).expect("deserialize forward-compatible snapshot");
        assert_eq!(decoded, snap);
        assert_eq!(decoded.symbol_at(0x140002000).unwrap().name, "helper");
        assert_eq!(decoded.string_at(0x140003000).unwrap().value, "done");
        assert_eq!(decoded.type_def("Point").unwrap().name(), "Point");
        assert_eq!(
            decoded.function.body[1].address_range(),
            Some((0x140001008, 0x140001011))
        );
    }
}
