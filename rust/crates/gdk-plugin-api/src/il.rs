//! Typed GDK Low IL / Machine Semantics builder API for plugin lifters.
//!
//! Plugin authors use [`IlBuilder`] to lift decoded instructions from custom CPU
//! architectures into a [`LiftedGraph`]. The host validates and lowers each
//! [`LiftedGraph`] into the backend's machine-semantics graph, feeding
//! automatically into Low IL normalization, SSA, variable recovery, Med IL,
//! High IL, and Pseudo-C/C++ decompilation.

use serde::{Deserialize, Serialize};

/// Identifier for a value produced by an IL statement within a [`LiftedGraph`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct IlValueId(pub u32);

/// Identifier for a basic block within a [`LiftedGraph`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct IlBlockId(pub u32);

/// Physical bit-slice of a register bank declared in the architecture manifest.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IlStorage {
    pub bank: String,
    #[serde(default)]
    pub bit_offset: u32,
    pub width: u16,
}

impl IlStorage {
    /// Construct a register storage slice.
    pub fn new(bank: impl Into<String>, bit_offset: u32, width: u16) -> Self {
        Self {
            bank: bank.into(),
            bit_offset,
            width,
        }
    }

    /// Construct a full-width register storage starting at bit offset 0.
    pub fn reg(bank: impl Into<String>, width: u16) -> Self {
        Self {
            bank: bank.into(),
            bit_offset: 0,
            width,
        }
    }
}

/// Unary IL operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum IlUnaryOp {
    Not,
    Negate,
    PopulationCount,
}

/// Binary IL operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum IlBinaryOp {
    Add,
    Subtract,
    Multiply,
    UnsignedDivide,
    SignedDivide,
    UnsignedRemainder,
    SignedRemainder,
    And,
    Or,
    Xor,
    ShiftLeft,
    LogicalShiftRight,
    ArithmeticShiftRight,
    RotateLeft,
    RotateRight,
    Equal,
    UnsignedLess,
    SignedLess,
}

/// Width-extension kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum IlExtension {
    Zero,
    Sign,
}

/// Memory ordering for loads, stores, and fences.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum IlOrdering {
    #[default]
    Ordinary,
    Volatile,
    Acquire,
    Release,
    Sequential,
}

/// Control-transfer kind for [`IlOp::Transfer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum IlTransferKind {
    Jump,
    Call,
    Return,
}

/// Unknown value source kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum IlUnknownKind {
    RuntimeInput,
    Unspecified,
}

/// Single flag update inside an [`IlOp::Flags`] statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum IlFlagWrite {
    Formula { flag: IlStorage, value: IlValueId },
    Preserve { flag: IlStorage },
    Unspecified { flag: IlStorage },
}

/// Side-effect summary for memory accesses in [`IlEffects`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IlMemoryEffect {
    pub space: String,
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub ordering: IlOrdering,
}

/// Side-effect descriptor for [`IlOp::Transfer`] and [`IlOp::Unsupported`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IlEffects {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<IlStorage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writes: Vec<IlStorage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory: Vec<IlMemoryEffect>,
    #[serde(default)]
    pub may_trap: bool,
    #[serde(default)]
    pub control: bool,
    #[serde(default)]
    pub unknown: bool,
}

/// Machine-level IL operation emitted by a plugin lifter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum IlOp {
    Copy {
        value: IlValueId,
    },
    Constant {
        low: u64,
        #[serde(default)]
        high: u64,
    },
    Unknown {
        kind: IlUnknownKind,
    },
    Read {
        storage: IlStorage,
    },
    Unary {
        kind: IlUnaryOp,
        value: IlValueId,
    },
    Binary {
        kind: IlBinaryOp,
        left: IlValueId,
        right: IlValueId,
    },
    Extract {
        value: IlValueId,
        lsb: u16,
    },
    Extend {
        value: IlValueId,
        kind: IlExtension,
    },
    Concat {
        high: IlValueId,
        low: IlValueId,
    },
    Select {
        predicate: IlValueId,
        on_true: IlValueId,
        on_false: IlValueId,
    },
    Load {
        space: String,
        address: IlValueId,
        #[serde(default)]
        ordering: IlOrdering,
    },
    Write {
        storage: IlStorage,
        value: IlValueId,
    },
    Store {
        space: String,
        address: IlValueId,
        value: IlValueId,
        #[serde(default)]
        ordering: IlOrdering,
    },
    Flags {
        producer: String,
        writes: Vec<IlFlagWrite>,
    },
    Intrinsic {
        id: String,
        #[serde(default)]
        arguments: Vec<IlValueId>,
    },
    Unsupported {
        reason: String,
        #[serde(default)]
        effects: IlEffects,
    },
    Fence {
        #[serde(default)]
        ordering: IlOrdering,
    },
    Nop,
    Jump {
        target: IlBlockId,
    },
    Branch {
        predicate: IlValueId,
        on_true: IlBlockId,
        on_false: IlBlockId,
    },
    Transfer {
        kind: IlTransferKind,
        target: IlValueId,
        #[serde(default)]
        effects: IlEffects,
    },
    Return {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<IlValueId>,
    },
    Trap {
        code: String,
    },
}

/// One IL statement in a [`LiftedGraph`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IlStatement {
    pub operation: IlOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<IlValueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_width: Option<u16>,
}

/// Basic block of statements inside a single lifted instruction's [`LiftedGraph`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IlBlock {
    pub id: IlBlockId,
    pub statements: Vec<IlStatement>,
}

/// Self-contained lifted machine-semantics graph for one decoded instruction.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LiftedGraph {
    pub entry: IlBlockId,
    pub blocks: Vec<IlBlock>,
}

/// Fluent, type-safe builder for constructing a [`LiftedGraph`] for one instruction.
#[derive(Clone, Debug)]
pub struct IlBuilder {
    blocks: Vec<IlBlock>,
    current_block: usize,
    next_value: u32,
    value_widths: Vec<u16>,
}

impl Default for IlBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl IlBuilder {
    /// Create a new builder with a single entry block (`IlBlockId(0)`).
    pub fn new() -> Self {
        Self {
            blocks: vec![IlBlock {
                id: IlBlockId(0),
                statements: Vec::new(),
            }],
            current_block: 0,
            next_value: 0,
            value_widths: Vec::new(),
        }
    }

    /// Create a new basic block and return its [`IlBlockId`].
    pub fn new_block(&mut self) -> IlBlockId {
        let id = IlBlockId(self.blocks.len() as u32);
        self.blocks.push(IlBlock {
            id,
            statements: Vec::new(),
        });
        id
    }

    /// Switch emission to an existing basic block.
    pub fn switch_block(&mut self, block: IlBlockId) {
        if (block.0 as usize) < self.blocks.len() {
            self.current_block = block.0 as usize;
        }
    }

    /// Return the bit-width of a previously emitted [`IlValueId`].
    pub fn width_of(&self, value: IlValueId) -> u16 {
        self.value_widths
            .get(value.0 as usize)
            .copied()
            .unwrap_or(64)
    }

    fn emit_val(&mut self, width: u16, operation: IlOp) -> IlValueId {
        let id = IlValueId(self.next_value);
        self.next_value += 1;
        self.value_widths.push(width);
        self.blocks[self.current_block]
            .statements
            .push(IlStatement {
                operation,
                output: Some(id),
                output_width: Some(width),
            });
        id
    }

    fn emit_void(&mut self, operation: IlOp) {
        self.blocks[self.current_block]
            .statements
            .push(IlStatement {
                operation,
                output: None,
                output_width: None,
            });
    }

    /// Emit a constant integer value of bit-width `width` (1..=128).
    pub fn const_u64(&mut self, width: u16, value: u64) -> IlValueId {
        self.emit_val(
            width,
            IlOp::Constant {
                low: value,
                high: 0,
            },
        )
    }

    /// Emit a 128-bit constant value.
    pub fn const_u128(&mut self, width: u16, low: u64, high: u64) -> IlValueId {
        self.emit_val(width, IlOp::Constant { low, high })
    }

    /// Emit an unknown/runtime-input value.
    pub fn unknown(&mut self, width: u16, kind: IlUnknownKind) -> IlValueId {
        self.emit_val(width, IlOp::Unknown { kind })
    }

    /// Copy an existing value.
    pub fn copy(&mut self, value: IlValueId) -> IlValueId {
        let width = self.width_of(value);
        self.emit_val(width, IlOp::Copy { value })
    }

    /// Read a register (or sub-register bit slice).
    pub fn read_reg(&mut self, storage: IlStorage) -> IlValueId {
        let width = storage.width;
        self.emit_val(width, IlOp::Read { storage })
    }

    /// Write a value into a register (or sub-register bit slice).
    pub fn write_reg(&mut self, storage: IlStorage, value: IlValueId) {
        self.emit_void(IlOp::Write { storage, value });
    }

    /// Load `width` bits from `space` at `address`.
    pub fn load(&mut self, space: impl Into<String>, address: IlValueId, width: u16) -> IlValueId {
        self.load_ordered(space, address, width, IlOrdering::Ordinary)
    }

    /// Load `width` bits from `space` at `address` with explicit memory ordering.
    pub fn load_ordered(
        &mut self,
        space: impl Into<String>,
        address: IlValueId,
        width: u16,
        ordering: IlOrdering,
    ) -> IlValueId {
        self.emit_val(
            width,
            IlOp::Load {
                space: space.into(),
                address,
                ordering,
            },
        )
    }

    /// Store `value` into `space` at `address`.
    pub fn store(&mut self, space: impl Into<String>, address: IlValueId, value: IlValueId) {
        self.store_ordered(space, address, value, IlOrdering::Ordinary);
    }

    /// Store `value` into `space` at `address` with explicit memory ordering.
    pub fn store_ordered(
        &mut self,
        space: impl Into<String>,
        address: IlValueId,
        value: IlValueId,
        ordering: IlOrdering,
    ) {
        self.emit_void(IlOp::Store {
            space: space.into(),
            address,
            value,
            ordering,
        });
    }

    /// Emit a unary operation.
    pub fn unary(&mut self, kind: IlUnaryOp, value: IlValueId) -> IlValueId {
        let width = self.width_of(value);
        self.emit_val(width, IlOp::Unary { kind, value })
    }

    /// Bitwise NOT.
    pub fn not(&mut self, value: IlValueId) -> IlValueId {
        self.unary(IlUnaryOp::Not, value)
    }

    /// Two's complement negate.
    pub fn neg(&mut self, value: IlValueId) -> IlValueId {
        self.unary(IlUnaryOp::Negate, value)
    }

    /// Population count.
    pub fn popcnt(&mut self, value: IlValueId) -> IlValueId {
        self.unary(IlUnaryOp::PopulationCount, value)
    }

    /// Emit a binary operation (comparison ops produce a 1-bit result).
    pub fn binary(&mut self, kind: IlBinaryOp, left: IlValueId, right: IlValueId) -> IlValueId {
        let width = match kind {
            IlBinaryOp::Equal | IlBinaryOp::UnsignedLess | IlBinaryOp::SignedLess => 1,
            _ => self.width_of(left),
        };
        self.emit_val(width, IlOp::Binary { kind, left, right })
    }

    pub fn add(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::Add, left, right)
    }
    pub fn sub(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::Subtract, left, right)
    }
    pub fn mul(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::Multiply, left, right)
    }
    pub fn udiv(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::UnsignedDivide, left, right)
    }
    pub fn sdiv(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::SignedDivide, left, right)
    }
    pub fn urem(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::UnsignedRemainder, left, right)
    }
    pub fn srem(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::SignedRemainder, left, right)
    }
    pub fn and(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::And, left, right)
    }
    pub fn or(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::Or, left, right)
    }
    pub fn xor(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::Xor, left, right)
    }
    pub fn shl(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::ShiftLeft, left, right)
    }
    pub fn lsr(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::LogicalShiftRight, left, right)
    }
    pub fn asr(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::ArithmeticShiftRight, left, right)
    }
    pub fn rol(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::RotateLeft, left, right)
    }
    pub fn ror(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::RotateRight, left, right)
    }
    pub fn eq(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::Equal, left, right)
    }
    pub fn ult(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::UnsignedLess, left, right)
    }
    pub fn slt(&mut self, left: IlValueId, right: IlValueId) -> IlValueId {
        self.binary(IlBinaryOp::SignedLess, left, right)
    }

    /// Extract `width` bits starting at `lsb`.
    pub fn extract(&mut self, value: IlValueId, lsb: u16, width: u16) -> IlValueId {
        self.emit_val(width, IlOp::Extract { value, lsb })
    }

    /// Zero-extend `value` to `width` bits.
    pub fn zext(&mut self, value: IlValueId, width: u16) -> IlValueId {
        self.emit_val(
            width,
            IlOp::Extend {
                value,
                kind: IlExtension::Zero,
            },
        )
    }

    /// Sign-extend `value` to `width` bits.
    pub fn sext(&mut self, value: IlValueId, width: u16) -> IlValueId {
        self.emit_val(
            width,
            IlOp::Extend {
                value,
                kind: IlExtension::Sign,
            },
        )
    }

    /// Concatenate `high` (MSB) and `low` (LSB).
    pub fn concat(&mut self, high: IlValueId, low: IlValueId) -> IlValueId {
        let width = self.width_of(high).saturating_add(self.width_of(low));
        self.emit_val(width, IlOp::Concat { high, low })
    }

    /// Conditional select (`predicate != 0 ? on_true : on_false`).
    pub fn select(
        &mut self,
        predicate: IlValueId,
        on_true: IlValueId,
        on_false: IlValueId,
    ) -> IlValueId {
        let width = self.width_of(on_true);
        self.emit_val(
            width,
            IlOp::Select {
                predicate,
                on_true,
                on_false,
            },
        )
    }

    /// Commit a simultaneous flag update.
    pub fn flags(&mut self, producer: impl Into<String>, writes: Vec<IlFlagWrite>) {
        self.emit_void(IlOp::Flags {
            producer: producer.into(),
            writes,
        });
    }

    /// Emit a memory fence.
    pub fn fence(&mut self, ordering: IlOrdering) {
        self.emit_void(IlOp::Fence { ordering });
    }

    /// Emit a no-op.
    pub fn nop(&mut self) {
        self.emit_void(IlOp::Nop);
    }

    /// Mark an instruction or effect as unsupported while keeping provenance intact.
    pub fn unsupported(&mut self, reason: impl Into<String>, effects: IlEffects) {
        self.emit_void(IlOp::Unsupported {
            reason: reason.into(),
            effects,
        });
    }

    /// Unconditional intra-instruction block jump.
    pub fn jump(&mut self, target: IlBlockId) {
        self.emit_void(IlOp::Jump { target });
    }

    /// Conditional intra-instruction branch.
    pub fn branch(&mut self, predicate: IlValueId, on_true: IlBlockId, on_false: IlBlockId) {
        self.emit_void(IlOp::Branch {
            predicate,
            on_true,
            on_false,
        });
    }

    /// Control transfer (jump, call, or return to a target address).
    pub fn transfer(&mut self, kind: IlTransferKind, target: IlValueId, effects: IlEffects) {
        self.emit_void(IlOp::Transfer {
            kind,
            target,
            effects,
        });
    }

    /// Convenience helper for a call transfer to `target`.
    pub fn call(&mut self, target: IlValueId) {
        self.transfer(
            IlTransferKind::Call,
            target,
            IlEffects {
                control: true,
                ..Default::default()
            },
        );
    }

    /// Convenience helper for a jump transfer to `target`.
    pub fn jump_to(&mut self, target: IlValueId) {
        self.transfer(
            IlTransferKind::Jump,
            target,
            IlEffects {
                control: true,
                ..Default::default()
            },
        );
    }

    /// Return from the current function (optionally returning a value).
    pub fn ret(&mut self, value: Option<IlValueId>) {
        self.emit_void(IlOp::Return { value });
    }

    /// Emit a trap / exception terminator.
    pub fn trap(&mut self, code: impl Into<String>) {
        self.emit_void(IlOp::Trap { code: code.into() });
    }

    /// Finalize into a [`LiftedGraph`].
    pub fn build(self) -> LiftedGraph {
        LiftedGraph {
            entry: IlBlockId(0),
            blocks: self.blocks,
        }
    }
}
