//! Convenience prelude for GDK plugin authors (`use gdk_plugin_api::prelude::*;`).

pub use crate::analysis_output::{
    AnalysisContextSnapshot, AnalysisDataRequirement, AnalysisOutputDescriptor,
    AnalysisOutputPayload, AnalysisOutputRequest, AnalysisOutputResponse, CustomTokenRole,
    MappedOutputDocument, MappedOutputLine, MappedToken, OutputCategory, OutputDiagnostic,
    OutputGraph, OutputGraphEdge, OutputGraphNode, OutputLineRange, OutputStatus, OutputTokenRole,
    PresentationDescriptor, SnapshotCfgBlock, SnapshotInstruction, SnapshotSymbol,
};
pub use crate::arch::{
    AbiCleanupDesc, AbiDesc, AbiExceptionalFlowDesc, AbiLocationDesc, AbiPieceDesc,
    AbiVariadicDesc, ArchCallRequest, ArchCallResponse, ArchEndian, ArchEndianness,
    ArchitectureManifest, AsmRequest, AsmResponse, DecodedInsn, DisasmRequest, DisasmResponse,
    FlagDesc, InsnFlow, InsnToken, InsnTokenKind, LiftRequest, LiftResponse, LiftedInsn,
    MemorySpaceDesc, RegisterAliasDesc, RegisterBankDesc,
};
pub use crate::catalog::{
    ComponentCategory, ComponentPropertySpec, ComponentSpec, component_catalog,
};
pub use crate::contributions::{
    ColumnContribution, ContributionDescriptor, ExtensionPoint, PlacementOp,
    PluginCommandContribution, PluginSettingDescriptor, PredicateContext, SettingKind,
    SettingScope, WhenPredicate,
};
pub use crate::high_il::{
    HIGH_IL_SNAPSHOT_SCHEMA_VERSION, HighIlBinaryOp, HighIlBlock, HighIlBlockId, HighIlCastKind,
    HighIlCompareOp, HighIlEarlyExitKind, HighIlEnumVariant, HighIlExpr, HighIlFunction,
    HighIlParam, HighIlSehFilter, HighIlSignature, HighIlSnapshot, HighIlStateMachineState,
    HighIlStmt, HighIlStmtKind, HighIlStringRef, HighIlStructField, HighIlSwitchCase,
    HighIlSymbolRef, HighIlType, HighIlTypeDef, HighIlUnaryOp, HighIlUnknownKind, HighIlVar,
    HighIlVarId, HighIlVarKind, HighIlVarRef, HighIlVectorLaneKind,
};
pub use crate::host::HostServices;
pub use crate::il::{
    IlBinaryOp, IlBlock, IlBlockId, IlBuilder, IlEffects, IlExtension, IlFlagWrite, IlMemoryEffect,
    IlOp, IlOrdering, IlStatement, IlStorage, IlTransferKind, IlUnaryOp, IlUnknownKind, IlValueId,
    LiftedGraph,
};
pub use crate::lifecycle::{
    HostSubscription, InstanceIdentity, LifecyclePhase, MIN_UI_SCHEMA_VERSION, PluginErrorInfo,
    RangeRequest, RequestProgress, RowPatch, ScopedViewState, SelectionSnapshot, StateScope,
    ThemeSnapshot, UI_SCHEMA_VERSION, UiEvent, UiSchemaRange, ValidationError, validate_manifest,
    validate_output,
};
pub use crate::manifest::{
    Event, Invocation, Manifest, McpCallRequest, McpCategoryDefinition, NativePlugin,
};
pub use crate::ui;
pub use crate::widgets::{
    Action, BadgeTone, Context, ContextMenuItem, DiffLineKind, DiffLineRow, HexHighlightRange,
    HostCommand, InspectorField, InspectorSection, MenuActionItem, Node, Output, SearchListItem,
    SplitDirection, StateNoticeKind, SyntaxLanguage, TabItem, TextSpan, TextTone, TranscriptRole,
    TreeNodeItem, VirtualColumnSpec, VirtualTableSpec, Widget,
};
pub use crate::{Capability, Error, Result, export_native_plugin, export_plugin};
pub use gdk_api::{AttachMode, LoadType, SupervisorStatus};
pub use serde_json::{Value, json};

#[cfg(any(feature = "native", feature = "link-time"))]
pub use crate::{AnalysisOptions, Architecture, DecompileOptions, Engine, ILTier, Image, Session};
