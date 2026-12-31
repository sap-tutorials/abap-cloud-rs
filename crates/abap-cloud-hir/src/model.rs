//! Typed High-Level Intermediate Representation (HIR) for ABAP Cloud.

use std::collections::HashMap;

use abap_cloud_value::{AbapType, AbapValue};
use serde::{Deserialize, Serialize};

use crate::ddlx_lower::EntityUiMetadata;
use crate::diagnostics::{CloudDiagnostic, SourceLoc};
use crate::dmo_schema::DdicTableSchema;
use crate::rap_ir::{
    HirEmlCommit, HirEmlGetPermissions, HirEmlModify, HirEmlRead, HirEmlSetLocks, RapBdef,
};
use crate::sql_ir::{CdsViewDef, DbDmlKind, HirSelect, SelectIntoTarget, SqlExpr};
use crate::srvd_dcl_lower::{DclAspectDef, DclRoleDef, ServiceDefinition};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExecutionMode {
    AdtClass,
    Scratchpad,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceFileInput {
    pub name: String,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct HirWorkspace {
    pub mode: ExecutionMode,
    pub entrypoint_class: Option<String>,
    pub test_classes: Vec<String>,
    pub interfaces: Vec<HirInterface>,
    pub classes: Vec<HirClass>,
    pub cds_views: Vec<CdsViewDef>,
    pub bdefs: Vec<RapBdef>,
    pub services: Vec<ServiceDefinition>,
    pub dcl_roles: Vec<DclRoleDef>,
    pub dcl_aspects: Vec<DclAspectDef>,
    pub ui_metadata: HashMap<String, EntityUiMetadata>,
    pub extra_tables: Vec<DdicTableSchema>,
    pub global_types: HashMap<String, AbapType>,
    pub data_elements: HashMap<String, DataElementDef>,
    pub domains: HashMap<String, DomainDef>,
    pub message_classes: HashMap<(String, String), String>,
    pub service_bindings: Vec<ServiceBindingDef>,
    pub mesh_associations: HashMap<String, Vec<MeshAssociation>>,
    pub struct_groups: HashMap<String, Vec<StructGroup>>,
    pub diagnostics: Vec<CloudDiagnostic>,
}

/// Metadata lowered from an AFF Data Element (`.dtel.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataElementDef {
    pub name: String,
    pub description: Option<String>,
    pub short_label: Option<String>,
    pub medium_label: Option<String>,
    pub long_label: Option<String>,
    pub heading_label: Option<String>,
    pub domain: Option<String>,
}

/// Metadata lowered from an AFF Domain (`.doma.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainDef {
    pub name: String,
    pub description: Option<String>,
    /// `(fixed_value, description)` pairs from `fixedValues`.
    pub fixed_values: Vec<(String, String)>,
}

/// Metadata lowered from an AFF Service Binding (`.srvb.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceBindingDef {
    pub name: String,
    pub service_definition: String,
    pub binding_type: String,
    pub version: String,
}

/// Named group alias declared via `INCLUDE TYPE <struct> AS <group> [RENAMING WITH SUFFIX <suf>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructGroup {
    /// Uppercase group alias name (e.g. `HOME`).
    pub name: String,
    /// Optional uppercase suffix applied to flat fields (e.g. `_HOME`).
    pub suffix: Option<String>,
    /// Included structure type definition.
    pub ty: std::rc::Rc<abap_cloud_value::StructType>,
    /// 0-based start index of the included fields inside the enclosing `StructType::fields`.
    pub start_idx: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshAssociation {
    /// Uppercase source node field name (e.g. `NODE1`).
    pub source_node: String,
    /// Uppercase association name (e.g. `_TO_N2`).
    pub name: String,
    /// Uppercase target node field name (e.g. `NODE2`).
    pub target_node: String,
    /// Join condition pairs `(lhs_field, rhs_field)` from `ON k1 = k2 [AND ...]`.
    pub on_conditions: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MethodDefault {
    #[default]
    None,
    Ignore,
    Fail,
}

#[derive(Debug, Clone)]
pub struct HirEventDecl {
    pub name: String,
    pub is_static: bool,
    pub params: Vec<HirParam>,
}

#[derive(Debug, Clone)]
pub struct HirInterface {
    pub name: String,
    pub interfaces: Vec<String>,
    pub methods: Vec<HirMethodSig>,
    pub attributes: Vec<HirAttrDecl>,
    pub constants: Vec<HirAttrDecl>,
    pub events: Vec<HirEventDecl>,
    pub aliases: HashMap<String, String>,
    pub types: HashMap<String, AbapType>,
}

impl HirWorkspace {
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == crate::diagnostics::Severity::Error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    #[default]
    Public,
    Protected,
    Private,
}

#[derive(Debug, Clone)]
pub struct HirClass {
    pub name: String,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub friends: Vec<String>,
    pub aliases: HashMap<String, String>,
    pub create_visibility: Visibility,
    pub is_for_testing: bool,
    pub is_abstract: bool,
    pub is_final: bool,
    pub attributes: Vec<HirAttrDecl>,
    pub methods: Vec<HirMethod>,
    pub types: HashMap<String, AbapType>,
    /// Optional uppercase BDEF root entity or behavior pool class name associating this class with a RAP BDEF.
    pub behavior_pool_for: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HirAttrDecl {
    pub name: String,
    pub ty: AbapType,
    pub is_static: bool,
    pub is_constant: bool,
    pub is_read_only: bool,
    pub visibility: Visibility,
    pub initial_expr: Option<HirExpr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamKind {
    Importing,
    Exporting,
    Changing,
    Returning,
}

#[derive(Debug, Clone)]
pub struct HirParam {
    pub name: String,
    pub ty: AbapType,
    pub kind: ParamKind,
    pub is_optional: bool,
    pub default_expr: Option<HirExpr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RapPrecheckOp {
    Create,
    Update,
    Delete,
    Action(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RapAugmentOp {
    Create,
    Update,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RapHandlerKind {
    Create {
        entity: String,
    },
    Update {
        entity: String,
    },
    Delete {
        entity: String,
    },
    CreateByAssoc {
        entity: String,
        assoc: String,
    },
    Read {
        entity: String,
    },
    ReadByAssoc {
        entity: String,
        assoc: String,
    },
    Lock {
        entity: String,
    },
    Action {
        entity: String,
        action: String,
    },
    Function {
        entity: String,
        function: String,
    },
    Determination {
        entity: String,
        name: String,
        on_save: bool,
    },
    Validation {
        entity: String,
        name: String,
    },
    Numbering {
        entity: String,
    },
    GlobalFeatures {
        entity: String,
    },
    InstanceFeatures {
        entity: String,
    },
    GlobalAuthorization {
        entity: String,
    },
    InstanceAuthorization {
        entity: String,
    },
    Precheck {
        entity: String,
        op: RapPrecheckOp,
    },
    Augment {
        entity: String,
        op: RapAugmentOp,
    },
}

#[derive(Debug, Clone)]
pub struct HirMethodSig {
    /// Uppercase method name (`MAIN` or `IF_OO_ADT_CLASSRUN~MAIN`).
    pub name: String,
    pub is_static: bool,
    pub is_abstract: bool,
    pub is_final: bool,
    pub is_redefinition: bool,
    pub is_for_testing: bool,
    pub visibility: Visibility,
    pub params: Vec<HirParam>,
    /// Optional uppercase parameter name from `PREFERRED PARAMETER <p>`.
    pub preferred_param: Option<String>,
    pub raising: Vec<String>,
    pub rap_handler: Option<RapHandlerKind>,
    /// `(entity_name_or_alias, event_name)` for RAP `METHODS m FOR ENTITY EVENT ... OF/FOR <entity>~<event>`.
    pub rap_event_handler: Option<(String, String)>,
    /// `(event_name, source_class_or_interface)` for `METHODS m FOR EVENT <evt> OF <cls>`.
    pub event_handler: Option<(String, String)>,
    /// Interface method default behavior (`DEFAULT IGNORE` / `DEFAULT FAIL`).
    pub default_behavior: MethodDefault,
}

#[derive(Debug, Clone)]
pub struct HirLocalDecl {
    pub name: String,
    pub ty: AbapType,
}

#[derive(Debug, Clone)]
pub struct HirMethod {
    pub sig: HirMethodSig,
    pub locals: Vec<HirLocalDecl>,
    pub body: Vec<HirStmt>,
    pub loc: SourceLoc,
    /// Location of the `METHODS <name>` / `CLASS-METHODS <name>` declaration in `CLASS ... DEFINITION`.
    pub decl_loc: Option<SourceLoc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    ConcatAssign,
}

#[derive(Debug, Clone)]
pub struct HirStmt {
    pub kind: HirStmtKind,
    pub loc: SourceLoc,
}

#[derive(Debug, Clone)]
pub struct CaseTypeArm {
    pub class_name: String,
    pub into_var: Option<(String, bool)>,
    pub body: Vec<HirStmt>,
}

#[derive(Debug, Clone)]
pub enum AssignCast {
    /// Implicit `CASTING` (uses declared type of target `<fs>`).
    Implicit,
    /// `CASTING TYPE <ty>`
    Type(AbapType),
    /// `CASTING LIKE <var>`
    Like(Box<HirExpr>),
}

#[derive(Debug, Clone)]
pub struct CorrespondingMapping {
    pub target_field: String,
    pub source_field: Option<String>,
    pub default_expr: Option<HirExpr>,
    pub nested: Vec<CorrespondingMapping>,
    pub nested_except_all: bool,
    pub nested_except_fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum HirStmtKind {
    Declare {
        name: String,
        ty: AbapType,
        init: Option<HirExpr>,
        is_readonly: bool,
        is_static_local: bool,
    },
    DeclareFieldSymbol {
        name: String,
        ty: AbapType,
    },
    Assign {
        target: HirPlace,
        op: AssignOp,
        value: HirExpr,
    },
    AssignFieldSymbol {
        fs_name: String,
        target: HirPlace,
        cast: Option<AssignCast>,
    },
    AssignComponent {
        component: HirExpr,
        structure: HirPlace,
        fs_name: String,
    },
    AssignDynamic {
        receiver: Option<HirExpr>,
        is_static: bool,
        name_expr: HirExpr,
        fs_name: String,
    },
    DynamicCallMethod {
        target: DynamicCallTarget,
        args: Vec<HirCallArg>,
        param_table: Option<HirExpr>,
        exception_table: Option<HirExpr>,
    },
    CreateObjectDynamic {
        target: HirPlace,
        class_name: DynamicName,
        args: Vec<HirCallArg>,
        param_table: Option<HirExpr>,
        exception_table: Option<HirExpr>,
    },
    UnassignFieldSymbol {
        fs_name: String,
    },
    Expr(HirExpr),
    Clear {
        target: HirPlace,
        with_val: Option<HirExpr>,
        byte_mode: bool,
    },
    If {
        branches: Vec<(HirExpr, Vec<HirStmt>)>,
        else_body: Vec<HirStmt>,
    },
    Case {
        operand: HirExpr,
        arms: Vec<(Vec<HirExpr>, Vec<HirStmt>)>,
        others_body: Vec<HirStmt>,
    },
    CaseDataTypeOf {
        operand: HirExpr,
        arms: Vec<(CompatibleTarget, Option<String>, Vec<HirStmt>)>,
        others_body: Vec<HirStmt>,
    },
    CaseTypeOf {
        operand: HirExpr,
        arms: Vec<CaseTypeArm>,
        others_body: Vec<HirStmt>,
    },
    CreateData {
        target: HirPlace,
        type_spec: Option<AbapType>,
        handle: Option<HirExpr>,
    },
    CallTransformation {
        name: String,
        options: Vec<(String, HirExpr)>,
        source_raw: Option<HirExpr>,
        sources: Vec<(String, HirExpr)>,
        result_is_json: bool,
        result_raw: Option<HirPlace>,
        results: Vec<(String, HirPlace)>,
    },
    Do {
        times: Option<HirExpr>,
        body: Vec<HirStmt>,
    },
    While {
        cond: HirExpr,
        body: Vec<HirStmt>,
    },
    LoopAt(Box<HirLoopAt>),
    AtBreak {
        kind: AtBreakKind,
        body: Vec<HirStmt>,
    },
    Exit,
    Continue,
    Check(HirExpr),
    Return(Option<HirExpr>),
    Try {
        body: Vec<HirStmt>,
        catches: Vec<HirCatch>,
        cleanup: Vec<HirStmt>,
    },
    RaiseException {
        class_name: Option<String>,
        args: Vec<HirCallArg>,
        instance: Option<HirExpr>,
        is_resumable: bool,
        is_shortdump: bool,
        message: Option<Box<RaiseMessageSpec>>,
    },
    Retry,
    Resume,
    RaiseEvent {
        event_name: String,
        args: Vec<HirCallArg>,
    },
    SetHandler {
        handlers: Vec<(CallReceiver, String)>,
        target: Option<HirExpr>,
        all_instances: bool,
        activation: Option<HirExpr>,
    },
    Shift {
        target: HirPlace,
        places: Option<HirExpr>,
        right: bool,
        circular: bool,
        deleting_leading: Option<HirExpr>,
        deleting_trailing: Option<HirExpr>,
        up_to: Option<HirExpr>,
    },
    Translate {
        target: HirPlace,
        to_upper: bool,
    },
    Find {
        all_occurrences: bool,
        is_regex: bool,
        ignoring_case: bool,
        in_table: bool,
        pattern: HirExpr,
        source: HirExpr,
        results: Option<HirPlace>,
        submatches: Vec<HirPlace>,
        match_line: Option<HirPlace>,
        match_offset: Option<HirPlace>,
        match_length: Option<HirPlace>,
        match_count: Option<HirPlace>,
    },
    GetTimeStamp {
        target: HirPlace,
    },
    ConvertTimeStamp {
        timestamp: HirExpr,
        time_zone: HirExpr,
        into_date: Option<HirPlace>,
        into_time: Option<HirPlace>,
    },
    ConvertDateToTimeStamp {
        date: HirExpr,
        time: Option<HirExpr>,
        into_timestamp: HirPlace,
        time_zone: HirExpr,
    },
    Append {
        value: Option<HirExpr>,
        table: HirPlace,
        assigning_fs: Option<String>,
        reference_into: Option<HirPlace>,
    },
    InsertTable {
        source: InsertSource,
        table: HirPlace,
        index: Option<HirExpr>,
        assigning_fs: Option<String>,
        reference_into: Option<HirPlace>,
    },
    ReadTable {
        table: HirExpr,
        lookup: TableLookup,
        target: ReadTarget,
    },
    ModifyTable {
        table: HirPlace,
        index: Option<HirExpr>,
        value: HirExpr,
        transporting: Vec<String>,
        where_cond: Option<HirExpr>,
        is_table_key: bool,
    },
    Collect {
        value: HirExpr,
        table: HirPlace,
        assigning_fs: Option<String>,
        reference_into: Option<HirPlace>,
    },
    DeleteTable {
        table: HirPlace,
        selector: DeleteSelector,
    },
    SortTable {
        table: HirPlace,
        specs: Vec<(Option<String>, bool)>,
        default_descending: bool,
    },
    Split {
        source: HirExpr,
        sep: HirExpr,
        into_table: Option<HirPlace>,
        into_vars: Vec<HirPlace>,
    },
    Concatenate {
        parts: Vec<HirExpr>,
        target: HirPlace,
        sep: Option<HirExpr>,
    },
    Condense {
        target: HirPlace,
        no_gaps: bool,
    },
    ReplaceIn {
        pattern: HirExpr,
        with: HirExpr,
        target: HirPlace,
        all: bool,
        is_regex: bool,
        ignoring_case: bool,
        in_table: bool,
        replacement_count: Option<HirPlace>,
        replacement_offset: Option<HirPlace>,
        replacement_length: Option<HirPlace>,
        replacement_line: Option<HirPlace>,
    },
    Assert(HirExpr),
    Select(Box<HirSelect>),
    OpenCursor {
        cursor: HirPlace,
        select: Box<HirSelect>,
    },
    FetchNextCursor {
        cursor: HirExpr,
        target: SelectIntoTarget,
        package_size: Option<SqlExpr>,
    },
    CloseCursor {
        cursor: HirExpr,
    },
    DbDml(Box<DbDmlKind>),
    EmlModify(Box<HirEmlModify>),
    EmlRead(Box<HirEmlRead>),
    EmlCommit(Box<HirEmlCommit>),
    EmlRollback,
    EmlSetLocks(Box<HirEmlSetLocks>),
    EmlGetPermissions(Box<HirEmlGetPermissions>),
    RaiseEntityEvent {
        entity: String,
        event: String,
        from_expr: HirExpr,
    },
    CommitWork,
    RollbackWork,
    TestSeam {
        name: String,
        body: Vec<HirStmt>,
    },
    TestInjection {
        name: String,
        body: Vec<HirStmt>,
    },
    GetBit {
        pos: HirExpr,
        source: HirExpr,
        target: HirPlace,
    },
    SetBit {
        pos: HirExpr,
        target: HirPlace,
        value: Option<HirExpr>,
    },
    Message {
        spec: Box<RaiseMessageSpec>,
        into_target: Option<HirPlace>,
    },
    Wait(HirExpr),
    LogPoint,
    BreakPoint,
}

#[derive(Debug, Clone)]
pub struct LoopGroupBySpec {
    /// Either multi-field `( k1 = expr1 k2 = expr2 )` OR single scalar `ls-carrid` (`("", expr)`).
    pub key_fields: Vec<(String, HirExpr)>,
    pub into_group: Option<HirPlace>,
    pub assigning_group_fs: Option<String>,
    pub without_members: bool,
}

#[derive(Debug, Clone)]
pub struct HirLoopAt {
    /// `true` for `LOOP AT GROUP <grp> INTO ...`
    pub is_group_member_loop: bool,
    pub table: HirExpr,
    pub target: LoopTarget,
    pub using_key: Option<String>,
    pub where_cond: Option<HirExpr>,
    pub from_idx: Option<HirExpr>,
    pub to_idx: Option<HirExpr>,
    pub step: Option<HirExpr>,
    pub group_by: Option<LoopGroupBySpec>,
    pub body: Vec<HirStmt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtBreakKind {
    First,
    Last,
    New(String),
    EndOf(String),
}

#[derive(Debug, Clone)]
pub enum InsertSource {
    Row(HirExpr),
    InitialLine,
    LinesOf {
        source: Box<HirExpr>,
        from_idx: Option<Box<HirExpr>>,
        to_idx: Option<Box<HirExpr>>,
    },
}

#[derive(Debug, Clone)]
pub enum DynamicName {
    Static(String),
    Dynamic(HirExpr),
}

#[derive(Debug, Clone)]
pub enum DynamicCallTarget {
    Instance {
        receiver: HirExpr,
        method: DynamicName,
    },
    Static {
        class_name: DynamicName,
        method: DynamicName,
    },
    ImplicitMe {
        method: DynamicName,
    },
}

#[derive(Debug, Clone)]
pub enum RaiseMessageSpec {
    Explicit {
        msg_id: Box<HirExpr>,
        msg_ty: Box<HirExpr>,
        msg_no: Box<HirExpr>,
        with_args: Vec<HirExpr>,
    },
    UsingMessage,
}

#[derive(Debug, Clone)]
pub struct HirCatch {
    pub exception_classes: Vec<String>,
    pub into_var: Option<(String, bool)>, // (var_name, is_inline_decl)
    pub before_unwind: bool,
    pub body: Vec<HirStmt>,
}

#[derive(Debug, Clone)]
pub enum LoopTarget {
    Into { place: HirPlace, inline_decl: bool },
    Assigning { fs_name: String },
    ReferenceInto { place: HirPlace, inline_decl: bool },
    TransportingNoFields,
}

#[derive(Debug, Clone)]
pub enum ReadTarget {
    Into { place: HirPlace, inline_decl: bool },
    Assigning { fs_name: String },
    ReferenceInto { place: HirPlace, inline_decl: bool },
    TransportingNoFields,
}

#[derive(Debug, Clone)]
pub enum TableLookup {
    Index {
        index: Box<HirExpr>,
        using_key: Option<String>,
    },
    Keys {
        keys: Vec<(String, HirExpr)>,
        using_key: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub enum CompatibleTarget {
    Type(AbapType),
    Named(String),
    TypeOf(Box<HirExpr>),
    LineTypeOf(Box<HirExpr>),
    RefTypeOf(Box<HirExpr>),
    LineOf(String),
}

#[derive(Debug, Clone)]
pub enum DeleteSelector {
    Index {
        index: HirExpr,
        using_key: Option<String>,
    },
    Range {
        from: Option<HirExpr>,
        to: Option<HirExpr>,
        using_key: Option<String>,
    },
    Where {
        cond: HirExpr,
        using_key: Option<String>,
    },
    TableKey {
        keys: Vec<(String, HirExpr)>,
        using_key: Option<String>,
    },
    AdjacentDuplicates {
        fields: Vec<String>,
        all_fields: bool,
        using_key: Option<String>,
    },
    Duplicates {
        fields: Vec<String>,
        all_fields: bool,
        using_key: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub enum HirPlace {
    Ident {
        name: String,
        inline_decl: bool,
        is_final: bool,
    },
    Field {
        base: Box<HirPlace>,
        field: String,
    },
    Attr {
        receiver: Box<HirExpr>,
        attr: String,
    },
    StaticAttr {
        class_name: String,
        attr: String,
    },
    TableRow {
        table: Box<HirPlace>,
        lookup: TableLookup,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    IntDiv,
    Mod,
    Pow,
    Concat,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Co,
    Cn,
    Ca,
    Na,
    Cs,
    Ns,
    Cp,
    Np,
    ByteCo,
    ByteCn,
    ByteCa,
    ByteNa,
    ByteCs,
    ByteNs,
    BitO,
    BitZ,
    BitM,
    InRange,
    NotInRange,
    And,
    Or,
    BitAnd,
    BitOr,
    BitXor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
    BitNot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateAlign {
    Left,
    Right,
    Center,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateCase {
    Upper,
    Lower,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateDateFormat {
    Raw,
    Iso,
    User,
    Environment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateTimeFormat {
    Raw,
    Iso,
    User,
    Environment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateTimestampFormat {
    Space,
    Iso,
    User,
    Environment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateNumberFormat {
    Raw,
    User,
    Environment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateSign {
    Left,
    LeftPlus,
    LeftSpace,
    Right,
    RightPlus,
    RightSpace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateAlpha {
    In,
    Out,
    Raw,
}

#[derive(Debug, Clone, Default)]
pub struct TemplateExtraOptions {
    pub decimals: Option<usize>,
    pub sign: Option<TemplateSign>,
    pub zero: Option<bool>,
    pub alpha: Option<TemplateAlpha>,
    pub exponent: Option<i32>,
    pub style: Option<String>,
    pub currency: Option<Box<HirExpr>>,
    pub timezone: Option<Box<HirExpr>>,
    pub unknown_options: Vec<String>,
}

impl TemplateExtraOptions {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.decimals.is_none()
            && self.sign.is_none()
            && self.zero.is_none()
            && self.alpha.is_none()
            && self.exponent.is_none()
            && self.style.is_none()
            && self.currency.is_none()
            && self.timezone.is_none()
            && self.unknown_options.is_empty()
    }

    #[must_use]
    pub fn has_runtime_options(&self) -> bool {
        self.decimals.is_some()
            || self.sign.is_some()
            || self.zero.is_some()
            || self.alpha.is_some()
            || self.exponent.is_some()
            || self.style.is_some()
            || self.currency.is_some()
            || self.timezone.is_some()
    }
}

#[derive(Debug, Clone)]
pub enum HirTemplatePart {
    Text(String),
    Embed {
        expr: Box<HirExpr>,
        width: Option<usize>,
        align: TemplateAlign,
        pad: char,
        case: Option<TemplateCase>,
        date: Option<TemplateDateFormat>,
        time: Option<TemplateTimeFormat>,
        timestamp: Option<TemplateTimestampFormat>,
        number: Option<TemplateNumberFormat>,
        xsd: Option<bool>,
        country: Option<Box<HirExpr>>,
        extra: Option<Box<TemplateExtraOptions>>,
    },
}

#[derive(Debug, Clone)]
pub struct HirCallArg {
    /// `None` for positional single-importing-parameter shorthand (`out->write( lv_x )`).
    pub name: Option<String>,
    pub expr: HirExpr,
    /// Set when passed inside `IMPORTING` / `CHANGING` on caller side (`meth( IMPORTING res = DATA(lv) )`).
    pub target_place: Option<HirPlace>,
}

#[derive(Debug, Clone)]
pub enum CallReceiver {
    ImplicitMe,
    Expr(Box<HirExpr>),
    Static(String),
    Super,
}

#[derive(Debug, Clone)]
pub enum HirValueRow {
    Expr(HirExpr),
    Fields(Vec<(String, HirExpr)>),
    LinesOf {
        source: Box<HirExpr>,
        from_idx: Option<Box<HirExpr>>,
        to_idx: Option<Box<HirExpr>>,
    },
}

#[derive(Debug, Clone)]
pub enum HirForClause {
    InTable {
        var_name: String,
        index_into: Option<String>,
        table_expr: HirExpr,
        from_idx: Option<Box<HirExpr>>,
        to_idx: Option<Box<HirExpr>>,
        step: Option<Box<HirExpr>>,
        where_cond: Option<HirExpr>,
    },
    IterCond {
        var_name: String,
        init_expr: HirExpr,
        step_expr: Option<HirExpr>,
        until: bool, // true = UNTIL cond, false = WHILE cond
        cond_expr: HirExpr,
    },
    Groups {
        group_var: String,
        row_var: String,
        table_expr: HirExpr,
        index_into: Option<String>,
        where_cond: Option<HirExpr>,
        key_fields: Vec<(String, HirExpr)>,
        without_members: bool,
    },
}

#[derive(Debug, Clone)]
pub enum HirExpr {
    Literal(AbapValue),
    Template(Vec<HirTemplatePart>),
    Var(String),
    Field {
        base: Box<HirExpr>,
        field: String,
    },
    /// Offset / length substring slice (`lv_str+2(4)`, `lv_str+2`, `lv_xstr+1(2)`).
    Substring {
        base: Box<HirExpr>,
        offset: Option<Box<HirExpr>>,
        length: Option<Box<HirExpr>>,
    },
    StaticMember {
        class_name: String,
        member: String,
    },
    Binary {
        op: BinOp,
        lhs: Box<HirExpr>,
        rhs: Box<HirExpr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<HirExpr>,
    },
    IsInitial {
        expr: Box<HirExpr>,
        negated: bool,
    },
    IsBound {
        expr: Box<HirExpr>,
        negated: bool,
    },
    IsAssigned {
        fs_name: String,
        negated: bool,
    },
    IsSupplied {
        param_name: String,
        negated: bool,
    },
    IsInstanceOf {
        expr: Box<HirExpr>,
        class_name: String,
        negated: bool,
    },
    Between {
        expr: Box<HirExpr>,
        low: Box<HirExpr>,
        high: Box<HirExpr>,
        negated: bool,
    },
    TableExpr {
        table: Box<HirExpr>,
        lookup: TableLookup,
        optional: bool,
        default: Option<Box<HirExpr>>,
    },
    MethodCall {
        receiver: CallReceiver,
        method: String,
        args: Vec<HirCallArg>,
    },
    BuiltinCall {
        name: String,
        args: Vec<HirCallArg>,
    },
    ConstructorNew {
        type_name: Option<String>,
        args: Vec<HirCallArg>,
    },
    ConstructorConv {
        type_spec: Option<AbapType>,
        type_name: Option<String>,
        expr: Box<HirExpr>,
    },
    ConstructorExact {
        type_spec: Option<AbapType>,
        type_name: Option<String>,
        expr: Box<HirExpr>,
    },
    ConstructorValue {
        type_spec: Option<AbapType>,
        type_name: Option<String>,
        base: Option<Box<HirExpr>>,
        fields: Vec<(String, HirExpr)>,
        rows: Vec<HirValueRow>,
        for_clauses: Vec<HirForClause>,
    },
    ConstructorCorresponding {
        type_spec: Option<AbapType>,
        type_name: Option<String>,
        base: Option<Box<HirExpr>>,
        source: Box<HirExpr>,
        lookup_from: Option<Box<HirExpr>>,
        using_keys: Vec<(String, String)>,
        mappings: Vec<CorrespondingMapping>,
        except_all: bool,
        except_fields: Vec<String>,
        discarding_duplicates: bool,
        is_deep: bool,
    },
    ConstructorCond {
        type_spec: Option<AbapType>,
        type_name: Option<String>,
        branches: Vec<(HirExpr, HirExpr)>,
        else_expr: Option<Box<HirExpr>>,
    },
    ConstructorSwitch {
        type_spec: Option<AbapType>,
        type_name: Option<String>,
        operand: Box<HirExpr>,
        branches: Vec<(HirExpr, HirExpr)>,
        else_expr: Option<Box<HirExpr>>,
    },
    ConstructorReduce {
        type_spec: Option<AbapType>,
        type_name: Option<String>,
        inits: Vec<(String, Option<AbapType>, HirExpr)>,
        for_clauses: Vec<HirForClause>,
        nexts: Vec<(String, HirExpr)>,
    },
    ConstructorFilter {
        type_spec: Option<AbapType>,
        type_name: Option<String>,
        table: Box<HirExpr>,
        except: bool,
        filter_table: Option<Box<HirExpr>>,
        where_cond: Box<HirExpr>,
    },
    Throw {
        class_name: String,
        args: Vec<HirCallArg>,
        is_shortdump: bool,
        is_resumable: bool,
        message: Option<Box<RaiseMessageSpec>>,
    },
    Cast {
        type_name: String,
        type_spec: Option<AbapType>,
        expr: Box<HirExpr>,
    },
    ConstructorRef {
        type_spec: Option<AbapType>,
        type_name: Option<String>,
        expr: Box<HirExpr>,
    },
    IsCompatibleWith {
        expr: Box<HirExpr>,
        target: CompatibleTarget,
        negated: bool,
    },
    Let {
        bindings: Vec<(String, HirExpr)>,
        body: Box<HirExpr>,
    },
    MeshPath {
        base: Box<HirExpr>,
        assoc: String,
        source_row: Option<Box<HirExpr>>,
        extra_keys: Vec<(String, HirExpr)>,
        optional: bool,
        default: Option<Box<HirExpr>>,
    },
}
