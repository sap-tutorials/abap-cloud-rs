//! Unified Relational Query IR shared by ABAP SQL (`SELECT`) and ABAP CDS View Entities (`DDLS`).

use std::rc::Rc;

use abap_cloud_value::{AbapType, AbapValue, StructType};

use crate::diagnostics::SourceLoc;
use crate::model::{BinOp, HirExpr, HirPlace};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    LeftOuter,
    RightOuter,
    FullOuter,
    Cross,
}

#[derive(Debug, Clone)]
pub enum SqlSourceKind {
    /// DDIC database table or CDS View Entity (`/DMO/FLIGHT`, `ZI_TRAVEL`), uppercase.
    NamedEntity {
        name: String,
        /// Optional CDS view parameter bindings `( p_curr = @lv_curr )` or `( p_curr : 'EUR' )`.
        args: Vec<(String, SqlExpr)>,
    },
    /// Modern ABAP Cloud `SELECT ... FROM @lt_itab AS itab` querying an in-memory internal table!
    HostTable(Box<HirExpr>),
    /// Inline ABAP SQL `SELECT ... FROM HIERARCHY( SOURCE ... CHILD TO PARENT ASSOCIATION ... )`.
    Hierarchy(Box<CdsHierarchySpec>),
}

#[derive(Debug, Clone)]
pub struct SqlSource {
    pub kind: SqlSourceKind,
    /// Explicit `AS alias`, or derived from entity name (`TRAVEL` for `/DMO/TRAVEL`).
    pub alias: String,
}

#[derive(Debug, Clone)]
pub struct SqlJoin {
    pub kind: JoinKind,
    pub source: SqlSource,
    pub on: SqlCond,
}

#[derive(Debug, Clone)]
pub struct CdsAssociation {
    /// Association alias starting with `_` (`_BOOKING`, `_CARRIER`), uppercase.
    pub name: String,
    /// Target entity name (`ZI_BOOKING`, `/DMO/CARRIER`), uppercase.
    pub target: String,
    pub is_to_one: bool,
    pub is_composition: bool,
    pub is_to_parent: bool,
    pub on: SqlCond,
    /// Optional `[WITH] DEFAULT FILTER <cond>` predicate declared on the association.
    pub default_filter: Option<SqlCond>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlAggFn {
    CountAll,
    CountDistinct,
    Sum,
    Avg,
    Min,
    Max,
    Grouping,
    StringAgg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlWindowFn {
    RowNumber,
    Rank,
    DenseRank,
    Lead,
    Lag,
    FirstValue,
    LastValue,
    Ntile,
    Agg(SqlAggFn),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFrameBound {
    UnboundedPreceding,
    Preceding(usize),
    CurrentRow,
    Following(usize),
    UnboundedFollowing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowFrame {
    pub start: WindowFrameBound,
    pub end: WindowFrameBound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOpKind {
    UnionDistinct,
    UnionAll,
    Intersect,
    Except,
}

#[derive(Debug, Clone)]
pub enum SqlExpr {
    Literal(AbapValue),
    /// Explicit SQL `NULL` literal.
    Null,
    /// Column or path reference:
    /// - `["TRAVEL_ID"]` -> unqualified column `travel_id`
    /// - `["TRAVEL", "TRAVEL_ID"]` -> alias-qualified `Travel.travel_id` / `travel~travel_id`
    /// - `["_CARRIER", "NAME"]` -> association path `_Carrier.Name` / `\_Carrier-Name` (with optional filter!)
    ColumnPath {
        segments: Vec<PathSegment>,
    },
    /// `$projection.<FIELD>` inside CDS `ON` conditions.
    ProjectionRef(String),
    /// `$parameters.<PARAM>` or `:param` inside parameterized CDS views.
    ParameterRef(String),
    /// `$session.system_date | user_date | user_timezone | user | client | system_language`.
    SessionVar(String),
    /// `@<abap_expr>` host expression inside ABAP SQL!
    HostExpr(Box<HirExpr>),
    Binary {
        op: BinOp,
        lhs: Box<SqlExpr>,
        rhs: Box<SqlExpr>,
    },
    Neg(Box<SqlExpr>),
    FuncCall {
        name: String,
        args: Vec<SqlExpr>,
    },
    NamedFuncCall {
        name: String,
        named_args: Vec<(String, SqlExpr)>,
    },
    Aggregate {
        func: SqlAggFn,
        arg: Option<Box<SqlExpr>>,
        separator: Option<Box<SqlExpr>>,
        order_by: Vec<OrderByItem>,
    },
    Window {
        func: SqlWindowFn,
        arg: Option<Box<SqlExpr>>,
        extra_args: Vec<SqlExpr>,
        partition_by: Vec<SqlExpr>,
        order_by: Vec<OrderByItem>,
        frame: Option<WindowFrame>,
    },
    Cast {
        expr: Box<SqlExpr>,
        target_type: AbapType,
    },
    CaseSearched {
        branches: Vec<(SqlCond, SqlExpr)>,
        else_expr: Option<Box<SqlExpr>>,
    },
    CaseSimple {
        operand: Box<SqlExpr>,
        branches: Vec<(SqlExpr, SqlExpr)>,
        else_expr: Option<Box<SqlExpr>>,
    },
}

#[derive(Debug, Clone)]
pub struct PathSegment {
    pub name: String,
    /// Optional inline association filter `_Booking[ booking_status = 'B' ]`
    /// or join-attributed filter `SqlCond::PathFilter { join_kind, cond }`.
    pub filter: Option<Box<SqlCond>>,
    /// Optional explicit join-kind attribute (`[inner: ...]`, `[left outer: ...]`, `[right outer: ...]`).
    pub join_kind: Option<JoinKind>,
}

impl PathSegment {
    /// Extract an explicit join kind override (`inner:` / `left outer:` / `right outer:` / `full outer:`)
    /// from this path segment's filter, if present. Defaults to `None` (-> `JoinKind::LeftOuter`).
    #[must_use]
    pub fn join_kind(&self) -> Option<JoinKind> {
        match self.filter.as_deref() {
            Some(SqlCond::PathFilter { join_kind, .. }) => *join_kind,
            _ => None,
        }
    }

    /// Extract the underlying filter condition, unwrapping `SqlCond::PathFilter` when present.
    #[must_use]
    pub fn filter_cond(&self) -> Option<&SqlCond> {
        match self.filter.as_deref() {
            Some(SqlCond::PathFilter { cond, .. }) => cond.as_deref(),
            other => other,
        }
    }

    /// Construct a `PathSegment` with an optional join kind override and optional filter condition.
    #[must_use]
    pub fn with_join_filter(
        name: String,
        join_kind: Option<JoinKind>,
        cond: Option<SqlCond>,
    ) -> Self {
        let filter = match (join_kind, cond) {
            (None, None) => None,
            (None, Some(c)) => Some(Box::new(c)),
            (Some(jk), c) => Some(Box::new(SqlCond::PathFilter {
                join_kind: Some(jk),
                cond: c.map(Box::new),
            })),
        };
        Self { name, filter }
    }
}

#[derive(Debug, Clone)]
pub enum SqlCond {
    True,
    /// Association path join attribute & optional filter (`_Assoc[INNER: col = 'X']`,
    /// `_Assoc[RIGHT OUTER: col = 'X']`, `_Assoc[INNER]`).
    PathFilter {
        join_kind: Option<JoinKind>,
        cond: Option<Box<SqlCond>>,
    },
    Compare {
        op: BinOp,
        lhs: SqlExpr,
        rhs: SqlExpr,
    },
    Between {
        expr: SqlExpr,
        low: SqlExpr,
        high: SqlExpr,
        negated: bool,
    },
    Like {
        expr: SqlExpr,
        pattern: SqlExpr,
        negated: bool,
    },
    InList {
        expr: SqlExpr,
        values: Vec<SqlExpr>,
        negated: bool,
    },
    InSubquery {
        expr: SqlExpr,
        subquery: Box<QueryPlan>,
        negated: bool,
    },
    InRangeTable {
        expr: SqlExpr,
        host_table: Box<HirExpr>,
        negated: bool,
    },
    Exists {
        subquery: Box<QueryPlan>,
        negated: bool,
    },
    IsNull {
        expr: SqlExpr,
        negated: bool,
    },
    IsInitial {
        expr: SqlExpr,
        negated: bool,
    },
    And(Box<SqlCond>, Box<SqlCond>),
    Or(Box<SqlCond>, Box<SqlCond>),
    Not(Box<SqlCond>),
}

#[derive(Debug, Clone)]
pub enum SelectItem {
    /// `*`
    AllColumns,
    /// `alias~*` or `Alias.*`
    AllFromAlias(String),
    /// Projected expression (`Travel.travel_id as TravelId`, `SUM( price ) as TotalPrice`).
    Expr {
        expr: SqlExpr,
        alias: Option<String>,
        is_key: bool,
    },
    /// Exposed CDS association (`_Booking`) — not materialized as a scalar column unless traversed,
    /// preserved on the view entity's association list!
    ExposeAssociation(String),
}

#[derive(Debug, Clone)]
pub struct OrderByItem {
    pub expr: SqlExpr,
    pub descending: bool,
}

#[derive(Debug, Clone)]
pub struct UnionBranch {
    pub op: SetOpKind,
    pub query: Box<QueryPlan>,
}

#[derive(Debug, Clone)]
pub struct QueryPlan {
    pub ctes: Vec<(String, QueryPlan)>,
    pub distinct: bool,
    pub from: SqlSource,
    pub joins: Vec<SqlJoin>,
    pub associations: Vec<CdsAssociation>,
    pub for_all_entries: Option<Box<HirExpr>>,
    pub projections: Vec<SelectItem>,
    pub where_clause: Option<SqlCond>,
    pub group_by: Vec<SqlExpr>,
    /// Expanded `GROUPING SETS` / `ROLLUP` / `CUBE` sets (empty for regular `GROUP BY`).
    pub grouping_sets: Vec<Vec<SqlExpr>>,
    pub having: Option<SqlCond>,
    pub order_by: Vec<OrderByItem>,
    pub up_to_rows: Option<SqlExpr>,
    pub offset: Option<SqlExpr>,
    pub unions: Vec<UnionBranch>,
    /// `true` when `SELECT ... WITH PRIVILEGED ACCESS` bypasses CDS DCL row authorization.
    pub privileged_access: bool,
}

#[derive(Debug, Clone)]
pub struct CdsParamDef {
    pub name: String,
    pub ty: AbapType,
}

#[derive(Debug, Clone)]
pub struct CdsHierarchySpec {
    pub source: SqlSource,
    pub child_to_parent_assoc: String,
    pub start_where: Option<SqlCond>,
    pub siblings_order_by: Vec<OrderByItem>,
    pub orphans_as_root: bool,
}

#[derive(Debug, Clone)]
pub struct VirtualElementDef {
    pub field_name: String,
    pub ty: AbapType,
    pub calculator_class: String,
}

/// `@AccessControl.authorizationCheck` annotation value on a CDS entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessControlCheck {
    /// `#CHECK` (default when omitted or explicitly `#CHECK`).
    #[default]
    Check,
    /// `#NOT_REQUIRED` — DCL authorization check is bypassed.
    NotRequired,
    /// `#NOT_ALLOWED` — DCL roles are not allowed for this entity.
    NotAllowed,
    /// `#PRIVILEGED_ONLY` — access requires `WITH PRIVILEGED ACCESS`.
    PrivilegedOnly,
}

impl AccessControlCheck {
    #[must_use]
    pub const fn is_auth_not_required(self) -> bool {
        matches!(self, Self::NotRequired | Self::NotAllowed)
    }
}

/// Compiled ABAP CDS View Entity (`DEFINE [ROOT] VIEW ENTITY ...`, `DEFINE [ROOT] TABLE ENTITY ...`,
/// `DEFINE CUSTOM ENTITY ...`, or `DEFINE HIERARCHY ...`).
#[derive(Debug, Clone)]
pub struct CdsViewDef {
    /// Uppercase canonical entity name (`ZI_TRAVEL_ANALYTICS`).
    pub name: String,
    pub label: Option<String>,
    pub is_root: bool,
    pub is_custom_entity: bool,
    pub is_table_entity: bool,
    /// `@AccessControl.authorizationCheck` setting (`#CHECK`, `#NOT_REQUIRED`, `#NOT_ALLOWED`, `#PRIVILEGED_ONLY`).
    pub access_control_check: AccessControlCheck,
    /// Optional `@ObjectModel.query.implementedBy: 'ABAP:ZCL_...'` class name (uppercase).
    pub custom_query_provider: Option<String>,
    /// Optional `DEFINE HIERARCHY ... AS PARENT CHILD HIERARCHY (...)` specification.
    pub hierarchy: Option<CdsHierarchySpec>,
    /// Virtual elements annotated with `@ObjectModel.virtualElementCalculatedBy: 'ABAP:ZCL_...'`.
    pub virtual_elements: Vec<VirtualElementDef>,
    /// Uppercase field names marked `localized` (`localized name as Name` or `: localized`).
    pub localized_fields: Vec<String>,
    pub params: Vec<CdsParamDef>,
    pub query: QueryPlan,
    /// Resolved output structure type (registered in `HirWorkspace::global_types`!).
    pub row_type: Rc<StructType>,
    /// Original-case CDS element aliases (`"TRAVELID"` -> `"TravelId"`), for OData V4 CSDL/JSON.
    pub field_display_names: std::collections::HashMap<String, String>,
    pub loc: SourceLoc,
}

impl CdsViewDef {
    /// Backward-compatible check for `#NOT_REQUIRED` / `#NOT_ALLOWED`.
    #[must_use]
    pub const fn is_auth_not_required(&self) -> bool {
        self.access_control_check.is_auth_not_required()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndicatorMode {
    /// `INDICATORS SET STRUCTURE <field>`
    Set,
    /// `INDICATORS NOT SET STRUCTURE <field>`
    NotSet,
    /// `INDICATORS NULL STRUCTURE <field>`
    Null,
}

#[derive(Debug, Clone)]
pub struct SqlIndicatorsSpec {
    pub mode: IndicatorMode,
    pub field_name: String,
}

#[derive(Debug, Clone)]
pub enum SelectIntoTarget {
    /// `INTO [CORRESPONDING FIELDS OF] TABLE [NEW] @DATA(lt)` / `@FINAL(lt)` / `@lt`
    Table {
        place: HirPlace,
        corresponding: bool,
        appending: bool,
        into_new: bool,
    },
    /// `INTO [CORRESPONDING FIELDS OF] [NEW] @DATA(ls)` / `@ls`
    WorkArea {
        place: HirPlace,
        corresponding: bool,
        into_new: bool,
    },
    /// `INTO (@lv_a, @lv_b, ...)`
    ScalarList(Vec<HirPlace>),
}

#[derive(Debug, Clone)]
pub struct HirSelect {
    pub is_single: bool,
    pub query: QueryPlan,
    pub target: SelectIntoTarget,
    /// Optional `PACKAGE SIZE <n>` for `SELECT ... INTO TABLE <itab> PACKAGE SIZE <n> ... ENDSELECT.`.
    pub package_size: Option<SqlExpr>,
    /// Optional `INDICATORS [NOT] SET|NULL STRUCTURE <ind_field>`.
    pub indicators: Option<SqlIndicatorsSpec>,
    /// Non-empty only for `SELECT ... ENDSELECT.` loop blocks.
    pub loop_body: Vec<crate::model::HirStmt>,
}

#[derive(Debug, Clone)]
pub enum DbDmlKind {
    Insert {
        table: String,
        source: HirExpr,
        accepting_duplicate_keys: bool,
    },
    InsertSubquery {
        table: String,
        query: Box<QueryPlan>,
    },
    Modify {
        table: String,
        source: HirExpr,
    },
    Update {
        table: String,
        source: HirExpr,
    },
    UpdateSet {
        table: String,
        assignments: Vec<(String, SqlExpr)>,
        where_cond: Option<Box<SqlCond>>,
    },
    DeleteWhere {
        table: String,
        where_cond: Option<Box<SqlCond>>,
        source: Option<HirExpr>,
    },
}
