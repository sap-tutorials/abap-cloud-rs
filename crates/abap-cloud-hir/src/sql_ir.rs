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
    pub on: SqlCond,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlAggFn {
    CountAll,
    CountDistinct,
    Sum,
    Avg,
    Min,
    Max,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlWindowFn {
    RowNumber,
    Rank,
    DenseRank,
    Agg(SqlAggFn),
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
    /// `$session.system_date | user | client | system_language`.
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
    },
    Window {
        func: SqlWindowFn,
        arg: Option<Box<SqlExpr>>,
        partition_by: Vec<SqlExpr>,
        order_by: Vec<OrderByItem>,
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
    /// Optional inline association filter `_Booking[ booking_status = 'B' ]`.
    pub filter: Option<Box<SqlCond>>,
}

#[derive(Debug, Clone)]
pub enum SqlCond {
    True,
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
    pub having: Option<SqlCond>,
    pub order_by: Vec<OrderByItem>,
    pub up_to_rows: Option<SqlExpr>,
    pub unions: Vec<UnionBranch>,
}

#[derive(Debug, Clone)]
pub struct CdsParamDef {
    pub name: String,
    pub ty: AbapType,
}

/// Compiled ABAP CDS View Entity (`DEFINE [ROOT] VIEW ENTITY ...`).
#[derive(Debug, Clone)]
pub struct CdsViewDef {
    /// Uppercase canonical entity name (`ZI_TRAVEL_ANALYTICS`).
    pub name: String,
    pub label: Option<String>,
    pub is_root: bool,
    pub params: Vec<CdsParamDef>,
    pub query: QueryPlan,
    /// Resolved output structure type (registered in `HirWorkspace::global_types`!).
    pub row_type: Rc<StructType>,
    /// Original-case CDS element aliases (`"TRAVELID"` -> `"TravelId"`), for OData V4 CSDL/JSON.
    pub field_display_names: std::collections::HashMap<String, String>,
    pub loc: SourceLoc,
}

#[derive(Debug, Clone)]
pub enum SelectIntoTarget {
    /// `INTO [CORRESPONDING FIELDS OF] TABLE @DATA(lt)` / `@FINAL(lt)` / `@lt`
    Table {
        place: HirPlace,
        corresponding: bool,
        appending: bool,
    },
    /// `INTO [CORRESPONDING FIELDS OF] @DATA(ls)` / `@ls`
    WorkArea {
        place: HirPlace,
        corresponding: bool,
    },
    /// `INTO (@lv_a, @lv_b, ...)`
    ScalarList(Vec<HirPlace>),
}

#[derive(Debug, Clone)]
pub struct HirSelect {
    pub is_single: bool,
    pub query: QueryPlan,
    pub target: SelectIntoTarget,
    /// Non-empty only for `SELECT ... ENDSELECT.` loop blocks.
    pub loop_body: Vec<crate::model::HirStmt>,
}

#[derive(Debug, Clone)]
pub enum DbDmlKind {
    Insert {
        table: String,
        source: HirExpr,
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
