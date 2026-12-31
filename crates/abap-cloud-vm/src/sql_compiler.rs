//! Pure-Rust Static SQL Table-Access Analyzer & Parameterized SQL Compiler
//! (`QueryPlan` / `DdicTableSchema` -> SQLite, PostgreSQL, and SAP HANA SQL).

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use abap_cloud_hir::sql_ir::{OrderByItem, SetOpKind, SqlWindowFn, WindowFrameBound};
use abap_cloud_hir::{
    BinOp, DbDmlKind, DdicTableSchema, HirExpr, HirStmtKind, JoinKind, QueryPlan, SelectItem,
    SqlAggFn, SqlCond, SqlExpr, SqlSource, SqlSourceKind,
};
use abap_cloud_value::{AbapType, AbapValue};
use serde::{Deserialize, Serialize};

use crate::bytecode::{Chunk, CompiledProgram};

/// Static summary of database tables read and written by an ABAP Cloud method.
/// Used by hosts (e.g. CAP plugin & `abap-cloud-serve`) for automatic write-only skip
/// and automatic table discovery.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MethodTableAccess {
    pub reads: Vec<String>,
    pub writes: Vec<String>,
}

/// Target relational SQL dialect for parameterized SQL generation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SqlDialect {
    #[default]
    Sqlite,
    Postgres,
    Hana,
}

/// Strongly typed bound SQL parameter (never string-interpolated).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum SqlParam {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Bool(bool),
    Blob(Vec<u8>),
}

/// Parameterized SQL statement ready for execution on SQLite, PostgreSQL, or SAP HANA.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledSql {
    pub dialect: SqlDialect,
    pub sql: String,
    pub params: Vec<SqlParam>,
}

// ─── 1. Static Method Table-Access Analyzer ──────────────────────────────────

/// Analyze which database tables a compiled method reads (`SELECT` / `READ ENTITIES`)
/// and writes (`INSERT` / `UPDATE` / `MODIFY` / `DELETE` / `MODIFY ENTITIES`).
/// Expands workspace CDS View Entities to their underlying base tables.
#[must_use]
pub fn analyze_method_table_access(
    prog: &CompiledProgram,
    class_name: &str,
    method_name: &str,
) -> MethodTableAccess {
    let cls_up = class_name.trim().to_ascii_uppercase();
    let meth_up = method_name.trim().to_ascii_uppercase();
    let Some(cls) = prog.classes.get(&cls_up) else {
        return MethodTableAccess::default();
    };
    let Some(method) = cls.methods.get(&meth_up) else {
        return MethodTableAccess::default();
    };

    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    let mut visited_views = BTreeSet::new();

    collect_chunk_access(
        prog,
        &method.chunk,
        &mut reads,
        &mut writes,
        &mut visited_views,
    );

    MethodTableAccess {
        reads: reads.into_iter().collect(),
        writes: writes.into_iter().collect(),
    }
}

fn collect_chunk_access(
    prog: &CompiledProgram,
    chunk: &Chunk,
    reads: &mut BTreeSet<String>,
    writes: &mut BTreeSet<String>,
    visited_views: &mut BTreeSet<String>,
) {
    for sel in &chunk.selects {
        collect_query_reads(prog, &sel.spec.query, reads, visited_views);
        collect_chunk_access(prog, &sel.loop_body, reads, writes, visited_views);
    }

    for lp in &chunk.loops {
        collect_chunk_access(prog, &lp.body, reads, writes, visited_views);
    }

    for tr in &chunk.tries {
        collect_chunk_access(prog, &tr.body, reads, writes, visited_views);
        for c in &tr.catches {
            collect_chunk_access(prog, &c.body, reads, writes, visited_views);
        }
        collect_chunk_access(prog, &tr.cleanup, reads, writes, visited_views);
    }

    for stmt in &chunk.stmts {
        match stmt {
            HirStmtKind::DbDml(dml) => match dml.as_ref() {
                DbDmlKind::Insert { table, .. }
                | DbDmlKind::Modify { table, .. }
                | DbDmlKind::Update { table, .. } => {
                    writes.insert(table.to_ascii_uppercase());
                }
                DbDmlKind::InsertSubquery { table, query } => {
                    writes.insert(table.to_ascii_uppercase());
                    collect_query_reads(prog, query, reads, visited_views);
                }
                DbDmlKind::UpdateSet {
                    table, where_cond, ..
                }
                | DbDmlKind::DeleteWhere {
                    table, where_cond, ..
                } => {
                    writes.insert(table.to_ascii_uppercase());
                    if let Some(wc) = where_cond {
                        collect_cond_reads(prog, wc, reads, visited_views);
                    }
                }
            },
            HirStmtKind::OpenCursor { select, .. } => {
                collect_query_reads(prog, &select.query, reads, visited_views);
            }
            HirStmtKind::EmlRead(eml) => {
                if let Some(root) = &eml.root_bdef {
                    collect_bdef_tables(prog, root, reads, false);
                }
            }
            HirStmtKind::EmlModify(eml) => {
                if let Some(root) = &eml.root_bdef {
                    collect_bdef_tables(prog, root, reads, false);
                    collect_bdef_tables(prog, root, writes, true);
                }
            }
            _ => {}
        }
    }
}

fn collect_bdef_tables(
    prog: &CompiledProgram,
    root_entity: &str,
    out: &mut BTreeSet<String>,
    _is_write: bool,
) {
    let up = root_entity.to_ascii_uppercase();
    if let Some(bdef) = prog.bdefs.get(&up) {
        for ent in &bdef.entities {
            if let Some(pt) = &ent.persistent_table {
                out.insert(pt.to_ascii_uppercase());
            } else {
                out.insert(ent.entity_name.to_ascii_uppercase());
            }
        }
    }
}

fn collect_query_reads(
    prog: &CompiledProgram,
    plan: &QueryPlan,
    reads: &mut BTreeSet<String>,
    visited_views: &mut BTreeSet<String>,
) {
    let cte_names: BTreeSet<String> = plan
        .ctes
        .iter()
        .map(|(n, _)| n.to_ascii_uppercase())
        .collect();
    for (_, cte_plan) in &plan.ctes {
        collect_query_reads(prog, cte_plan, reads, visited_views);
    }

    collect_source_reads(prog, &plan.from, &cte_names, reads, visited_views);
    for j in &plan.joins {
        collect_source_reads(prog, &j.source, &cte_names, reads, visited_views);
        collect_cond_reads(prog, &j.on, reads, visited_views);
    }
    if let Some(wc) = &plan.where_clause {
        collect_cond_reads(prog, wc, reads, visited_views);
    }
    if let Some(hv) = &plan.having {
        collect_cond_reads(prog, hv, reads, visited_views);
    }
    for u in &plan.unions {
        collect_query_reads(prog, &u.query, reads, visited_views);
    }
}

fn collect_source_reads(
    prog: &CompiledProgram,
    src: &SqlSource,
    cte_names: &BTreeSet<String>,
    reads: &mut BTreeSet<String>,
    visited_views: &mut BTreeSet<String>,
) {
    match &src.kind {
        SqlSourceKind::NamedEntity { name, .. } => {
            let up = name.to_ascii_uppercase();
            if cte_names.contains(&up) {
                return;
            }
            if let Some(view) = prog.cds_views.get(&up) {
                if visited_views.insert(up) {
                    collect_query_reads(prog, &view.query, reads, visited_views);
                }
            } else {
                reads.insert(up);
            }
        }
        SqlSourceKind::Hierarchy(hspec) => {
            collect_source_reads(prog, &hspec.source, cte_names, reads, visited_views);
        }
        SqlSourceKind::HostTable(_) => {}
    }
}

fn collect_cond_reads(
    prog: &CompiledProgram,
    cond: &SqlCond,
    reads: &mut BTreeSet<String>,
    visited_views: &mut BTreeSet<String>,
) {
    match cond {
        SqlCond::InSubquery { subquery, .. } | SqlCond::Exists { subquery, .. } => {
            collect_query_reads(prog, subquery, reads, visited_views);
        }
        SqlCond::And(a, b) | SqlCond::Or(a, b) => {
            collect_cond_reads(prog, a, reads, visited_views);
            collect_cond_reads(prog, b, reads, visited_views);
        }
        SqlCond::Not(inner) => collect_cond_reads(prog, inner, reads, visited_views),
        _ => {}
    }
}

// ─── 2. DDL Generation (`DdicTableSchema` -> `CREATE TABLE IF NOT EXISTS`) ───

/// Quote a SQL identifier safely for SQLite / PostgreSQL / SAP HANA (double-quote escaping).
#[must_use]
pub fn quote_ident(ident: &str) -> String {
    let escaped = ident.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

/// Generate a dialect-appropriate `CREATE TABLE IF NOT EXISTS` DDL statement from a `DdicTableSchema`.
#[must_use]
pub fn compile_create_table_ddl(schema: &DdicTableSchema, dialect: SqlDialect) -> String {
    let mut sql = format!(
        "CREATE TABLE IF NOT EXISTS {} (\n",
        quote_ident(&schema.name)
    );
    let mut parts = Vec::with_capacity(schema.row_type.fields.len() + 1);

    for f in &schema.row_type.fields {
        let col_ty = abap_type_to_sql_ddl(&f.ty, dialect);
        let not_null = if schema.key_fields.iter().any(|k| k == &f.name) {
            " NOT NULL"
        } else {
            ""
        };
        parts.push(format!("  {} {col_ty}{not_null}", quote_ident(&f.name)));
    }

    if !schema.key_fields.is_empty() {
        let pk_cols: Vec<String> = schema.key_fields.iter().map(|k| quote_ident(k)).collect();
        parts.push(format!("  PRIMARY KEY ({})", pk_cols.join(", ")));
    }

    sql.push_str(&parts.join(",\n"));
    sql.push_str("\n)");
    sql
}

fn abap_type_to_sql_ddl(ty: &AbapType, dialect: SqlDialect) -> String {
    match (ty, dialect) {
        (AbapType::Int1 | AbapType::Int2 | AbapType::Int4, SqlDialect::Sqlite) => "INTEGER".into(),
        (AbapType::Int1 | AbapType::Int2 | AbapType::Int4, _) => "INTEGER".into(),
        (AbapType::Int8, SqlDialect::Sqlite) => "INTEGER".into(),
        (AbapType::Int8, _) => "BIGINT".into(),
        (AbapType::Float, SqlDialect::Sqlite) => "REAL".into(),
        (AbapType::Float, SqlDialect::Postgres) => "DOUBLE PRECISION".into(),
        (AbapType::Float, SqlDialect::Hana) => "DOUBLE".into(),
        (AbapType::DecFloat16 | AbapType::DecFloat34, SqlDialect::Sqlite) => "TEXT".into(),
        (AbapType::DecFloat16 | AbapType::DecFloat34, SqlDialect::Postgres) => "NUMERIC".into(),
        (AbapType::DecFloat16 | AbapType::DecFloat34, SqlDialect::Hana) => "DECIMAL".into(),
        (AbapType::Bool, SqlDialect::Sqlite) => "INTEGER".into(),
        (AbapType::Bool, _) => "BOOLEAN".into(),
        (AbapType::Packed { len, decimals }, SqlDialect::Sqlite) => {
            let _ = (len, decimals);
            "REAL".into()
        }
        (AbapType::Packed { len, decimals }, SqlDialect::Postgres) => {
            let prec = usize::from(*len) * 2 - 1;
            format!("NUMERIC({prec}, {decimals})")
        }
        (AbapType::Packed { len, decimals }, SqlDialect::Hana) => {
            let prec = usize::from(*len) * 2 - 1;
            format!("DECIMAL({prec}, {decimals})")
        }
        (AbapType::Char(n) | AbapType::Numc(n), SqlDialect::Hana) => format!("NVARCHAR({n})"),
        (AbapType::Char(n) | AbapType::Numc(n), SqlDialect::Postgres) => format!("VARCHAR({n})"),
        (AbapType::Date, SqlDialect::Hana) => "NVARCHAR(10)".into(),
        (AbapType::Time, SqlDialect::Hana) => "NVARCHAR(8)".into(),
        (AbapType::XString | AbapType::Hex(_), SqlDialect::Postgres) => "BYTEA".into(),
        (AbapType::XString | AbapType::Hex(_), SqlDialect::Hana) => "VARBINARY(5000)".into(),
        (AbapType::XString | AbapType::Hex(_), SqlDialect::Sqlite) => "BLOB".into(),
        (_, SqlDialect::Hana) => "NVARCHAR(5000)".into(),
        (_, _) => "TEXT".into(),
    }
}

// ─── 3. `QueryPlan` -> Parameterized SQL Compiler ────────────────────────────

struct SqlBuilder<'a> {
    dialect: SqlDialect,
    host_values: &'a HashMap<String, AbapValue>,
    out: String,
    params: Vec<SqlParam>,
}

impl<'a> SqlBuilder<'a> {
    fn new(dialect: SqlDialect, host_values: &'a HashMap<String, AbapValue>) -> Self {
        Self {
            dialect,
            host_values,
            out: String::new(),
            params: Vec::new(),
        }
    }

    fn push_param(&mut self, p: SqlParam) {
        self.params.push(p);
        match self.dialect {
            SqlDialect::Postgres => {
                let _ = write!(&mut self.out, "${}", self.params.len());
            }
            SqlDialect::Sqlite | SqlDialect::Hana => {
                self.out.push('?');
            }
        }
    }

    fn push_abap_param(&mut self, val: &AbapValue) {
        self.push_param(abap_value_to_sql_param(val));
    }

    fn emit_query(&mut self, plan: &QueryPlan) -> Result<(), String> {
        if !plan.ctes.is_empty() {
            self.out.push_str("WITH ");
            for (idx, (cte_name, cte_plan)) in plan.ctes.iter().enumerate() {
                if idx > 0 {
                    self.out.push_str(", ");
                }
                self.out.push_str(&quote_ident(cte_name));
                self.out.push_str(" AS (");
                self.emit_query(cte_plan)?;
                self.out.push(')');
            }
            self.out.push(' ');
        }

        self.out.push_str("SELECT ");
        if plan.distinct {
            self.out.push_str("DISTINCT ");
        }

        if plan.projections.is_empty() {
            self.out.push('*');
        } else {
            let mut emitted = 0usize;
            for item in &plan.projections {
                match item {
                    SelectItem::AllColumns => {
                        if emitted > 0 {
                            self.out.push_str(", ");
                        }
                        self.out.push('*');
                        emitted += 1;
                    }
                    SelectItem::AllFromAlias(al) => {
                        if emitted > 0 {
                            self.out.push_str(", ");
                        }
                        self.out.push_str(&quote_ident(al));
                        self.out.push_str(".*");
                        emitted += 1;
                    }
                    SelectItem::Expr { expr, alias, .. } => {
                        if emitted > 0 {
                            self.out.push_str(", ");
                        }
                        self.emit_expr(expr)?;
                        if let Some(al) = alias {
                            self.out.push_str(" AS ");
                            self.out.push_str(&quote_ident(al));
                        }
                        emitted += 1;
                    }
                    SelectItem::ExposeAssociation(_) => {}
                }
            }
            if emitted == 0 {
                self.out.push('*');
            }
        }

        self.out.push_str(" FROM ");
        self.emit_source(&plan.from)?;

        for j in &plan.joins {
            let kw = match j.kind {
                JoinKind::Inner => " INNER JOIN ",
                JoinKind::LeftOuter => " LEFT OUTER JOIN ",
                JoinKind::RightOuter => " RIGHT OUTER JOIN ",
                JoinKind::Cross => " CROSS JOIN ",
            };
            self.out.push_str(kw);
            self.emit_source(&j.source)?;
            if j.kind != JoinKind::Cross {
                self.out.push_str(" ON ");
                self.emit_cond(&j.on)?;
            }
        }

        if let Some(wc) = &plan.where_clause {
            self.out.push_str(" WHERE ");
            self.emit_cond(wc)?;
        }

        if !plan.grouping_sets.is_empty() {
            self.out.push_str(" GROUP BY GROUPING SETS (");
            for (si, set) in plan.grouping_sets.iter().enumerate() {
                if si > 0 {
                    self.out.push_str(", ");
                }
                self.out.push('(');
                for (ei, e) in set.iter().enumerate() {
                    if ei > 0 {
                        self.out.push_str(", ");
                    }
                    self.emit_expr(e)?;
                }
                self.out.push(')');
            }
            self.out.push(')');
        } else if !plan.group_by.is_empty() {
            self.out.push_str(" GROUP BY ");
            for (i, g) in plan.group_by.iter().enumerate() {
                if i > 0 {
                    self.out.push_str(", ");
                }
                self.emit_expr(g)?;
            }
        }

        if let Some(hv) = &plan.having {
            self.out.push_str(" HAVING ");
            self.emit_cond(hv)?;
        }

        for u in &plan.unions {
            let kw = match u.op {
                SetOpKind::UnionDistinct => " UNION ",
                SetOpKind::UnionAll => " UNION ALL ",
                SetOpKind::Intersect => " INTERSECT ",
                SetOpKind::Except => " EXCEPT ",
            };
            self.out.push_str(kw);
            self.emit_query(&u.query)?;
        }

        if !plan.order_by.is_empty() {
            self.out.push_str(" ORDER BY ");
            for (i, ob) in plan.order_by.iter().enumerate() {
                if i > 0 {
                    self.out.push_str(", ");
                }
                self.emit_order_item(ob)?;
            }
        }

        match (&plan.up_to_rows, &plan.offset) {
            (Some(lim), Some(off)) => {
                self.out.push_str(" LIMIT ");
                self.emit_expr(lim)?;
                self.out.push_str(" OFFSET ");
                self.emit_expr(off)?;
            }
            (Some(lim), None) => {
                self.out.push_str(" LIMIT ");
                self.emit_expr(lim)?;
            }
            (None, Some(off)) => {
                match self.dialect {
                    SqlDialect::Sqlite => self.out.push_str(" LIMIT -1 OFFSET "),
                    SqlDialect::Hana => self.out.push_str(" LIMIT 2147483647 OFFSET "),
                    SqlDialect::Postgres => self.out.push_str(" OFFSET "),
                }
                self.emit_expr(off)?;
            }
            (None, None) => {}
        }

        Ok(())
    }

    fn emit_source(&mut self, src: &SqlSource) -> Result<(), String> {
        match &src.kind {
            SqlSourceKind::NamedEntity { name, .. } => {
                self.out.push_str(&quote_ident(name));
                if !src.alias.is_empty() && !src.alias.eq_ignore_ascii_case(name) {
                    self.out.push_str(" AS ");
                    self.out.push_str(&quote_ident(&src.alias));
                }
                Ok(())
            }
            SqlSourceKind::HostTable(_) => Err(
                "SELECT FROM @itab (in-memory host table) cannot be pushed down directly to SQL"
                    .into(),
            ),
            SqlSourceKind::Hierarchy(_) => {
                Err("Inline ABAP SQL HIERARCHY(...) cannot be pushed down directly to SQL".into())
            }
        }
    }

    fn emit_order_item(&mut self, ob: &OrderByItem) -> Result<(), String> {
        self.emit_expr(&ob.expr)?;
        if ob.descending {
            self.out.push_str(" DESC");
        } else {
            self.out.push_str(" ASC");
        }
        Ok(())
    }

    fn emit_cond(&mut self, cond: &SqlCond) -> Result<(), String> {
        match cond {
            SqlCond::True => {
                self.out.push_str("1 = 1");
                Ok(())
            }
            SqlCond::Compare { op, lhs, rhs } => {
                self.emit_expr(lhs)?;
                let sym = match op {
                    BinOp::Eq => " = ",
                    BinOp::Ne => " <> ",
                    BinOp::Lt => " < ",
                    BinOp::Le => " <= ",
                    BinOp::Gt => " > ",
                    BinOp::Ge => " >= ",
                    other => {
                        return Err(format!("Unsupported SQL comparison operator `{other:?}`"));
                    }
                };
                self.out.push_str(sym);
                self.emit_expr(rhs)
            }
            SqlCond::Between {
                expr,
                low,
                high,
                negated,
            } => {
                self.emit_expr(expr)?;
                if *negated {
                    self.out.push_str(" NOT");
                }
                self.out.push_str(" BETWEEN ");
                self.emit_expr(low)?;
                self.out.push_str(" AND ");
                self.emit_expr(high)
            }
            SqlCond::Like {
                expr,
                pattern,
                negated,
            } => {
                self.emit_expr(expr)?;
                if *negated {
                    self.out.push_str(" NOT");
                }
                self.out.push_str(" LIKE ");
                self.emit_expr(pattern)
            }
            SqlCond::InList {
                expr,
                values,
                negated,
            } => {
                self.emit_expr(expr)?;
                if *negated {
                    self.out.push_str(" NOT");
                }
                self.out.push_str(" IN (");
                for (i, v) in values.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.emit_expr(v)?;
                }
                self.out.push(')');
                Ok(())
            }
            SqlCond::InSubquery {
                expr,
                subquery,
                negated,
            } => {
                self.emit_expr(expr)?;
                if *negated {
                    self.out.push_str(" NOT");
                }
                self.out.push_str(" IN (");
                self.emit_query(subquery)?;
                self.out.push(')');
                Ok(())
            }
            SqlCond::Exists { subquery, negated } => {
                if *negated {
                    self.out.push_str("NOT ");
                }
                self.out.push_str("EXISTS (");
                self.emit_query(subquery)?;
                self.out.push(')');
                Ok(())
            }
            SqlCond::IsNull { expr, negated } => {
                self.emit_expr(expr)?;
                if *negated {
                    self.out.push_str(" IS NOT NULL");
                } else {
                    self.out.push_str(" IS NULL");
                }
                Ok(())
            }
            SqlCond::IsInitial { expr, negated } => {
                self.out.push('(');
                self.emit_expr(expr)?;
                if *negated {
                    self.out.push_str(" IS NOT NULL AND ");
                    self.emit_expr(expr)?;
                    self.out.push_str(" <> '')");
                } else {
                    self.out.push_str(" IS NULL OR ");
                    self.emit_expr(expr)?;
                    self.out.push_str(" = '')");
                }
                Ok(())
            }
            SqlCond::And(a, b) => {
                self.out.push('(');
                self.emit_cond(a)?;
                self.out.push_str(" AND ");
                self.emit_cond(b)?;
                self.out.push(')');
                Ok(())
            }
            SqlCond::Or(a, b) => {
                self.out.push('(');
                self.emit_cond(a)?;
                self.out.push_str(" OR ");
                self.emit_cond(b)?;
                self.out.push(')');
                Ok(())
            }
            SqlCond::Not(inner) => {
                self.out.push_str("NOT (");
                self.emit_cond(inner)?;
                self.out.push(')');
                Ok(())
            }
            SqlCond::InRangeTable { .. } => {
                Err("ABAP IN @range_table requires range expansion before SQL pushdown".into())
            }
        }
    }

    fn emit_expr(&mut self, expr: &SqlExpr) -> Result<(), String> {
        match expr {
            SqlExpr::Literal(v) => {
                self.push_abap_param(v);
                Ok(())
            }
            SqlExpr::ColumnPath { segments } => {
                if segments.is_empty() {
                    return Err("Empty column path in SQL expression".into());
                }
                for (i, seg) in segments.iter().enumerate() {
                    if i > 0 {
                        self.out.push('.');
                    }
                    self.out.push_str(&quote_ident(&seg.name));
                }
                Ok(())
            }
            SqlExpr::ProjectionRef(col) => {
                self.out.push_str(&quote_ident(col));
                Ok(())
            }
            SqlExpr::ParameterRef(pname) => {
                let up = pname.to_ascii_uppercase();
                if let Some(val) = self.host_values.get(&up) {
                    self.push_abap_param(val);
                    Ok(())
                } else {
                    Err(format!("Unbound CDS parameter `$parameters.{up}`"))
                }
            }
            SqlExpr::SessionVar(sv) => {
                let key = format!("$SESSION.{}", sv.to_ascii_uppercase());
                if let Some(val) = self.host_values.get(&key) {
                    self.push_abap_param(val);
                } else {
                    self.push_param(SqlParam::Text(String::new()));
                }
                Ok(())
            }
            SqlExpr::HostExpr(hexpr) => {
                let key = host_expr_key(hexpr)?;
                if let Some(val) = self.host_values.get(&key) {
                    self.push_abap_param(val);
                    Ok(())
                } else {
                    Err(format!("Unbound ABAP host variable `@{key}`"))
                }
            }
            SqlExpr::Binary { op, lhs, rhs } => {
                self.out.push('(');
                self.emit_expr(lhs)?;
                let sym = match op {
                    BinOp::Add => " + ",
                    BinOp::Sub => " - ",
                    BinOp::Mul => " * ",
                    BinOp::Div | BinOp::IntDiv => " / ",
                    BinOp::Mod => " % ",
                    BinOp::Concat => " || ",
                    other => return Err(format!("Unsupported binary SQL op `{other:?}`")),
                };
                self.out.push_str(sym);
                self.emit_expr(rhs)?;
                self.out.push(')');
                Ok(())
            }
            SqlExpr::Neg(inner) => {
                self.out.push_str("-(");
                self.emit_expr(inner)?;
                self.out.push(')');
                Ok(())
            }
            SqlExpr::FuncCall { name, args } => {
                let fn_up = name.to_ascii_uppercase();
                if fn_up == "CONCAT" && self.dialect == SqlDialect::Sqlite {
                    self.out.push('(');
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(" || ");
                        }
                        self.emit_expr(a)?;
                    }
                    self.out.push(')');
                    return Ok(());
                }
                if fn_up == "UUID" && args.is_empty() {
                    match self.dialect {
                        SqlDialect::Hana => self.out.push_str("SYSUUID"),
                        SqlDialect::Postgres => self.out.push_str("GEN_RANDOM_UUID()"),
                        SqlDialect::Sqlite => self.out.push_str("RANDOMBLOB(16)"),
                    }
                    return Ok(());
                }
                if fn_up == "HEXTOBIN" && args.len() == 1 {
                    match self.dialect {
                        SqlDialect::Hana => {
                            self.out.push_str("HEXTOBIN(");
                            self.emit_expr(&args[0])?;
                            self.out.push(')');
                        }
                        SqlDialect::Postgres => {
                            self.out.push_str("DECODE(");
                            self.emit_expr(&args[0])?;
                            self.out.push_str(", 'hex')");
                        }
                        SqlDialect::Sqlite => {
                            self.out.push_str("UNHEX(");
                            self.emit_expr(&args[0])?;
                            self.out.push(')');
                        }
                    }
                    return Ok(());
                }
                if fn_up == "BINTOHEX" && args.len() == 1 {
                    match self.dialect {
                        SqlDialect::Hana => {
                            self.out.push_str("BINTOHEX(");
                            self.emit_expr(&args[0])?;
                            self.out.push(')');
                        }
                        SqlDialect::Postgres => {
                            self.out.push_str("UPPER(ENCODE(");
                            self.emit_expr(&args[0])?;
                            self.out.push_str(", 'hex'))");
                        }
                        SqlDialect::Sqlite => {
                            self.out.push_str("HEX(");
                            self.emit_expr(&args[0])?;
                            self.out.push(')');
                        }
                    }
                    return Ok(());
                }
                let mapped = match fn_up.as_str() {
                    "SUBSTRING" if self.dialect == SqlDialect::Sqlite => "SUBSTR",
                    "UPPER" | "LOWER" | "COALESCE" | "ABS" | "ROUND" | "CEIL" | "FLOOR"
                    | "LENGTH" | "CONCAT" | "SUBSTRING" | "LPAD" | "RPAD" | "LTRIM" | "RTRIM"
                    | "REPLACE" => fn_up.as_str(),
                    _ => fn_up.as_str(),
                };
                self.out.push_str(mapped);
                self.out.push('(');
                for (i, a) in args.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.emit_expr(a)?;
                }
                self.out.push(')');
                Ok(())
            }
            SqlExpr::NamedFuncCall { name, .. } => Err(format!(
                "ABAP named SQL function `{name}( ... )` requires in-VM evaluation"
            )),
            SqlExpr::Aggregate {
                func,
                arg,
                separator,
                order_by,
            } => self.emit_agg(*func, arg.as_deref(), separator.as_deref(), order_by),
            SqlExpr::Window {
                func,
                arg,
                extra_args,
                partition_by,
                order_by,
                frame,
            } => {
                match func {
                    SqlWindowFn::RowNumber => self.out.push_str("ROW_NUMBER()"),
                    SqlWindowFn::Rank => self.out.push_str("RANK()"),
                    SqlWindowFn::DenseRank => self.out.push_str("DENSE_RANK()"),
                    SqlWindowFn::Lead
                    | SqlWindowFn::Lag
                    | SqlWindowFn::FirstValue
                    | SqlWindowFn::LastValue
                    | SqlWindowFn::Ntile => {
                        let fname = match func {
                            SqlWindowFn::Lead => "LEAD(",
                            SqlWindowFn::Lag => "LAG(",
                            SqlWindowFn::FirstValue => "FIRST_VALUE(",
                            SqlWindowFn::LastValue => "LAST_VALUE(",
                            SqlWindowFn::Ntile => "NTILE(",
                            _ => unreachable!(),
                        };
                        self.out.push_str(fname);
                        let mut emitted = false;
                        if let Some(a) = arg {
                            self.emit_expr(a)?;
                            emitted = true;
                        }
                        for ea in extra_args {
                            if emitted {
                                self.out.push_str(", ");
                            }
                            self.emit_expr(ea)?;
                            emitted = true;
                        }
                        self.out.push(')');
                    }
                    SqlWindowFn::Agg(a) => {
                        self.emit_agg(*a, arg.as_deref(), extra_args.first(), &[])?;
                    }
                }
                self.out.push_str(" OVER (");
                let mut need_space = false;
                if !partition_by.is_empty() {
                    self.out.push_str("PARTITION BY ");
                    for (i, p) in partition_by.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        self.emit_expr(p)?;
                    }
                    need_space = true;
                }
                if !order_by.is_empty() {
                    if need_space {
                        self.out.push(' ');
                    }
                    self.out.push_str("ORDER BY ");
                    for (i, ob) in order_by.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        self.emit_order_item(ob)?;
                    }
                    need_space = true;
                }
                if let Some(fr) = frame {
                    if need_space {
                        self.out.push(' ');
                    }
                    self.out.push_str("ROWS BETWEEN ");
                    self.emit_frame_bound(fr.start);
                    self.out.push_str(" AND ");
                    self.emit_frame_bound(fr.end);
                }
                self.out.push(')');
                Ok(())
            }
            SqlExpr::Cast { expr, target_type } => {
                self.out.push_str("CAST(");
                self.emit_expr(expr)?;
                self.out.push_str(" AS ");
                self.out
                    .push_str(&abap_type_to_sql_ddl(target_type, self.dialect));
                self.out.push(')');
                Ok(())
            }
            SqlExpr::CaseSearched {
                branches,
                else_expr,
            } => {
                self.out.push_str("CASE");
                for (c, e) in branches {
                    self.out.push_str(" WHEN ");
                    self.emit_cond(c)?;
                    self.out.push_str(" THEN ");
                    self.emit_expr(e)?;
                }
                if let Some(el) = else_expr {
                    self.out.push_str(" ELSE ");
                    self.emit_expr(el)?;
                }
                self.out.push_str(" END");
                Ok(())
            }
            SqlExpr::CaseSimple {
                operand,
                branches,
                else_expr,
            } => {
                self.out.push_str("CASE ");
                self.emit_expr(operand)?;
                for (w, t) in branches {
                    self.out.push_str(" WHEN ");
                    self.emit_expr(w)?;
                    self.out.push_str(" THEN ");
                    self.emit_expr(t)?;
                }
                if let Some(el) = else_expr {
                    self.out.push_str(" ELSE ");
                    self.emit_expr(el)?;
                }
                self.out.push_str(" END");
                Ok(())
            }
        }
    }

    fn emit_agg(
        &mut self,
        func: SqlAggFn,
        arg: Option<&SqlExpr>,
        separator: Option<&SqlExpr>,
        order_by: &[OrderByItem],
    ) -> Result<(), String> {
        match func {
            SqlAggFn::CountAll => {
                self.out.push_str("COUNT(*)");
                Ok(())
            }
            SqlAggFn::CountDistinct => {
                self.out.push_str("COUNT(DISTINCT ");
                if let Some(a) = arg {
                    self.emit_expr(a)?;
                } else {
                    self.out.push('*');
                }
                self.out.push(')');
                Ok(())
            }
            SqlAggFn::StringAgg => {
                match self.dialect {
                    SqlDialect::Hana | SqlDialect::Postgres => self.out.push_str("STRING_AGG("),
                    SqlDialect::Sqlite => self.out.push_str("GROUP_CONCAT("),
                }
                if let Some(a) = arg {
                    self.emit_expr(a)?;
                }
                self.out.push_str(", ");
                if let Some(sep) = separator {
                    self.emit_expr(sep)?;
                } else {
                    self.out.push_str("''");
                }
                if !order_by.is_empty() {
                    self.out.push_str(" ORDER BY ");
                    for (i, ob) in order_by.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        self.emit_order_item(ob)?;
                    }
                }
                self.out.push(')');
                Ok(())
            }
            SqlAggFn::Sum | SqlAggFn::Avg | SqlAggFn::Min | SqlAggFn::Max | SqlAggFn::Grouping => {
                let name = match func {
                    SqlAggFn::Sum => "SUM(",
                    SqlAggFn::Avg => "AVG(",
                    SqlAggFn::Min => "MIN(",
                    SqlAggFn::Max => "MAX(",
                    SqlAggFn::Grouping => "GROUPING(",
                    _ => unreachable!(),
                };
                self.out.push_str(name);
                if let Some(a) = arg {
                    self.emit_expr(a)?;
                }
                self.out.push(')');
                Ok(())
            }
        }
    }

    fn emit_frame_bound(&mut self, b: WindowFrameBound) {
        match b {
            WindowFrameBound::UnboundedPreceding => self.out.push_str("UNBOUNDED PRECEDING"),
            WindowFrameBound::Preceding(n) => {
                let _ = write!(&mut self.out, "{n} PRECEDING");
            }
            WindowFrameBound::CurrentRow => self.out.push_str("CURRENT ROW"),
            WindowFrameBound::Following(n) => {
                let _ = write!(&mut self.out, "{n} FOLLOWING");
            }
            WindowFrameBound::UnboundedFollowing => self.out.push_str("UNBOUNDED FOLLOWING"),
        }
    }
}

fn host_expr_key(expr: &HirExpr) -> Result<String, String> {
    match expr {
        HirExpr::Var(v) => Ok(v.to_ascii_uppercase()),
        HirExpr::Field { base, field } => {
            let b = host_expr_key(base)?;
            Ok(format!("{b}-{}", field.to_ascii_uppercase()))
        }
        _ => Err("Complex ABAP host expression in SQL requires pre-evaluation".into()),
    }
}

/// Convert a native `AbapValue` to a strongly typed bound `SqlParam`.
#[must_use]
pub fn abap_value_to_sql_param(val: &AbapValue) -> SqlParam {
    match val {
        AbapValue::Int4(n) => SqlParam::Int(i64::from(*n)),
        AbapValue::Int8(n) => SqlParam::Int(*n),
        AbapValue::Float(f) => SqlParam::Float(*f),
        AbapValue::DecFloat(d) => SqlParam::Text(d.to_string()),
        AbapValue::Packed(p) => p
            .to_string()
            .parse::<f64>()
            .map_or_else(|_| SqlParam::Text(p.to_string()), SqlParam::Float),
        AbapValue::Bool(b) => SqlParam::Bool(*b),
        AbapValue::XString(bytes) => SqlParam::Blob(bytes.clone()),
        other => SqlParam::Text(other.to_abap_string()),
    }
}

/// Compile an ABAP SQL / CDS View Entity `QueryPlan` into parameterized SQL for the target dialect.
pub fn compile_query_plan_to_sql(
    plan: &QueryPlan,
    dialect: SqlDialect,
    host_values: &HashMap<String, AbapValue>,
) -> Result<CompiledSql, String> {
    let mut b = SqlBuilder::new(dialect, host_values);
    b.emit_query(plan)?;
    Ok(CompiledSql {
        dialect,
        sql: b.out,
        params: b.params,
    })
}

/// Generate dialect-native parameterized DML statements (`DELETE`, `UPDATE`, upsert `INSERT`)
/// for a `TableDelta` targeting SQLite, PostgreSQL, or SAP HANA.
#[must_use]
pub fn compile_dml_delta_to_sql(
    schema: &DdicTableSchema,
    delta: &crate::script::TableDelta,
    dialect: SqlDialect,
) -> Vec<CompiledSql> {
    let mut stmts = Vec::new();
    let table_q = quote_ident(&schema.name);

    let key_fields: Vec<&str> = if schema.key_fields.is_empty() {
        schema
            .row_type
            .fields
            .iter()
            .map(|f| f.name.as_str())
            .collect()
    } else {
        schema.key_fields.iter().map(String::as_str).collect()
    };

    let placeholder = |idx: usize| -> String {
        match dialect {
            SqlDialect::Postgres => format!("${idx}"),
            SqlDialect::Sqlite | SqlDialect::Hana => "?".into(),
        }
    };

    // 1. DELETEs
    for row in &delta.deleted {
        let mut params = Vec::with_capacity(key_fields.len());
        let mut where_parts = Vec::with_capacity(key_fields.len());
        for (i, k) in key_fields.iter().enumerate() {
            where_parts.push(format!("{} = {}", quote_ident(k), placeholder(i + 1)));
            params.push(extract_json_sql_param(schema, row, k));
        }
        stmts.push(CompiledSql {
            dialect,
            sql: format!("DELETE FROM {table_q} WHERE {}", where_parts.join(" AND ")),
            params,
        });
    }

    // 2. UPDATEs
    let non_key_fields: Vec<&str> = schema
        .row_type
        .fields
        .iter()
        .map(|f| f.name.as_str())
        .filter(|name| !key_fields.contains(name))
        .collect();
    for row in &delta.updated {
        if non_key_fields.is_empty() {
            continue;
        }
        let mut params = Vec::with_capacity(schema.row_type.fields.len());
        let mut set_parts = Vec::with_capacity(non_key_fields.len());
        for col in &non_key_fields {
            params.push(extract_json_sql_param(schema, row, col));
            set_parts.push(format!(
                "{} = {}",
                quote_ident(col),
                placeholder(params.len())
            ));
        }
        let mut where_parts = Vec::with_capacity(key_fields.len());
        for k in &key_fields {
            params.push(extract_json_sql_param(schema, row, k));
            where_parts.push(format!(
                "{} = {}",
                quote_ident(k),
                placeholder(params.len())
            ));
        }
        stmts.push(CompiledSql {
            dialect,
            sql: format!(
                "UPDATE {table_q} SET {} WHERE {}",
                set_parts.join(", "),
                where_parts.join(" AND ")
            ),
            params,
        });
    }

    // 3. Dialect-native UPSERT / INSERT
    let all_cols: Vec<String> = schema
        .row_type
        .fields
        .iter()
        .map(|f| quote_ident(&f.name))
        .collect();
    let cols_joined = all_cols.join(", ");
    for row in &delta.inserted {
        let mut params = Vec::with_capacity(schema.row_type.fields.len());
        let mut placeholders = Vec::with_capacity(schema.row_type.fields.len());
        for f in &schema.row_type.fields {
            params.push(extract_json_sql_param(schema, row, &f.name));
            placeholders.push(placeholder(params.len()));
        }
        let ph_joined = placeholders.join(", ");
        let sql = match dialect {
            SqlDialect::Sqlite => {
                format!("INSERT OR REPLACE INTO {table_q} ({cols_joined}) VALUES ({ph_joined})")
            }
            SqlDialect::Hana => {
                format!("UPSERT {table_q} ({cols_joined}) VALUES ({ph_joined}) WITH PRIMARY KEY")
            }
            SqlDialect::Postgres => {
                if schema.key_fields.is_empty() || non_key_fields.is_empty() {
                    format!(
                        "INSERT INTO {table_q} ({cols_joined}) VALUES ({ph_joined}) ON CONFLICT DO NOTHING"
                    )
                } else {
                    let pk_q: Vec<String> =
                        schema.key_fields.iter().map(|k| quote_ident(k)).collect();
                    let excl_set: Vec<String> = non_key_fields
                        .iter()
                        .map(|c| {
                            let q = quote_ident(c);
                            format!("{q} = EXCLUDED.{q}")
                        })
                        .collect();
                    format!(
                        "INSERT INTO {table_q} ({cols_joined}) VALUES ({ph_joined}) ON CONFLICT ({}) DO UPDATE SET {}",
                        pk_q.join(", "),
                        excl_set.join(", ")
                    )
                }
            }
        };
        stmts.push(CompiledSql {
            dialect,
            sql,
            params,
        });
    }

    stmts
}

fn extract_json_sql_param(
    schema: &DdicTableSchema,
    row: &serde_json::Value,
    abap_col: &str,
) -> SqlParam {
    let ext = schema
        .external_field_names
        .get(abap_col)
        .map(String::as_str)
        .unwrap_or(abap_col);
    let obj = row.as_object();
    let jv = obj
        .and_then(|m| {
            m.get(ext).or_else(|| m.get(abap_col)).or_else(|| {
                m.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(ext) || k.eq_ignore_ascii_case(abap_col))
                    .map(|(_, v)| v)
            })
        })
        .unwrap_or(&serde_json::Value::Null);
    match jv {
        serde_json::Value::Null => SqlParam::Null,
        serde_json::Value::Bool(b) => SqlParam::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlParam::Int(i)
            } else {
                SqlParam::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => SqlParam::Text(s.clone()),
        other => SqlParam::Text(other.to_string()),
    }
}

/// Convenience helper: compile a `QueryPlan` with string-encoded CDS parameter bindings.
pub fn compile_query_plan_with_string_params(
    plan: &QueryPlan,
    dialect: SqlDialect,
    raw_params: &HashMap<String, String>,
) -> Result<CompiledSql, String> {
    let host_vals: HashMap<String, AbapValue> = raw_params
        .iter()
        .map(|(k, v)| {
            (
                k.trim().to_ascii_uppercase(),
                AbapValue::Str(std::rc::Rc::from(v.as_str())),
            )
        })
        .collect();
    compile_query_plan_to_sql(plan, dialect, &host_vals)
}
