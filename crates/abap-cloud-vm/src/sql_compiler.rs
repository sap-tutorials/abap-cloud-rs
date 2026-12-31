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
                JoinKind::FullOuter => " FULL OUTER JOIN ",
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
            SqlCond::PathFilter { cond, .. } => {
                if let Some(inner) = cond {
                    self.emit_cond(inner)
                } else {
                    self.out.push_str("1 = 1");
                    Ok(())
                }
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
            SqlCond::InRangeTable {
                expr,
                host_table,
                negated,
            } => self.emit_in_range_table(expr, host_table, *negated),
        }
    }

    fn emit_in_range_table(
        &mut self,
        expr: &SqlExpr,
        host_table: &HirExpr,
        negated: bool,
    ) -> Result<(), String> {
        let key = host_expr_key(host_table)?;
        let Some(val) = self.host_values.get(&key) else {
            return Err(format!(
                "Unbound ABAP range table `@{key}` for SQL pushdown"
            ));
        };
        let AbapValue::Table(rc_tab) = val else {
            return Err(format!(
                "Host variable `@{key}` must be a RANGE internal table for SQL pushdown"
            ));
        };
        if rc_tab.is_empty() {
            if negated {
                self.out.push_str("1 = 0");
            } else {
                self.out.push_str("1 = 1");
            }
            return Ok(());
        }

        let mut includes: Vec<(String, AbapValue, AbapValue)> = Vec::new();
        let mut excludes: Vec<(String, AbapValue, AbapValue)> = Vec::new();
        for row in &rc_tab.rows {
            let sign = row.field("SIGN").map_or_else(
                || "I".to_string(),
                |v| v.to_abap_string().trim().to_ascii_uppercase(),
            );
            let opt = row.field("OPTION").map_or_else(
                || "EQ".to_string(),
                |v| v.to_abap_string().trim().to_ascii_uppercase(),
            );
            let low = row
                .field("LOW")
                .cloned()
                .unwrap_or_else(|| AbapValue::Str(std::rc::Rc::from("")));
            let high = row
                .field("HIGH")
                .cloned()
                .unwrap_or_else(|| AbapValue::Str(std::rc::Rc::from("")));
            if sign == "E" {
                excludes.push((opt, low, high));
            } else {
                includes.push((opt, low, high));
            }
        }

        if negated {
            self.out.push_str("NOT (");
        }
        let has_both = !includes.is_empty() && !excludes.is_empty();
        if has_both {
            self.out.push('(');
        }
        if !includes.is_empty() {
            self.out.push('(');
            for (i, (opt, low, high)) in includes.iter().enumerate() {
                if i > 0 {
                    self.out.push_str(" OR ");
                }
                self.emit_range_predicate(expr, opt, low, high)?;
            }
            self.out.push(')');
        }
        if has_both {
            self.out.push_str(" AND ");
        }
        if !excludes.is_empty() {
            self.out.push('(');
            for (i, (opt, low, high)) in excludes.iter().enumerate() {
                if i > 0 {
                    self.out.push_str(" AND ");
                }
                self.out.push_str("NOT (");
                self.emit_range_predicate(expr, opt, low, high)?;
                self.out.push(')');
            }
            self.out.push(')');
        }
        if has_both {
            self.out.push(')');
        }
        if negated {
            self.out.push(')');
        }
        Ok(())
    }

    fn emit_range_predicate(
        &mut self,
        expr: &SqlExpr,
        opt: &str,
        low: &AbapValue,
        high: &AbapValue,
    ) -> Result<(), String> {
        match opt {
            "" | "EQ" => {
                self.emit_expr(expr)?;
                self.out.push_str(" = ");
                self.push_abap_param(low);
            }
            "NE" => {
                self.emit_expr(expr)?;
                self.out.push_str(" <> ");
                self.push_abap_param(low);
            }
            "LT" => {
                self.emit_expr(expr)?;
                self.out.push_str(" < ");
                self.push_abap_param(low);
            }
            "LE" => {
                self.emit_expr(expr)?;
                self.out.push_str(" <= ");
                self.push_abap_param(low);
            }
            "GT" => {
                self.emit_expr(expr)?;
                self.out.push_str(" > ");
                self.push_abap_param(low);
            }
            "GE" => {
                self.emit_expr(expr)?;
                self.out.push_str(" >= ");
                self.push_abap_param(low);
            }
            "BT" => {
                self.out.push('(');
                self.emit_expr(expr)?;
                self.out.push_str(" BETWEEN ");
                self.push_abap_param(low);
                self.out.push_str(" AND ");
                self.push_abap_param(high);
                self.out.push(')');
            }
            "NB" => {
                self.out.push('(');
                self.emit_expr(expr)?;
                self.out.push_str(" NOT BETWEEN ");
                self.push_abap_param(low);
                self.out.push_str(" AND ");
                self.push_abap_param(high);
                self.out.push(')');
            }
            "CP" => {
                let pat = abap_cp_to_sql_like(&low.to_abap_string());
                self.emit_expr(expr)?;
                self.out.push_str(" LIKE ");
                self.push_param(SqlParam::Text(pat));
                self.out.push_str(" ESCAPE '\\'");
            }
            "NP" => {
                let pat = abap_cp_to_sql_like(&low.to_abap_string());
                self.emit_expr(expr)?;
                self.out.push_str(" NOT LIKE ");
                self.push_param(SqlParam::Text(pat));
                self.out.push_str(" ESCAPE '\\'");
            }
            other => {
                return Err(format!(
                    "Unsupported ABAP range table OPTION `{other}` for SQL pushdown"
                ));
            }
        }
        Ok(())
    }

    fn emit_expr(&mut self, expr: &SqlExpr) -> Result<(), String> {
        match expr {
            SqlExpr::Literal(v) => {
                self.push_abap_param(v);
                Ok(())
            }
            SqlExpr::Null => {
                self.out.push_str("NULL");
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
                let sv_up = sv.to_ascii_uppercase();
                let key = format!("$SESSION.{sv_up}");
                if let Some(val) = self.host_values.get(&key) {
                    self.push_abap_param(val);
                } else if sv_up == "USER_TIMEZONE" {
                    self.push_param(SqlParam::Text("UTC".into()));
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
                if fn_up == "DATS_ADD_DAYS" && args.len() >= 2 {
                    return self.emit_dats_add_days(&args[0], &args[1]);
                }
                if fn_up == "DATS_DAYS_BETWEEN" && args.len() >= 2 {
                    return self.emit_dats_days_between(&args[0], &args[1]);
                }
                if fn_up == "DATS_ADD_MONTHS" && args.len() >= 2 {
                    return self.emit_dats_add_months(&args[0], &args[1]);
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
            SqlExpr::NamedFuncCall { name, named_args } => self.emit_named_func(name, named_args),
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

    fn emit_named_func(
        &mut self,
        name: &str,
        named_args: &[(String, SqlExpr)],
    ) -> Result<(), String> {
        let fn_up = name.to_ascii_uppercase();
        let find = |key: &str| -> Option<&SqlExpr> {
            named_args
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, e)| e)
        };

        match fn_up.as_str() {
            "CURRENCY_CONVERSION" => {
                let amount = find("AMOUNT").ok_or(
                    "CURRENCY_CONVERSION requires `amount => ...` argument for SQL pushdown",
                )?;
                let src = find("SOURCE_CURRENCY").ok_or(
                    "CURRENCY_CONVERSION requires `source_currency => ...` argument for SQL pushdown",
                )?;
                let dst = find("TARGET_CURRENCY").ok_or(
                    "CURRENCY_CONVERSION requires `target_currency => ...` argument for SQL pushdown",
                )?;
                match self.dialect {
                    SqlDialect::Hana => {
                        self.out.push_str("CONVERT_CURRENCY(\"AMOUNT\" => ");
                        self.emit_expr(amount)?;
                        self.out.push_str(", \"SOURCE_UNIT\" => ");
                        self.emit_expr(src)?;
                        self.out.push_str(", \"TARGET_UNIT\" => ");
                        self.emit_expr(dst)?;
                        if let Some(dt) = find("EXCHANGE_RATE_DATE") {
                            self.out.push_str(", \"REFERENCE_DATE\" => ");
                            self.emit_expr(dt)?;
                        }
                        if let Some(cl) = find("CLIENT") {
                            self.out.push_str(", \"CLIENT\" => ");
                            self.emit_expr(cl)?;
                        }
                        if let Some(rt) = find("EXCHANGE_RATE_TYPE") {
                            self.out.push_str(", \"CONVERSION_TYPE\" => ");
                            self.emit_expr(rt)?;
                        }
                        if let Some(eh) = find("ERROR_HANDLING") {
                            self.out.push_str(", \"ERROR_HANDLING\" => ");
                            self.emit_expr(eh)?;
                        }
                        self.out.push(')');
                        Ok(())
                    }
                    SqlDialect::Postgres | SqlDialect::Sqlite => {
                        self.out.push_str("ROUND(((");
                        self.emit_expr(amount)?;
                        self.out.push_str(") * ");
                        self.emit_fx_rate_case(src)?;
                        self.out.push_str(" / ");
                        self.emit_fx_rate_case(dst)?;
                        self.out.push_str("), 2)");
                        Ok(())
                    }
                }
            }
            "UNIT_CONVERSION" => {
                let qty = find("QUANTITY").ok_or(
                    "UNIT_CONVERSION requires `quantity => ...` argument for SQL pushdown",
                )?;
                let src = find("SOURCE_UNIT").ok_or(
                    "UNIT_CONVERSION requires `source_unit => ...` argument for SQL pushdown",
                )?;
                let dst = find("TARGET_UNIT").ok_or(
                    "UNIT_CONVERSION requires `target_unit => ...` argument for SQL pushdown",
                )?;
                match self.dialect {
                    SqlDialect::Hana => {
                        self.out.push_str("CONVERT_UNIT(\"QUANTITY\" => ");
                        self.emit_expr(qty)?;
                        self.out.push_str(", \"SOURCE_UNIT\" => ");
                        self.emit_expr(src)?;
                        self.out.push_str(", \"TARGET_UNIT\" => ");
                        self.emit_expr(dst)?;
                        if let Some(cl) = find("CLIENT") {
                            self.out.push_str(", \"CLIENT\" => ");
                            self.emit_expr(cl)?;
                        }
                        if let Some(eh) = find("ERROR_HANDLING") {
                            self.out.push_str(", \"ERROR_HANDLING\" => ");
                            self.emit_expr(eh)?;
                        }
                        self.out.push(')');
                        Ok(())
                    }
                    SqlDialect::Postgres | SqlDialect::Sqlite => {
                        self.out.push_str("ROUND(((");
                        self.emit_expr(qty)?;
                        self.out.push_str(") * ");
                        self.emit_unit_factor_case(src)?;
                        self.out.push_str(" / ");
                        self.emit_unit_factor_case(dst)?;
                        self.out.push_str("), 2)");
                        Ok(())
                    }
                }
            }
            "DECIMAL_SHIFT" => {
                let amount = find("AMOUNT")
                    .ok_or("DECIMAL_SHIFT requires `amount => ...` argument for SQL pushdown")?;
                let curr = find("CURRENCY")
                    .ok_or("DECIMAL_SHIFT requires `currency => ...` argument for SQL pushdown")?;
                self.out.push_str("((");
                self.emit_expr(amount)?;
                self.out.push_str(") * CASE WHEN UPPER(TRIM(");
                self.emit_expr(curr)?;
                self.out.push_str(
                    ")) IN ('JPY', 'KRW', 'VND', 'HUF', 'CLP', 'PYG', 'RWF', 'UGX', 'XAF', 'XOF') THEN 100 WHEN UPPER(TRIM(",
                );
                self.emit_expr(curr)?;
                self.out.push_str(
                    ")) IN ('KWD', 'BHD', 'OMR', 'JOD', 'TND', 'IQD', 'LYD') THEN 0.1 ELSE 1 END)",
                );
                Ok(())
            }
            "DATS_ADD_DAYS" => {
                let d = find("DATE").ok_or("DATS_ADD_DAYS requires `date => ...`")?;
                let days = find("DAYS").ok_or("DATS_ADD_DAYS requires `days => ...`")?;
                self.emit_dats_add_days(d, days)
            }
            "DATS_DAYS_BETWEEN" => {
                let d1 = find("DATE1").ok_or("DATS_DAYS_BETWEEN requires `date1 => ...`")?;
                let d2 = find("DATE2").ok_or("DATS_DAYS_BETWEEN requires `date2 => ...`")?;
                self.emit_dats_days_between(d1, d2)
            }
            "DATS_ADD_MONTHS" => {
                let d = find("DATE").ok_or("DATS_ADD_MONTHS requires `date => ...`")?;
                let m = find("MONTHS").ok_or("DATS_ADD_MONTHS requires `months => ...`")?;
                self.emit_dats_add_months(d, m)
            }
            "TSTMP_IS_VALID" => {
                let t = find("TSTMP")
                    .or_else(|| find("VAL"))
                    .ok_or("TSTMP_IS_VALID requires `tstmp => ...`")?;
                self.out.push_str("CASE WHEN LENGTH(TRIM(");
                self.emit_expr(t)?;
                self.out.push_str(")) = 14 THEN 1 ELSE 0 END");
                Ok(())
            }
            "TSTMP_SECONDS_BETWEEN" => {
                let t1 = find("TSTMP1").ok_or("TSTMP_SECONDS_BETWEEN requires `tstmp1 => ...`")?;
                let t2 = find("TSTMP2").ok_or("TSTMP_SECONDS_BETWEEN requires `tstmp2 => ...`")?;
                match self.dialect {
                    SqlDialect::Hana => {
                        self.out.push_str("SECONDS_BETWEEN(TO_TIMESTAMP(");
                        self.emit_expr(t1)?;
                        self.out.push_str(", 'YYYYMMDDHH24MISS'), TO_TIMESTAMP(");
                        self.emit_expr(t2)?;
                        self.out.push_str(", 'YYYYMMDDHH24MISS'))");
                    }
                    SqlDialect::Postgres => {
                        self.out.push_str("CAST(EXTRACT(EPOCH FROM (TO_TIMESTAMP(");
                        self.emit_expr(t2)?;
                        self.out.push_str(", 'YYYYMMDDHH24MISS') - TO_TIMESTAMP(");
                        self.emit_expr(t1)?;
                        self.out.push_str(", 'YYYYMMDDHH24MISS'))) AS BIGINT)");
                    }
                    SqlDialect::Sqlite => {
                        self.out.push_str("CAST(ROUND((JULIANDAY(");
                        self.emit_sqlite_tstmp_iso(t2)?;
                        self.out.push_str(") - JULIANDAY(");
                        self.emit_sqlite_tstmp_iso(t1)?;
                        self.out.push_str(")) * 86400) AS INTEGER)");
                    }
                }
                Ok(())
            }
            "TSTMP_ADD_SECONDS" => {
                let t = find("TSTMP").ok_or("TSTMP_ADD_SECONDS requires `tstmp => ...`")?;
                let secs = find("SECONDS").ok_or("TSTMP_ADD_SECONDS requires `seconds => ...`")?;
                match self.dialect {
                    SqlDialect::Hana => {
                        self.out.push_str("TO_NVARCHAR(ADD_SECONDS(TO_TIMESTAMP(");
                        self.emit_expr(t)?;
                        self.out.push_str(", 'YYYYMMDDHH24MISS'), ");
                        self.emit_expr(secs)?;
                        self.out.push_str("), 'YYYYMMDDHH24MISS')");
                    }
                    SqlDialect::Postgres => {
                        self.out.push_str("TO_CHAR(TO_TIMESTAMP(");
                        self.emit_expr(t)?;
                        self.out.push_str(", 'YYYYMMDDHH24MISS') + (");
                        self.emit_expr(secs)?;
                        self.out
                            .push_str(") * INTERVAL '1 second', 'YYYYMMDDHH24MISS')");
                    }
                    SqlDialect::Sqlite => {
                        self.out.push_str("STRFTIME('%Y%m%d%H%M%S', DATETIME(");
                        self.emit_sqlite_tstmp_iso(t)?;
                        self.out.push_str(", (");
                        self.emit_expr(secs)?;
                        self.out.push_str(") || ' seconds'))");
                    }
                }
                Ok(())
            }
            "HEXTOBIN" => {
                let v = find("VAL").ok_or("HEXTOBIN requires `val => ...`")?;
                match self.dialect {
                    SqlDialect::Hana => {
                        self.out.push_str("HEXTOBIN(");
                        self.emit_expr(v)?;
                        self.out.push(')');
                    }
                    SqlDialect::Postgres => {
                        self.out.push_str("DECODE(");
                        self.emit_expr(v)?;
                        self.out.push_str(", 'hex')");
                    }
                    SqlDialect::Sqlite => {
                        self.out.push_str("UNHEX(");
                        self.emit_expr(v)?;
                        self.out.push(')');
                    }
                }
                Ok(())
            }
            "BINTOHEX" => {
                let v = find("VAL").ok_or("BINTOHEX requires `val => ...`")?;
                match self.dialect {
                    SqlDialect::Hana => {
                        self.out.push_str("BINTOHEX(");
                        self.emit_expr(v)?;
                        self.out.push(')');
                    }
                    SqlDialect::Postgres => {
                        self.out.push_str("UPPER(ENCODE(");
                        self.emit_expr(v)?;
                        self.out.push_str(", 'hex'))");
                    }
                    SqlDialect::Sqlite => {
                        self.out.push_str("HEX(");
                        self.emit_expr(v)?;
                        self.out.push(')');
                    }
                }
                Ok(())
            }
            other => Err(format!(
                "Unsupported named SQL function `{other}( ... )` for SQL pushdown"
            )),
        }
    }

    fn emit_fx_rate_case(&mut self, curr: &SqlExpr) -> Result<(), String> {
        self.out.push_str("(CASE UPPER(TRIM(");
        self.emit_expr(curr)?;
        self.out.push_str(
            ")) WHEN 'EUR' THEN 1.00 WHEN 'USD' THEN 0.92 WHEN 'GBP' THEN 1.17 WHEN 'CHF' THEN 1.06 WHEN 'SGD' THEN 0.69 WHEN 'JPY' THEN 0.0062 WHEN 'CAD' THEN 0.67 WHEN 'AUD' THEN 0.60 ELSE 1.00 END)",
        );
        Ok(())
    }

    fn emit_unit_factor_case(&mut self, unit: &SqlExpr) -> Result<(), String> {
        self.out.push_str("(CASE UPPER(TRIM(");
        self.emit_expr(unit)?;
        self.out.push_str(
            ")) WHEN 'MM' THEN 0.001 WHEN 'CM' THEN 0.01 WHEN 'M' THEN 1.0 WHEN 'KM' THEN 1000.0 WHEN 'IN' THEN 0.0254 WHEN 'FT' THEN 0.3048 WHEN 'MI' THEN 1609.344 WHEN 'MG' THEN 0.001 WHEN 'G' THEN 1.0 WHEN 'KG' THEN 1000.0 WHEN 'TO' THEN 1000000.0 WHEN 'T' THEN 1000000.0 WHEN 'OZ' THEN 28.349523125 WHEN 'LB' THEN 453.59237 WHEN 'ML' THEN 1.0 WHEN 'CL' THEN 10.0 WHEN 'L' THEN 1000.0 WHEN 'GAL' THEN 3785.411784 ELSE 1.0 END)",
        );
        Ok(())
    }

    fn emit_sqlite_dats_iso(&mut self, d: &SqlExpr) -> Result<(), String> {
        self.out.push_str("SUBSTR(");
        self.emit_expr(d)?;
        self.out.push_str(", 1, 4) || '-' || SUBSTR(");
        self.emit_expr(d)?;
        self.out.push_str(", 5, 2) || '-' || SUBSTR(");
        self.emit_expr(d)?;
        self.out.push_str(", 7, 2)");
        Ok(())
    }

    fn emit_sqlite_tstmp_iso(&mut self, t: &SqlExpr) -> Result<(), String> {
        self.emit_sqlite_dats_iso(t)?;
        self.out.push_str(" || ' ' || SUBSTR(");
        self.emit_expr(t)?;
        self.out.push_str(", 9, 2) || ':' || SUBSTR(");
        self.emit_expr(t)?;
        self.out.push_str(", 11, 2) || ':' || SUBSTR(");
        self.emit_expr(t)?;
        self.out.push_str(", 13, 2)");
        Ok(())
    }

    fn emit_dats_add_days(&mut self, date: &SqlExpr, days: &SqlExpr) -> Result<(), String> {
        match self.dialect {
            SqlDialect::Hana => {
                self.out.push_str("TO_NVARCHAR(ADD_DAYS(TO_DATE(");
                self.emit_expr(date)?;
                self.out.push_str(", 'YYYYMMDD'), ");
                self.emit_expr(days)?;
                self.out.push_str("), 'YYYYMMDD')");
            }
            SqlDialect::Postgres => {
                self.out.push_str("TO_CHAR(TO_DATE(");
                self.emit_expr(date)?;
                self.out.push_str(", 'YYYYMMDD') + (");
                self.emit_expr(days)?;
                self.out.push_str(") * INTERVAL '1 day', 'YYYYMMDD')");
            }
            SqlDialect::Sqlite => {
                self.out.push_str("STRFTIME('%Y%m%d', DATE(");
                self.emit_sqlite_dats_iso(date)?;
                self.out.push_str(", (");
                self.emit_expr(days)?;
                self.out.push_str(") || ' days'))");
            }
        }
        Ok(())
    }

    fn emit_dats_days_between(&mut self, date1: &SqlExpr, date2: &SqlExpr) -> Result<(), String> {
        match self.dialect {
            SqlDialect::Hana => {
                self.out.push_str("DAYS_BETWEEN(TO_DATE(");
                self.emit_expr(date1)?;
                self.out.push_str(", 'YYYYMMDD'), TO_DATE(");
                self.emit_expr(date2)?;
                self.out.push_str(", 'YYYYMMDD'))");
            }
            SqlDialect::Postgres => {
                self.out.push_str("(TO_DATE(");
                self.emit_expr(date2)?;
                self.out.push_str(", 'YYYYMMDD') - TO_DATE(");
                self.emit_expr(date1)?;
                self.out.push_str(", 'YYYYMMDD'))");
            }
            SqlDialect::Sqlite => {
                self.out.push_str("CAST(JULIANDAY(");
                self.emit_sqlite_dats_iso(date2)?;
                self.out.push_str(") - JULIANDAY(");
                self.emit_sqlite_dats_iso(date1)?;
                self.out.push_str(") AS INTEGER)");
            }
        }
        Ok(())
    }

    fn emit_dats_add_months(&mut self, date: &SqlExpr, months: &SqlExpr) -> Result<(), String> {
        match self.dialect {
            SqlDialect::Hana => {
                self.out.push_str("TO_NVARCHAR(ADD_MONTHS(TO_DATE(");
                self.emit_expr(date)?;
                self.out.push_str(", 'YYYYMMDD'), ");
                self.emit_expr(months)?;
                self.out.push_str("), 'YYYYMMDD')");
            }
            SqlDialect::Postgres => {
                self.out.push_str("TO_CHAR(TO_DATE(");
                self.emit_expr(date)?;
                self.out.push_str(", 'YYYYMMDD') + (");
                self.emit_expr(months)?;
                self.out.push_str(") * INTERVAL '1 month', 'YYYYMMDD')");
            }
            SqlDialect::Sqlite => {
                self.out.push_str("STRFTIME('%Y%m%d', DATE(");
                self.emit_sqlite_dats_iso(date)?;
                self.out.push_str(", (");
                self.emit_expr(months)?;
                self.out.push_str(") || ' months'))");
            }
        }
        Ok(())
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

/// Convert an ABAP `CP` / `NP` wildcard pattern (`*` -> `%`, `+` -> `_`, `#` escape)
/// into a SQL `LIKE ... ESCAPE '\'` pattern.
fn abap_cp_to_sql_like(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '#' => {
                if let Some(next) = chars.next() {
                    if matches!(next, '%' | '_' | '\\') {
                        out.push('\\');
                    }
                    out.push(next);
                } else {
                    out.push('#');
                }
            }
            '*' => out.push('%'),
            '+' => out.push('_'),
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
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

/// Recursively expand any workspace CDS View Entities referenced in `FROM`, `JOIN`, subqueries,
/// or `UNION` branches into top-level `WITH "<VIEW>" AS ( ... )` CTEs in topological order,
/// handling diamond dependencies (each view emitted once) and rejecting cycles cleanly.
pub fn expand_cds_views_as_ctes(
    prog: &CompiledProgram,
    plan: &QueryPlan,
) -> Result<QueryPlan, String> {
    let mut expanded_ctes: Vec<(String, QueryPlan)> = Vec::new();
    let mut visiting: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut emitted: std::collections::HashSet<String> = std::collections::HashSet::new();
    let existing_ctes: std::collections::HashSet<String> = plan
        .ctes
        .iter()
        .map(|(n, _)| n.to_ascii_uppercase())
        .collect();

    collect_view_ctes_from_plan(
        prog,
        plan,
        &existing_ctes,
        &mut visiting,
        &mut emitted,
        &mut expanded_ctes,
    )?;

    if expanded_ctes.is_empty() {
        return Ok(plan.clone());
    }

    let mut out = plan.clone();
    let orig_ctes = std::mem::take(&mut out.ctes);
    expanded_ctes.extend(orig_ctes);
    out.ctes = expanded_ctes;
    Ok(out)
}

/// Compile a named workspace CDS View Entity to parameterized SQL, automatically expanding
/// any stacked workspace CDS views into `WITH "<VIEW>" AS ( ... )` CTEs.
pub fn compile_cds_view_to_sql(
    prog: &CompiledProgram,
    entity_name: &str,
    dialect: SqlDialect,
    raw_params: &HashMap<String, String>,
) -> Result<CompiledSql, String> {
    let up = entity_name.trim().to_ascii_uppercase();
    let Some(view) = prog.cds_views.get(&up) else {
        return Err(format!("CDS View Entity `{up}` not found in workspace"));
    };
    let mut visiting = std::collections::HashSet::new();
    visiting.insert(up.clone());
    let mut emitted = std::collections::HashSet::new();
    let mut expanded_ctes: Vec<(String, QueryPlan)> = Vec::new();
    let existing_ctes: std::collections::HashSet<String> = view
        .query
        .ctes
        .iter()
        .map(|(n, _)| n.to_ascii_uppercase())
        .collect();

    collect_view_ctes_from_plan(
        prog,
        &view.query,
        &existing_ctes,
        &mut visiting,
        &mut emitted,
        &mut expanded_ctes,
    )?;

    let mut expanded_plan = view.query.clone();
    if !expanded_ctes.is_empty() {
        let orig_ctes = std::mem::take(&mut expanded_plan.ctes);
        expanded_ctes.extend(orig_ctes);
        expanded_plan.ctes = expanded_ctes;
    }

    compile_query_plan_with_string_params(&expanded_plan, dialect, raw_params)
}

fn collect_view_ctes_from_plan(
    prog: &CompiledProgram,
    plan: &QueryPlan,
    local_ctes: &std::collections::HashSet<String>,
    visiting: &mut std::collections::HashSet<String>,
    emitted: &mut std::collections::HashSet<String>,
    out_ctes: &mut Vec<(String, QueryPlan)>,
) -> Result<(), String> {
    let mut scoped = local_ctes.clone();
    for (n, _) in &plan.ctes {
        scoped.insert(n.to_ascii_uppercase());
    }
    for (_, cte_plan) in &plan.ctes {
        collect_view_ctes_from_plan(prog, cte_plan, &scoped, visiting, emitted, out_ctes)?;
    }
    collect_view_ctes_from_source(prog, &plan.from, &scoped, visiting, emitted, out_ctes)?;
    for j in &plan.joins {
        collect_view_ctes_from_source(prog, &j.source, &scoped, visiting, emitted, out_ctes)?;
        collect_view_ctes_from_cond(prog, &j.on, &scoped, visiting, emitted, out_ctes)?;
    }
    if let Some(wc) = &plan.where_clause {
        collect_view_ctes_from_cond(prog, wc, &scoped, visiting, emitted, out_ctes)?;
    }
    if let Some(hv) = &plan.having {
        collect_view_ctes_from_cond(prog, hv, &scoped, visiting, emitted, out_ctes)?;
    }
    for u in &plan.unions {
        collect_view_ctes_from_plan(prog, &u.query, &scoped, visiting, emitted, out_ctes)?;
    }
    Ok(())
}

fn collect_view_ctes_from_source(
    prog: &CompiledProgram,
    src: &SqlSource,
    local_ctes: &std::collections::HashSet<String>,
    visiting: &mut std::collections::HashSet<String>,
    emitted: &mut std::collections::HashSet<String>,
    out_ctes: &mut Vec<(String, QueryPlan)>,
) -> Result<(), String> {
    match &src.kind {
        SqlSourceKind::NamedEntity { name, args } => {
            let up = name.to_ascii_uppercase();
            if local_ctes.contains(&up) {
                return Ok(());
            }
            let Some(view) = prog.cds_views.get(&up) else {
                return Ok(());
            };
            if view.is_table_entity || view.is_custom_entity || view.hierarchy.is_some() {
                return Ok(());
            }
            if visiting.contains(&up) {
                return Err(format!(
                    "Cyclic CDS view entity dependency detected involving `{up}`"
                ));
            }
            if emitted.contains(&up) {
                return Ok(());
            }
            visiting.insert(up.clone());
            let mut child_plan = view.query.clone();
            if !args.is_empty() {
                let param_map: HashMap<String, SqlExpr> = args
                    .iter()
                    .map(|(k, e)| (k.to_ascii_uppercase(), e.clone()))
                    .collect();
                substitute_plan_params(&mut child_plan, &param_map);
            }
            collect_view_ctes_from_plan(
                prog,
                &child_plan,
                local_ctes,
                visiting,
                emitted,
                out_ctes,
            )?;
            visiting.remove(&up);
            emitted.insert(up.clone());
            out_ctes.push((up, child_plan));
            Ok(())
        }
        SqlSourceKind::Hierarchy(hspec) => collect_view_ctes_from_source(
            prog,
            &hspec.source,
            local_ctes,
            visiting,
            emitted,
            out_ctes,
        ),
        SqlSourceKind::HostTable(_) => Ok(()),
    }
}

fn collect_view_ctes_from_cond(
    prog: &CompiledProgram,
    cond: &SqlCond,
    local_ctes: &std::collections::HashSet<String>,
    visiting: &mut std::collections::HashSet<String>,
    emitted: &mut std::collections::HashSet<String>,
    out_ctes: &mut Vec<(String, QueryPlan)>,
) -> Result<(), String> {
    match cond {
        SqlCond::InSubquery { subquery, .. } | SqlCond::Exists { subquery, .. } => {
            collect_view_ctes_from_plan(prog, subquery, local_ctes, visiting, emitted, out_ctes)
        }
        SqlCond::And(a, b) | SqlCond::Or(a, b) => {
            collect_view_ctes_from_cond(prog, a, local_ctes, visiting, emitted, out_ctes)?;
            collect_view_ctes_from_cond(prog, b, local_ctes, visiting, emitted, out_ctes)
        }
        SqlCond::Not(inner) => {
            collect_view_ctes_from_cond(prog, inner, local_ctes, visiting, emitted, out_ctes)
        }
        _ => Ok(()),
    }
}

fn substitute_plan_params(plan: &mut QueryPlan, params: &HashMap<String, SqlExpr>) {
    for (_, cte) in &mut plan.ctes {
        substitute_plan_params(cte, params);
    }
    for item in &mut plan.projections {
        if let SelectItem::Expr { expr, .. } = item {
            substitute_expr_params(expr, params);
        }
    }
    for j in &mut plan.joins {
        substitute_cond_params(&mut j.on, params);
    }
    if let Some(wc) = &mut plan.where_clause {
        substitute_cond_params(wc, params);
    }
    for g in &mut plan.group_by {
        substitute_expr_params(g, params);
    }
    if let Some(hv) = &mut plan.having {
        substitute_cond_params(hv, params);
    }
    for ob in &mut plan.order_by {
        substitute_expr_params(&mut ob.expr, params);
    }
    for u in &mut plan.unions {
        substitute_plan_params(&mut u.query, params);
    }
}

fn substitute_expr_params(expr: &mut SqlExpr, params: &HashMap<String, SqlExpr>) {
    match expr {
        SqlExpr::ParameterRef(p) => {
            if let Some(repl) = params.get(&p.to_ascii_uppercase()) {
                *expr = repl.clone();
            }
        }
        SqlExpr::Binary { lhs, rhs, .. } => {
            substitute_expr_params(lhs, params);
            substitute_expr_params(rhs, params);
        }
        SqlExpr::Neg(inner) | SqlExpr::Cast { expr: inner, .. } => {
            substitute_expr_params(inner, params);
        }
        SqlExpr::FuncCall { args, .. } => {
            for a in args {
                substitute_expr_params(a, params);
            }
        }
        SqlExpr::NamedFuncCall { named_args, .. } => {
            for (_, a) in named_args {
                substitute_expr_params(a, params);
            }
        }
        SqlExpr::Aggregate {
            arg,
            separator,
            order_by,
            ..
        } => {
            if let Some(a) = arg {
                substitute_expr_params(a, params);
            }
            if let Some(s) = separator {
                substitute_expr_params(s, params);
            }
            for ob in order_by {
                substitute_expr_params(&mut ob.expr, params);
            }
        }
        SqlExpr::CaseSearched {
            branches,
            else_expr,
        } => {
            for (c, e) in branches {
                substitute_cond_params(c, params);
                substitute_expr_params(e, params);
            }
            if let Some(el) = else_expr {
                substitute_expr_params(el, params);
            }
        }
        SqlExpr::CaseSimple {
            operand,
            branches,
            else_expr,
        } => {
            substitute_expr_params(operand, params);
            for (w, t) in branches {
                substitute_expr_params(w, params);
                substitute_expr_params(t, params);
            }
            if let Some(el) = else_expr {
                substitute_expr_params(el, params);
            }
        }
        _ => {}
    }
}

fn substitute_cond_params(cond: &mut SqlCond, params: &HashMap<String, SqlExpr>) {
    match cond {
        SqlCond::Compare { lhs, rhs, .. } => {
            substitute_expr_params(lhs, params);
            substitute_expr_params(rhs, params);
        }
        SqlCond::Between {
            expr, low, high, ..
        } => {
            substitute_expr_params(expr, params);
            substitute_expr_params(low, params);
            substitute_expr_params(high, params);
        }
        SqlCond::Like { expr, pattern, .. } => {
            substitute_expr_params(expr, params);
            substitute_expr_params(pattern, params);
        }
        SqlCond::InList { expr, values, .. } => {
            substitute_expr_params(expr, params);
            for v in values {
                substitute_expr_params(v, params);
            }
        }
        SqlCond::InSubquery { expr, subquery, .. } => {
            substitute_expr_params(expr, params);
            substitute_plan_params(subquery, params);
        }
        SqlCond::Exists { subquery, .. } => substitute_plan_params(subquery, params),
        SqlCond::IsNull { expr, .. } | SqlCond::IsInitial { expr, .. } => {
            substitute_expr_params(expr, params);
        }
        SqlCond::And(a, b) | SqlCond::Or(a, b) => {
            substitute_cond_params(a, params);
            substitute_cond_params(b, params);
        }
        SqlCond::Not(inner) => substitute_cond_params(inner, params),
        _ => {}
    }
}

#[cfg(test)]
mod gap_sql_compiler_tests {
    use std::collections::HashMap;
    use std::rc::Rc;

    use abap_cloud_hir::sql_ir::PathSegment;
    use abap_cloud_hir::{
        BinOp, HirExpr, JoinKind, QueryPlan, SelectItem, SqlCond, SqlExpr, SqlJoin, SqlSource,
        SqlSourceKind,
    };
    use abap_cloud_value::{
        AbapType, AbapValue, ItabData, StructField, StructType, StructValue, TableKind, TableType,
    };

    use super::{SqlDialect, SqlParam, compile_query_plan_to_sql};

    fn base_plan(from_name: &str, alias: &str) -> QueryPlan {
        QueryPlan {
            ctes: Vec::new(),
            distinct: false,
            from: SqlSource {
                kind: SqlSourceKind::NamedEntity {
                    name: from_name.into(),
                    args: Vec::new(),
                },
                alias: alias.into(),
            },
            joins: Vec::new(),
            associations: Vec::new(),
            for_all_entries: None,
            projections: vec![SelectItem::AllColumns],
            where_clause: None,
            group_by: Vec::new(),
            grouping_sets: Vec::new(),
            having: None,
            order_by: Vec::new(),
            up_to_rows: None,
            offset: None,
            unions: Vec::new(),
            privileged_access: false,
        }
    }

    fn col(parts: &[&str]) -> SqlExpr {
        SqlExpr::ColumnPath {
            segments: parts
                .iter()
                .map(|p| PathSegment {
                    name: (*p).into(),
                    filter: None,
                    join_kind: None,
                })
                .collect(),
        }
    }

    fn make_range_table(rows: &[(&str, &str, AbapValue, AbapValue)]) -> AbapValue {
        let st = Rc::new(StructType {
            name: Some("TY_RANGE".into()),
            fields: vec![
                StructField {
                    name: "SIGN".into(),
                    ty: AbapType::Char(1),
                },
                StructField {
                    name: "OPTION".into(),
                    ty: AbapType::Char(2),
                },
                StructField {
                    name: "LOW".into(),
                    ty: AbapType::String,
                },
                StructField {
                    name: "HIGH".into(),
                    ty: AbapType::String,
                },
            ],
        });
        let tab_ty = Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::Struct(Rc::clone(&st)),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        });
        let srows: Vec<AbapValue> = rows
            .iter()
            .map(|(sign, opt, low, high)| {
                AbapValue::Struct(Box::new(StructValue {
                    ty: Rc::clone(&st),
                    fields: vec![
                        AbapValue::Str(Rc::from(*sign)),
                        AbapValue::Str(Rc::from(*opt)),
                        low.clone(),
                        high.clone(),
                    ],
                }))
            })
            .collect();
        AbapValue::Table(Rc::new(ItabData::from_rows(tab_ty, srows)))
    }

    #[test]
    fn compiles_full_outer_join_across_all_dialects() {
        let mut plan = base_plan("/DMO/FLIGHT", "F");
        plan.joins.push(SqlJoin {
            kind: JoinKind::FullOuter,
            source: SqlSource {
                kind: SqlSourceKind::NamedEntity {
                    name: "/DMO/CARRIER".into(),
                    args: Vec::new(),
                },
                alias: "C".into(),
            },
            on: SqlCond::Compare {
                op: BinOp::Eq,
                lhs: col(&["F", "CARRIER_ID"]),
                rhs: col(&["C", "CARRIER_ID"]),
            },
        });

        let empty = HashMap::new();
        for dialect in [SqlDialect::Sqlite, SqlDialect::Postgres, SqlDialect::Hana] {
            let compiled = compile_query_plan_to_sql(&plan, dialect, &empty).expect("compile");
            assert!(
                compiled
                    .sql
                    .contains("FULL OUTER JOIN \"/DMO/CARRIER\" AS \"C\" ON"),
                "dialect={dialect:?} sql={}",
                compiled.sql
            );
        }
    }

    #[test]
    fn compiles_in_range_table_with_all_sign_and_option_predicates() {
        let mut plan = base_plan("/DMO/FLIGHT", "F");
        plan.where_clause = Some(SqlCond::InRangeTable {
            expr: col(&["F", "CARRIER_ID"]),
            host_table: Box::new(HirExpr::Var("LR_CARR".into())),
            negated: false,
        });

        let range_val = make_range_table(&[
            (
                "I",
                "EQ",
                AbapValue::Str(Rc::from("LH")),
                AbapValue::Str(Rc::from("")),
            ),
            (
                "I",
                "BT",
                AbapValue::Str(Rc::from("AA")),
                AbapValue::Str(Rc::from("AZ")),
            ),
            (
                "I",
                "CP",
                AbapValue::Str(Rc::from("S*+_%#*")),
                AbapValue::Str(Rc::from("")),
            ),
            (
                "I",
                "GE",
                AbapValue::Str(Rc::from("UA")),
                AbapValue::Str(Rc::from("")),
            ),
            (
                "I",
                "GT",
                AbapValue::Str(Rc::from("UB")),
                AbapValue::Str(Rc::from("")),
            ),
            (
                "I",
                "LE",
                AbapValue::Str(Rc::from("ZZ")),
                AbapValue::Str(Rc::from("")),
            ),
            (
                "I",
                "LT",
                AbapValue::Str(Rc::from("ZY")),
                AbapValue::Str(Rc::from("")),
            ),
            (
                "I",
                "NE",
                AbapValue::Str(Rc::from("XX")),
                AbapValue::Str(Rc::from("")),
            ),
            (
                "I",
                "NB",
                AbapValue::Str(Rc::from("M1")),
                AbapValue::Str(Rc::from("M9")),
            ),
            (
                "I",
                "NP",
                AbapValue::Str(Rc::from("Q*")),
                AbapValue::Str(Rc::from("")),
            ),
            (
                "E",
                "EQ",
                AbapValue::Str(Rc::from("AB")),
                AbapValue::Str(Rc::from("")),
            ),
        ]);

        let mut host = HashMap::new();
        host.insert("LR_CARR".into(), range_val);

        let pg = compile_query_plan_to_sql(&plan, SqlDialect::Postgres, &host).expect("pg");
        assert!(
            pg.sql.contains("\"F\".\"CARRIER_ID\" = $1"),
            "sql={}",
            pg.sql
        );
        assert!(pg.sql.contains("BETWEEN $2 AND $3"), "sql={}", pg.sql);
        assert!(pg.sql.contains("LIKE $4 ESCAPE '\\'"), "sql={}", pg.sql);
        assert!(pg.sql.contains("NOT BETWEEN"), "sql={}", pg.sql);
        assert!(pg.sql.contains("NOT LIKE"), "sql={}", pg.sql);
        assert!(
            pg.sql.contains("AND (NOT (\"F\".\"CARRIER_ID\" = $13))"),
            "sql={}",
            pg.sql
        );
        assert_eq!(pg.params[0], SqlParam::Text("LH".into()));
        assert_eq!(pg.params[3], SqlParam::Text("S%_\\_\\%*".into()));
        assert_eq!(pg.params[12], SqlParam::Text("AB".into()));

        // Empty range compiles to `1 = 1` (and `1 = 0` when negated)
        let mut empty_host = HashMap::new();
        empty_host.insert("LR_CARR".into(), make_range_table(&[]));
        let sq = compile_query_plan_to_sql(&plan, SqlDialect::Sqlite, &empty_host).expect("empty");
        assert!(sq.sql.ends_with("WHERE 1 = 1"), "sql={}", sq.sql);

        plan.where_clause = Some(SqlCond::InRangeTable {
            expr: col(&["F", "CARRIER_ID"]),
            host_table: Box::new(HirExpr::Var("LR_CARR".into())),
            negated: true,
        });
        let sq_neg = compile_query_plan_to_sql(&plan, SqlDialect::Hana, &empty_host).expect("neg");
        assert!(sq_neg.sql.ends_with("WHERE 1 = 0"), "sql={}", sq_neg.sql);
    }

    #[test]
    fn compiles_standard_named_sql_functions_across_hana_postgres_and_sqlite() {
        let mut plan = base_plan("/DMO/FLIGHT", "F");
        plan.projections = vec![
            SelectItem::Expr {
                expr: SqlExpr::NamedFuncCall {
                    name: "CURRENCY_CONVERSION".into(),
                    named_args: vec![
                        ("AMOUNT".into(), col(&["F", "PRICE"])),
                        ("SOURCE_CURRENCY".into(), col(&["F", "CURRENCY_CODE"])),
                        (
                            "TARGET_CURRENCY".into(),
                            SqlExpr::Literal(AbapValue::Str(Rc::from("EUR"))),
                        ),
                        ("EXCHANGE_RATE_DATE".into(), col(&["F", "FLIGHT_DATE"])),
                    ],
                },
                alias: Some("CONV_PRICE".into()),
                is_key: false,
            },
            SelectItem::Expr {
                expr: SqlExpr::NamedFuncCall {
                    name: "UNIT_CONVERSION".into(),
                    named_args: vec![
                        ("QUANTITY".into(), col(&["F", "DISTANCE"])),
                        (
                            "SOURCE_UNIT".into(),
                            SqlExpr::Literal(AbapValue::Str(Rc::from("KM"))),
                        ),
                        (
                            "TARGET_UNIT".into(),
                            SqlExpr::Literal(AbapValue::Str(Rc::from("MI"))),
                        ),
                    ],
                },
                alias: Some("DIST_MI".into()),
                is_key: false,
            },
            SelectItem::Expr {
                expr: SqlExpr::NamedFuncCall {
                    name: "DECIMAL_SHIFT".into(),
                    named_args: vec![
                        ("AMOUNT".into(), col(&["F", "PRICE"])),
                        ("CURRENCY".into(), col(&["F", "CURRENCY_CODE"])),
                    ],
                },
                alias: Some("SHIFTED".into()),
                is_key: false,
            },
            SelectItem::Expr {
                expr: SqlExpr::NamedFuncCall {
                    name: "DATS_ADD_DAYS".into(),
                    named_args: vec![
                        ("DATE".into(), col(&["F", "FLIGHT_DATE"])),
                        ("DAYS".into(), SqlExpr::Literal(AbapValue::Int4(7))),
                    ],
                },
                alias: Some("PLUS7".into()),
                is_key: false,
            },
            SelectItem::Expr {
                expr: SqlExpr::NamedFuncCall {
                    name: "DATS_DAYS_BETWEEN".into(),
                    named_args: vec![
                        ("DATE1".into(), col(&["F", "FLIGHT_DATE"])),
                        (
                            "DATE2".into(),
                            SqlExpr::Literal(AbapValue::Str(Rc::from("20271231"))),
                        ),
                    ],
                },
                alias: Some("DAYS_DIFF".into()),
                is_key: false,
            },
        ];

        let host = HashMap::new();

        let hana = compile_query_plan_to_sql(&plan, SqlDialect::Hana, &host).expect("hana");
        assert!(
            hana.sql.contains("CONVERT_CURRENCY(\"AMOUNT\" =>"),
            "hana={}",
            hana.sql
        );
        assert!(
            hana.sql.contains("CONVERT_UNIT(\"QUANTITY\" =>"),
            "hana={}",
            hana.sql
        );
        assert!(hana.sql.contains("IN ('JPY', 'KRW'"), "hana={}", hana.sql);
        assert!(hana.sql.contains("ADD_DAYS(TO_DATE("), "hana={}", hana.sql);
        assert!(
            hana.sql.contains("DAYS_BETWEEN(TO_DATE("),
            "hana={}",
            hana.sql
        );

        let pg = compile_query_plan_to_sql(&plan, SqlDialect::Postgres, &host).expect("pg");
        assert!(
            pg.sql.contains("ROUND(((\"F\".\"PRICE\") *"),
            "pg={}",
            pg.sql
        );
        assert!(pg.sql.contains("INTERVAL '1 day'"), "pg={}", pg.sql);
        assert!(pg.sql.contains("TO_DATE($"), "pg={}", pg.sql);

        let sq = compile_query_plan_to_sql(&plan, SqlDialect::Sqlite, &host).expect("sqlite");
        assert!(sq.sql.contains("STRFTIME('%Y%m%d', DATE("), "sq={}", sq.sql);
        assert!(sq.sql.contains("JULIANDAY("), "sq={}", sq.sql);
        assert!(sq.sql.contains("IN ('KWD', 'BHD'"), "sq={}", sq.sql);
    }

    #[test]
    fn compile_cds_view_to_sql_expands_stacked_diamond_ctes_and_rejects_cycles() {
        use crate::{compile_cds_view_to_sql, compile_workspace};
        use abap_cloud_hir::{SourceFileInput, lower_workspace};

        let files = vec![
            SourceFileInput {
                name: "zi_base_fl.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_BASE_FL as select from /dmo/flight {
  key carrier_id as CarrierId,
  key connection_id as ConnectionId,
      price as Price
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_left_fl.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_LEFT_FL as select from ZI_BASE_FL {
  key CarrierId,
      Price
} where Price > 100
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_right_fl.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_RIGHT_FL as select from ZI_BASE_FL {
  key CarrierId,
      ConnectionId
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_diamond_fl.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_DIAMOND_FL
  as select from ZI_LEFT_FL as L
  inner join ZI_RIGHT_FL as R on L.CarrierId = R.CarrierId
{
  key L.CarrierId as CarrierId,
      L.Price as Price,
      R.ConnectionId as ConnectionId
}
"#
                .into(),
            },
        ];
        let ws = lower_workspace(&files);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);

        for dialect in [SqlDialect::Sqlite, SqlDialect::Postgres, SqlDialect::Hana] {
            let compiled =
                compile_cds_view_to_sql(&prog, "ZI_DIAMOND_FL", dialect, &HashMap::new())
                    .expect("compile diamond");
            assert!(
                compiled.sql.starts_with("WITH "),
                "expected CTE expansion for {dialect:?}: {}",
                compiled.sql
            );
            let base_pos = compiled
                .sql
                .find("\"ZI_BASE_FL\" AS (")
                .expect("ZI_BASE_FL CTE");
            let left_pos = compiled
                .sql
                .find("\"ZI_LEFT_FL\" AS (")
                .expect("ZI_LEFT_FL CTE");
            let right_pos = compiled
                .sql
                .find("\"ZI_RIGHT_FL\" AS (")
                .expect("ZI_RIGHT_FL CTE");
            // Topological order + diamond deduplication (ZI_BASE_FL emitted exactly once before both dependents)
            assert!(
                base_pos < left_pos && base_pos < right_pos,
                "{}",
                compiled.sql
            );
            assert_eq!(
                compiled.sql.matches("\"ZI_BASE_FL\" AS (").count(),
                1,
                "diamond base CTE must not be duplicated"
            );
        }

        // Cycle detection
        let cyc_files = vec![
            SourceFileInput {
                name: "zi_cyc_a.ddls.asddls".into(),
                content: "@AccessControl.authorizationCheck: #NOT_REQUIRED\ndefine view entity ZI_CYC_A as select from ZI_CYC_B { key id as Id }".into(),
            },
            SourceFileInput {
                name: "zi_cyc_b.ddls.asddls".into(),
                content: "@AccessControl.authorizationCheck: #NOT_REQUIRED\ndefine view entity ZI_CYC_B as select from ZI_CYC_A { key Id as id }".into(),
            },
        ];
        let cyc_ws = lower_workspace(&cyc_files);
        let cyc_prog = compile_workspace(&cyc_ws);
        let err =
            compile_cds_view_to_sql(&cyc_prog, "ZI_CYC_A", SqlDialect::Sqlite, &HashMap::new())
                .expect_err("expected cycle error");
        assert!(err.to_ascii_lowercase().contains("cyclic"), "err={err}");
    }
}
