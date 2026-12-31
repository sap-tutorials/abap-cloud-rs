//! Pure-Rust In-Memory Relational Algebra Engine executing ABAP SQL (`SELECT`, `WITH +cte`,
//! Window Functions, Correlated Subqueries, `FOR ALL ENTRIES`, Range Tables, Set Ops, DML)
//! and ABAP CDS View Entities (`DEFINE VIEW ENTITY`) directly over native `AbapValue`s.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use abap_cloud_hir::cds_lower::infer_default_col_name;
use abap_cloud_hir::sql_ir::{
    CdsHierarchySpec, OrderByItem, SetOpKind, SqlWindowFn, WindowFrame, WindowFrameBound,
};
use abap_cloud_hir::{
    BinOp, CdsAssociation, CdsViewDef, HirCallArg, HirExpr, HirPlace, JoinKind, PathSegment,
    QueryPlan, SelectItem, SourceLoc, SqlAggFn, SqlCond, SqlExpr, SqlJoin, SqlSource,
    SqlSourceKind,
};
use abap_cloud_value::{
    AbapType, AbapValue, ItabData, PackedDecimal, StructField, StructType, StructValue, TableKind,
    TableType, ValueError,
    datetime::{abap_int_to_dats, dats_to_abap_int},
};

use crate::stdlib::{eval_in_range_table, format_utclong_epoch_secs, parse_utclong_epoch_secs};
use crate::vm::{CallFrame, Vm, VmSignal};

/// Evaluated relation returned by any `SELECT`, CTE, nested CDS View Entity, or `F8` Data Preview.
#[derive(Debug, Clone)]
pub struct RelationResult {
    pub row_type: Rc<StructType>,
    pub rows: Vec<StructValue>,
    /// Per-row SQL NULL indicators (`null_flags[row_idx][col_idx]`).
    pub null_flags: Vec<Vec<bool>>,
    pub associations: Vec<CdsAssociation>,
}

/// Intermediate tuple across `FROM` + `JOIN`s (`None` = outer-joined unmatched `NULL` side),
/// plus optional `outer` link for correlated subqueries (`EXISTS` / `IN ( SELECT ... )`).
#[derive(Debug, Clone)]
struct JoinedTuple {
    primary_alias: String,
    /// `(alias_upper -> (row_schema, Option<StructValue>))`
    sources: HashMap<String, (Rc<StructType>, Option<StructValue>)>,
    alias_order: Vec<String>,
    outer: Option<Rc<JoinedTuple>>,
}

fn fuzzy_struct_field_index(st: &StructType, col: &str) -> Option<usize> {
    if let Some(i) = st.field_index(col) {
        return Some(i);
    }
    let norm: String = col
        .chars()
        .filter(|c| *c != '_')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    st.fields.iter().position(|f| {
        let fn_norm: String = f
            .name
            .chars()
            .filter(|c| *c != '_')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        fn_norm == norm
    })
}

impl JoinedTuple {
    fn empty() -> Self {
        Self {
            primary_alias: String::new(),
            sources: HashMap::new(),
            alias_order: Vec::new(),
            outer: None,
        }
    }

    fn resolve_column(&self, segments: &[PathSegment]) -> Option<(AbapValue, bool)> {
        if segments.is_empty() {
            return None;
        }
        if segments.len() == 1 {
            let col = &segments[0].name;
            if let Some((st, opt_row)) = self.sources.get(&self.primary_alias)
                && let Some(fidx) = fuzzy_struct_field_index(st, col)
            {
                return match opt_row {
                    Some(r) => Some((r.fields[fidx].clone(), false)),
                    None => Some((AbapValue::initial_for(&st.fields[fidx].ty), true)),
                };
            }
            for al in &self.alias_order {
                if let Some((st, opt_row)) = self.sources.get(al)
                    && let Some(fidx) = fuzzy_struct_field_index(st, col)
                {
                    return match opt_row {
                        Some(r) => Some((r.fields[fidx].clone(), false)),
                        None => Some((AbapValue::initial_for(&st.fields[fidx].ty), true)),
                    };
                }
            }
            return self.outer.as_ref().and_then(|o| o.resolve_column(segments));
        }

        let qualifier = &segments[segments.len() - 2].name;
        let col = &segments[segments.len() - 1].name;
        if let Some((st, opt_row)) = self.sources.get(qualifier)
            && let Some(fidx) = fuzzy_struct_field_index(st, col)
        {
            return match opt_row {
                Some(r) => Some((r.fields[fidx].clone(), false)),
                None => Some((AbapValue::initial_for(&st.fields[fidx].ty), true)),
            };
        }
        // Multi-hop association path (e.g. `_OverallStatus._Text.Text` -> `_OverallStatus.TEXT`)
        if segments.len() >= 3
            && let Some((st, opt_row)) = self.sources.get(&segments[0].name)
            && let Some(fidx) = fuzzy_struct_field_index(st, col)
        {
            return match opt_row {
                Some(r) => Some((r.fields[fidx].clone(), false)),
                None => Some((AbapValue::initial_for(&st.fields[fidx].ty), true)),
            };
        }
        self.outer.as_ref().and_then(|o| o.resolve_column(segments))
    }
}

#[derive(Debug, Clone)]
struct TraversedHierarchyNode {
    src_idx: usize,
    rank: i32,
    level: i32,
    parent_rank: i32,
    tree_size: i32,
    is_orphan: i32,
}

#[derive(Debug, Clone)]
struct WindowSpec {
    func: SqlWindowFn,
    arg: Option<SqlExpr>,
    extra_args: Vec<SqlExpr>,
    partition_by: Vec<SqlExpr>,
    order_by: Vec<OrderByItem>,
    frame: Option<WindowFrame>,
}

impl Vm<'_> {
    pub(crate) fn eval_sql_expr_scalar(
        &mut self,
        expr: &SqlExpr,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let empty_tuple = JoinedTuple::empty();
        let empty_params = HashMap::new();
        let empty_ctes = HashMap::new();
        Ok(self
            .eval_sql_expr(expr, &empty_tuple, &empty_params, &empty_ctes, None, loc)?
            .0)
    }

    pub(crate) fn eval_query_plan(
        &mut self,
        plan: &QueryPlan,
        params: &HashMap<String, AbapValue>,
        loc: &SourceLoc,
        recursion_depth: usize,
    ) -> Result<RelationResult, VmSignal> {
        self.eval_query_plan_ctx(
            plan,
            params,
            &HashMap::new(),
            None,
            loc,
            recursion_depth,
            plan.privileged_access,
        )
    }

    /// Execute `UPDATE dbtab SET col1 = expr1, col2 = expr2 [WHERE cond]` in-place!
    pub(crate) fn exec_update_set(
        &mut self,
        table: &str,
        assignments: &[(String, SqlExpr)],
        where_cond: Option<&SqlCond>,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some(existing_store) = self.db.get_table(table).cloned() else {
            return Err(self.raise_system_exception(
                "CX_SY_DYNAMIC_OSQL_SEMANTICS",
                format!("Unknown database table `{table}`"),
                loc,
            ));
        };
        let row_st = Rc::clone(&existing_store.schema.row_type);
        let empty_params = HashMap::new();
        let empty_ctes = HashMap::new();

        let mut updated_rows = Vec::with_capacity(existing_store.rows.len());
        let mut updated_cnt = 0i32;

        for row in existing_store.rows {
            let mut sources = HashMap::new();
            sources.insert(table.to_string(), (Rc::clone(&row_st), Some(row.clone())));
            let tuple = JoinedTuple {
                primary_alias: table.to_string(),
                sources,
                alias_order: vec![table.to_string()],
                outer: None,
            };

            let matches = if let Some(wc) = where_cond {
                self.eval_sql_cond(wc, &tuple, &empty_params, &empty_ctes, loc)?
            } else {
                true
            };

            if matches {
                let mut mutated = row;
                for (col_name, val_expr) in assignments {
                    let (new_v, _) = self.eval_sql_expr(
                        val_expr,
                        &tuple,
                        &empty_params,
                        &empty_ctes,
                        None,
                        loc,
                    )?;
                    if let Some(fidx) = row_st.field_index(col_name) {
                        let coerced = new_v
                            .convert_to(&row_st.fields[fidx].ty)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        mutated.fields[fidx] = coerced;
                    }
                }
                updated_rows.push(mutated);
                updated_cnt += 1;
            } else {
                updated_rows.push(row);
            }
        }

        if let Some(store_mut) = self.db.get_table_mut(table) {
            store_mut.rows = updated_rows;
        }
        self.sy.dbcnt = updated_cnt;
        self.sy.subrc = if updated_cnt > 0 { 0 } else { 4 };
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_query_plan_ctx(
        &mut self,
        plan: &QueryPlan,
        params: &HashMap<String, AbapValue>,
        inherited_ctes: &HashMap<String, RelationResult>,
        outer_tuple: Option<&Rc<JoinedTuple>>,
        loc: &SourceLoc,
        recursion_depth: usize,
        inherited_privileged: bool,
    ) -> Result<RelationResult, VmSignal> {
        if recursion_depth > 16 {
            return Err(self.raise_system_exception(
                "CX_SY_SQL_RECURSION_LIMIT",
                "SQL / CDS view recursion depth exceeded 16 levels",
                loc,
            ));
        }

        let privileged = inherited_privileged || plan.privileged_access;

        // 0a. Materialize `WITH +cte AS ( SELECT ... )` definitions in declaration order!
        let mut active_ctes = inherited_ctes.clone();
        for (cte_name, cte_plan) in &plan.ctes {
            let cte_rel = self.eval_query_plan_ctx(
                cte_plan,
                params,
                &active_ctes,
                outer_tuple,
                loc,
                recursion_depth + 1,
                privileged,
            )?;
            active_ctes.insert(cte_name.to_ascii_uppercase(), cte_rel);
        }

        // 0b. Handle `FOR ALL ENTRIES IN @lt_fae`!
        if let Some(fae_expr) = &plan.for_all_entries {
            return self.eval_for_all_entries(
                plan,
                fae_expr,
                params,
                &active_ctes,
                outer_tuple,
                loc,
                recursion_depth,
                privileged,
            );
        }

        // 1. Evaluate primary `FROM` source
        let base_rel = self.load_sql_source(
            &plan.from,
            params,
            &active_ctes,
            loc,
            recursion_depth,
            privileged,
        )?;
        let primary_alias = plan.from.alias.clone();

        let mut associations = plan.associations.clone();
        for ba in &base_rel.associations {
            if !associations.iter().any(|a| a.name == ba.name) {
                associations.push(ba.clone());
            }
        }

        let mut projection_expr_map: HashMap<String, SqlExpr> = HashMap::new();
        for item in &plan.projections {
            if let SelectItem::Expr { expr, alias, .. } = item {
                if let Some(al) = alias {
                    projection_expr_map.insert(al.clone(), expr.clone());
                } else if let Some(inferred) = infer_default_col_name(expr) {
                    projection_expr_map.insert(inferred, expr.clone());
                }
            }
        }

        // 2. Auto-expand referenced `_Assoc` path expressions into on-demand `LEFT OUTER JOIN`s!
        let mut effective_joins = plan.joins.clone();
        let existing_aliases: HashSet<String> = std::iter::once(primary_alias.clone())
            .chain(effective_joins.iter().map(|j| j.source.alias.clone()))
            .collect();
        let mut injected = HashSet::new();

        let mut referenced_assocs: Vec<(String, Option<SqlCond>)> = Vec::new();
        collect_plan_assoc_refs(plan, &associations, &mut referenced_assocs);

        for (assoc_name, opt_filter) in referenced_assocs {
            if existing_aliases.contains(&assoc_name) || !injected.insert(assoc_name.clone()) {
                continue;
            }
            if let Some(assoc_def) = associations.iter().find(|a| a.name == assoc_name) {
                let mut on_cond =
                    rewrite_projection_refs_in_cond(&assoc_def.on, &projection_expr_map);
                if let Some(extra_f) = opt_filter {
                    let qual_f = qualify_unqualified_cols_in_cond(&extra_f, &assoc_name);
                    on_cond = SqlCond::And(Box::new(on_cond), Box::new(qual_f));
                }
                effective_joins.push(SqlJoin {
                    kind: JoinKind::LeftOuter,
                    source: SqlSource {
                        kind: SqlSourceKind::NamedEntity {
                            name: assoc_def.target.clone(),
                            args: Vec::new(),
                        },
                        alias: assoc_name,
                    },
                    on: on_cond,
                });
            }
        }

        let mut tuples: Vec<JoinedTuple> = base_rel
            .rows
            .into_iter()
            .map(|r| {
                let mut sources = HashMap::new();
                sources.insert(
                    primary_alias.clone(),
                    (Rc::clone(&base_rel.row_type), Some(r)),
                );
                JoinedTuple {
                    primary_alias: primary_alias.clone(),
                    sources,
                    alias_order: vec![primary_alias.clone()],
                    outer: outer_tuple.cloned(),
                }
            })
            .collect();

        let mut schema_by_alias: HashMap<String, Rc<StructType>> = HashMap::new();
        schema_by_alias.insert(primary_alias.clone(), Rc::clone(&base_rel.row_type));

        // 3. Execute `JOIN`s
        for join in &effective_joins {
            let right_rel = self.load_sql_source(
                &join.source,
                params,
                &active_ctes,
                loc,
                recursion_depth,
                privileged,
            )?;
            let r_alias = join.source.alias.clone();
            schema_by_alias.insert(r_alias.clone(), Rc::clone(&right_rel.row_type));

            let mut next_tuples = Vec::new();
            match join.kind {
                JoinKind::Inner | JoinKind::LeftOuter => {
                    for ltuple in &tuples {
                        let mut matched_any = false;
                        for rrow in &right_rel.rows {
                            self.consume_fuel(loc)?;
                            let mut candidate = ltuple.clone();
                            candidate.sources.insert(
                                r_alias.clone(),
                                (Rc::clone(&right_rel.row_type), Some(rrow.clone())),
                            );
                            candidate.alias_order.push(r_alias.clone());
                            if self.eval_sql_cond(
                                &join.on,
                                &candidate,
                                params,
                                &active_ctes,
                                loc,
                            )? {
                                matched_any = true;
                                next_tuples.push(candidate);
                            }
                        }
                        if !matched_any && join.kind == JoinKind::LeftOuter {
                            let mut null_extended = ltuple.clone();
                            null_extended
                                .sources
                                .insert(r_alias.clone(), (Rc::clone(&right_rel.row_type), None));
                            null_extended.alias_order.push(r_alias.clone());
                            next_tuples.push(null_extended);
                        }
                    }
                }
                JoinKind::RightOuter => {
                    for rrow in &right_rel.rows {
                        let mut matched_any = false;
                        for ltuple in &tuples {
                            self.consume_fuel(loc)?;
                            let mut candidate = ltuple.clone();
                            candidate.sources.insert(
                                r_alias.clone(),
                                (Rc::clone(&right_rel.row_type), Some(rrow.clone())),
                            );
                            candidate.alias_order.push(r_alias.clone());
                            if self.eval_sql_cond(
                                &join.on,
                                &candidate,
                                params,
                                &active_ctes,
                                loc,
                            )? {
                                matched_any = true;
                                next_tuples.push(candidate);
                            }
                        }
                        if !matched_any {
                            let mut sources = HashMap::new();
                            for (al, st) in &schema_by_alias {
                                if al == &r_alias {
                                    sources.insert(al.clone(), (Rc::clone(st), Some(rrow.clone())));
                                } else {
                                    sources.insert(al.clone(), (Rc::clone(st), None));
                                }
                            }
                            next_tuples.push(JoinedTuple {
                                primary_alias: primary_alias.clone(),
                                sources,
                                alias_order: schema_by_alias.keys().cloned().collect(),
                                outer: outer_tuple.cloned(),
                            });
                        }
                    }
                }
                JoinKind::Cross => {
                    for ltuple in &tuples {
                        for rrow in &right_rel.rows {
                            self.consume_fuel(loc)?;
                            let mut candidate = ltuple.clone();
                            candidate.sources.insert(
                                r_alias.clone(),
                                (Rc::clone(&right_rel.row_type), Some(rrow.clone())),
                            );
                            candidate.alias_order.push(r_alias.clone());
                            next_tuples.push(candidate);
                        }
                    }
                }
            }
            tuples = next_tuples;
        }

        // 4. Filter `WHERE`
        if let Some(wcond) = &plan.where_clause {
            let mut filtered = Vec::with_capacity(tuples.len());
            for t in tuples {
                self.consume_fuel(loc)?;
                if self.eval_sql_cond(wcond, &t, params, &active_ctes, loc)? {
                    filtered.push(t);
                }
            }
            tuples = filtered;
        }

        // 5. Build output `StructType` & exposed associations
        let mut exposed_assocs = Vec::new();
        for item in &plan.projections {
            if let SelectItem::ExposeAssociation(aname) = item
                && let Some(a) = associations.iter().find(|x| &x.name == aname)
            {
                exposed_assocs.push(a.clone());
            }
        }

        let has_aggregates = !plan.group_by.is_empty()
            || !plan.grouping_sets.is_empty()
            || plan.projections.iter().any(select_item_has_agg)
            || plan.having.as_ref().is_some_and(cond_has_agg);

        let (out_struct_ty, mut out_rows, mut out_nulls) = if has_aggregates {
            self.eval_grouped_projections(
                plan,
                &tuples,
                &primary_alias,
                &schema_by_alias,
                params,
                &active_ctes,
                loc,
            )?
        } else {
            self.eval_scalar_projections(
                plan,
                &tuples,
                &primary_alias,
                &schema_by_alias,
                params,
                &active_ctes,
                loc,
            )?
        };

        // 6. Set Operations (`UNION [ALL]`, `INTERSECT`, `EXCEPT`)
        for ubranch in &plan.unions {
            let sub_rel = self.eval_query_plan_ctx(
                &ubranch.query,
                params,
                &active_ctes,
                outer_tuple,
                loc,
                recursion_depth + 1,
                privileged,
            )?;
            let mut coerced_branch = Vec::with_capacity(sub_rel.rows.len());
            let mut coerced_nulls = Vec::with_capacity(sub_rel.rows.len());
            for (ridx, srow) in sub_rel.rows.into_iter().enumerate() {
                let mut coerced_fields = Vec::with_capacity(out_struct_ty.fields.len());
                let mut row_nulls = Vec::with_capacity(out_struct_ty.fields.len());
                let src_nulls = sub_rel.null_flags.get(ridx);
                for (idx, tf) in out_struct_ty.fields.iter().enumerate() {
                    let v = srow
                        .fields
                        .get(idx)
                        .cloned()
                        .unwrap_or_else(|| AbapValue::initial_for(&tf.ty));
                    coerced_fields.push(
                        v.convert_to(&tf.ty)
                            .unwrap_or_else(|_| AbapValue::initial_for(&tf.ty)),
                    );
                    row_nulls.push(src_nulls.and_then(|n| n.get(idx)).copied().unwrap_or(false));
                }
                coerced_branch.push(StructValue {
                    ty: Rc::clone(&out_struct_ty),
                    fields: coerced_fields,
                });
                coerced_nulls.push(row_nulls);
            }

            match ubranch.op {
                SetOpKind::UnionAll => {
                    out_rows.extend(coerced_branch);
                    out_nulls.extend(coerced_nulls);
                }
                SetOpKind::UnionDistinct => {
                    (out_rows, out_nulls) = dedup_struct_rows_with_nulls(out_rows, out_nulls);
                    for (cand, cnull) in coerced_branch.into_iter().zip(coerced_nulls) {
                        if !out_rows.iter().any(|ex| struct_rows_equal(ex, &cand)) {
                            out_rows.push(cand);
                            out_nulls.push(cnull);
                        }
                    }
                }
                SetOpKind::Intersect => {
                    (out_rows, out_nulls) = dedup_struct_rows_with_nulls(out_rows, out_nulls);
                    let mut kept_rows = Vec::new();
                    let mut kept_nulls = Vec::new();
                    for (ex, en) in out_rows.into_iter().zip(out_nulls) {
                        if coerced_branch.iter().any(|b| struct_rows_equal(&ex, b)) {
                            kept_rows.push(ex);
                            kept_nulls.push(en);
                        }
                    }
                    out_rows = kept_rows;
                    out_nulls = kept_nulls;
                }
                SetOpKind::Except => {
                    (out_rows, out_nulls) = dedup_struct_rows_with_nulls(out_rows, out_nulls);
                    let mut kept_rows = Vec::new();
                    let mut kept_nulls = Vec::new();
                    for (ex, en) in out_rows.into_iter().zip(out_nulls) {
                        if !coerced_branch.iter().any(|b| struct_rows_equal(&ex, b)) {
                            kept_rows.push(ex);
                            kept_nulls.push(en);
                        }
                    }
                    out_rows = kept_rows;
                    out_nulls = kept_nulls;
                }
            }
        }

        // 7. `DISTINCT`
        if plan.distinct {
            (out_rows, out_nulls) = dedup_struct_rows_with_nulls(out_rows, out_nulls);
        }

        // 8. `ORDER BY` + `OFFSET` + `UP TO n ROWS`
        let (out_rows, out_nulls) = self.apply_order_and_limit(
            plan,
            &out_struct_ty,
            out_rows,
            out_nulls,
            params,
            &active_ctes,
            loc,
        )?;

        Ok(RelationResult {
            row_type: out_struct_ty,
            rows: out_rows,
            null_flags: out_nulls,
            associations: exposed_assocs,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_for_all_entries(
        &mut self,
        plan: &QueryPlan,
        fae_expr: &HirExpr,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        outer_tuple: Option<&Rc<JoinedTuple>>,
        loc: &SourceLoc,
        recursion_depth: usize,
        privileged: bool,
    ) -> Result<RelationResult, VmSignal> {
        let fae_val = self.eval_expr(fae_expr, None, loc)?;
        let AbapValue::Table(fae_tab) = fae_val else {
            return Err(self.raise_system_exception(
                "CX_SY_OPEN_SQL_DB",
                "FOR ALL ENTRIES IN requires an internal table",
                loc,
            ));
        };

        // Safe ABAP Cloud `FOR ALL ENTRIES` semantics:
        // an empty driver table ALWAYS returns 0 rows (`sy-subrc = 4`, NEVER a full table scan!).
        if fae_tab.is_empty() {
            let base_rel = self.load_sql_source(
                &plan.from,
                params,
                active_ctes,
                loc,
                recursion_depth,
                privileged,
            )?;
            let mut schema_by_alias: HashMap<String, Rc<StructType>> = HashMap::new();
            schema_by_alias.insert(plan.from.alias.clone(), Rc::clone(&base_rel.row_type));
            for j in &plan.joins {
                if let Ok(rrel) = self.load_sql_source(
                    &j.source,
                    params,
                    active_ctes,
                    loc,
                    recursion_depth,
                    privileged,
                ) {
                    schema_by_alias.insert(j.source.alias.clone(), rrel.row_type);
                }
            }
            let out_ty = build_output_struct_type(plan, &plan.from.alias, &schema_by_alias);
            return Ok(RelationResult {
                row_type: out_ty,
                rows: Vec::new(),
                null_flags: Vec::new(),
                associations: Vec::new(),
            });
        }

        let fae_var_name = match fae_expr {
            HirExpr::Var(v) => Some(v.to_ascii_uppercase()),
            _ => None,
        };

        let mut single_entry_plan = plan.clone();
        single_entry_plan.ctes.clear();
        single_entry_plan.for_all_entries = None;
        single_entry_plan.order_by.clear();
        single_entry_plan.up_to_rows = None;
        single_entry_plan.offset = None;

        let saved_var = fae_var_name
            .as_ref()
            .and_then(|vn| self.frames.last().and_then(|f| f.get_local(vn).cloned()));

        let mut out_ty: Option<Rc<StructType>> = None;
        let mut out_assocs = Vec::new();
        let mut combined_rows: Vec<StructValue> = Vec::new();
        let mut combined_nulls: Vec<Vec<bool>> = Vec::new();
        let mut loop_err: Option<VmSignal> = None;

        for entry_row in &fae_tab.rows {
            if let Some(vn) = &fae_var_name
                && let Some(frame) = self.frames.last_mut()
            {
                frame.set_local(vn, entry_row.clone());
            }
            match self.eval_query_plan_ctx(
                &single_entry_plan,
                params,
                active_ctes,
                outer_tuple,
                loc,
                recursion_depth + 1,
                privileged,
            ) {
                Ok(part_rel) => {
                    if out_ty.is_none() {
                        out_ty = Some(Rc::clone(&part_rel.row_type));
                        out_assocs = part_rel.associations;
                    }
                    // `FOR ALL ENTRIES` implicitly deduplicates result rows!
                    let ncols = part_rel.row_type.fields.len();
                    for (ridx, r) in part_rel.rows.into_iter().enumerate() {
                        if !combined_rows.iter().any(|ex| struct_rows_equal(ex, &r)) {
                            let nf = part_rel
                                .null_flags
                                .get(ridx)
                                .cloned()
                                .unwrap_or_else(|| vec![false; ncols]);
                            combined_rows.push(r);
                            combined_nulls.push(nf);
                        }
                    }
                }
                Err(sig) => {
                    loop_err = Some(sig);
                    break;
                }
            }
        }

        if let Some(vn) = fae_var_name
            && let Some(frame) = self.frames.last_mut()
        {
            frame.restore_local(&vn, saved_var);
        }
        if let Some(sig) = loop_err {
            return Err(sig);
        }

        let final_ty = out_ty.unwrap_or_else(|| {
            Rc::new(StructType {
                name: None,
                fields: Vec::new(),
            })
        });
        let (final_rows, final_nulls) = self.apply_order_and_limit(
            plan,
            &final_ty,
            combined_rows,
            combined_nulls,
            params,
            active_ctes,
            loc,
        )?;

        Ok(RelationResult {
            row_type: final_ty,
            rows: final_rows,
            null_flags: final_nulls,
            associations: out_assocs,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_order_and_limit(
        &mut self,
        plan: &QueryPlan,
        out_struct_ty: &Rc<StructType>,
        mut out_rows: Vec<StructValue>,
        mut out_nulls: Vec<Vec<bool>>,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
    ) -> Result<(Vec<StructValue>, Vec<Vec<bool>>), VmSignal> {
        let ncols = out_struct_ty.fields.len();
        if out_nulls.len() < out_rows.len() {
            out_nulls.resize_with(out_rows.len(), || vec![false; ncols]);
        }

        if !plan.order_by.is_empty() {
            type OrderKeyedRow = (Vec<(AbapValue, bool)>, StructValue, Vec<bool>);
            let mut keyed: Vec<OrderKeyedRow> = Vec::with_capacity(out_rows.len());
            for (r, nf) in out_rows.into_iter().zip(out_nulls) {
                let mut pt_sources = HashMap::new();
                pt_sources.insert(
                    "__OUT".to_string(),
                    (Rc::clone(out_struct_ty), Some(r.clone())),
                );
                let ptuple = JoinedTuple {
                    primary_alias: "__OUT".into(),
                    sources: pt_sources,
                    alias_order: vec!["__OUT".into()],
                    outer: None,
                };
                let mut keys = Vec::with_capacity(plan.order_by.len());
                for ob in &plan.order_by {
                    let v = if let SqlExpr::ColumnPath { segments } = &ob.expr
                        && let Some(last) = segments.last()
                        && let Some(pv) = r.get(&last.name)
                    {
                        pv.clone()
                    } else {
                        self.eval_sql_expr(&ob.expr, &ptuple, params, active_ctes, None, loc)?
                            .0
                    };
                    keys.push((v, ob.descending));
                }
                keyed.push((keys, r, nf));
            }

            keyed.sort_by(|(ka, _, _), (kb, _, _)| {
                for ((va, desc), (vb, _)) in ka.iter().zip(kb.iter()) {
                    let ord = va.abap_cmp(vb);
                    if ord != Ordering::Equal {
                        return if *desc { ord.reverse() } else { ord };
                    }
                }
                Ordering::Equal
            });
            out_rows = Vec::with_capacity(keyed.len());
            out_nulls = Vec::with_capacity(keyed.len());
            for (_, r, nf) in keyed {
                out_rows.push(r);
                out_nulls.push(nf);
            }
        }

        if let Some(off_expr) = &plan.offset {
            let empty_tuple = JoinedTuple::empty();
            let (off_val, _) =
                self.eval_sql_expr(off_expr, &empty_tuple, params, active_ctes, None, loc)?;
            let off = off_val.to_i64().unwrap_or(0);
            if off > 0 {
                let skip = (off as usize).min(out_rows.len());
                out_rows.drain(..skip);
                out_nulls.drain(..skip);
            }
        }

        if let Some(limit_expr) = &plan.up_to_rows {
            let empty_tuple = JoinedTuple::empty();
            let (lim_val, _) =
                self.eval_sql_expr(limit_expr, &empty_tuple, params, active_ctes, None, loc)?;
            let lim = lim_val.to_i64().unwrap_or(0);
            if lim > 0 && (lim as usize) < out_rows.len() {
                out_rows.truncate(lim as usize);
                out_nulls.truncate(lim as usize);
            }
        }

        Ok((out_rows, out_nulls))
    }

    #[allow(clippy::too_many_arguments)]
    fn load_sql_source(
        &mut self,
        src: &SqlSource,
        outer_params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
        recursion_depth: usize,
        privileged_access: bool,
    ) -> Result<RelationResult, VmSignal> {
        match &src.kind {
            SqlSourceKind::HostTable(hir_expr) => {
                let val = self.eval_expr(hir_expr, None, loc)?;
                let AbapValue::Table(rc_tab) = val else {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        "SELECT FROM @host requires an internal table",
                        loc,
                    ));
                };
                let row_st = match &rc_tab.ty.row_type {
                    AbapType::Struct(st) => Rc::clone(st),
                    other => Rc::new(StructType {
                        name: None,
                        fields: vec![StructField {
                            name: "TABLE_LINE".into(),
                            ty: other.clone(),
                        }],
                    }),
                };
                let mut rows = Vec::with_capacity(rc_tab.rows.len());
                for r in &rc_tab.rows {
                    match r {
                        AbapValue::Struct(s) => rows.push((**s).clone()),
                        scalar => rows.push(StructValue {
                            ty: Rc::clone(&row_st),
                            fields: vec![scalar.clone()],
                        }),
                    }
                }
                let ncols = row_st.fields.len();
                let null_flags = vec![vec![false; ncols]; rows.len()];
                Ok(RelationResult {
                    row_type: row_st,
                    rows,
                    null_flags,
                    associations: Vec::new(),
                })
            }
            SqlSourceKind::Hierarchy(hspec) => self.eval_inline_hierarchy(
                hspec,
                outer_params,
                active_ctes,
                loc,
                recursion_depth + 1,
                privileged_access,
            ),
            SqlSourceKind::NamedEntity { name, args } => {
                // 0. Check materialized Common Table Expressions (`WITH +cte AS (...)`)!
                if let Some(cte_rel) = active_ctes.get(name) {
                    return Ok(cte_rel.clone());
                }

                // 1. Check workspace CDS View Entities (`DEFINE VIEW ENTITY`, `DEFINE CUSTOM ENTITY`, `DEFINE HIERARCHY`)
                if let Some(cds_view) = self.program.cds_views.get(name).cloned() {
                    let empty_tuple = JoinedTuple::empty();
                    let mut bound_params: HashMap<String, AbapValue> = HashMap::new();
                    for pdef in &cds_view.params {
                        bound_params.insert(pdef.name.clone(), AbapValue::initial_for(&pdef.ty));
                    }
                    for (pname, pexpr) in args {
                        let (v, _) = self.eval_sql_expr(
                            pexpr,
                            &empty_tuple,
                            outer_params,
                            active_ctes,
                            None,
                            loc,
                        )?;
                        if let Some(pdef) = cds_view.params.iter().find(|p| &p.name == pname) {
                            let coerced = v
                                .convert_to(&pdef.ty)
                                .map_err(|e| self.raise_value_error(e, loc))?;
                            bound_params.insert(pname.clone(), coerced);
                        } else {
                            bound_params.insert(pname.clone(), v);
                        }
                    }

                    // 1a. `DEFINE CUSTOM ENTITY` with `@ObjectModel.query.implementedBy: 'ABAP:ZCL_...'`
                    let mut rel = if cds_view.is_table_entity {
                        if let Some(store) = self.db.get_table(name) {
                            let ncols = store.schema.row_type.fields.len();
                            let null_flags = vec![vec![false; ncols]; store.rows.len()];
                            RelationResult {
                                row_type: Rc::clone(&store.schema.row_type),
                                rows: store.rows.clone(),
                                null_flags,
                                associations: cds_view.query.associations.clone(),
                            }
                        } else {
                            RelationResult {
                                row_type: Rc::clone(&cds_view.row_type),
                                rows: Vec::new(),
                                null_flags: Vec::new(),
                                associations: cds_view.query.associations.clone(),
                            }
                        }
                    } else if cds_view.is_custom_entity {
                        if let Some(provider_cls) = &cds_view.custom_query_provider {
                            self.exec_custom_entity_provider(
                                &cds_view,
                                provider_cls,
                                &bound_params,
                                loc,
                            )?
                        } else {
                            RelationResult {
                                row_type: Rc::clone(&cds_view.row_type),
                                rows: Vec::new(),
                                null_flags: Vec::new(),
                                associations: Vec::new(),
                            }
                        }
                    } else if let Some(hspec) = &cds_view.hierarchy {
                        // 1b. `DEFINE HIERARCHY ... AS PARENT CHILD HIERARCHY (...)`
                        self.eval_cds_hierarchy(
                            &cds_view,
                            hspec,
                            &bound_params,
                            active_ctes,
                            loc,
                            recursion_depth + 1,
                            privileged_access,
                        )?
                    } else {
                        // 1c. Regular CDS View Entity (+ `@ObjectModel.virtualElementCalculatedBy` post-pass!)
                        let mut r = self.eval_query_plan_ctx(
                            &cds_view.query,
                            &bound_params,
                            active_ctes,
                            None,
                            loc,
                            recursion_depth + 1,
                            privileged_access,
                        )?;
                        if !cds_view.virtual_elements.is_empty() && !r.rows.is_empty() {
                            self.apply_virtual_elements(&cds_view, &mut r, loc)?;
                        }
                        r
                    };

                    // 1d. Enforce CDS DCL row-level authorization unless bypassed via
                    //     `SELECT ... WITH PRIVILEGED ACCESS` or `@AccessControl.authorizationCheck: #NOT_REQUIRED`!
                    if !privileged_access
                        && !cds_view.is_auth_not_required()
                        && self
                            .program
                            .dcl_roles
                            .iter()
                            .any(|r| r.target_entity.eq_ignore_ascii_case(&cds_view.name))
                    {
                        let mut filtered_rows = Vec::with_capacity(rel.rows.len());
                        let mut filtered_nulls = Vec::with_capacity(rel.null_flags.len());
                        for (idx, row) in rel.rows.into_iter().enumerate() {
                            if self.is_row_authorized_by_dcl(&cds_view.name, &row) {
                                filtered_rows.push(row);
                                if let Some(nf) = rel.null_flags.get(idx) {
                                    filtered_nulls.push(nf.clone());
                                }
                            }
                        }
                        rel.rows = filtered_rows;
                        rel.null_flags = filtered_nulls;
                    }

                    return Ok(rel);
                }

                // 2. Check pre-seeded / in-memory DDIC database tables (`/DMO/*` + `/DMO/I_*`)!
                if let Some(store) = self.db.get_table(name) {
                    let ncols = store.schema.row_type.fields.len();
                    let null_flags = vec![vec![false; ncols]; store.rows.len()];
                    return Ok(RelationResult {
                        row_type: Rc::clone(&store.schema.row_type),
                        rows: store.rows.clone(),
                        null_flags,
                        associations: Vec::new(),
                    });
                }

                Err(self.raise_system_exception(
                    "CX_SY_DYNAMIC_OSQL_SEMANTICS",
                    format!("Unknown database table, CTE, or CDS view entity `{name}`"),
                    loc,
                ))
            }
        }
    }

    fn exec_custom_entity_provider(
        &mut self,
        cds_view: &CdsViewDef,
        provider_cls: &str,
        bound_params: &HashMap<String, AbapValue>,
        loc: &SourceLoc,
    ) -> Result<RelationResult, VmSignal> {
        let cls_up = provider_cls.to_ascii_uppercase();
        let pushed_host = self.frames.is_empty();
        if pushed_host {
            self.frames.push(CallFrame::new_host(
                "__CUSTOM_ENTITY",
                HashMap::new(),
                loc.clone(),
            ));
        }

        let exec_res = (|| -> Result<RelationResult, VmSignal> {
            self.ensure_class_initialized(&cls_up, loc)?;
            let inst_id = self.instantiate_object(&cls_up, &[], loc)?;

            // Build `GET_PARAMETERS` table from bound CDS parameters
            let param_st = Rc::new(StructType {
                name: Some("RAP_QUERY_PARAM".into()),
                fields: vec![
                    StructField {
                        name: "PARAMETER_NAME".into(),
                        ty: AbapType::String,
                    },
                    StructField {
                        name: "VALUE".into(),
                        ty: AbapType::String,
                    },
                ],
            });
            let param_tt = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(Rc::clone(&param_st)),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });
            let mut param_rows = Vec::with_capacity(bound_params.len());
            for (k, v) in bound_params {
                param_rows.push(AbapValue::Struct(Box::new(StructValue {
                    ty: Rc::clone(&param_st),
                    fields: vec![
                        AbapValue::Str(Rc::from(k.as_str())),
                        AbapValue::Str(Rc::from(v.to_abap_string())),
                    ],
                })));
            }

            let mut req_attrs = HashMap::new();
            req_attrs.insert(
                "__ENTITY".into(),
                AbapValue::Str(Rc::from(cds_view.name.as_str())),
            );
            req_attrs.insert("__PAGE_SIZE".into(), AbapValue::Int8(1000));
            req_attrs.insert("__OFFSET".into(), AbapValue::Int8(0));
            req_attrs.insert(
                "__PARAMS".into(),
                AbapValue::Table(Rc::new(ItabData::from_rows(param_tt, param_rows))),
            );
            let req_id = self.alloc_stdlib_object("IF_RAP_QUERY_REQUEST", req_attrs);

            let resp_id = self.alloc_stdlib_object("IF_RAP_QUERY_RESPONSE", HashMap::new());

            let call_args = vec![
                HirCallArg {
                    name: Some("IO_REQUEST".into()),
                    expr: HirExpr::Literal(AbapValue::ObjRef {
                        class_name: "IF_RAP_QUERY_REQUEST".into(),
                        target: Some(req_id),
                    }),
                    target_place: None,
                },
                HirCallArg {
                    name: Some("IO_RESPONSE".into()),
                    expr: HirExpr::Literal(AbapValue::ObjRef {
                        class_name: "IF_RAP_QUERY_RESPONSE".into(),
                        target: Some(resp_id),
                    }),
                    target_place: None,
                },
            ];

            let has_intf_select = self
                .program
                .classes
                .get(&cls_up)
                .is_some_and(|c| c.methods.contains_key("IF_RAP_QUERY_PROVIDER~SELECT"));
            let (static_ref, meth_name) = if has_intf_select {
                ("IF_RAP_QUERY_PROVIDER", "IF_RAP_QUERY_PROVIDER~SELECT")
            } else {
                (cls_up.as_str(), "SELECT")
            };

            let _ = self.invoke_method(
                Some(inst_id),
                &cls_up,
                static_ref,
                meth_name,
                &call_args,
                loc,
            )?;

            let mut out_rows = Vec::new();
            let mut row_ty = Rc::clone(&cds_view.row_type);
            if let Some(AbapValue::Table(rc_tab)) = self.get_stdlib_attr(resp_id, "__DATA") {
                if row_ty.fields.is_empty()
                    && let AbapType::Struct(st) = &rc_tab.ty.row_type
                {
                    row_ty = Rc::clone(st);
                }
                for r in &rc_tab.rows {
                    let mut dst = AbapValue::initial_for(&AbapType::Struct(Rc::clone(&row_ty)));
                    let _ = dst.move_corresponding_from(r, &[]);
                    if let AbapValue::Struct(sv) = dst {
                        out_rows.push(*sv);
                    }
                }
            }
            let ncols = row_ty.fields.len();
            let null_flags = vec![vec![false; ncols]; out_rows.len()];
            Ok(RelationResult {
                row_type: row_ty,
                rows: out_rows,
                null_flags,
                associations: Vec::new(),
            })
        })();

        if pushed_host {
            self.frames.pop();
        }
        exec_res
    }

    fn apply_virtual_elements(
        &mut self,
        cds_view: &CdsViewDef,
        rel: &mut RelationResult,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let mut calc_classes: Vec<String> = Vec::new();
        for ve in &cds_view.virtual_elements {
            if !calc_classes.contains(&ve.calculator_class) {
                calc_classes.push(ve.calculator_class.clone());
            }
        }

        let pushed_host = self.frames.is_empty();
        if pushed_host {
            self.frames.push(CallFrame::new_host(
                "__SADL_CALC",
                HashMap::new(),
                loc.clone(),
            ));
        }

        let res = (|| -> Result<(), VmSignal> {
            let tab_ty = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(Rc::clone(&rel.row_type)),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });

            for calc_cls in calc_classes {
                self.ensure_class_initialized(&calc_cls, loc)?;
                let inst_id = self.instantiate_object(&calc_cls, &[], loc)?;

                let orig_rows: Vec<AbapValue> = rel
                    .rows
                    .iter()
                    .map(|r| AbapValue::Struct(Box::new(r.clone())))
                    .collect();
                let orig_tab =
                    AbapValue::Table(Rc::new(ItabData::from_rows(Rc::clone(&tab_ty), orig_rows)));

                let tmp_var = "__SADL_CT_CALC_DATA";
                let saved = self
                    .frames
                    .last()
                    .and_then(|f| f.get_local(tmp_var).cloned());
                if let Some(f) = self.frames.last_mut() {
                    f.set_local(tmp_var, orig_tab.clone());
                }

                let call_args = vec![
                    HirCallArg {
                        name: Some("IT_ORIGINAL_DATA".into()),
                        expr: HirExpr::Literal(orig_tab),
                        target_place: None,
                    },
                    HirCallArg {
                        name: Some("CT_CALCULATED_DATA".into()),
                        expr: HirExpr::Var(tmp_var.into()),
                        target_place: Some(HirPlace::Ident {
                            name: tmp_var.into(),
                            inline_decl: false,
                            is_final: false,
                        }),
                    },
                ];

                let has_intf = self.program.classes.get(&calc_cls).is_some_and(|c| {
                    c.methods
                        .contains_key("IF_SADL_EXIT_CALC_ELEMENT_READ~CALCULATE")
                });
                let (static_ref, meth_name) = if has_intf {
                    (
                        "IF_SADL_EXIT_CALC_ELEMENT_READ",
                        "IF_SADL_EXIT_CALC_ELEMENT_READ~CALCULATE",
                    )
                } else {
                    (calc_cls.as_str(), "CALCULATE")
                };

                let call_res = self.invoke_method(
                    Some(inst_id),
                    &calc_cls,
                    static_ref,
                    meth_name,
                    &call_args,
                    loc,
                );
                let updated = self
                    .frames
                    .last()
                    .and_then(|f| f.get_local(tmp_var).cloned());
                if let Some(f) = self.frames.last_mut() {
                    f.restore_local(tmp_var, saved);
                }
                let _ = call_res?;

                if let Some(AbapValue::Table(calc_tab)) = updated {
                    let owned_fields: Vec<String> = cds_view
                        .virtual_elements
                        .iter()
                        .filter(|ve| ve.calculator_class == calc_cls)
                        .map(|ve| ve.field_name.clone())
                        .collect();
                    for (ridx, calc_row) in calc_tab.rows.iter().enumerate() {
                        if let Some(target_row) = rel.rows.get_mut(ridx) {
                            for fname in &owned_fields {
                                if let Some(val) = calc_row.field(fname)
                                    && let Some(fidx) =
                                        fuzzy_struct_field_index(&rel.row_type, fname)
                                {
                                    let coerced = val
                                        .convert_to(&rel.row_type.fields[fidx].ty)
                                        .unwrap_or_else(|_| val.clone());
                                    target_row.fields[fidx] = coerced;
                                    if let Some(nf) = rel.null_flags.get_mut(ridx)
                                        && fidx < nf.len()
                                    {
                                        nf[fidx] = false;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        })();

        if pushed_host {
            self.frames.pop();
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_hierarchy_traversal(
        &mut self,
        hspec: &CdsHierarchySpec,
        bound_params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
        recursion_depth: usize,
        privileged_access: bool,
    ) -> Result<(RelationResult, Vec<TraversedHierarchyNode>), VmSignal> {
        let src_rel = self.load_sql_source(
            &hspec.source,
            bound_params,
            active_ctes,
            loc,
            recursion_depth,
            privileged_access,
        )?;
        let src_alias = hspec.source.alias.clone();

        // Locate child-to-parent association condition on source view or exposed associations
        let assoc_def = src_rel
            .associations
            .iter()
            .find(|a| a.name == hspec.child_to_parent_assoc)
            .cloned()
            .or_else(|| {
                if let SqlSourceKind::NamedEntity { name, .. } = &hspec.source.kind {
                    self.program.cds_views.get(name).and_then(|sv| {
                        sv.query
                            .associations
                            .iter()
                            .find(|a| a.name == hspec.child_to_parent_assoc)
                            .cloned()
                    })
                } else {
                    None
                }
            });

        let n = src_rel.rows.len();
        let mut parent_of: Vec<Option<usize>> = vec![None; n];
        let mut children_of: Vec<Vec<usize>> = vec![Vec::new(); n];

        if let Some(assoc) = &assoc_def {
            let assoc_name = assoc.name.clone();
            for i in 0..n {
                for j in 0..n {
                    if i == j {
                        continue;
                    }
                    self.consume_fuel(loc)?;
                    let mut sources = HashMap::new();
                    sources.insert(
                        src_alias.clone(),
                        (Rc::clone(&src_rel.row_type), Some(src_rel.rows[i].clone())),
                    );
                    sources.insert(
                        assoc_name.clone(),
                        (Rc::clone(&src_rel.row_type), Some(src_rel.rows[j].clone())),
                    );
                    let pair = JoinedTuple {
                        primary_alias: src_alias.clone(),
                        sources,
                        alias_order: vec![src_alias.clone(), assoc_name.clone()],
                        outer: None,
                    };
                    if self.eval_sql_cond(&assoc.on, &pair, bound_params, active_ctes, loc)? {
                        parent_of[i] = Some(j);
                        children_of[j].push(i);
                        break;
                    }
                }
            }
        }

        // Identify roots
        let mut roots: Vec<usize> = Vec::new();
        if let Some(start_cond) = &hspec.start_where {
            for i in 0..n {
                self.consume_fuel(loc)?;
                let mut sources = HashMap::new();
                sources.insert(
                    src_alias.clone(),
                    (Rc::clone(&src_rel.row_type), Some(src_rel.rows[i].clone())),
                );
                let t = JoinedTuple {
                    primary_alias: src_alias.clone(),
                    sources,
                    alias_order: vec![src_alias.clone()],
                    outer: None,
                };
                if self.eval_sql_cond(start_cond, &t, bound_params, active_ctes, loc)? {
                    roots.push(i);
                }
            }
        } else {
            for (i, p) in parent_of.iter().enumerate() {
                if p.is_none() {
                    roots.push(i);
                }
            }
        }

        // Optional `siblings order by`
        if !hspec.siblings_order_by.is_empty() {
            self.sort_hierarchy_indices(
                &mut roots,
                &src_rel.rows,
                &src_rel.row_type,
                &src_alias,
                &hspec.siblings_order_by,
                bound_params,
                active_ctes,
                loc,
            )?;
            for kids in &mut children_of {
                if kids.len() > 1 {
                    self.sort_hierarchy_indices(
                        kids,
                        &src_rel.rows,
                        &src_rel.row_type,
                        &src_alias,
                        &hspec.siblings_order_by,
                        bound_params,
                        active_ctes,
                        loc,
                    )?;
                }
            }
        }

        // DFS preorder traversal computing SAP HANA hierarchy attributes:
        // `hierarchy_rank`, `hierarchy_level`, `hierarchy_parent_rank`, `hierarchy_tree_size`, `hierarchy_is_orphan`
        fn dfs(
            node: usize,
            level: i32,
            parent_rank: i32,
            is_orphan: i32,
            children_of: &[Vec<usize>],
            path_visited: &mut HashSet<usize>,
            globally_visited: &mut HashSet<usize>,
            out: &mut Vec<TraversedHierarchyNode>,
        ) -> i32 {
            if !path_visited.insert(node) {
                return 0;
            }
            globally_visited.insert(node);
            let my_pos = out.len();
            let my_rank = (my_pos + 1) as i32;
            out.push(TraversedHierarchyNode {
                src_idx: node,
                rank: my_rank,
                level,
                parent_rank,
                tree_size: 1,
                is_orphan,
            });
            let mut subtree = 1i32;
            for &child in &children_of[node] {
                subtree += dfs(
                    child,
                    level + 1,
                    my_rank,
                    0,
                    children_of,
                    path_visited,
                    globally_visited,
                    out,
                );
            }
            out[my_pos].tree_size = subtree;
            path_visited.remove(&node);
            subtree
        }

        let mut traversed: Vec<TraversedHierarchyNode> = Vec::with_capacity(n);
        let mut globally_visited: HashSet<usize> = HashSet::new();
        let mut path_visited: HashSet<usize> = HashSet::new();
        for r in &roots {
            dfs(
                *r,
                1,
                0,
                0,
                &children_of,
                &mut path_visited,
                &mut globally_visited,
                &mut traversed,
            );
        }
        if hspec.orphans_as_root {
            for i in 0..n {
                if !globally_visited.contains(&i) {
                    dfs(
                        i,
                        1,
                        0,
                        1,
                        &children_of,
                        &mut path_visited,
                        &mut globally_visited,
                        &mut traversed,
                    );
                }
            }
        }

        Ok((src_rel, traversed))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_inline_hierarchy(
        &mut self,
        hspec: &CdsHierarchySpec,
        bound_params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
        recursion_depth: usize,
        privileged_access: bool,
    ) -> Result<RelationResult, VmSignal> {
        let (src_rel, traversed) = self.compute_hierarchy_traversal(
            hspec,
            bound_params,
            active_ctes,
            loc,
            recursion_depth,
            privileged_access,
        )?;

        let mut fields = src_rel.row_type.fields.clone();
        let extra_names = [
            "HIERARCHY_RANK",
            "HIERARCHY_LEVEL",
            "HIERARCHY_PARENT_RANK",
            "HIERARCHY_TREE_SIZE",
            "HIERARCHY_IS_ORPHAN",
        ];
        let mut added_extras = Vec::new();
        for ename in extra_names {
            if !fields.iter().any(|f| f.name == ename) {
                fields.push(StructField {
                    name: ename.into(),
                    ty: AbapType::Int4,
                });
                added_extras.push(ename);
            }
        }
        let out_ty = Rc::new(StructType {
            name: Some("HIERARCHY".into()),
            fields,
        });

        let mut out_rows = Vec::with_capacity(traversed.len());
        let mut out_nulls = Vec::with_capacity(traversed.len());
        for tn in traversed {
            self.consume_fuel(loc)?;
            let mut row_vals = src_rel.rows[tn.src_idx].fields.clone();
            let mut row_nulls = src_rel
                .null_flags
                .get(tn.src_idx)
                .cloned()
                .unwrap_or_else(|| vec![false; row_vals.len()]);
            for &ename in &added_extras {
                let v = match ename {
                    "HIERARCHY_RANK" => tn.rank,
                    "HIERARCHY_LEVEL" => tn.level,
                    "HIERARCHY_PARENT_RANK" => tn.parent_rank,
                    "HIERARCHY_TREE_SIZE" => tn.tree_size,
                    "HIERARCHY_IS_ORPHAN" => tn.is_orphan,
                    _ => 0,
                };
                row_vals.push(AbapValue::Int4(v));
                row_nulls.push(false);
            }
            out_rows.push(StructValue {
                ty: Rc::clone(&out_ty),
                fields: row_vals,
            });
            out_nulls.push(row_nulls);
        }

        Ok(RelationResult {
            row_type: out_ty,
            rows: out_rows,
            null_flags: out_nulls,
            associations: src_rel.associations,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_cds_hierarchy(
        &mut self,
        cds_view: &CdsViewDef,
        hspec: &CdsHierarchySpec,
        bound_params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
        recursion_depth: usize,
        privileged_access: bool,
    ) -> Result<RelationResult, VmSignal> {
        let src_alias = hspec.source.alias.clone();
        let (src_rel, traversed) = self.compute_hierarchy_traversal(
            hspec,
            bound_params,
            active_ctes,
            loc,
            recursion_depth,
            privileged_access,
        )?;

        let hnode_st = Rc::new(StructType {
            name: Some("$NODE".into()),
            fields: vec![
                StructField {
                    name: "HIERARCHY_RANK".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "HIERARCHY_LEVEL".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "HIERARCHY_PARENT_RANK".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "HIERARCHY_TREE_SIZE".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "HIERARCHY_IS_ORPHAN".into(),
                    ty: AbapType::Int4,
                },
            ],
        });

        let mut schema_by_alias = HashMap::new();
        schema_by_alias.insert(src_alias.clone(), Rc::clone(&src_rel.row_type));
        schema_by_alias.insert("$NODE".into(), Rc::clone(&hnode_st));

        // Build output StructType matching `cds_view.row_type` (or deriving from projections + 5 hierarchy cols)
        let out_ty = if !cds_view.row_type.fields.is_empty() {
            Rc::clone(&cds_view.row_type)
        } else {
            let base = build_output_struct_type(&cds_view.query, &src_alias, &schema_by_alias);
            let mut fields = base.fields.clone();
            for hf in &hnode_st.fields {
                if !fields.iter().any(|f| f.name == hf.name) {
                    fields.push(hf.clone());
                }
            }
            Rc::new(StructType {
                name: Some(cds_view.name.clone()),
                fields,
            })
        };

        let mut out_rows = Vec::with_capacity(traversed.len());
        let mut out_nulls = Vec::with_capacity(traversed.len());

        for tn in traversed {
            self.consume_fuel(loc)?;
            let hnode_val = StructValue {
                ty: Rc::clone(&hnode_st),
                fields: vec![
                    AbapValue::Int4(tn.rank),
                    AbapValue::Int4(tn.level),
                    AbapValue::Int4(tn.parent_rank),
                    AbapValue::Int4(tn.tree_size),
                    AbapValue::Int4(tn.is_orphan),
                ],
            };
            let mut sources = HashMap::new();
            sources.insert(
                src_alias.clone(),
                (
                    Rc::clone(&src_rel.row_type),
                    Some(src_rel.rows[tn.src_idx].clone()),
                ),
            );
            sources.insert(
                "$NODE".into(),
                (Rc::clone(&hnode_st), Some(hnode_val.clone())),
            );
            let tuple = JoinedTuple {
                primary_alias: src_alias.clone(),
                sources,
                alias_order: vec![src_alias.clone(), "$NODE".into()],
                outer: None,
            };

            let mut row_vals = Vec::with_capacity(out_ty.fields.len());
            let mut row_nulls = Vec::with_capacity(out_ty.fields.len());
            let mut col_idx = 0usize;

            for item in &cds_view.query.projections {
                if let SelectItem::Expr { expr, .. } = item {
                    let (val, is_null) =
                        self.eval_sql_expr(expr, &tuple, bound_params, active_ctes, None, loc)?;
                    let coerced = if let Some(sf) = out_ty.fields.get(col_idx)
                        && sf.ty != AbapType::Any
                    {
                        val.convert_to(&sf.ty).unwrap_or(val)
                    } else {
                        val
                    };
                    row_vals.push(coerced);
                    row_nulls.push(is_null);
                    col_idx += 1;
                }
            }

            // Fill any trailing implicit `HIERARCHY_*` columns present in `out_ty`
            while col_idx < out_ty.fields.len() {
                let fname = &out_ty.fields[col_idx].name;
                let v = hnode_val
                    .get(fname)
                    .cloned()
                    .unwrap_or_else(|| AbapValue::initial_for(&out_ty.fields[col_idx].ty));
                row_vals.push(v);
                row_nulls.push(false);
                col_idx += 1;
            }

            out_rows.push(StructValue {
                ty: Rc::clone(&out_ty),
                fields: row_vals,
            });
            out_nulls.push(row_nulls);
        }

        Ok(RelationResult {
            row_type: out_ty,
            rows: out_rows,
            null_flags: out_nulls,
            associations: Vec::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn sort_hierarchy_indices(
        &mut self,
        indices: &mut Vec<usize>,
        rows: &[StructValue],
        row_type: &Rc<StructType>,
        src_alias: &str,
        order_by: &[OrderByItem],
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let mut keyed: Vec<(Vec<(AbapValue, bool)>, usize)> = Vec::with_capacity(indices.len());
        for &idx in indices.iter() {
            let mut sources = HashMap::new();
            sources.insert(
                src_alias.to_string(),
                (Rc::clone(row_type), Some(rows[idx].clone())),
            );
            let tuple = JoinedTuple {
                primary_alias: src_alias.to_string(),
                sources,
                alias_order: vec![src_alias.to_string()],
                outer: None,
            };
            let mut keys = Vec::with_capacity(order_by.len());
            for ob in order_by {
                let v = self
                    .eval_sql_expr(&ob.expr, &tuple, params, active_ctes, None, loc)?
                    .0;
                keys.push((v, ob.descending));
            }
            keyed.push((keys, idx));
        }
        keyed.sort_by(|(ka, _), (kb, _)| {
            for ((va, desc), (vb, _)) in ka.iter().zip(kb.iter()) {
                let ord = va.abap_cmp(vb);
                if ord != Ordering::Equal {
                    return if *desc { ord.reverse() } else { ord };
                }
            }
            Ordering::Equal
        });
        *indices = keyed.into_iter().map(|(_, i)| i).collect();
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn eval_scalar_projections(
        &mut self,
        plan: &QueryPlan,
        tuples: &[JoinedTuple],
        primary_alias: &str,
        schema_by_alias: &HashMap<String, Rc<StructType>>,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
    ) -> Result<(Rc<StructType>, Vec<StructValue>, Vec<Vec<bool>>), VmSignal> {
        let out_ty = build_output_struct_type(plan, primary_alias, schema_by_alias);

        // Pre-compute any Window Function columns (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LEAD`, `LAG`, `FIRST_VALUE`, `LAST_VALUE`, `NTILE`, `SUM(...) OVER(...)`, etc.)!
        let mut win_specs = Vec::new();
        for item in &plan.projections {
            if let SelectItem::Expr { expr, .. } = item {
                collect_window_specs(expr, &mut win_specs);
            }
        }
        let win_columns = if win_specs.is_empty() || tuples.is_empty() {
            Vec::new()
        } else {
            self.compute_window_columns(&win_specs, tuples, params, active_ctes, loc)?
        };

        let mut out_rows = Vec::with_capacity(tuples.len());
        let mut out_nulls = Vec::with_capacity(tuples.len());

        for (row_idx, tuple) in tuples.iter().enumerate() {
            self.consume_fuel(loc)?;
            let mut row_vals = Vec::with_capacity(out_ty.fields.len());
            let mut row_nulls = Vec::with_capacity(out_ty.fields.len());
            let mut col_idx = 0usize;
            let mut win_cursor = 0usize;

            for item in &plan.projections {
                match item {
                    SelectItem::AllColumns => {
                        if let Some((_, Some(ps_val))) = tuple.sources.get(primary_alias) {
                            let n = ps_val.fields.len();
                            row_vals.extend(ps_val.fields.iter().cloned());
                            row_nulls.extend(std::iter::repeat_n(false, n));
                            col_idx += n;
                        } else if let Some(st) = schema_by_alias.get(primary_alias) {
                            for f in &st.fields {
                                row_vals.push(AbapValue::initial_for(&f.ty));
                                row_nulls.push(true);
                            }
                            col_idx += st.fields.len();
                        }
                    }
                    SelectItem::AllFromAlias(al) => {
                        if let Some((_, Some(s_val))) = tuple.sources.get(al) {
                            let n = s_val.fields.len();
                            row_vals.extend(s_val.fields.iter().cloned());
                            row_nulls.extend(std::iter::repeat_n(false, n));
                            col_idx += n;
                        } else if let Some(st) = schema_by_alias.get(al) {
                            for f in &st.fields {
                                row_vals.push(AbapValue::initial_for(&f.ty));
                                row_nulls.push(true);
                            }
                            col_idx += st.fields.len();
                        }
                    }
                    SelectItem::ExposeAssociation(_) => {}
                    SelectItem::Expr { expr, .. } => {
                        let mut win_state = (&win_columns[..], row_idx, &mut win_cursor);
                        let (val, is_null) = self.eval_sql_expr(
                            expr,
                            tuple,
                            params,
                            active_ctes,
                            Some(&mut win_state),
                            loc,
                        )?;
                        let coerced = if let Some(sf) = out_ty.fields.get(col_idx)
                            && sf.ty != AbapType::Any
                        {
                            val.convert_to(&sf.ty).unwrap_or(val)
                        } else {
                            val
                        };
                        row_vals.push(coerced);
                        row_nulls.push(is_null);
                        col_idx += 1;
                    }
                }
            }

            out_rows.push(StructValue {
                ty: Rc::clone(&out_ty),
                fields: row_vals,
            });
            out_nulls.push(row_nulls);
        }

        Ok((out_ty, out_rows, out_nulls))
    }

    fn compute_window_columns(
        &mut self,
        specs: &[WindowSpec],
        tuples: &[JoinedTuple],
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
    ) -> Result<Vec<Vec<AbapValue>>, VmSignal> {
        let n = tuples.len();
        let mut matrix = Vec::with_capacity(specs.len());

        for spec in specs {
            let mut col = vec![AbapValue::Int4(0); n];
            let mut partitions: Vec<(Vec<AbapValue>, Vec<usize>)> = Vec::new();

            for (idx, t) in tuples.iter().enumerate() {
                let mut pkey = Vec::with_capacity(spec.partition_by.len());
                for pe in &spec.partition_by {
                    pkey.push(self.eval_sql_expr(pe, t, params, active_ctes, None, loc)?.0);
                }
                if let Some((_, bucket)) = partitions
                    .iter_mut()
                    .find(|(ek, _)| ek.iter().zip(&pkey).all(|(a, b)| a.abap_eq(b)))
                {
                    bucket.push(idx);
                } else {
                    partitions.push((pkey, vec![idx]));
                }
            }

            for (_, mut indices) in partitions {
                // Evaluate `ORDER BY` keys per row in this partition
                let mut order_keys_by_pos: Vec<(usize, Vec<(AbapValue, bool)>)> =
                    Vec::with_capacity(indices.len());
                for &orig_i in &indices {
                    let mut okeys = Vec::with_capacity(spec.order_by.len());
                    for ob in &spec.order_by {
                        let kv = self
                            .eval_sql_expr(
                                &ob.expr,
                                &tuples[orig_i],
                                params,
                                active_ctes,
                                None,
                                loc,
                            )?
                            .0;
                        okeys.push((kv, ob.descending));
                    }
                    order_keys_by_pos.push((orig_i, okeys));
                }

                if !spec.order_by.is_empty() {
                    order_keys_by_pos.sort_by(|(_, ka), (_, kb)| {
                        for ((va, desc), (vb, _)) in ka.iter().zip(kb.iter()) {
                            let ord = va.abap_cmp(vb);
                            if ord != Ordering::Equal {
                                return if *desc { ord.reverse() } else { ord };
                            }
                        }
                        Ordering::Equal
                    });
                    indices = order_keys_by_pos.iter().map(|(i, _)| *i).collect();
                }

                let plen = indices.len();
                let has_order = !spec.order_by.is_empty();

                match spec.func {
                    SqlWindowFn::RowNumber => {
                        for (pos, &orig_i) in indices.iter().enumerate() {
                            col[orig_i] = AbapValue::Int4((pos + 1) as i32);
                        }
                    }
                    SqlWindowFn::Rank | SqlWindowFn::DenseRank => {
                        let is_dense = spec.func == SqlWindowFn::DenseRank;
                        let mut cur_rank = 1i32;
                        for pos in 0..order_keys_by_pos.len() {
                            if pos > 0 {
                                let same_peer = order_keys_equal(
                                    &order_keys_by_pos[pos - 1].1,
                                    &order_keys_by_pos[pos].1,
                                );
                                if !same_peer {
                                    cur_rank = if is_dense {
                                        cur_rank + 1
                                    } else {
                                        (pos + 1) as i32
                                    };
                                }
                            }
                            col[order_keys_by_pos[pos].0] = AbapValue::Int4(cur_rank);
                        }
                    }
                    SqlWindowFn::Ntile => {
                        let buckets = if let Some(arg_e) = &spec.arg
                            && let Some(&first_i) = indices.first()
                        {
                            self.eval_sql_expr(
                                arg_e,
                                &tuples[first_i],
                                params,
                                active_ctes,
                                None,
                                loc,
                            )?
                            .0
                            .to_i64()
                            .unwrap_or(1)
                            .max(1) as usize
                        } else {
                            1
                        };
                        let q = plen / buckets;
                        let r = plen % buckets;
                        let large_cutoff = r * (q + 1);
                        for (pos, &orig_i) in indices.iter().enumerate() {
                            let bucket = if pos < large_cutoff {
                                (pos / (q + 1)) + 1
                            } else {
                                r + ((pos - large_cutoff) / q.max(1)) + 1
                            };
                            col[orig_i] = AbapValue::Int4(bucket as i32);
                        }
                    }
                    SqlWindowFn::Lead | SqlWindowFn::Lag => {
                        let is_lead = spec.func == SqlWindowFn::Lead;
                        // Determine sample type for default fallback when out of partition bounds
                        let sample_ty = if let Some(arg_e) = &spec.arg
                            && let Some(&first_i) = indices.first()
                        {
                            self.eval_sql_expr(
                                arg_e,
                                &tuples[first_i],
                                params,
                                active_ctes,
                                None,
                                loc,
                            )?
                            .0
                            .abap_type()
                        } else {
                            AbapType::Int4
                        };
                        for (pos, &orig_i) in indices.iter().enumerate() {
                            let offset = if let Some(off_e) = spec.extra_args.first() {
                                self.eval_sql_expr(
                                    off_e,
                                    &tuples[orig_i],
                                    params,
                                    active_ctes,
                                    None,
                                    loc,
                                )?
                                .0
                                .to_i64()
                                .unwrap_or(1) as isize
                            } else {
                                1isize
                            };
                            let target_pos = if is_lead {
                                pos as isize + offset
                            } else {
                                pos as isize - offset
                            };
                            if target_pos >= 0 && (target_pos as usize) < plen {
                                let tgt_i = indices[target_pos as usize];
                                if let Some(arg_e) = &spec.arg {
                                    col[orig_i] = self
                                        .eval_sql_expr(
                                            arg_e,
                                            &tuples[tgt_i],
                                            params,
                                            active_ctes,
                                            None,
                                            loc,
                                        )?
                                        .0;
                                }
                            } else if let Some(def_e) = spec.extra_args.get(1) {
                                col[orig_i] = self
                                    .eval_sql_expr(
                                        def_e,
                                        &tuples[orig_i],
                                        params,
                                        active_ctes,
                                        None,
                                        loc,
                                    )?
                                    .0;
                            } else {
                                col[orig_i] = AbapValue::initial_for(&sample_ty);
                            }
                        }
                    }
                    SqlWindowFn::FirstValue | SqlWindowFn::LastValue => {
                        let is_first = spec.func == SqlWindowFn::FirstValue;
                        for (pos, &orig_i) in indices.iter().enumerate() {
                            let (fstart, fend) =
                                compute_frame_bounds(pos, plen, spec.frame.as_ref(), has_order);
                            if fstart < fend
                                && let Some(arg_e) = &spec.arg
                            {
                                let pick_pos = if is_first { fstart } else { fend - 1 };
                                let pick_i = indices[pick_pos];
                                col[orig_i] = self
                                    .eval_sql_expr(
                                        arg_e,
                                        &tuples[pick_i],
                                        params,
                                        active_ctes,
                                        None,
                                        loc,
                                    )?
                                    .0;
                            }
                        }
                    }
                    SqlWindowFn::Agg(agg_fn) => {
                        for (pos, &orig_i) in indices.iter().enumerate() {
                            let (fstart, fend) =
                                compute_frame_bounds(pos, plen, spec.frame.as_ref(), has_order);
                            let frame_tuples: Vec<&JoinedTuple> = indices[fstart..fend]
                                .iter()
                                .map(|&ti| &tuples[ti])
                                .collect();
                            let agg_expr = SqlExpr::Aggregate {
                                func: agg_fn,
                                arg: spec.arg.clone().map(Box::new),
                                separator: spec.extra_args.first().cloned().map(Box::new),
                                order_by: Vec::new(),
                            };
                            col[orig_i] = self
                                .eval_group_expr(
                                    &agg_expr,
                                    &frame_tuples,
                                    None,
                                    params,
                                    active_ctes,
                                    loc,
                                )?
                                .0;
                        }
                    }
                }
            }

            matrix.push(col);
        }

        Ok(matrix)
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn eval_grouped_projections(
        &mut self,
        plan: &QueryPlan,
        tuples: &[JoinedTuple],
        primary_alias: &str,
        schema_by_alias: &HashMap<String, Rc<StructType>>,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
    ) -> Result<(Rc<StructType>, Vec<StructValue>, Vec<Vec<bool>>), VmSignal> {
        let out_ty = build_output_struct_type(plan, primary_alias, schema_by_alias);

        let using_grouping_sets = !plan.grouping_sets.is_empty();
        let sets_to_run: Vec<Vec<SqlExpr>> = if using_grouping_sets {
            plan.grouping_sets.clone()
        } else {
            vec![plan.group_by.clone()]
        };

        let mut out_rows = Vec::new();
        let mut out_nulls = Vec::new();

        for active_set in &sets_to_run {
            let mut groups: Vec<(Vec<AbapValue>, Vec<&JoinedTuple>)> = Vec::new();
            if active_set.is_empty() {
                if !tuples.is_empty() || !using_grouping_sets {
                    groups.push((Vec::new(), tuples.iter().collect()));
                }
            } else {
                for t in tuples {
                    let mut gkey = Vec::with_capacity(active_set.len());
                    for ge in active_set {
                        gkey.push(self.eval_sql_expr(ge, t, params, active_ctes, None, loc)?.0);
                    }
                    if let Some((_, bucket)) = groups.iter_mut().find(|(existing_k, _)| {
                        existing_k.iter().zip(&gkey).all(|(a, b)| a.abap_eq(b))
                    }) {
                        bucket.push(t);
                    } else {
                        groups.push((gkey, vec![t]));
                    }
                }
            }

            let active_cols: HashSet<String> = active_set
                .iter()
                .filter_map(infer_default_col_name)
                .collect();
            let active_ref = using_grouping_sets.then_some(&active_cols);

            for (_, group_tuples) in groups {
                if let Some(hcond) = &plan.having
                    && !self.eval_group_cond(
                        hcond,
                        &group_tuples,
                        active_ref,
                        params,
                        active_ctes,
                        loc,
                    )?
                {
                    continue;
                }

                let mut row_vals = Vec::with_capacity(out_ty.fields.len());
                let mut row_nulls = Vec::with_capacity(out_ty.fields.len());
                let mut col_idx = 0usize;
                for item in &plan.projections {
                    if let SelectItem::Expr { expr, .. } = item {
                        let (v, is_null) = self.eval_group_expr(
                            expr,
                            &group_tuples,
                            active_ref,
                            params,
                            active_ctes,
                            loc,
                        )?;
                        let coerced = if let Some(sf) = out_ty.fields.get(col_idx)
                            && sf.ty != AbapType::Any
                        {
                            v.convert_to(&sf.ty).unwrap_or(v)
                        } else {
                            v
                        };
                        row_vals.push(coerced);
                        row_nulls.push(is_null);
                        col_idx += 1;
                    }
                }
                out_rows.push(StructValue {
                    ty: Rc::clone(&out_ty),
                    fields: row_vals,
                });
                out_nulls.push(row_nulls);
            }
        }

        Ok((out_ty, out_rows, out_nulls))
    }

    fn eval_group_cond(
        &mut self,
        cond: &SqlCond,
        group: &[&JoinedTuple],
        active_group_cols: Option<&HashSet<String>>,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
    ) -> Result<bool, VmSignal> {
        match cond {
            SqlCond::True => Ok(true),
            SqlCond::And(a, b) => {
                Ok(
                    self.eval_group_cond(a, group, active_group_cols, params, active_ctes, loc)?
                        && self.eval_group_cond(
                            b,
                            group,
                            active_group_cols,
                            params,
                            active_ctes,
                            loc,
                        )?,
                )
            }
            SqlCond::Or(a, b) => {
                Ok(
                    self.eval_group_cond(a, group, active_group_cols, params, active_ctes, loc)?
                        || self.eval_group_cond(
                            b,
                            group,
                            active_group_cols,
                            params,
                            active_ctes,
                            loc,
                        )?,
                )
            }
            SqlCond::Not(inner) => Ok(!self.eval_group_cond(
                inner,
                group,
                active_group_cols,
                params,
                active_ctes,
                loc,
            )?),
            SqlCond::Compare { op, lhs, rhs } => {
                let (lv, ln) =
                    self.eval_group_expr(lhs, group, active_group_cols, params, active_ctes, loc)?;
                let (rv, rn) =
                    self.eval_group_expr(rhs, group, active_group_cols, params, active_ctes, loc)?;
                if ln || rn {
                    return Ok(false);
                }
                Ok(compare_values(*op, &lv, &rv))
            }
            SqlCond::IsNull { expr, negated } => {
                let (_, is_null) =
                    self.eval_group_expr(expr, group, active_group_cols, params, active_ctes, loc)?;
                Ok(is_null ^ *negated)
            }
            other => {
                if let Some(first) = group.first() {
                    self.eval_sql_cond(other, first, params, active_ctes, loc)
                } else {
                    Ok(false)
                }
            }
        }
    }

    fn eval_group_expr(
        &mut self,
        expr: &SqlExpr,
        group: &[&JoinedTuple],
        active_group_cols: Option<&HashSet<String>>,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
    ) -> Result<(AbapValue, bool), VmSignal> {
        match expr {
            SqlExpr::Aggregate {
                func,
                arg,
                separator,
                order_by,
            } => match func {
                SqlAggFn::Grouping => {
                    let col = arg.as_deref().and_then(infer_default_col_name);
                    let is_subtotal = match (active_group_cols, col) {
                        (Some(active), Some(c)) => !active.contains(&c),
                        (Some(_), None) => true,
                        (None, _) => false,
                    };
                    Ok((AbapValue::Int4(i32::from(is_subtotal)), false))
                }
                SqlAggFn::CountAll => {
                    if let Some(inner) = arg {
                        let mut c = 0i32;
                        for t in group {
                            let (_, is_null) =
                                self.eval_sql_expr(inner, t, params, active_ctes, None, loc)?;
                            if !is_null {
                                c += 1;
                            }
                        }
                        Ok((AbapValue::Int4(c), false))
                    } else {
                        Ok((AbapValue::Int4(group.len() as i32), false))
                    }
                }
                SqlAggFn::CountDistinct => {
                    let Some(inner) = arg else {
                        return Ok((AbapValue::Int4(group.len() as i32), false));
                    };
                    let mut distinct_vals: Vec<AbapValue> = Vec::new();
                    for t in group {
                        let (v, is_null) =
                            self.eval_sql_expr(inner, t, params, active_ctes, None, loc)?;
                        if !is_null && !distinct_vals.iter().any(|ex| ex.abap_eq(&v)) {
                            distinct_vals.push(v);
                        }
                    }
                    Ok((AbapValue::Int4(distinct_vals.len() as i32), false))
                }
                SqlAggFn::Sum => {
                    let Some(inner) = arg else {
                        return Ok((AbapValue::Int4(0), false));
                    };
                    let mut acc: Option<AbapValue> = None;
                    for t in group {
                        let (v, is_null) =
                            self.eval_sql_expr(inner, t, params, active_ctes, None, loc)?;
                        if is_null {
                            continue;
                        }
                        acc = Some(match acc {
                            None => v,
                            Some(cur) => self.eval_sql_binary(BinOp::Add, &cur, &v, loc)?,
                        });
                    }
                    Ok((acc.unwrap_or(AbapValue::Int4(0)), false))
                }
                SqlAggFn::Avg => {
                    let Some(inner) = arg else {
                        return Ok((AbapValue::Packed(PackedDecimal::zero(8, 2)), false));
                    };
                    let mut sum = PackedDecimal::zero(16, 4);
                    let mut count = 0i64;
                    for t in group {
                        let (v, is_null) =
                            self.eval_sql_expr(inner, t, params, active_ctes, None, loc)?;
                        if !is_null && let Ok(pd) = v.to_packed(16, 4) {
                            sum = sum
                                .add_common(pd)
                                .map_err(|e| self.raise_value_error(e, loc))?;
                            count += 1;
                        }
                    }
                    if count == 0 {
                        Ok((AbapValue::Packed(PackedDecimal::zero(8, 2)), false))
                    } else {
                        let den = PackedDecimal::from_i64(count, 16, 0).unwrap();
                        let avg = sum
                            .div_to_scale(den, 2)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        Ok((AbapValue::Packed(avg), false))
                    }
                }
                SqlAggFn::Min | SqlAggFn::Max => {
                    let Some(inner) = arg else {
                        return Ok((AbapValue::Int4(0), false));
                    };
                    let want_max = *func == SqlAggFn::Max;
                    let mut best: Option<AbapValue> = None;
                    for t in group {
                        let (v, is_null) =
                            self.eval_sql_expr(inner, t, params, active_ctes, None, loc)?;
                        if is_null {
                            continue;
                        }
                        best = Some(match best {
                            None => v,
                            Some(cur) => {
                                let ord = v.abap_cmp(&cur);
                                if (want_max && ord.is_gt()) || (!want_max && ord.is_lt()) {
                                    v
                                } else {
                                    cur
                                }
                            }
                        });
                    }
                    Ok((best.unwrap_or(AbapValue::Int4(0)), false))
                }
                SqlAggFn::StringAgg => {
                    let Some(inner) = arg else {
                        return Ok((AbapValue::Str(Rc::from("")), false));
                    };
                    let sep_str = if let Some(sep_expr) = separator {
                        let sep_tuple = group.first().copied();
                        let empty = JoinedTuple::empty();
                        let t = sep_tuple.unwrap_or(&empty);
                        self.eval_sql_expr(sep_expr, t, params, active_ctes, None, loc)?
                            .0
                            .to_abap_string()
                    } else {
                        String::new()
                    };
                    let mut entries: Vec<(Vec<(AbapValue, bool)>, String)> =
                        Vec::with_capacity(group.len());
                    for t in group {
                        let (v, is_null) =
                            self.eval_sql_expr(inner, t, params, active_ctes, None, loc)?;
                        if is_null {
                            continue;
                        }
                        let mut keys = Vec::with_capacity(order_by.len());
                        for ob in order_by {
                            let kv = self
                                .eval_sql_expr(&ob.expr, t, params, active_ctes, None, loc)?
                                .0;
                            keys.push((kv, ob.descending));
                        }
                        entries.push((keys, v.to_abap_string()));
                    }
                    if !order_by.is_empty() {
                        entries.sort_by(|(ka, _), (kb, _)| {
                            for ((va, desc), (vb, _)) in ka.iter().zip(kb.iter()) {
                                let ord = va.abap_cmp(vb);
                                if ord != Ordering::Equal {
                                    return if *desc { ord.reverse() } else { ord };
                                }
                            }
                            Ordering::Equal
                        });
                    }
                    let joined: String = entries
                        .into_iter()
                        .map(|(_, s)| s)
                        .collect::<Vec<_>>()
                        .join(&sep_str);
                    Ok((AbapValue::Str(Rc::from(joined)), false))
                }
            },
            SqlExpr::Binary { op, lhs, rhs } => {
                let (lv, ln) =
                    self.eval_group_expr(lhs, group, active_group_cols, params, active_ctes, loc)?;
                let (rv, rn) =
                    self.eval_group_expr(rhs, group, active_group_cols, params, active_ctes, loc)?;
                if ln || rn {
                    return Ok((AbapValue::Int4(0), true));
                }
                Ok((self.eval_sql_binary(*op, &lv, &rv, loc)?, false))
            }
            SqlExpr::Neg(inner) => {
                let (v, n) = self.eval_group_expr(
                    inner,
                    group,
                    active_group_cols,
                    params,
                    active_ctes,
                    loc,
                )?;
                if n {
                    return Ok((v, true));
                }
                Ok((
                    self.eval_sql_binary(BinOp::Sub, &AbapValue::Int4(0), &v, loc)?,
                    false,
                ))
            }
            SqlExpr::Cast {
                expr: inner,
                target_type,
            } => {
                let (v, n) = self.eval_group_expr(
                    inner,
                    group,
                    active_group_cols,
                    params,
                    active_ctes,
                    loc,
                )?;
                if n {
                    return Ok((AbapValue::initial_for(target_type), true));
                }
                Ok((
                    v.convert_to(target_type)
                        .map_err(|e| self.raise_value_error(e, loc))?,
                    false,
                ))
            }
            SqlExpr::CaseSearched {
                branches,
                else_expr,
            } => {
                for (c, ve) in branches {
                    if self.eval_group_cond(
                        c,
                        group,
                        active_group_cols,
                        params,
                        active_ctes,
                        loc,
                    )? {
                        return self.eval_group_expr(
                            ve,
                            group,
                            active_group_cols,
                            params,
                            active_ctes,
                            loc,
                        );
                    }
                }
                if let Some(ee) = else_expr {
                    self.eval_group_expr(ee, group, active_group_cols, params, active_ctes, loc)
                } else {
                    Ok((AbapValue::Str(Rc::from("")), true))
                }
            }
            SqlExpr::CaseSimple {
                operand,
                branches,
                else_expr,
            } => {
                let (opv, opn) = self.eval_group_expr(
                    operand,
                    group,
                    active_group_cols,
                    params,
                    active_ctes,
                    loc,
                )?;
                if !opn {
                    for (me, ve) in branches {
                        let (mv, mn) = self.eval_group_expr(
                            me,
                            group,
                            active_group_cols,
                            params,
                            active_ctes,
                            loc,
                        )?;
                        if !mn && opv.abap_eq(&mv) {
                            return self.eval_group_expr(
                                ve,
                                group,
                                active_group_cols,
                                params,
                                active_ctes,
                                loc,
                            );
                        }
                    }
                }
                if let Some(ee) = else_expr {
                    self.eval_group_expr(ee, group, active_group_cols, params, active_ctes, loc)
                } else {
                    Ok((AbapValue::Str(Rc::from("")), true))
                }
            }
            SqlExpr::FuncCall { name, args } if name == "COALESCE" => {
                for a in args {
                    let (v, is_null) = self.eval_group_expr(
                        a,
                        group,
                        active_group_cols,
                        params,
                        active_ctes,
                        loc,
                    )?;
                    if !is_null {
                        return Ok((v, false));
                    }
                }
                Ok((AbapValue::Str(Rc::from("")), true))
            }
            SqlExpr::ColumnPath { .. } | SqlExpr::ProjectionRef(_) => {
                if let Some(active) = active_group_cols
                    && let Some(cname) = infer_default_col_name(expr)
                    && !active.contains(&cname)
                {
                    if let Some(first) = group.first() {
                        let (sample, _) =
                            self.eval_sql_expr(expr, first, params, active_ctes, None, loc)?;
                        return Ok((AbapValue::initial_for(&sample.abap_type()), true));
                    }
                    return Ok((AbapValue::Str(Rc::from("")), true));
                }
                if let Some(first) = group.first() {
                    self.eval_sql_expr(expr, first, params, active_ctes, None, loc)
                } else {
                    Ok((AbapValue::Int4(0), false))
                }
            }
            other => {
                if let Some(first) = group.first() {
                    self.eval_sql_expr(other, first, params, active_ctes, None, loc)
                } else {
                    Ok((AbapValue::Int4(0), false))
                }
            }
        }
    }

    fn eval_sql_cond(
        &mut self,
        cond: &SqlCond,
        tuple: &JoinedTuple,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
    ) -> Result<bool, VmSignal> {
        match cond {
            SqlCond::True => Ok(true),
            SqlCond::And(a, b) => Ok(self.eval_sql_cond(a, tuple, params, active_ctes, loc)?
                && self.eval_sql_cond(b, tuple, params, active_ctes, loc)?),
            SqlCond::Or(a, b) => Ok(self.eval_sql_cond(a, tuple, params, active_ctes, loc)?
                || self.eval_sql_cond(b, tuple, params, active_ctes, loc)?),
            SqlCond::Not(inner) => {
                Ok(!self.eval_sql_cond(inner, tuple, params, active_ctes, loc)?)
            }
            SqlCond::IsNull { expr, negated } => {
                let (_, is_null) =
                    self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                Ok(is_null ^ *negated)
            }
            SqlCond::IsInitial { expr, negated } => {
                let (v, _) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                Ok(v.is_initial() ^ *negated)
            }
            SqlCond::Between {
                expr,
                low,
                high,
                negated,
            } => {
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                if vn {
                    return Ok(false);
                }
                let (lv, _) = self.eval_sql_expr(low, tuple, params, active_ctes, None, loc)?;
                let (hv, _) = self.eval_sql_expr(high, tuple, params, active_ctes, None, loc)?;
                let inside = v.abap_cmp(&lv).is_ge() && v.abap_cmp(&hv).is_le();
                Ok(inside ^ *negated)
            }
            SqlCond::Like {
                expr,
                pattern,
                negated,
            } => {
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                if vn {
                    return Ok(false);
                }
                let (pat, _) =
                    self.eval_sql_expr(pattern, tuple, params, active_ctes, None, loc)?;
                let matched = sql_like_match(&v.to_abap_string(), &pat.to_abap_string());
                Ok(matched ^ *negated)
            }
            SqlCond::InList {
                expr,
                values,
                negated,
            } => {
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                if vn {
                    return Ok(false);
                }
                let mut hit = false;
                for item in values {
                    let (iv, _) =
                        self.eval_sql_expr(item, tuple, params, active_ctes, None, loc)?;
                    if v.abap_eq(&iv) {
                        hit = true;
                        break;
                    }
                }
                Ok(hit ^ *negated)
            }
            SqlCond::InRangeTable {
                expr,
                host_table,
                negated,
            } => {
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                if vn {
                    return Ok(false);
                }
                let tab_v = self.eval_expr(host_table, None, loc)?;
                let AbapValue::Table(rc_tab) = tab_v else {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        "`IN @range` requires a RANGE internal table",
                        loc,
                    ));
                };
                Ok(eval_in_range_table(&v, &rc_tab) ^ *negated)
            }
            SqlCond::InSubquery {
                expr,
                subquery,
                negated,
            } => {
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                if vn {
                    return Ok(false);
                }
                let outer_rc = Rc::new(tuple.clone());
                let sub_rel = self.eval_query_plan_ctx(
                    subquery,
                    params,
                    active_ctes,
                    Some(&outer_rc),
                    loc,
                    1,
                    subquery.privileged_access,
                )?;
                let hit = sub_rel
                    .rows
                    .iter()
                    .any(|r| r.fields.first().is_some_and(|fv| v.abap_eq(fv)));
                Ok(hit ^ *negated)
            }
            SqlCond::Exists { subquery, negated } => {
                let outer_rc = Rc::new(tuple.clone());
                let sub_rel = self.eval_query_plan_ctx(
                    subquery,
                    params,
                    active_ctes,
                    Some(&outer_rc),
                    loc,
                    1,
                    subquery.privileged_access,
                )?;
                let non_empty = !sub_rel.rows.is_empty();
                Ok(non_empty ^ *negated)
            }
            SqlCond::Compare { op, lhs, rhs } => {
                let (lv, ln) = self.eval_sql_expr(lhs, tuple, params, active_ctes, None, loc)?;
                let (rv, rn) = self.eval_sql_expr(rhs, tuple, params, active_ctes, None, loc)?;
                if ln || rn {
                    return Ok(false);
                }
                Ok(compare_values(*op, &lv, &rv))
            }
        }
    }

    /// Returns `(AbapValue, is_sql_null)`.
    #[allow(clippy::type_complexity)]
    fn eval_sql_expr(
        &mut self,
        expr: &SqlExpr,
        tuple: &JoinedTuple,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        mut win_state: Option<&mut (&[Vec<AbapValue>], usize, &mut usize)>,
        loc: &SourceLoc,
    ) -> Result<(AbapValue, bool), VmSignal> {
        match expr {
            SqlExpr::Literal(v) => Ok((v.clone(), false)),
            SqlExpr::ColumnPath { segments } => {
                if let Some(found) = tuple.resolve_column(segments) {
                    Ok(found)
                } else {
                    Ok((AbapValue::Str(Rc::from("")), false))
                }
            }
            SqlExpr::ParameterRef(p) => Ok((
                params
                    .get(p)
                    .cloned()
                    .unwrap_or_else(|| AbapValue::Str(Rc::from(""))),
                false,
            )),
            SqlExpr::ProjectionRef(f) => {
                let seg = [PathSegment {
                    name: f.clone(),
                    filter: None,
                    join_kind: None,
                }];
                Ok(tuple
                    .resolve_column(&seg)
                    .unwrap_or_else(|| (AbapValue::Str(Rc::from("")), false)))
            }
            SqlExpr::SessionVar(sv) => {
                let val = match sv.as_str() {
                    "SYSTEM_DATE" => self.sy.get_field("DATUM"),
                    "USER" => AbapValue::Str(Rc::from(self.sy.uname.as_str())),
                    "CLIENT" => self.sy.get_field("MANDT"),
                    "SYSTEM_LANGUAGE" => self.sy.get_field("LANGU"),
                    _ => AbapValue::Str(Rc::from("")),
                };
                Ok((val, false))
            }
            SqlExpr::HostExpr(he) => Ok((self.eval_expr(he, None, loc)?, false)),
            SqlExpr::Neg(inner) => {
                let (v, n) =
                    self.eval_sql_expr(inner, tuple, params, active_ctes, win_state, loc)?;
                if n {
                    return Ok((v, true));
                }
                let neg = self.eval_sql_binary(BinOp::Sub, &AbapValue::Int4(0), &v, loc)?;
                Ok((neg, false))
            }
            SqlExpr::Binary { op, lhs, rhs } => {
                let (lv, ln) = self.eval_sql_expr(
                    lhs,
                    tuple,
                    params,
                    active_ctes,
                    win_state.as_deref_mut(),
                    loc,
                )?;
                let (rv, rn) =
                    self.eval_sql_expr(rhs, tuple, params, active_ctes, win_state, loc)?;
                if ln || rn {
                    return Ok((AbapValue::Int4(0), true));
                }
                Ok((self.eval_sql_binary(*op, &lv, &rv, loc)?, false))
            }
            SqlExpr::Cast {
                expr: inner,
                target_type,
            } => {
                let (v, n) =
                    self.eval_sql_expr(inner, tuple, params, active_ctes, win_state, loc)?;
                if n {
                    return Ok((AbapValue::initial_for(target_type), true));
                }
                let coerced = v
                    .convert_to(target_type)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                Ok((coerced, false))
            }
            SqlExpr::CaseSearched {
                branches,
                else_expr,
            } => {
                for (c, ve) in branches {
                    if self.eval_sql_cond(c, tuple, params, active_ctes, loc)? {
                        return self.eval_sql_expr(ve, tuple, params, active_ctes, win_state, loc);
                    }
                }
                if let Some(ee) = else_expr {
                    self.eval_sql_expr(ee, tuple, params, active_ctes, win_state, loc)
                } else {
                    Ok((AbapValue::Str(Rc::from("")), true))
                }
            }
            SqlExpr::CaseSimple {
                operand,
                branches,
                else_expr,
            } => {
                let (opv, opn) = self.eval_sql_expr(
                    operand,
                    tuple,
                    params,
                    active_ctes,
                    win_state.as_deref_mut(),
                    loc,
                )?;
                if !opn {
                    for (me, ve) in branches {
                        let (mv, mn) = self.eval_sql_expr(
                            me,
                            tuple,
                            params,
                            active_ctes,
                            win_state.as_deref_mut(),
                            loc,
                        )?;
                        if !mn && opv.abap_eq(&mv) {
                            return self.eval_sql_expr(
                                ve,
                                tuple,
                                params,
                                active_ctes,
                                win_state,
                                loc,
                            );
                        }
                    }
                }
                if let Some(ee) = else_expr {
                    self.eval_sql_expr(ee, tuple, params, active_ctes, win_state, loc)
                } else {
                    Ok((AbapValue::Str(Rc::from("")), true))
                }
            }
            SqlExpr::Window { .. } => {
                if let Some((cols, row_i, cursor)) = win_state {
                    let cidx = **cursor;
                    **cursor += 1;
                    if let Some(col) = cols.get(cidx)
                        && let Some(val) = col.get(*row_i)
                    {
                        return Ok((val.clone(), false));
                    }
                }
                Ok((AbapValue::Int4(1), false))
            }
            SqlExpr::FuncCall { name, args } => {
                self.eval_sql_func(name, args, tuple, params, active_ctes, win_state, loc)
            }
            SqlExpr::NamedFuncCall { name, named_args } => {
                self.eval_sql_named_func(name, named_args, tuple, params, active_ctes, loc)
            }
            SqlExpr::Aggregate { .. } => Ok((AbapValue::Int4(0), false)),
        }
    }

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn eval_sql_func(
        &mut self,
        name: &str,
        args: &[SqlExpr],
        tuple: &JoinedTuple,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        mut win_state: Option<&mut (&[Vec<AbapValue>], usize, &mut usize)>,
        loc: &SourceLoc,
    ) -> Result<(AbapValue, bool), VmSignal> {
        if name == "COALESCE" {
            for a in args {
                let (v, is_null) = self.eval_sql_expr(
                    a,
                    tuple,
                    params,
                    active_ctes,
                    win_state.as_deref_mut(),
                    loc,
                )?;
                if !is_null {
                    return Ok((v, false));
                }
            }
            return Ok((AbapValue::Str(Rc::from("")), true));
        }

        if name == "NULLIF" && args.len() >= 2 {
            let (a, an) = self.eval_sql_expr(
                &args[0],
                tuple,
                params,
                active_ctes,
                win_state.as_deref_mut(),
                loc,
            )?;
            if an {
                return Ok((a, true));
            }
            let (b, bn) =
                self.eval_sql_expr(&args[1], tuple, params, active_ctes, win_state, loc)?;
            if !bn && a.abap_eq(&b) {
                return Ok((AbapValue::initial_for(&a.abap_type()), true));
            }
            return Ok((a, false));
        }

        let mut evaled = Vec::with_capacity(args.len());
        for a in args {
            let (v, is_null) =
                self.eval_sql_expr(a, tuple, params, active_ctes, win_state.as_deref_mut(), loc)?;
            if is_null {
                return Ok((AbapValue::Str(Rc::from("")), true));
            }
            evaled.push(v);
        }

        let s0 = || {
            evaled
                .first()
                .map_or_else(String::new, AbapValue::to_abap_string)
        };
        let s1 = || {
            evaled
                .get(1)
                .map_or_else(String::new, AbapValue::to_abap_string)
        };
        let s2 = || {
            evaled
                .get(2)
                .map_or_else(String::new, AbapValue::to_abap_string)
        };

        let val = match name {
            "CONCAT" => AbapValue::Str(Rc::from(format!("{}{}", s0(), s1()))),
            "CONCAT_WITH_SPACE" => {
                let spaces = evaled
                    .get(2)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .clamp(0, 100) as usize;
                let a = s0();
                let b = s1();
                let res = if a.is_empty() {
                    b
                } else if b.is_empty() {
                    a
                } else {
                    format!("{a}{}{b}", " ".repeat(spaces))
                };
                AbapValue::Str(Rc::from(res))
            }
            "UPPER" => AbapValue::Str(Rc::from(s0().to_uppercase())),
            "LOWER" => AbapValue::Str(Rc::from(s0().to_lowercase())),
            "LENGTH" => AbapValue::Int4(s0().chars().count() as i32),
            "TRIM" => AbapValue::Str(Rc::from(s0().trim())),
            "LTRIM" => {
                if evaled.len() >= 2 {
                    let pat: Vec<char> = s1().chars().collect();
                    AbapValue::Str(Rc::from(s0().trim_start_matches(pat.as_slice())))
                } else {
                    AbapValue::Str(Rc::from(s0().trim_start()))
                }
            }
            "RTRIM" => {
                if evaled.len() >= 2 {
                    let pat: Vec<char> = s1().chars().collect();
                    AbapValue::Str(Rc::from(s0().trim_end_matches(pat.as_slice())))
                } else {
                    AbapValue::Str(Rc::from(s0().trim_end()))
                }
            }
            "LEFT" => {
                let n = evaled
                    .get(1)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .max(0) as usize;
                let out: String = s0().chars().take(n).collect();
                AbapValue::Str(Rc::from(out))
            }
            "RIGHT" => {
                let chars: Vec<char> = s0().chars().collect();
                let n = evaled
                    .get(1)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .max(0) as usize;
                let skip = chars.len().saturating_sub(n);
                let out: String = chars[skip..].iter().collect();
                AbapValue::Str(Rc::from(out))
            }
            "LPAD" | "RPAD" => {
                let base: Vec<char> = s0().chars().collect();
                let target_len = evaled
                    .get(1)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .clamp(0, 10_000) as usize;
                let pad_chars: Vec<char> = {
                    let p = s2();
                    if p.is_empty() {
                        vec![' ']
                    } else {
                        p.chars().collect()
                    }
                };
                if base.len() >= target_len {
                    let trunc: String = base[..target_len].iter().collect();
                    AbapValue::Str(Rc::from(trunc))
                } else {
                    let needed = target_len - base.len();
                    let filler: String = (0..needed)
                        .map(|i| pad_chars[i % pad_chars.len()])
                        .collect();
                    let base_s: String = base.into_iter().collect();
                    let combined = if name == "LPAD" {
                        format!("{filler}{base_s}")
                    } else {
                        format!("{base_s}{filler}")
                    };
                    AbapValue::Str(Rc::from(combined))
                }
            }
            "REPLACE" => AbapValue::Str(Rc::from(s0().replace(&s1(), &s2()))),
            "INSTR" => {
                let hay = s0();
                let needle = s1();
                // SQL `INSTR` is 1-based (0 if not found)!
                let pos_1 = if needle.is_empty() {
                    0
                } else {
                    hay.find(&needle)
                        .map_or(0, |b| hay[..b].chars().count() as i32 + 1)
                };
                AbapValue::Int4(pos_1)
            }
            "SUBSTRING" => {
                let chars: Vec<char> = s0().chars().collect();
                let pos_1 = evaled
                    .get(1)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                let len = evaled
                    .get(2)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(chars.len() as i64)
                    .max(0) as usize;
                let start = (pos_1 - 1).min(chars.len());
                let end = (start + len).min(chars.len());
                let sub: String = chars[start..end].iter().collect();
                AbapValue::Str(Rc::from(sub))
            }
            "ABS" => {
                let v = evaled.first().cloned().unwrap_or(AbapValue::Int4(0));
                match v {
                    AbapValue::Packed(mut p) => {
                        p.raw = p.raw.abs();
                        AbapValue::Packed(p)
                    }
                    AbapValue::Int4(n) => AbapValue::Int4(n.abs()),
                    AbapValue::Int8(n) => AbapValue::Int8(n.abs()),
                    other => AbapValue::Float(other.to_f64().unwrap_or(0.0).abs()),
                }
            }
            "SIGN" => {
                let f = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                AbapValue::Int4(if f > 0.0 {
                    1
                } else if f < 0.0 {
                    -1
                } else {
                    0
                })
            }
            "CEIL" => AbapValue::Int8(
                evaled
                    .first()
                    .and_then(|v| v.to_f64().ok())
                    .unwrap_or(0.0)
                    .ceil() as i64,
            ),
            "FLOOR" => AbapValue::Int8(
                evaled
                    .first()
                    .and_then(|v| v.to_f64().ok())
                    .unwrap_or(0.0)
                    .floor() as i64,
            ),
            "ROUND" => {
                let num = evaled.first().cloned().unwrap_or(AbapValue::Int4(0));
                let dec = evaled
                    .get(1)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .clamp(0, 14) as u8;
                let pd = num
                    .to_packed(16, 14)
                    .and_then(|p| p.rescale(16, dec))
                    .map_err(|e| self.raise_value_error(e, loc))?;
                AbapValue::Packed(pd)
            }
            "DIVISION" => {
                let a = evaled
                    .first()
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0))
                    .to_packed(16, 6)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                let b = evaled
                    .get(1)
                    .cloned()
                    .unwrap_or(AbapValue::Int4(1))
                    .to_packed(16, 6)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                let dec = evaled
                    .get(2)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(2)
                    .clamp(0, 14) as u8;
                let q = a
                    .div_to_scale(b, dec)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                AbapValue::Packed(q)
            }
            "DIV" => {
                let a = evaled.first().and_then(|v| v.to_i64().ok()).unwrap_or(0);
                let b = evaled.get(1).and_then(|v| v.to_i64().ok()).unwrap_or(1);
                if b == 0 {
                    return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                }
                AbapValue::Int4((a / b) as i32)
            }
            "MOD" => {
                let a = evaled.first().and_then(|v| v.to_i64().ok()).unwrap_or(0);
                let b = evaled.get(1).and_then(|v| v.to_i64().ok()).unwrap_or(1);
                if b == 0 {
                    return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                }
                AbapValue::Int4((a % b) as i32)
            }
            "DATS_IS_VALID" => {
                let raw = s0();
                let valid = is_valid_dats(&raw);
                AbapValue::Int4(i32::from(valid))
            }
            "TIMS_IS_VALID" => {
                let raw = s0();
                let valid = raw.len() == 6
                    && raw.chars().all(|c| c.is_ascii_digit())
                    && raw[0..2].parse::<u32>().is_ok_and(|h| h < 24)
                    && raw[2..4].parse::<u32>().is_ok_and(|m| m < 60)
                    && raw[4..6].parse::<u32>().is_ok_and(|s| s < 60);
                AbapValue::Int4(i32::from(valid))
            }
            "DATS_DAYS_BETWEEN" => {
                let d1 = evaled
                    .first()
                    .and_then(|v| v.convert_to(&AbapType::Date).ok())
                    .unwrap_or(AbapValue::Date(*b"00000000"));
                let d2 = evaled
                    .get(1)
                    .and_then(|v| v.convert_to(&AbapType::Date).ok())
                    .unwrap_or(AbapValue::Date(*b"00000000"));
                let diff = match (d1, d2) {
                    (AbapValue::Date(a), AbapValue::Date(b)) => {
                        dats_to_abap_int(&b) - dats_to_abap_int(&a)
                    }
                    _ => 0,
                };
                AbapValue::Int4(diff as i32)
            }
            "DATS_ADD_DAYS" => {
                let d1 = evaled
                    .first()
                    .and_then(|v| v.convert_to(&AbapType::Date).ok())
                    .unwrap_or(AbapValue::Date(*b"00000000"));
                let add = evaled.get(1).and_then(|v| v.to_i64().ok()).unwrap_or(0);
                let out = match d1 {
                    AbapValue::Date(a) => abap_int_to_dats(dats_to_abap_int(&a) + add),
                    _ => *b"00000000",
                };
                AbapValue::Date(out)
            }
            "DATS_ADD_MONTHS" => {
                let raw = s0();
                let months = evaled.get(1).and_then(|v| v.to_i64().ok()).unwrap_or(0);
                AbapValue::Date(dats_add_months_bytes(&raw, months))
            }
            "TSTMP_CURRENT_UTCTIMESTAMP" => {
                AbapValue::Str(Rc::from(format!("{}{}", self.sy.datum, self.sy.uzeit)))
            }
            "TSTMP_IS_VALID" => AbapValue::Int4(i32::from(is_valid_tstmp(&s0()))),
            "TSTMP_SECONDS_BETWEEN" => {
                let t1 = parse_utclong_epoch_secs(&s0());
                let t2 = parse_utclong_epoch_secs(&s1());
                AbapValue::Int8((t2 - t1).round() as i64)
            }
            "TSTMP_ADD_SECONDS" => {
                let base = parse_utclong_epoch_secs(&s0());
                let secs = evaled.get(1).and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                AbapValue::Str(Rc::from(format_tstmp_epoch_secs(base + secs)))
            }
            "UTCLONG_CURRENT" => AbapValue::Str(Rc::from(self.sy.format_utclong())),
            "UTCLONG_ADD" => {
                let raw = s0();
                let days = evaled.get(1).and_then(|v| v.to_i64().ok()).unwrap_or(0);
                let hours = evaled.get(2).and_then(|v| v.to_i64().ok()).unwrap_or(0);
                let minutes = evaled.get(3).and_then(|v| v.to_i64().ok()).unwrap_or(0);
                let secs = evaled.get(4).and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                let total_secs = parse_utclong_epoch_secs(&raw)
                    + (days * 86_400 + hours * 3_600 + minutes * 60) as f64
                    + secs;
                AbapValue::Str(Rc::from(format_utclong_epoch_secs(total_secs)))
            }
            "UTCLONG_DIFF" => {
                let high = s0();
                let low = s1();
                let diff = parse_utclong_epoch_secs(&high) - parse_utclong_epoch_secs(&low);
                if diff.fract() == 0.0 {
                    AbapValue::Int8(diff as i64)
                } else {
                    AbapValue::Float(diff)
                }
            }
            "UUID" => AbapValue::XString(self.next_deterministic_uuid_bytes().to_vec()),
            "HEXTOBIN" => eval_hextobin(&s0()),
            "BINTOHEX" => eval_bintohex(evaled.first().unwrap_or(&AbapValue::XString(Vec::new()))),
            _ => AbapValue::Str(Rc::from(s0())),
        };
        Ok((val, false))
    }

    fn eval_sql_named_func(
        &mut self,
        name: &str,
        named_args: &[(String, SqlExpr)],
        tuple: &JoinedTuple,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        loc: &SourceLoc,
    ) -> Result<(AbapValue, bool), VmSignal> {
        let mut map = HashMap::with_capacity(named_args.len());
        for (k, expr) in named_args {
            let (v, is_null) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
            if is_null {
                return Ok((AbapValue::Int4(0), true));
            }
            map.insert(k.to_ascii_uppercase(), v);
        }

        match name {
            "CURRENCY_CONVERSION" => {
                let amount = map
                    .get("AMOUNT")
                    .and_then(|v| v.to_f64().ok())
                    .unwrap_or(0.0);
                let src_curr = map.get("SOURCE_CURRENCY").map_or_else(
                    || "EUR".to_string(),
                    |v| v.to_abap_string().trim().to_ascii_uppercase(),
                );
                let dst_curr = map.get("TARGET_CURRENCY").map_or_else(
                    || "EUR".to_string(),
                    |v| v.to_abap_string().trim().to_ascii_uppercase(),
                );

                let in_eur = amount * fx_rate_to_eur(&src_curr);
                let converted = in_eur / fx_rate_to_eur(&dst_curr);
                let pd = PackedDecimal::parse_str(&format!("{converted:.4}"), 16, 2)
                    .unwrap_or_else(|_| PackedDecimal::zero(16, 2));
                Ok((AbapValue::Packed(pd), false))
            }
            "UNIT_CONVERSION" => {
                let qty = map
                    .get("QUANTITY")
                    .and_then(|v| v.to_f64().ok())
                    .unwrap_or(0.0);
                let src_u = map.get("SOURCE_UNIT").map_or_else(
                    || "KM".to_string(),
                    |v| v.to_abap_string().trim().to_ascii_uppercase(),
                );
                let dst_u = map.get("TARGET_UNIT").map_or_else(
                    || "KM".to_string(),
                    |v| v.to_abap_string().trim().to_ascii_uppercase(),
                );
                let converted = convert_unit_value(qty, &src_u, &dst_u);
                let pd = PackedDecimal::parse_str(&format!("{converted:.4}"), 16, 2)
                    .unwrap_or_else(|_| PackedDecimal::zero(16, 2));
                Ok((AbapValue::Packed(pd), false))
            }
            "DATS_ADD_DAYS" => {
                let d1 = map
                    .get("DATE")
                    .and_then(|v| v.convert_to(&AbapType::Date).ok())
                    .unwrap_or(AbapValue::Date(*b"00000000"));
                let add = map.get("DAYS").and_then(|v| v.to_i64().ok()).unwrap_or(0);
                let out = match d1 {
                    AbapValue::Date(a) => abap_int_to_dats(dats_to_abap_int(&a) + add),
                    _ => *b"00000000",
                };
                Ok((AbapValue::Date(out), false))
            }
            "DATS_DAYS_BETWEEN" => {
                let d1 = map
                    .get("DATE1")
                    .and_then(|v| v.convert_to(&AbapType::Date).ok())
                    .unwrap_or(AbapValue::Date(*b"00000000"));
                let d2 = map
                    .get("DATE2")
                    .and_then(|v| v.convert_to(&AbapType::Date).ok())
                    .unwrap_or(AbapValue::Date(*b"00000000"));
                let diff = match (d1, d2) {
                    (AbapValue::Date(a), AbapValue::Date(b)) => {
                        dats_to_abap_int(&b) - dats_to_abap_int(&a)
                    }
                    _ => 0,
                };
                Ok((AbapValue::Int4(diff as i32), false))
            }
            "TSTMP_IS_VALID" => {
                let raw = map
                    .get("TSTMP")
                    .or_else(|| map.get("VAL"))
                    .map_or_else(String::new, AbapValue::to_abap_string);
                Ok((AbapValue::Int4(i32::from(is_valid_tstmp(&raw))), false))
            }
            "TSTMP_SECONDS_BETWEEN" => {
                let t1 = map
                    .get("TSTMP1")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                let t2 = map
                    .get("TSTMP2")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                let diff = parse_utclong_epoch_secs(&t2) - parse_utclong_epoch_secs(&t1);
                Ok((AbapValue::Int8(diff.round() as i64), false))
            }
            "TSTMP_ADD_SECONDS" => {
                let raw = map
                    .get("TSTMP")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                let secs = map
                    .get("SECONDS")
                    .and_then(|v| v.to_f64().ok())
                    .unwrap_or(0.0);
                let out = format_tstmp_epoch_secs(parse_utclong_epoch_secs(&raw) + secs);
                Ok((AbapValue::Str(Rc::from(out)), false))
            }
            "UTCLONG_ADD" => {
                let raw = map
                    .get("VAL")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                let days = map.get("DAYS").and_then(|v| v.to_i64().ok()).unwrap_or(0);
                let hours = map.get("HOURS").and_then(|v| v.to_i64().ok()).unwrap_or(0);
                let minutes = map
                    .get("MINUTES")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0);
                let secs = map
                    .get("SECONDS")
                    .and_then(|v| v.to_f64().ok())
                    .unwrap_or(0.0);
                let total_secs = parse_utclong_epoch_secs(&raw)
                    + (days * 86_400 + hours * 3_600 + minutes * 60) as f64
                    + secs;
                Ok((
                    AbapValue::Str(Rc::from(format_utclong_epoch_secs(total_secs))),
                    false,
                ))
            }
            "UTCLONG_DIFF" => {
                let high = map
                    .get("HIGH")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                let low = map
                    .get("LOW")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                let diff = parse_utclong_epoch_secs(&high) - parse_utclong_epoch_secs(&low);
                if diff.fract() == 0.0 {
                    Ok((AbapValue::Int8(diff as i64), false))
                } else {
                    Ok((AbapValue::Float(diff), false))
                }
            }
            "HEXTOBIN" => {
                let raw = map
                    .get("VAL")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                Ok((eval_hextobin(&raw), false))
            }
            "BINTOHEX" => {
                let val = map
                    .get("VAL")
                    .cloned()
                    .unwrap_or_else(|| AbapValue::XString(Vec::new()));
                Ok((eval_bintohex(&val), false))
            }
            _ => Ok((AbapValue::Int4(0), false)),
        }
    }

    fn eval_sql_binary(
        &mut self,
        op: BinOp,
        lhs: &AbapValue,
        rhs: &AbapValue,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        if op == BinOp::Concat {
            return Ok(AbapValue::Str(Rc::from(format!(
                "{}{}",
                lhs.to_abap_string(),
                rhs.to_abap_string()
            ))));
        }
        if matches!(lhs, AbapValue::DecFloat(_)) || matches!(rhs, AbapValue::DecFloat(_)) {
            let kind = match (lhs, rhs) {
                (AbapValue::DecFloat(a), AbapValue::DecFloat(b)) => a.kind.common(b.kind),
                (AbapValue::DecFloat(a), _) | (_, AbapValue::DecFloat(a)) => a.kind,
                _ => abap_cloud_value::DecFloatKind::DecFloat34,
            };
            let da = lhs
                .to_decfloat(kind)
                .map_err(|e| self.raise_value_error(e, loc))?;
            let db = rhs
                .to_decfloat(kind)
                .map_err(|e| self.raise_value_error(e, loc))?;
            let r = match op {
                BinOp::Add => da.checked_add(db),
                BinOp::Sub => da.checked_sub(db),
                BinOp::Mul => da.checked_mul(db),
                BinOp::Div => da.checked_div(db),
                _ => Ok(da),
            }
            .map_err(|e| self.raise_value_error(e, loc))?;
            return Ok(AbapValue::DecFloat(r));
        }
        if matches!(lhs, AbapValue::Packed(_))
            || matches!(rhs, AbapValue::Packed(_))
            || op == BinOp::Div
        {
            let da = match lhs {
                AbapValue::Packed(p) => p.decimals,
                _ => 0,
            };
            let db = match rhs {
                AbapValue::Packed(p) => p.decimals,
                _ => 0,
            };
            let pa = lhs
                .to_packed(16, da)
                .map_err(|e| self.raise_value_error(e, loc))?;
            let pb = rhs
                .to_packed(16, db)
                .map_err(|e| self.raise_value_error(e, loc))?;
            let r = match op {
                BinOp::Add => pa.add_common(pb),
                BinOp::Sub => pa.sub_common(pb),
                BinOp::Mul => pa.mul_common(pb),
                BinOp::Div => pa.div_to_scale(pb, da.max(db).max(2)),
                _ => Ok(pa),
            }
            .map_err(|e| self.raise_value_error(e, loc))?;
            return Ok(AbapValue::Packed(r));
        }
        let a = lhs.to_i64().unwrap_or(0);
        let b = rhs.to_i64().unwrap_or(0);
        let res = match op {
            BinOp::Add => a.saturating_add(b),
            BinOp::Sub => a.saturating_sub(b),
            BinOp::Mul => a.saturating_mul(b),
            _ => a,
        };
        if let Ok(v32) = i32::try_from(res) {
            Ok(AbapValue::Int4(v32))
        } else {
            Ok(AbapValue::Int8(res))
        }
    }
}

fn fx_rate_to_eur(curr: &str) -> f64 {
    match curr {
        "EUR" => 1.00,
        "USD" => 0.92,
        "GBP" => 1.17,
        "CHF" => 1.06,
        "SGD" => 0.69,
        "JPY" => 0.0062,
        "CAD" => 0.67,
        "AUD" => 0.60,
        _ => 1.00,
    }
}

fn convert_unit_value(qty: f64, src: &str, dst: &str) -> f64 {
    if src == dst {
        return qty;
    }
    let to_meters = |u: &str| -> Option<f64> {
        match u {
            "MM" => Some(0.001),
            "CM" => Some(0.01),
            "M" => Some(1.0),
            "KM" => Some(1_000.0),
            "IN" => Some(0.0254),
            "FT" => Some(0.3048),
            "MI" => Some(1_609.344),
            _ => None,
        }
    };
    if let (Some(sm), Some(dm)) = (to_meters(src), to_meters(dst)) {
        return qty * sm / dm;
    }
    let to_grams = |u: &str| -> Option<f64> {
        match u {
            "MG" => Some(0.001),
            "G" => Some(1.0),
            "KG" => Some(1_000.0),
            "TO" | "T" => Some(1_000_000.0),
            "OZ" => Some(28.349523125),
            "LB" => Some(453.59237),
            _ => None,
        }
    };
    if let (Some(sg), Some(dg)) = (to_grams(src), to_grams(dst)) {
        return qty * sg / dg;
    }
    let to_milliliters = |u: &str| -> Option<f64> {
        match u {
            "ML" => Some(1.0),
            "CL" => Some(10.0),
            "L" => Some(1_000.0),
            "GAL" => Some(3_785.411784),
            _ => None,
        }
    };
    if let (Some(sv), Some(dv)) = (to_milliliters(src), to_milliliters(dst)) {
        return qty * sv / dv;
    }
    qty
}

fn is_valid_tstmp(raw: &str) -> bool {
    let trimmed = raw.trim();
    let int_part = trimmed.split_once('.').map_or(trimmed, |(a, _)| a);
    if int_part.len() != 14 || !int_part.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    if !is_valid_dats(&int_part[0..8]) {
        return false;
    }
    int_part[8..10].parse::<u32>().is_ok_and(|h| h < 24)
        && int_part[10..12].parse::<u32>().is_ok_and(|m| m < 60)
        && int_part[12..14].parse::<u32>().is_ok_and(|s| s < 60)
}

fn format_tstmp_epoch_secs(total_secs: f64) -> String {
    let whole_secs = total_secs.round() as i64;
    let day_int = whole_secs.div_euclid(86_400);
    let rem = whole_secs.rem_euclid(86_400);
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;
    let dats = abap_int_to_dats(day_int);
    let ds = std::str::from_utf8(&dats).unwrap_or("20261227");
    format!("{ds}{hh:02}{mm:02}{ss:02}")
}

fn eval_hextobin(raw: &str) -> AbapValue {
    let chars: Vec<char> = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let mut bytes = Vec::with_capacity(chars.len().div_ceil(2));
    let mut i = 0;
    while i < chars.len() {
        let hi = chars[i].to_digit(16).unwrap_or(0) as u8;
        let lo = chars.get(i + 1).and_then(|c| c.to_digit(16)).unwrap_or(0) as u8;
        bytes.push((hi << 4) | lo);
        i += 2;
    }
    AbapValue::XString(bytes)
}

fn eval_bintohex(val: &AbapValue) -> AbapValue {
    let bytes = match val {
        AbapValue::XString(b) => b.clone(),
        other => other
            .convert_to(&AbapType::XString)
            .ok()
            .and_then(|v| match v {
                AbapValue::XString(b) => Some(b),
                _ => None,
            })
            .unwrap_or_else(|| other.to_abap_string().into_bytes()),
    };
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02X}"));
    }
    AbapValue::Str(Rc::from(hex))
}

fn is_valid_dats(raw: &str) -> bool {
    if raw.len() != 8 || !raw.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let y: i64 = raw[0..4].parse().unwrap_or(0);
    let m: u32 = raw[4..6].parse().unwrap_or(0);
    let d: u32 = raw[6..8].parse().unwrap_or(0);
    if y < 1 || !(1..=12).contains(&m) || d < 1 {
        return false;
    }
    d <= days_in_month(y, m)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 30,
    }
}

fn dats_add_months_bytes(raw: &str, months: i64) -> [u8; 8] {
    if raw.len() < 8 {
        return *b"00000000";
    }
    let y: i64 = raw[0..4].parse().unwrap_or(2026);
    let m: i64 = raw[4..6].parse().unwrap_or(1);
    let d: u32 = raw[6..8].parse().unwrap_or(1);
    let total_m = y * 12 + (m - 1) + months;
    let ny = total_m.div_euclid(12).clamp(1, 9999);
    let nm = (total_m.rem_euclid(12) + 1) as u32;
    let nd = d.min(days_in_month(ny, nm));
    let s = format!("{ny:04}{nm:02}{nd:02}");
    let mut out = *b"00000000";
    out.copy_from_slice(&s.as_bytes()[0..8]);
    out
}

fn order_keys_equal(a: &[(AbapValue, bool)], b: &[(AbapValue, bool)]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|((va, _), (vb, _))| va.abap_eq(vb))
}

fn compute_frame_bounds(
    pos: usize,
    len: usize,
    frame: Option<&WindowFrame>,
    has_order_by: bool,
) -> (usize, usize) {
    if len == 0 {
        return (0, 0);
    }
    let Some(f) = frame else {
        return if has_order_by { (0, pos + 1) } else { (0, len) };
    };
    let p = pos as isize;
    let n = len as isize;
    let resolve = |b: WindowFrameBound| -> isize {
        match b {
            WindowFrameBound::UnboundedPreceding => 0,
            WindowFrameBound::Preceding(k) => p - k as isize,
            WindowFrameBound::CurrentRow => p,
            WindowFrameBound::Following(k) => p + k as isize,
            WindowFrameBound::UnboundedFollowing => n - 1,
        }
    };
    let s = resolve(f.start).max(0);
    let e = resolve(f.end).min(n - 1);
    if s > e {
        (0, 0)
    } else {
        (s as usize, (e + 1) as usize)
    }
}

fn dedup_struct_rows_with_nulls(
    rows: Vec<StructValue>,
    nulls: Vec<Vec<bool>>,
) -> (Vec<StructValue>, Vec<Vec<bool>>) {
    let mut out_rows: Vec<StructValue> = Vec::with_capacity(rows.len());
    let mut out_nulls: Vec<Vec<bool>> = Vec::with_capacity(rows.len());
    for (idx, r) in rows.into_iter().enumerate() {
        if !out_rows.iter().any(|ex| struct_rows_equal(ex, &r)) {
            let nf = nulls.get(idx).cloned().unwrap_or_default();
            out_rows.push(r);
            out_nulls.push(nf);
        }
    }
    (out_rows, out_nulls)
}

fn collect_window_specs(expr: &SqlExpr, out: &mut Vec<WindowSpec>) {
    match expr {
        SqlExpr::Window {
            func,
            arg,
            extra_args,
            partition_by,
            order_by,
            frame,
        } => {
            out.push(WindowSpec {
                func: *func,
                arg: arg.as_deref().cloned(),
                extra_args: extra_args.clone(),
                partition_by: partition_by.clone(),
                order_by: order_by.clone(),
                frame: *frame,
            });
        }
        SqlExpr::Binary { lhs, rhs, .. } => {
            collect_window_specs(lhs, out);
            collect_window_specs(rhs, out);
        }
        SqlExpr::Neg(inner) | SqlExpr::Cast { expr: inner, .. } => {
            collect_window_specs(inner, out);
        }
        SqlExpr::FuncCall { args, .. } => {
            for a in args {
                collect_window_specs(a, out);
            }
        }
        SqlExpr::CaseSearched {
            branches,
            else_expr,
        } => {
            for (_, v) in branches {
                collect_window_specs(v, out);
            }
            if let Some(e) = else_expr {
                collect_window_specs(e, out);
            }
        }
        SqlExpr::CaseSimple {
            operand,
            branches,
            else_expr,
        } => {
            collect_window_specs(operand, out);
            for (m, v) in branches {
                collect_window_specs(m, out);
                collect_window_specs(v, out);
            }
            if let Some(e) = else_expr {
                collect_window_specs(e, out);
            }
        }
        _ => {}
    }
}

fn build_output_struct_type(
    plan: &QueryPlan,
    primary_alias: &str,
    schema_by_alias: &HashMap<String, Rc<StructType>>,
) -> Rc<StructType> {
    let primary_st = schema_by_alias.get(primary_alias).map(Rc::as_ref);
    let mut fields = Vec::new();

    for item in &plan.projections {
        match item {
            SelectItem::AllColumns => {
                if let Some(ps) = primary_st {
                    fields.extend(ps.fields.iter().cloned());
                }
            }
            SelectItem::AllFromAlias(al) => {
                if let Some(st) = schema_by_alias.get(al) {
                    fields.extend(st.fields.iter().cloned());
                }
            }
            SelectItem::ExposeAssociation(_) => {}
            SelectItem::Expr { expr, alias, .. } => {
                let col_name = alias
                    .clone()
                    .or_else(|| infer_default_col_name(expr))
                    .unwrap_or_else(|| format!("COL_{}", fields.len() + 1));
                let col_ty = abap_cloud_hir::cds_lower::infer_sql_expr_type(
                    expr,
                    primary_st,
                    schema_by_alias,
                    &HashMap::new(),
                );
                fields.push(StructField {
                    name: col_name,
                    ty: col_ty,
                });
            }
        }
    }

    Rc::new(StructType { name: None, fields })
}

fn compare_values(op: BinOp, a: &AbapValue, b: &AbapValue) -> bool {
    match op {
        BinOp::Eq => a.abap_eq(b),
        BinOp::Ne => !a.abap_eq(b),
        BinOp::Lt => a.abap_cmp(b).is_lt(),
        BinOp::Le => a.abap_cmp(b).is_le(),
        BinOp::Gt => a.abap_cmp(b).is_gt(),
        BinOp::Ge => a.abap_cmp(b).is_ge(),
        _ => false,
    }
}

fn struct_rows_equal(a: &StructValue, b: &StructValue) -> bool {
    a.fields.len() == b.fields.len() && a.fields.iter().zip(&b.fields).all(|(x, y)| x.abap_eq(y))
}

fn sql_like_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    like_rec(&t, &p)
}

fn like_rec(t: &[char], p: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    if p[0] == '%' {
        for skip in 0..=t.len() {
            if like_rec(&t[skip..], &p[1..]) {
                return true;
            }
        }
        return false;
    }
    if t.is_empty() {
        return false;
    }
    if p[0] == '_' || p[0] == t[0] {
        return like_rec(&t[1..], &p[1..]);
    }
    false
}

fn select_item_has_agg(item: &SelectItem) -> bool {
    match item {
        SelectItem::Expr { expr, .. } => expr_has_agg(expr),
        _ => false,
    }
}

fn expr_has_agg(expr: &SqlExpr) -> bool {
    match expr {
        SqlExpr::Aggregate { .. } => true,
        SqlExpr::Binary { lhs, rhs, .. } => expr_has_agg(lhs) || expr_has_agg(rhs),
        SqlExpr::Neg(inner) | SqlExpr::Cast { expr: inner, .. } => expr_has_agg(inner),
        SqlExpr::FuncCall { args, .. } => args.iter().any(expr_has_agg),
        SqlExpr::NamedFuncCall { named_args, .. } => {
            named_args.iter().any(|(_, e)| expr_has_agg(e))
        }
        SqlExpr::CaseSearched {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, v)| cond_has_agg(c) || expr_has_agg(v))
                || else_expr.as_deref().is_some_and(expr_has_agg)
        }
        SqlExpr::CaseSimple {
            operand,
            branches,
            else_expr,
        } => {
            expr_has_agg(operand)
                || branches
                    .iter()
                    .any(|(m, v)| expr_has_agg(m) || expr_has_agg(v))
                || else_expr.as_deref().is_some_and(expr_has_agg)
        }
        _ => false,
    }
}

fn cond_has_agg(cond: &SqlCond) -> bool {
    match cond {
        SqlCond::Compare { lhs, rhs, .. } => expr_has_agg(lhs) || expr_has_agg(rhs),
        SqlCond::And(a, b) | SqlCond::Or(a, b) => cond_has_agg(a) || cond_has_agg(b),
        SqlCond::Not(c) => cond_has_agg(c),
        _ => false,
    }
}

fn collect_plan_assoc_refs(
    plan: &QueryPlan,
    assocs: &[CdsAssociation],
    out: &mut Vec<(String, Option<SqlCond>)>,
) {
    let known: HashSet<&str> = assocs.iter().map(|a| a.name.as_str()).collect();
    for item in &plan.projections {
        if let SelectItem::Expr { expr, .. } = item {
            collect_expr_assoc_refs(expr, &known, out);
        }
    }
    if let Some(w) = &plan.where_clause {
        collect_cond_assoc_refs(w, &known, out);
    }
    for g in &plan.group_by {
        collect_expr_assoc_refs(g, &known, out);
    }
    if let Some(h) = &plan.having {
        collect_cond_assoc_refs(h, &known, out);
    }
    for ob in &plan.order_by {
        collect_expr_assoc_refs(&ob.expr, &known, out);
    }
}

fn collect_expr_assoc_refs(
    expr: &SqlExpr,
    known: &HashSet<&str>,
    out: &mut Vec<(String, Option<SqlCond>)>,
) {
    match expr {
        SqlExpr::ColumnPath { segments } => {
            for seg in segments.iter().take(segments.len().saturating_sub(1)) {
                if known.contains(seg.name.as_str()) {
                    out.push((seg.name.clone(), seg.filter.as_deref().cloned()));
                }
            }
        }
        SqlExpr::Binary { lhs, rhs, .. } => {
            collect_expr_assoc_refs(lhs, known, out);
            collect_expr_assoc_refs(rhs, known, out);
        }
        SqlExpr::Neg(inner) | SqlExpr::Cast { expr: inner, .. } => {
            collect_expr_assoc_refs(inner, known, out);
        }
        SqlExpr::FuncCall { args, .. } => {
            for a in args {
                collect_expr_assoc_refs(a, known, out);
            }
        }
        SqlExpr::NamedFuncCall { named_args, .. } => {
            for (_, a) in named_args {
                collect_expr_assoc_refs(a, known, out);
            }
        }
        SqlExpr::Window {
            arg,
            partition_by,
            order_by,
            ..
        } => {
            if let Some(a) = arg {
                collect_expr_assoc_refs(a, known, out);
            }
            for p in partition_by {
                collect_expr_assoc_refs(p, known, out);
            }
            for ob in order_by {
                collect_expr_assoc_refs(&ob.expr, known, out);
            }
        }
        SqlExpr::Aggregate {
            arg,
            separator,
            order_by,
            ..
        } => {
            if let Some(inner) = arg {
                collect_expr_assoc_refs(inner, known, out);
            }
            if let Some(sep) = separator {
                collect_expr_assoc_refs(sep, known, out);
            }
            for ob in order_by {
                collect_expr_assoc_refs(&ob.expr, known, out);
            }
        }
        SqlExpr::CaseSearched {
            branches,
            else_expr,
        } => {
            for (c, v) in branches {
                collect_cond_assoc_refs(c, known, out);
                collect_expr_assoc_refs(v, known, out);
            }
            if let Some(e) = else_expr {
                collect_expr_assoc_refs(e, known, out);
            }
        }
        SqlExpr::CaseSimple {
            operand,
            branches,
            else_expr,
        } => {
            collect_expr_assoc_refs(operand, known, out);
            for (m, v) in branches {
                collect_expr_assoc_refs(m, known, out);
                collect_expr_assoc_refs(v, known, out);
            }
            if let Some(e) = else_expr {
                collect_expr_assoc_refs(e, known, out);
            }
        }
        _ => {}
    }
}

fn collect_cond_assoc_refs(
    cond: &SqlCond,
    known: &HashSet<&str>,
    out: &mut Vec<(String, Option<SqlCond>)>,
) {
    match cond {
        SqlCond::Compare { lhs, rhs, .. } => {
            collect_expr_assoc_refs(lhs, known, out);
            collect_expr_assoc_refs(rhs, known, out);
        }
        SqlCond::Between {
            expr, low, high, ..
        } => {
            collect_expr_assoc_refs(expr, known, out);
            collect_expr_assoc_refs(low, known, out);
            collect_expr_assoc_refs(high, known, out);
        }
        SqlCond::Like { expr, pattern, .. } => {
            collect_expr_assoc_refs(expr, known, out);
            collect_expr_assoc_refs(pattern, known, out);
        }
        SqlCond::InList { expr, values, .. } => {
            collect_expr_assoc_refs(expr, known, out);
            for v in values {
                collect_expr_assoc_refs(v, known, out);
            }
        }
        SqlCond::InRangeTable { expr, .. } | SqlCond::InSubquery { expr, .. } => {
            collect_expr_assoc_refs(expr, known, out);
        }
        SqlCond::IsNull { expr, .. } | SqlCond::IsInitial { expr, .. } => {
            collect_expr_assoc_refs(expr, known, out);
        }
        SqlCond::And(a, b) | SqlCond::Or(a, b) => {
            collect_cond_assoc_refs(a, known, out);
            collect_cond_assoc_refs(b, known, out);
        }
        SqlCond::Not(c) => collect_cond_assoc_refs(c, known, out),
        SqlCond::Exists { .. } | SqlCond::True => {}
    }
}

fn rewrite_projection_refs_in_cond(cond: &SqlCond, proj_map: &HashMap<String, SqlExpr>) -> SqlCond {
    match cond {
        SqlCond::Compare { op, lhs, rhs } => SqlCond::Compare {
            op: *op,
            lhs: rewrite_projection_refs_in_expr(lhs, proj_map),
            rhs: rewrite_projection_refs_in_expr(rhs, proj_map),
        },
        SqlCond::And(a, b) => SqlCond::And(
            Box::new(rewrite_projection_refs_in_cond(a, proj_map)),
            Box::new(rewrite_projection_refs_in_cond(b, proj_map)),
        ),
        SqlCond::Or(a, b) => SqlCond::Or(
            Box::new(rewrite_projection_refs_in_cond(a, proj_map)),
            Box::new(rewrite_projection_refs_in_cond(b, proj_map)),
        ),
        SqlCond::Not(c) => SqlCond::Not(Box::new(rewrite_projection_refs_in_cond(c, proj_map))),
        other => other.clone(),
    }
}

fn rewrite_projection_refs_in_expr(expr: &SqlExpr, proj_map: &HashMap<String, SqlExpr>) -> SqlExpr {
    match expr {
        SqlExpr::ProjectionRef(fname) => {
            proj_map
                .get(fname)
                .cloned()
                .unwrap_or_else(|| SqlExpr::ColumnPath {
                    segments: vec![PathSegment {
                        name: fname.clone(),
                        filter: None,
                        join_kind: None,
                    }],
                })
        }
        other => other.clone(),
    }
}

fn qualify_unqualified_cols_in_cond(cond: &SqlCond, assoc_alias: &str) -> SqlCond {
    match cond {
        SqlCond::Compare { op, lhs, rhs } => SqlCond::Compare {
            op: *op,
            lhs: qualify_expr(lhs, assoc_alias),
            rhs: qualify_expr(rhs, assoc_alias),
        },
        SqlCond::And(a, b) => SqlCond::And(
            Box::new(qualify_unqualified_cols_in_cond(a, assoc_alias)),
            Box::new(qualify_unqualified_cols_in_cond(b, assoc_alias)),
        ),
        SqlCond::Or(a, b) => SqlCond::Or(
            Box::new(qualify_unqualified_cols_in_cond(a, assoc_alias)),
            Box::new(qualify_unqualified_cols_in_cond(b, assoc_alias)),
        ),
        other => other.clone(),
    }
}

fn qualify_expr(expr: &SqlExpr, assoc_alias: &str) -> SqlExpr {
    match expr {
        SqlExpr::ColumnPath { segments } if segments.len() == 1 => SqlExpr::ColumnPath {
            segments: vec![
                PathSegment {
                    name: assoc_alias.to_string(),
                    filter: None,
                    join_kind: None,
                },
                segments[0].clone(),
            ],
        },
        other => other.clone(),
    }
}

const _: Option<&CdsViewDef> = None;
