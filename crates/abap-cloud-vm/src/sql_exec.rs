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

/// SQL 3-valued logic truth value (`TRUE`, `FALSE`, `UNKNOWN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriBool {
    True,
    False,
    Unknown,
}

impl TriBool {
    #[inline]
    fn is_true(self) -> bool {
        self == Self::True
    }

    #[inline]
    fn from_bool(b: bool) -> Self {
        if b { Self::True } else { Self::False }
    }

    #[inline]
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    #[inline]
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    #[inline]
    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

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
    is_cycle: i32,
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
                    .is_true()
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

        // 1. Evaluate primary `FROM` source (pushing outer filter/sort/paging into custom entity providers)
        let prev_offset_consumed = self.rap_query_offset_consumed;
        self.rap_query_offset_consumed = false;
        let base_rel = self.load_sql_source_with_pushdown(
            &plan.from,
            Some(plan),
            params,
            &active_ctes,
            loc,
            recursion_depth,
            privileged,
        )?;
        let provider_consumed_offset = self.rap_query_offset_consumed;
        self.rap_query_offset_consumed = prev_offset_consumed;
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

        // 2. Auto-expand referenced `_Assoc` path expressions (including multi-hop chains,
        //    join-kind attributes `inner:` / `right outer:`, and multiple distinct filters on
        //    the same association) into on-demand joins with collision-free internal aliases!
        let mut effective_joins = plan.joins.clone();
        let existing_aliases: HashSet<String> = std::iter::once(primary_alias.clone())
            .chain(effective_joins.iter().map(|j| j.source.alias.clone()))
            .collect();

        let rewritten_plan_opt = if associations.is_empty() {
            None
        } else {
            let mut expander = AssocExpander::new(
                &self.program.cds_views,
                &primary_alias,
                &associations,
                &projection_expr_map,
                &existing_aliases,
                &mut effective_joins,
            );
            let mut wp = plan.clone();
            expander.rewrite_plan(&mut wp);
            Some(wp)
        };
        let active_plan = rewritten_plan_opt.as_ref().unwrap_or(plan);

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
        let mut alias_order_so_far: Vec<String> = vec![primary_alias.clone()];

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
            if !alias_order_so_far.contains(&r_alias) {
                alias_order_so_far.push(r_alias.clone());
            }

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
                            if self
                                .eval_sql_cond(&join.on, &candidate, params, &active_ctes, loc)?
                                .is_true()
                            {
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
                            if self
                                .eval_sql_cond(&join.on, &candidate, params, &active_ctes, loc)?
                                .is_true()
                            {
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
                                alias_order: alias_order_so_far.clone(),
                                outer: outer_tuple.cloned(),
                            });
                        }
                    }
                }
                JoinKind::FullOuter => {
                    let mut right_matched = vec![false; right_rel.rows.len()];
                    for ltuple in &tuples {
                        let mut matched_any = false;
                        for (r_idx, rrow) in right_rel.rows.iter().enumerate() {
                            self.consume_fuel(loc)?;
                            let mut candidate = ltuple.clone();
                            candidate.sources.insert(
                                r_alias.clone(),
                                (Rc::clone(&right_rel.row_type), Some(rrow.clone())),
                            );
                            candidate.alias_order.push(r_alias.clone());
                            if self
                                .eval_sql_cond(&join.on, &candidate, params, &active_ctes, loc)?
                                .is_true()
                            {
                                matched_any = true;
                                right_matched[r_idx] = true;
                                next_tuples.push(candidate);
                            }
                        }
                        if !matched_any {
                            let mut null_extended = ltuple.clone();
                            null_extended
                                .sources
                                .insert(r_alias.clone(), (Rc::clone(&right_rel.row_type), None));
                            null_extended.alias_order.push(r_alias.clone());
                            next_tuples.push(null_extended);
                        }
                    }
                    for (r_idx, rrow) in right_rel.rows.iter().enumerate() {
                        if !right_matched[r_idx] {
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
                                alias_order: alias_order_so_far.clone(),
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

        // 4. Filter `WHERE` (SQL 3-valued logic: keep row only when condition evaluates to `True`)
        if let Some(wcond) = &active_plan.where_clause {
            let mut filtered = Vec::with_capacity(tuples.len());
            for t in tuples {
                self.consume_fuel(loc)?;
                if self
                    .eval_sql_cond(wcond, &t, params, &active_ctes, loc)?
                    .is_true()
                {
                    filtered.push(t);
                }
            }
            tuples = filtered;
        }

        // 5. Build output `StructType` & exposed associations
        let mut exposed_assocs = Vec::new();
        for item in &active_plan.projections {
            if let SelectItem::ExposeAssociation(aname) = item
                && let Some(a) = associations.iter().find(|x| &x.name == aname)
            {
                exposed_assocs.push(a.clone());
            }
        }

        let has_aggregates = !active_plan.group_by.is_empty()
            || !active_plan.grouping_sets.is_empty()
            || active_plan.projections.iter().any(select_item_has_agg)
            || active_plan.having.as_ref().is_some_and(cond_has_agg);

        let (out_struct_ty, mut out_rows, mut out_nulls) = if has_aggregates {
            self.eval_grouped_projections(
                active_plan,
                &tuples,
                &primary_alias,
                &schema_by_alias,
                params,
                &active_ctes,
                loc,
            )?
        } else {
            self.eval_scalar_projections(
                active_plan,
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
        if active_plan.distinct {
            (out_rows, out_nulls) = dedup_struct_rows_with_nulls(out_rows, out_nulls);
        }

        // 8. `ORDER BY` + `OFFSET` + `UP TO n ROWS`
        let limit_plan_owned;
        let limit_plan = if provider_consumed_offset && active_plan.offset.is_some() {
            let mut cloned = active_plan.clone();
            cloned.offset = None;
            limit_plan_owned = cloned;
            &limit_plan_owned
        } else {
            active_plan
        };
        let (out_rows, out_nulls) = self.apply_order_and_limit(
            limit_plan,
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
        self.load_sql_source_with_pushdown(
            src,
            None,
            outer_params,
            active_ctes,
            loc,
            recursion_depth,
            privileged_access,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn load_sql_source_with_pushdown(
        &mut self,
        src: &SqlSource,
        outer_plan: Option<&QueryPlan>,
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
                                outer_plan,
                                outer_params,
                                active_ctes,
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
                    if !privileged_access {
                        if cds_view.access_control_check
                            == abap_cloud_hir::AccessControlCheck::PrivilegedOnly
                        {
                            rel.rows.clear();
                            rel.null_flags.clear();
                        } else if !cds_view.is_auth_not_required()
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

    #[allow(clippy::too_many_arguments)]
    fn exec_custom_entity_provider(
        &mut self,
        cds_view: &CdsViewDef,
        provider_cls: &str,
        bound_params: &HashMap<String, AbapValue>,
        outer_plan: Option<&QueryPlan>,
        outer_params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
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

            // Extract pushdown paging, filter ranges + SQL string, sort elements, requested elements, and search
            let empty_tuple = JoinedTuple::empty();
            let mut page_size: i64 = 1000;
            let mut offset: i64 = 0;
            let mut filter_ranges_map: Vec<(String, Vec<RapRangeOption>)> = Vec::new();
            let mut filter_sql = String::new();
            let mut sort_elems: Vec<(String, bool)> = Vec::new();
            let mut req_elems: Vec<String> = Vec::new();

            if let Some(op) = outer_plan {
                if let Some(lim_expr) = &op.up_to_rows {
                    let (lv, _) = self.eval_sql_expr(
                        lim_expr,
                        &empty_tuple,
                        outer_params,
                        active_ctes,
                        None,
                        loc,
                    )?;
                    if let Ok(n) = lv.to_i64()
                        && n > 0
                    {
                        page_size = n;
                    }
                }
                if let Some(off_expr) = &op.offset {
                    let (ov, _) = self.eval_sql_expr(
                        off_expr,
                        &empty_tuple,
                        outer_params,
                        active_ctes,
                        None,
                        loc,
                    )?;
                    if let Ok(n) = ov.to_i64()
                        && n >= 0
                    {
                        offset = n;
                    }
                }
                if let Some(wc) = &op.where_clause {
                    let mut grouped: HashMap<String, Vec<(String, String, String, String)>> =
                        HashMap::new();
                    let mut order: Vec<String> = Vec::new();
                    let mut sql_parts = Vec::new();
                    self.extract_rap_filter_pushdown(
                        wc,
                        false,
                        outer_params,
                        active_ctes,
                        &mut grouped,
                        &mut order,
                        &mut sql_parts,
                        loc,
                    )?;
                    for col in order {
                        if let Some(rngs) = grouped.remove(&col) {
                            filter_ranges_map.push((col, rngs));
                        }
                    }
                    filter_sql = sql_parts.join(" AND ");
                }
                for ob in &op.order_by {
                    if let Some(col_name) = sql_expr_column_name(&ob.expr) {
                        sort_elems.push((col_name, ob.descending));
                    }
                }
                for item in &op.projections {
                    match item {
                        SelectItem::AllColumns | SelectItem::AllFromAlias(_) => {
                            for f in &cds_view.row_type.fields {
                                if !req_elems.contains(&f.name) {
                                    req_elems.push(f.name.clone());
                                }
                            }
                        }
                        SelectItem::Expr { expr, alias, .. } => {
                            if let Some(c) = alias.clone().or_else(|| sql_expr_column_name(expr))
                                && !req_elems.contains(&c)
                            {
                                req_elems.push(c);
                            }
                        }
                        SelectItem::ExposeAssociation(_) => {}
                    }
                }
            }

            let filter_ranges_val = build_rap_filter_ranges_value(&filter_ranges_map);
            let sort_elems_val = build_rap_sort_elements_value(&sort_elems);
            let req_elems_val = build_rap_string_table_value(&req_elems);
            let search_expr = self.active_rap_search.clone().unwrap_or_default();

            let mut req_attrs = HashMap::new();
            req_attrs.insert(
                "__ENTITY".into(),
                AbapValue::Str(Rc::from(cds_view.name.as_str())),
            );
            req_attrs.insert("__PAGE_SIZE".into(), AbapValue::Int8(page_size));
            req_attrs.insert("__OFFSET".into(), AbapValue::Int8(offset));
            req_attrs.insert(
                "__PARAMS".into(),
                AbapValue::Table(Rc::new(ItabData::from_rows(param_tt, param_rows))),
            );
            req_attrs.insert("__FILTER_RANGES".into(), filter_ranges_val);
            req_attrs.insert(
                "__FILTER_SQL".into(),
                AbapValue::Str(Rc::from(filter_sql.as_str())),
            );
            req_attrs.insert("__SORT_ELEMENTS".into(), sort_elems_val);
            req_attrs.insert("__REQUESTED_ELEMENTS".into(), req_elems_val);
            req_attrs.insert(
                "__SEARCH_EXPR".into(),
                AbapValue::Str(Rc::from(search_expr.as_str())),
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

    pub(crate) fn try_invoke_rap_query_pushdown(
        &mut self,
        me_id: Option<abap_cloud_value::HeapId>,
        dyn_up: &str,
        m_up: &str,
    ) -> Option<Result<AbapValue, VmSignal>> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match dyn_up {
            "IF_RAP_QUERY_REQUEST" => match method {
                "GET_FILTER" => {
                    let mut attrs = HashMap::new();
                    if let Some(id) = me_id {
                        if let Some(r) = self.get_stdlib_attr(id, "__FILTER_RANGES") {
                            attrs.insert("__FILTER_RANGES".into(), r);
                        }
                        if let Some(s) = self.get_stdlib_attr(id, "__FILTER_SQL") {
                            attrs.insert("__FILTER_SQL".into(), s);
                        }
                    }
                    let fid = self.alloc_stdlib_object("IF_RAP_QUERY_FILTER", attrs);
                    Some(Ok(AbapValue::ObjRef {
                        class_name: "IF_RAP_QUERY_FILTER".into(),
                        target: Some(fid),
                    }))
                }
                "GET_SORT_ELEMENTS" => {
                    let val = me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__SORT_ELEMENTS"))
                        .unwrap_or_else(|| build_rap_sort_elements_value(&[]));
                    Some(Ok(val))
                }
                "GET_REQUESTED_ELEMENTS" => {
                    let val = me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__REQUESTED_ELEMENTS"))
                        .unwrap_or_else(|| build_rap_string_table_value(&[]));
                    Some(Ok(val))
                }
                "GET_SEARCH_EXPRESSION" => {
                    let val = me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__SEARCH_EXPR"))
                        .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                    Some(Ok(val))
                }
                _ => None,
            },
            "IF_RAP_QUERY_FILTER" => match method {
                "GET_AS_RANGES" => {
                    let val = me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__FILTER_RANGES"))
                        .unwrap_or_else(|| build_rap_filter_ranges_value(&[]));
                    Some(Ok(val))
                }
                "GET_AS_SQL_STRING" => {
                    let val = me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__FILTER_SQL"))
                        .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                    Some(Ok(val))
                }
                _ => None,
            },
            "IF_RAP_QUERY_PAGING" => match method {
                "GET_OFFSET" => {
                    self.rap_query_offset_consumed = true;
                    let val = me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__OFFSET"))
                        .unwrap_or(AbapValue::Int8(0));
                    Some(Ok(val))
                }
                _ => None,
            },
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_rap_filter_pushdown(
        &mut self,
        cond: &SqlCond,
        negated: bool,
        params: &HashMap<String, AbapValue>,
        active_ctes: &HashMap<String, RelationResult>,
        grouped: &mut HashMap<String, Vec<(String, String, String, String)>>,
        order: &mut Vec<String>,
        sql_parts: &mut Vec<String>,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let empty = JoinedTuple::empty();
        let mut push_range = |col: String, sign: &str, opt: &str, low: String, high: String| {
            if !grouped.contains_key(&col) {
                order.push(col.clone());
            }
            grouped
                .entry(col)
                .or_default()
                .push((sign.into(), opt.into(), low, high));
        };

        match cond {
            SqlCond::And(a, b) if !negated => {
                self.extract_rap_filter_pushdown(
                    a,
                    false,
                    params,
                    active_ctes,
                    grouped,
                    order,
                    sql_parts,
                    loc,
                )?;
                self.extract_rap_filter_pushdown(
                    b,
                    false,
                    params,
                    active_ctes,
                    grouped,
                    order,
                    sql_parts,
                    loc,
                )?;
            }
            SqlCond::Or(a, b) => {
                let mut lp = Vec::new();
                let mut rp = Vec::new();
                self.extract_rap_filter_pushdown(
                    a,
                    negated,
                    params,
                    active_ctes,
                    grouped,
                    order,
                    &mut lp,
                    loc,
                )?;
                self.extract_rap_filter_pushdown(
                    b,
                    negated,
                    params,
                    active_ctes,
                    grouped,
                    order,
                    &mut rp,
                    loc,
                )?;
                if !lp.is_empty() && !rp.is_empty() {
                    sql_parts.push(format!("( {} OR {} )", lp.join(" AND "), rp.join(" AND ")));
                } else {
                    sql_parts.extend(lp);
                    sql_parts.extend(rp);
                }
            }
            SqlCond::Not(inner) => {
                self.extract_rap_filter_pushdown(
                    inner,
                    !negated,
                    params,
                    active_ctes,
                    grouped,
                    order,
                    sql_parts,
                    loc,
                )?;
            }
            SqlCond::Compare { op, lhs, rhs } => {
                let (col, val_expr, flipped) = if let Some(c) = sql_expr_column_name(lhs) {
                    (c, rhs, false)
                } else if let Some(c) = sql_expr_column_name(rhs) {
                    (c, lhs, true)
                } else {
                    return Ok(());
                };
                let (v, _) =
                    self.eval_sql_expr(val_expr, &empty, params, active_ctes, None, loc)?;
                let val_s = v.to_abap_string();
                let eff_op = if flipped {
                    match op {
                        BinOp::Lt => BinOp::Gt,
                        BinOp::Le => BinOp::Ge,
                        BinOp::Gt => BinOp::Lt,
                        BinOp::Ge => BinOp::Le,
                        other => *other,
                    }
                } else {
                    *op
                };
                let (opt, sql_op) = match (eff_op, negated) {
                    (BinOp::Eq, false) | (BinOp::Ne, true) => ("EQ", "="),
                    (BinOp::Ne, false) | (BinOp::Eq, true) => ("NE", "<>"),
                    (BinOp::Lt, false) | (BinOp::Ge, true) => ("LT", "<"),
                    (BinOp::Le, false) | (BinOp::Gt, true) => ("LE", "<="),
                    (BinOp::Gt, false) | (BinOp::Le, true) => ("GT", ">"),
                    (BinOp::Ge, false) | (BinOp::Lt, true) => ("GE", ">="),
                    _ => return Ok(()),
                };
                let esc = val_s.replace('\'', "''");
                sql_parts.push(format!("{col} {sql_op} '{esc}'"));
                push_range(col, "I", opt, val_s, String::new());
            }
            SqlCond::Between {
                expr,
                low,
                high,
                negated: b_neg,
            } => {
                if let Some(col) = sql_expr_column_name(expr) {
                    let (lv, _) =
                        self.eval_sql_expr(low, &empty, params, active_ctes, None, loc)?;
                    let (hv, _) =
                        self.eval_sql_expr(high, &empty, params, active_ctes, None, loc)?;
                    let ls = lv.to_abap_string();
                    let hs = hv.to_abap_string();
                    let is_not = *b_neg ^ negated;
                    let opt = if is_not { "NB" } else { "BT" };
                    sql_parts.push(format!(
                        "{col} {} '{}' AND '{}'",
                        if is_not { "NOT BETWEEN" } else { "BETWEEN" },
                        ls.replace('\'', "''"),
                        hs.replace('\'', "''")
                    ));
                    push_range(col, "I", opt, ls, hs);
                }
            }
            SqlCond::Like {
                expr,
                pattern,
                negated: l_neg,
            } => {
                if let Some(col) = sql_expr_column_name(expr) {
                    let (pv, _) =
                        self.eval_sql_expr(pattern, &empty, params, active_ctes, None, loc)?;
                    let ps = pv.to_abap_string();
                    let is_not = *l_neg ^ negated;
                    let opt = if is_not { "NP" } else { "CP" };
                    let abap_pat = ps.replace('%', "*").replace('_', "+");
                    sql_parts.push(format!(
                        "{col} {} '{}'",
                        if is_not { "NOT LIKE" } else { "LIKE" },
                        ps.replace('\'', "''")
                    ));
                    push_range(col, "I", opt, abap_pat, String::new());
                }
            }
            SqlCond::InList {
                expr,
                values,
                negated: i_neg,
            } => {
                if let Some(col) = sql_expr_column_name(expr) {
                    let is_not = *i_neg ^ negated;
                    let sign = if is_not { "E" } else { "I" };
                    let mut lits = Vec::new();
                    for ve in values {
                        let (vv, _) =
                            self.eval_sql_expr(ve, &empty, params, active_ctes, None, loc)?;
                        let vs = vv.to_abap_string();
                        lits.push(format!("'{}'", vs.replace('\'', "''")));
                        push_range(col.clone(), sign, "EQ", vs, String::new());
                    }
                    if !lits.is_empty() {
                        sql_parts.push(format!(
                            "{col} {} ( {} )",
                            if is_not { "NOT IN" } else { "IN" },
                            lits.join(", ")
                        ));
                    }
                }
            }
            SqlCond::InRangeTable {
                expr,
                host_table,
                negated: r_neg,
            } => {
                if let Some(col) = sql_expr_column_name(expr)
                    && let AbapValue::Table(rtab) = self.eval_expr(host_table, None, loc)?
                {
                    let is_not = *r_neg ^ negated;
                    for row in &rtab.rows {
                        let raw_sign = row.field("SIGN").map_or_else(
                            || "I".to_string(),
                            |v| v.to_abap_string().trim().to_ascii_uppercase(),
                        );
                        let sign = if is_not {
                            if raw_sign == "E" { "I" } else { "E" }
                        } else if raw_sign == "E" {
                            "E"
                        } else {
                            "I"
                        };
                        let opt = row.field("OPTION").map_or_else(
                            || "EQ".to_string(),
                            |v| v.to_abap_string().trim().to_ascii_uppercase(),
                        );
                        let low = row
                            .field("LOW")
                            .map_or_else(String::new, AbapValue::to_abap_string);
                        let high = row
                            .field("HIGH")
                            .map_or_else(String::new, AbapValue::to_abap_string);
                        push_range(col.clone(), sign, &opt, low.clone(), high.clone());
                        if opt == "EQ" {
                            sql_parts.push(format!(
                                "{col} {} '{}'",
                                if sign == "E" { "<>" } else { "=" },
                                low.replace('\'', "''")
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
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
        let mut parents_of: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut children_of: Vec<Vec<usize>> = vec![Vec::new(); n];

        if let Some(assoc) = &assoc_def {
            let assoc_name = assoc.name.clone();
            for i in 0..n {
                for j in 0..n {
                    if i == j && !hspec.cycles_breakup {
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
                    if self
                        .eval_sql_cond(&assoc.on, &pair, bound_params, active_ctes, loc)?
                        .is_true()
                    {
                        parents_of[i].push(j);
                        children_of[j].push(i);
                        if !hspec.multiple_parents {
                            break;
                        }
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
                if self
                    .eval_sql_cond(start_cond, &t, bound_params, active_ctes, loc)?
                    .is_true()
                {
                    roots.push(i);
                }
            }
        } else {
            for (i, ps) in parents_of.iter().enumerate() {
                if ps.is_empty() {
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
        // `hierarchy_rank`, `hierarchy_level`, `hierarchy_parent_rank`, `hierarchy_tree_size`,
        // `hierarchy_is_orphan`, `hierarchy_is_cycle`
        #[allow(clippy::too_many_arguments)]
        fn dfs(
            node: usize,
            level: i32,
            parent_rank: i32,
            is_orphan: i32,
            spantree: bool,
            cycles_breakup: bool,
            children_of: &[Vec<usize>],
            path_visited: &mut HashSet<usize>,
            globally_visited: &mut HashSet<usize>,
            out: &mut Vec<TraversedHierarchyNode>,
        ) -> i32 {
            if path_visited.contains(&node) {
                if cycles_breakup {
                    let my_rank = (out.len() + 1) as i32;
                    out.push(TraversedHierarchyNode {
                        src_idx: node,
                        rank: my_rank,
                        level,
                        parent_rank,
                        tree_size: 1,
                        is_orphan: 0,
                        is_cycle: 1,
                    });
                    return 1;
                }
                return 0;
            }
            if spantree && globally_visited.contains(&node) {
                return 0;
            }
            path_visited.insert(node);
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
                is_cycle: 0,
            });
            let mut subtree = 1i32;
            for &child in &children_of[node] {
                subtree += dfs(
                    child,
                    level + 1,
                    my_rank,
                    0,
                    spantree,
                    cycles_breakup,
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
                hspec.spantree,
                hspec.cycles_breakup,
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
                        hspec.spantree,
                        hspec.cycles_breakup,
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
            "HIERARCHY_IS_CYCLE",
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
                    "HIERARCHY_IS_CYCLE" => tn.is_cycle,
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
                StructField {
                    name: "HIERARCHY_IS_CYCLE".into(),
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
                    AbapValue::Int4(tn.is_cycle),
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
                    && !self
                        .eval_group_cond(
                            hcond,
                            &group_tuples,
                            active_ref,
                            params,
                            active_ctes,
                            loc,
                        )?
                        .is_true()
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
    ) -> Result<TriBool, VmSignal> {
        match cond {
            SqlCond::True => Ok(TriBool::True),
            SqlCond::PathFilter { cond, .. } => {
                if let Some(inner) = cond {
                    self.eval_group_cond(inner, group, active_group_cols, params, active_ctes, loc)
                } else {
                    Ok(TriBool::True)
                }
            }
            SqlCond::And(a, b) => {
                let la =
                    self.eval_group_cond(a, group, active_group_cols, params, active_ctes, loc)?;
                if la == TriBool::False {
                    return Ok(TriBool::False);
                }
                let lb =
                    self.eval_group_cond(b, group, active_group_cols, params, active_ctes, loc)?;
                Ok(la.and(lb))
            }
            SqlCond::Or(a, b) => {
                let la =
                    self.eval_group_cond(a, group, active_group_cols, params, active_ctes, loc)?;
                if la == TriBool::True {
                    return Ok(TriBool::True);
                }
                let lb =
                    self.eval_group_cond(b, group, active_group_cols, params, active_ctes, loc)?;
                Ok(la.or(lb))
            }
            SqlCond::Not(inner) => Ok(self
                .eval_group_cond(inner, group, active_group_cols, params, active_ctes, loc)?
                .not()),
            SqlCond::Compare { op, lhs, rhs } => {
                let (lv, ln) =
                    self.eval_group_expr(lhs, group, active_group_cols, params, active_ctes, loc)?;
                let (rv, rn) =
                    self.eval_group_expr(rhs, group, active_group_cols, params, active_ctes, loc)?;
                if ln || rn {
                    return Ok(TriBool::Unknown);
                }
                Ok(TriBool::from_bool(compare_values(*op, &lv, &rv)))
            }
            SqlCond::IsNull { expr, negated } => {
                let (_, is_null) =
                    self.eval_group_expr(expr, group, active_group_cols, params, active_ctes, loc)?;
                Ok(TriBool::from_bool(is_null ^ *negated))
            }
            other => {
                if let Some(first) = group.first() {
                    self.eval_sql_cond(other, first, params, active_ctes, loc)
                } else {
                    Ok(TriBool::False)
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
                    match acc {
                        Some(v) => Ok((v, false)),
                        None => Ok((AbapValue::Int4(0), true)),
                    }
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
                        Ok((AbapValue::Packed(PackedDecimal::zero(8, 2)), true))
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
                    match best {
                        Some(v) => Ok((v, false)),
                        None => Ok((AbapValue::Int4(0), true)),
                    }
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
                    if self
                        .eval_group_cond(c, group, active_group_cols, params, active_ctes, loc)?
                        .is_true()
                    {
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
    ) -> Result<TriBool, VmSignal> {
        match cond {
            SqlCond::True => Ok(TriBool::True),
            SqlCond::PathFilter { cond, .. } => {
                if let Some(inner) = cond {
                    self.eval_sql_cond(inner, tuple, params, active_ctes, loc)
                } else {
                    Ok(TriBool::True)
                }
            }
            SqlCond::And(a, b) => {
                let la = self.eval_sql_cond(a, tuple, params, active_ctes, loc)?;
                if la == TriBool::False {
                    return Ok(TriBool::False);
                }
                let lb = self.eval_sql_cond(b, tuple, params, active_ctes, loc)?;
                Ok(la.and(lb))
            }
            SqlCond::Or(a, b) => {
                let la = self.eval_sql_cond(a, tuple, params, active_ctes, loc)?;
                if la == TriBool::True {
                    return Ok(TriBool::True);
                }
                let lb = self.eval_sql_cond(b, tuple, params, active_ctes, loc)?;
                Ok(la.or(lb))
            }
            SqlCond::Not(inner) => Ok(self
                .eval_sql_cond(inner, tuple, params, active_ctes, loc)?
                .not()),
            SqlCond::IsNull { expr, negated } => {
                let (_, is_null) =
                    self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                Ok(TriBool::from_bool(is_null ^ *negated))
            }
            SqlCond::IsInitial { expr, negated } => {
                let (v, is_null) =
                    self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                if is_null {
                    return Ok(TriBool::Unknown);
                }
                Ok(TriBool::from_bool(v.is_initial() ^ *negated))
            }
            SqlCond::Between {
                expr,
                low,
                high,
                negated,
            } => {
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                let (lv, lvn) = self.eval_sql_expr(low, tuple, params, active_ctes, None, loc)?;
                let (hv, hvn) = self.eval_sql_expr(high, tuple, params, active_ctes, None, loc)?;
                let ge = if vn || lvn {
                    TriBool::Unknown
                } else {
                    TriBool::from_bool(v.abap_cmp(&lv).is_ge())
                };
                let le = if vn || hvn {
                    TriBool::Unknown
                } else {
                    TriBool::from_bool(v.abap_cmp(&hv).is_le())
                };
                let inside = ge.and(le);
                Ok(if *negated { inside.not() } else { inside })
            }
            SqlCond::Like {
                expr,
                pattern,
                negated,
            } => {
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                let (pat, pat_n) =
                    self.eval_sql_expr(pattern, tuple, params, active_ctes, None, loc)?;
                if vn || pat_n {
                    return Ok(TriBool::Unknown);
                }
                let matched = sql_like_match(&v.to_abap_string(), &pat.to_abap_string());
                Ok(TriBool::from_bool(matched ^ *negated))
            }
            SqlCond::InList {
                expr,
                values,
                negated,
            } => {
                if values.is_empty() {
                    return Ok(TriBool::from_bool(*negated));
                }
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                if vn {
                    return Ok(TriBool::Unknown);
                }
                let mut hit = false;
                let mut has_null = false;
                for item in values {
                    let (iv, inull) =
                        self.eval_sql_expr(item, tuple, params, active_ctes, None, loc)?;
                    if inull {
                        has_null = true;
                    } else if v.abap_eq(&iv) {
                        hit = true;
                        break;
                    }
                }
                let in_res = if hit {
                    TriBool::True
                } else if has_null {
                    TriBool::Unknown
                } else {
                    TriBool::False
                };
                Ok(if *negated { in_res.not() } else { in_res })
            }
            SqlCond::InRangeTable {
                expr,
                host_table,
                negated,
            } => {
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
                let tab_v = self.eval_expr(host_table, None, loc)?;
                let AbapValue::Table(rc_tab) = tab_v else {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        "`IN @range` requires a RANGE internal table",
                        loc,
                    ));
                };
                if rc_tab.is_empty() {
                    return Ok(TriBool::from_bool(!*negated));
                }
                if vn {
                    return Ok(TriBool::Unknown);
                }
                Ok(TriBool::from_bool(
                    eval_in_range_table(&v, &rc_tab) ^ *negated,
                ))
            }
            SqlCond::InSubquery {
                expr,
                subquery,
                negated,
            } => {
                let (v, vn) = self.eval_sql_expr(expr, tuple, params, active_ctes, None, loc)?;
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
                if sub_rel.rows.is_empty() {
                    return Ok(TriBool::from_bool(*negated));
                }
                if vn {
                    return Ok(TriBool::Unknown);
                }
                let mut hit = false;
                let mut has_null = false;
                for (r_idx, r) in sub_rel.rows.iter().enumerate() {
                    let is_null = sub_rel
                        .null_flags
                        .get(r_idx)
                        .and_then(|nf| nf.first())
                        .copied()
                        .unwrap_or(false);
                    if is_null {
                        has_null = true;
                    } else if r.fields.first().is_some_and(|fv| v.abap_eq(fv)) {
                        hit = true;
                        break;
                    }
                }
                let in_res = if hit {
                    TriBool::True
                } else if has_null {
                    TriBool::Unknown
                } else {
                    TriBool::False
                };
                Ok(if *negated { in_res.not() } else { in_res })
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
                Ok(TriBool::from_bool(non_empty ^ *negated))
            }
            SqlCond::Compare { op, lhs, rhs } => {
                let (lv, ln) = self.eval_sql_expr(lhs, tuple, params, active_ctes, None, loc)?;
                let (rv, rn) = self.eval_sql_expr(rhs, tuple, params, active_ctes, None, loc)?;
                if ln || rn {
                    return Ok(TriBool::Unknown);
                }
                Ok(TriBool::from_bool(compare_values(*op, &lv, &rv)))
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
            SqlExpr::Null => Ok((AbapValue::Str(Rc::from("")), true)),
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
                let val = match sv.to_ascii_uppercase().as_str() {
                    "SYSTEM_DATE" => self.sy.get_field("DATUM"),
                    "USER_DATE" => {
                        if let Some(ud) = &self.user_date {
                            let mut bytes = *b"00000000";
                            for (i, b) in ud.bytes().take(8).enumerate() {
                                bytes[i] = b;
                            }
                            AbapValue::Date(bytes)
                        } else {
                            self.sy.get_field("DATUM")
                        }
                    }
                    "USER_TIMEZONE" => AbapValue::Str(Rc::from(self.user_timezone.as_str())),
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
                    if self
                        .eval_sql_cond(c, tuple, params, active_ctes, loc)?
                        .is_true()
                    {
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
            "INITCAP" => AbapValue::Str(Rc::from(initcap_str(&s0()))),
            "LENGTH" | "CHAR_LENGTH" | "CHARACTER_LENGTH" => {
                AbapValue::Int4(s0().chars().count() as i32)
            }
            "TRIM" | "BTRIM" => {
                if evaled.len() >= 2 {
                    let pat: Vec<char> = s1().chars().collect();
                    AbapValue::Str(Rc::from(s0().trim_matches(pat.as_slice())))
                } else {
                    AbapValue::Str(Rc::from(s0().trim()))
                }
            }
            "REVERSE" => {
                let rev: String = s0().chars().rev().collect();
                AbapValue::Str(Rc::from(rev))
            }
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
            "INSTR" | "LOCATE" => {
                let hay = s0();
                let needle = s1();
                let start_1 = evaled.get(2).and_then(|v| v.to_i64().ok()).unwrap_or(1);
                let occ = evaled
                    .get(3)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                AbapValue::Int4(locate_str(&hay, &needle, start_1, occ))
            }
            "SUBSTRING" | "SUBSTR" => {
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
            "CEIL" | "CEILING" => AbapValue::Int8(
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
            "TRUNC" | "TRUNCATE" => {
                let f = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                let dec = evaled
                    .get(1)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .clamp(0, 14) as i32;
                let factor = 10f64.powi(dec);
                let truncated = (f * factor).trunc() / factor;
                if dec == 0 {
                    AbapValue::Int8(truncated as i64)
                } else {
                    let pd = PackedDecimal::from_f64(truncated, 16, dec as u8)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    AbapValue::Packed(pd)
                }
            }
            "FLTP_TO_DEC" => {
                let num = evaled.first().cloned().unwrap_or(AbapValue::Float(0.0));
                let dec = evaled
                    .get(1)
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(2)
                    .clamp(0, 14) as u8;
                let pd = num
                    .to_packed(16, dec)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                AbapValue::Packed(pd)
            }
            "POWER" => {
                let base = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                let exp = evaled.get(1).and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                let r = base.powf(exp);
                if !r.is_finite() {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        format!("POWER({base}, {exp}) produced non-finite result"),
                        loc,
                    ));
                }
                AbapValue::Float(r)
            }
            "SQRT" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                if x < 0.0 {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        format!("SQRT argument must be non-negative (got {x})"),
                        loc,
                    ));
                }
                AbapValue::Float(x.sqrt())
            }
            "LN" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                if x <= 0.0 {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        format!("LN argument must be positive (got {x})"),
                        loc,
                    ));
                }
                AbapValue::Float(x.ln())
            }
            "LOG10" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                if x <= 0.0 {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        format!("LOG10 argument must be positive (got {x})"),
                        loc,
                    ));
                }
                AbapValue::Float(x.log10())
            }
            "EXP" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                let r = x.exp();
                if !r.is_finite() {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        format!("EXP({x}) overflowed"),
                        loc,
                    ));
                }
                AbapValue::Float(r)
            }
            "SIN" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                AbapValue::Float(x.sin())
            }
            "COS" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                AbapValue::Float(x.cos())
            }
            "TAN" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                AbapValue::Float(x.tan())
            }
            "ASIN" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                if !(-1.0..=1.0).contains(&x) {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        format!("ASIN argument out of [-1, 1] range (got {x})"),
                        loc,
                    ));
                }
                AbapValue::Float(x.asin())
            }
            "ACOS" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                if !(-1.0..=1.0).contains(&x) {
                    return Err(self.raise_system_exception(
                        "CX_SY_OPEN_SQL_DB",
                        format!("ACOS argument out of [-1, 1] range (got {x})"),
                        loc,
                    ));
                }
                AbapValue::Float(x.acos())
            }
            "ATAN" => {
                let x = evaled.first().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                AbapValue::Float(x.atan())
            }
            "GREATEST" => evaled
                .into_iter()
                .max_by(AbapValue::abap_cmp)
                .unwrap_or(AbapValue::Int4(0)),
            "LEAST" => evaled
                .into_iter()
                .min_by(AbapValue::abap_cmp)
                .unwrap_or(AbapValue::Int4(0)),
            "AS_BOOLEAN" => {
                let truthy = match evaled.first() {
                    Some(AbapValue::Bool(b)) => *b,
                    Some(AbapValue::Int4(n)) => *n != 0,
                    Some(AbapValue::Int8(n)) => *n != 0,
                    Some(v) => {
                        let s = v.to_abap_string();
                        let t = s.trim();
                        t.eq_ignore_ascii_case("X") || t.eq_ignore_ascii_case("TRUE") || t == "1"
                    }
                    None => false,
                };
                AbapValue::Bool(truthy)
            }
            "ALLOW_PRECISION_LOSS" => evaled.into_iter().next().unwrap_or(AbapValue::Int4(0)),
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
            "DATS_DAYS_BETWEEN" | "DATN_DAYS_BETWEEN" => {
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
            "DATS_ADD_DAYS" | "DATN_ADD_DAYS" => {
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
            "DATS_ADD_MONTHS" | "DATN_ADD_MONTHS" => {
                let raw = s0();
                let months = evaled.get(1).and_then(|v| v.to_i64().ok()).unwrap_or(0);
                AbapValue::Date(dats_add_months_bytes(&raw, months))
            }
            "DATS_TIMS_TO_TSTMP" => AbapValue::Str(Rc::from(eval_dats_tims_to_tstmp(&s0(), &s1()))),
            "EXTRACT_YEAR" => AbapValue::Int4(extract_date_part(&s0(), 0..4)),
            "EXTRACT_MONTH" => AbapValue::Int4(extract_date_part(&s0(), 4..6)),
            "EXTRACT_DAY" => AbapValue::Int4(extract_date_part(&s0(), 6..8)),
            "EXTRACT_HOUR" => AbapValue::Int4(extract_time_part(&s0(), 0..2)),
            "EXTRACT_MINUTE" => AbapValue::Int4(extract_time_part(&s0(), 2..4)),
            "EXTRACT_SECOND" => AbapValue::Int4(extract_time_part(&s0(), 4..6)),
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
            other => {
                return Err(self.raise_system_exception(
                    "CX_SY_OPEN_SQL_DB",
                    format!("Unsupported SQL scalar function `{other}`"),
                    loc,
                ));
            }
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
            "DECIMAL_SHIFT" => {
                let err_mode = map.get("ERROR_HANDLING").map_or_else(
                    || "FAIL_ON_ERROR".to_string(),
                    |v| v.to_abap_string().trim().to_ascii_uppercase(),
                );
                let curr = map.get("CURRENCY").map_or_else(String::new, |v| {
                    v.to_abap_string().trim().to_ascii_uppercase()
                });
                let Some(amount_val) = map.get("AMOUNT") else {
                    return match err_mode.as_str() {
                        "SET_TO_NULL" => Ok((AbapValue::Packed(PackedDecimal::zero(16, 2)), true)),
                        "KEEP_UNCONVERTED" => {
                            Ok((AbapValue::Packed(PackedDecimal::zero(16, 2)), false))
                        }
                        _ => Err(self.raise_system_exception(
                            "CX_SY_OPEN_SQL_DB",
                            "DECIMAL_SHIFT requires `amount => ...` argument",
                            loc,
                        )),
                    };
                };
                if curr.is_empty() {
                    return match err_mode.as_str() {
                        "SET_TO_NULL" => Ok((AbapValue::Packed(PackedDecimal::zero(16, 2)), true)),
                        "KEEP_UNCONVERTED" => Ok((amount_val.clone(), false)),
                        _ => Err(self.raise_system_exception(
                            "CX_SY_OPEN_SQL_DB",
                            "DECIMAL_SHIFT requires non-empty `currency => ...` argument",
                            loc,
                        )),
                    };
                }
                let src_dec = match amount_val {
                    AbapValue::Packed(p) => p.decimals.max(2),
                    _ => 2,
                };
                let pa = match amount_val.to_packed(16, src_dec) {
                    Ok(p) => p,
                    Err(e) => {
                        return match err_mode.as_str() {
                            "SET_TO_NULL" => {
                                Ok((AbapValue::Packed(PackedDecimal::zero(16, 2)), true))
                            }
                            "KEEP_UNCONVERTED" => Ok((amount_val.clone(), false)),
                            _ => Err(self.raise_value_error(e, loc)),
                        };
                    }
                };
                let target_dec = currency_minor_units(&curr);
                // Relative to standard 2-decimal CURR storage: amount * 10^(2 - target_dec).
                // Since `pa` represents `pa.raw * 10^(-pa.decimals)` with `pa.decimals >= 2`,
                // shifting by `2 - target_dec` changes the scale to `pa.decimals + target_dec - 2`.
                let shifted_dec = (i32::from(pa.decimals) + i32::from(target_dec) - 2).max(0) as u8;
                let pd = if shifted_dec <= 14 {
                    PackedDecimal::from_scaled(pa.raw, 16, shifted_dec)
                } else {
                    PackedDecimal::from_scaled(pa.raw, 16, 14)
                }
                .map_err(|e| self.raise_value_error(e, loc))?;
                Ok((AbapValue::Packed(pd), false))
            }
            "DATS_ADD_MONTHS" => {
                let raw = map
                    .get("DATE")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                let months = map.get("MONTHS").and_then(|v| v.to_i64().ok()).unwrap_or(0);
                Ok((AbapValue::Date(dats_add_months_bytes(&raw, months)), false))
            }
            "DATS_IS_VALID" => {
                let raw = map
                    .get("DATE")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                Ok((AbapValue::Int4(i32::from(is_valid_dats(&raw))), false))
            }
            "TIMS_IS_VALID" => {
                let raw = map
                    .get("TIME")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                let valid = raw.len() == 6
                    && raw.chars().all(|c| c.is_ascii_digit())
                    && raw[0..2].parse::<u32>().is_ok_and(|h| h < 24)
                    && raw[2..4].parse::<u32>().is_ok_and(|m| m < 60)
                    && raw[4..6].parse::<u32>().is_ok_and(|s| s < 60);
                Ok((AbapValue::Int4(i32::from(valid)), false))
            }
            "DATS_TIMS_TO_TSTMP" => {
                let d = map
                    .get("DATE")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                let t = map
                    .get("TIME")
                    .map_or_else(String::new, AbapValue::to_abap_string);
                Ok((
                    AbapValue::Str(Rc::from(eval_dats_tims_to_tstmp(&d, &t))),
                    false,
                ))
            }
            "BINTOHEX" => {
                let val = map
                    .get("VAL")
                    .cloned()
                    .unwrap_or_else(|| AbapValue::XString(Vec::new()));
                Ok((eval_bintohex(&val), false))
            }
            other => Err(self.raise_system_exception(
                "CX_SY_OPEN_SQL_DB",
                format!("Unsupported named SQL function `{other}`"),
                loc,
            )),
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

fn currency_minor_units(curr_upper: &str) -> u8 {
    match curr_upper {
        "JPY" | "KRW" | "VND" | "HUF" | "CLP" | "PYG" | "RWF" | "UGX" | "XAF" | "XOF" => 0,
        "KWD" | "BHD" | "OMR" | "JOD" | "TND" | "IQD" | "LYD" => 3,
        _ => 2,
    }
}

fn initcap_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut start_of_word = true;
    for ch in s.chars() {
        if ch.is_alphanumeric() {
            if start_of_word {
                for up in ch.to_uppercase() {
                    out.push(up);
                }
                start_of_word = false;
            } else {
                for lo in ch.to_lowercase() {
                    out.push(lo);
                }
            }
        } else {
            out.push(ch);
            start_of_word = true;
        }
    }
    out
}

fn locate_str(hay: &str, needle: &str, start_1: i64, occurrence: usize) -> i32 {
    if needle.is_empty() {
        return 0;
    }
    let hay_chars: Vec<char> = hay.chars().collect();
    let needle_chars: Vec<char> = needle.chars().collect();
    if needle_chars.len() > hay_chars.len() {
        return 0;
    }
    if start_1 < 0 {
        // Negative start searches backwards from end (HANA LOCATE/INSTR semantics)
        let from_end = (-start_1) as usize;
        if from_end > hay_chars.len() {
            return 0;
        }
        let max_start = (hay_chars.len() - from_end).min(hay_chars.len() - needle_chars.len());
        let mut found = 0usize;
        for idx in (0..=max_start).rev() {
            if hay_chars[idx..idx + needle_chars.len()] == needle_chars[..] {
                found += 1;
                if found == occurrence {
                    return (idx + 1) as i32;
                }
            }
        }
        return 0;
    }
    let start_idx = (start_1.max(1) as usize) - 1;
    if start_idx + needle_chars.len() > hay_chars.len() {
        return 0;
    }
    let mut found = 0usize;
    for idx in start_idx..=(hay_chars.len() - needle_chars.len()) {
        if hay_chars[idx..idx + needle_chars.len()] == needle_chars[..] {
            found += 1;
            if found == occurrence {
                return (idx + 1) as i32;
            }
        }
    }
    0
}

fn eval_dats_tims_to_tstmp(dats_raw: &str, tims_raw: &str) -> String {
    let d: String = dats_raw
        .trim()
        .chars()
        .filter(char::is_ascii_digit)
        .take(8)
        .collect();
    let t: String = tims_raw
        .trim()
        .chars()
        .filter(char::is_ascii_digit)
        .take(6)
        .collect();
    let d_pad = if d.len() == 8 {
        d
    } else {
        "00000000".to_string()
    };
    let t_pad = if t.len() == 6 {
        t
    } else {
        "000000".to_string()
    };
    format!("{d_pad}{t_pad}")
}

fn extract_date_part(raw: &str, range: std::ops::Range<usize>) -> i32 {
    let digits: String = raw.trim().chars().filter(char::is_ascii_digit).collect();
    digits
        .get(range)
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0)
}

fn extract_time_part(raw: &str, range: std::ops::Range<usize>) -> i32 {
    let digits: String = raw.trim().chars().filter(char::is_ascii_digit).collect();
    // Support both `HHMMSS` (6 digits) and `YYYYMMDDHHMMSS` (14 digits)
    let slice = if digits.len() >= 14 {
        &digits[8..14]
    } else {
        digits.as_str()
    };
    slice
        .get(range)
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0)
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
                let col_ty = infer_vm_sql_expr_type(expr, primary_st, schema_by_alias);
                fields.push(StructField {
                    name: col_name,
                    ty: col_ty,
                });
            }
        }
    }

    Rc::new(StructType { name: None, fields })
}

fn infer_vm_sql_expr_type(
    expr: &SqlExpr,
    primary_st: Option<&StructType>,
    schema_by_alias: &HashMap<String, Rc<StructType>>,
) -> AbapType {
    match expr {
        SqlExpr::NamedFuncCall { name, .. } if name.eq_ignore_ascii_case("DECIMAL_SHIFT") => {
            AbapType::Any
        }
        SqlExpr::FuncCall { name, args } => match name.to_ascii_uppercase().as_str() {
            "COALESCE" => args.first().map_or(AbapType::String, |a| {
                infer_vm_sql_expr_type(a, primary_st, schema_by_alias)
            }),
            "POWER" | "SQRT" | "LN" | "LOG10" | "EXP" | "SIN" | "COS" | "TAN" | "ASIN" | "ACOS"
            | "ATAN" => AbapType::Float,
            "LOCATE" | "CHAR_LENGTH" | "CHARACTER_LENGTH" | "EXTRACT_YEAR" | "EXTRACT_MONTH"
            | "EXTRACT_DAY" | "EXTRACT_HOUR" | "EXTRACT_MINUTE" | "EXTRACT_SECOND" => {
                AbapType::Int4
            }
            "AS_BOOLEAN" => AbapType::Bool,
            "FLTP_TO_DEC"
            | "TRUNC"
            | "TRUNCATE"
            | "GREATEST"
            | "LEAST"
            | "ALLOW_PRECISION_LOSS" => AbapType::Any,
            _ => abap_cloud_hir::cds_lower::infer_sql_expr_type(
                expr,
                primary_st,
                schema_by_alias,
                &HashMap::new(),
            ),
        },
        _ => abap_cloud_hir::cds_lower::infer_sql_expr_type(
            expr,
            primary_st,
            schema_by_alias,
            &HashMap::new(),
        ),
    }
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

fn segment_canonical_key(seg: &PathSegment) -> String {
    let jk = match seg.join_kind() {
        None => "D",
        Some(JoinKind::LeftOuter) => "LO",
        Some(JoinKind::Inner) => "IN",
        Some(JoinKind::RightOuter) => "RO",
        Some(JoinKind::FullOuter) => "FO",
        Some(JoinKind::Cross) => "CR",
    };
    let fk = match seg.filter_cond() {
        None => String::new(),
        Some(c) => format!("{c:?}"),
    };
    format!("{}|{}|{}", seg.name, jk, fk)
}

fn resolve_view_assocs(
    cds_views: &HashMap<String, CdsViewDef>,
    entity_name: &str,
) -> Vec<CdsAssociation> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = entity_name.to_ascii_uppercase();
    while visited.insert(cur.clone()) {
        let Some(view) = cds_views.get(&cur) else {
            break;
        };
        for a in &view.query.associations {
            if !out.iter().any(|x: &CdsAssociation| x.name == a.name) {
                out.push(a.clone());
            }
        }
        if let SqlSourceKind::NamedEntity { name, .. } = &view.query.from.kind {
            cur = name.to_ascii_uppercase();
        } else {
            break;
        }
    }
    out
}

struct AssocExpander<'a> {
    cds_views: &'a HashMap<String, CdsViewDef>,
    primary_alias: &'a str,
    root_assocs: &'a [CdsAssociation],
    root_proj_map: &'a HashMap<String, SqlExpr>,
    used_aliases: HashSet<String>,
    /// `(parent_alias, segment_canonical_key) -> (internal_alias, target_entity)`
    injected: HashMap<(String, String), (String, String)>,
    next_id: usize,
    effective_joins: &'a mut Vec<SqlJoin>,
}

impl<'a> AssocExpander<'a> {
    fn new(
        cds_views: &'a HashMap<String, CdsViewDef>,
        primary_alias: &'a str,
        root_assocs: &'a [CdsAssociation],
        root_proj_map: &'a HashMap<String, SqlExpr>,
        existing_aliases: &HashSet<String>,
        effective_joins: &'a mut Vec<SqlJoin>,
    ) -> Self {
        Self {
            cds_views,
            primary_alias,
            root_assocs,
            root_proj_map,
            used_aliases: existing_aliases.clone(),
            injected: HashMap::new(),
            next_id: 0,
            effective_joins,
        }
    }

    fn alloc_alias(&mut self, assoc_name: &str, prefer_bare: bool) -> String {
        if prefer_bare && !self.used_aliases.contains(assoc_name) {
            self.used_aliases.insert(assoc_name.to_string());
            return assoc_name.to_string();
        }
        loop {
            let cand = format!("__ASSOC_{}_{}", assoc_name, self.next_id);
            self.next_id += 1;
            if self.used_aliases.insert(cand.clone()) {
                return cand;
            }
        }
    }

    fn rewrite_plan(&mut self, plan: &mut QueryPlan) {
        for item in &mut plan.projections {
            if let SelectItem::Expr { expr, .. } = item {
                self.rewrite_expr(expr);
            }
        }
        if let Some(w) = &mut plan.where_clause {
            self.rewrite_cond(w);
        }
        for g in &mut plan.group_by {
            self.rewrite_expr(g);
        }
        for gs in &mut plan.grouping_sets {
            for e in gs {
                self.rewrite_expr(e);
            }
        }
        if let Some(h) = &mut plan.having {
            self.rewrite_cond(h);
        }
        for ob in &mut plan.order_by {
            self.rewrite_expr(&mut ob.expr);
        }
    }

    fn rewrite_expr(&mut self, expr: &mut SqlExpr) {
        match expr {
            SqlExpr::ColumnPath { segments } => self.rewrite_column_path(segments),
            SqlExpr::Binary { lhs, rhs, .. } => {
                self.rewrite_expr(lhs);
                self.rewrite_expr(rhs);
            }
            SqlExpr::Neg(inner) | SqlExpr::Cast { expr: inner, .. } => {
                self.rewrite_expr(inner);
            }
            SqlExpr::FuncCall { args, .. } => {
                for a in args {
                    self.rewrite_expr(a);
                }
            }
            SqlExpr::NamedFuncCall { named_args, .. } => {
                for (_, a) in named_args {
                    self.rewrite_expr(a);
                }
            }
            SqlExpr::Window {
                arg,
                extra_args,
                partition_by,
                order_by,
                ..
            } => {
                if let Some(a) = arg {
                    self.rewrite_expr(a);
                }
                for ea in extra_args {
                    self.rewrite_expr(ea);
                }
                for p in partition_by {
                    self.rewrite_expr(p);
                }
                for ob in order_by {
                    self.rewrite_expr(&mut ob.expr);
                }
            }
            SqlExpr::Aggregate {
                arg,
                separator,
                order_by,
                ..
            } => {
                if let Some(inner) = arg {
                    self.rewrite_expr(inner);
                }
                if let Some(sep) = separator {
                    self.rewrite_expr(sep);
                }
                for ob in order_by {
                    self.rewrite_expr(&mut ob.expr);
                }
            }
            SqlExpr::CaseSearched {
                branches,
                else_expr,
            } => {
                for (c, v) in branches {
                    self.rewrite_cond(c);
                    self.rewrite_expr(v);
                }
                if let Some(e) = else_expr {
                    self.rewrite_expr(e);
                }
            }
            SqlExpr::CaseSimple {
                operand,
                branches,
                else_expr,
            } => {
                self.rewrite_expr(operand);
                for (m, v) in branches {
                    self.rewrite_expr(m);
                    self.rewrite_expr(v);
                }
                if let Some(e) = else_expr {
                    self.rewrite_expr(e);
                }
            }
            _ => {}
        }
    }

    fn rewrite_cond(&mut self, cond: &mut SqlCond) {
        match cond {
            SqlCond::Compare { lhs, rhs, .. } => {
                self.rewrite_expr(lhs);
                self.rewrite_expr(rhs);
            }
            SqlCond::Between {
                expr, low, high, ..
            } => {
                self.rewrite_expr(expr);
                self.rewrite_expr(low);
                self.rewrite_expr(high);
            }
            SqlCond::Like { expr, pattern, .. } => {
                self.rewrite_expr(expr);
                self.rewrite_expr(pattern);
            }
            SqlCond::InList { expr, values, .. } => {
                self.rewrite_expr(expr);
                for v in values {
                    self.rewrite_expr(v);
                }
            }
            SqlCond::InRangeTable { expr, .. } | SqlCond::InSubquery { expr, .. } => {
                self.rewrite_expr(expr);
            }
            SqlCond::IsNull { expr, .. } | SqlCond::IsInitial { expr, .. } => {
                self.rewrite_expr(expr);
            }
            SqlCond::And(a, b) | SqlCond::Or(a, b) => {
                self.rewrite_cond(a);
                self.rewrite_cond(b);
            }
            SqlCond::Not(c) => self.rewrite_cond(c),
            SqlCond::PathFilter { cond, .. } => {
                if let Some(inner) = cond {
                    self.rewrite_cond(inner);
                }
            }
            SqlCond::Exists { .. } | SqlCond::True => {}
        }
    }

    fn rewrite_column_path(&mut self, segments: &mut Vec<PathSegment>) {
        if segments.len() < 2 {
            return;
        }
        let start_hop =
            if self.used_aliases.contains(&segments[0].name) && segments[0].filter.is_none() {
                if segments.len() >= 3
                    && segments[0].name == self.primary_alias
                    && self.root_assocs.iter().any(|a| a.name == segments[1].name)
                {
                    1
                } else {
                    return;
                }
            } else if self.root_assocs.iter().any(|a| a.name == segments[0].name) {
                0
            } else {
                return;
            };

        let mut parent_alias = self.primary_alias.to_string();
        let mut parent_entity: Option<String> = None;
        let mut current_assocs: Vec<CdsAssociation> = self.root_assocs.to_vec();
        let mut hops_resolved = 0usize;

        for seg in &segments[start_hop..segments.len() - 1] {
            let Some(assoc_def) = current_assocs.iter().find(|a| a.name == seg.name).cloned()
            else {
                break;
            };

            let seg_key = segment_canonical_key(seg);
            let cache_key = (parent_alias.clone(), seg_key);

            let (internal_alias, target_entity) =
                if let Some(cached) = self.injected.get(&cache_key) {
                    cached.clone()
                } else {
                    let prefer_bare = parent_entity.is_none() && seg.filter.is_none();
                    let alias = self.alloc_alias(&assoc_def.name, prefer_bare);

                    let mut on_cond = if let Some(pe) = &parent_entity {
                        let parent_view = self.cds_views.get(pe);
                        rewrite_chained_assoc_on_cond(
                            &assoc_def.on,
                            &parent_alias,
                            parent_view,
                            &assoc_def.name,
                            &alias,
                        )
                    } else {
                        let rewritten_proj =
                            rewrite_projection_refs_in_cond(&assoc_def.on, self.root_proj_map);
                        remap_alias_in_cond(&rewritten_proj, &assoc_def.name, &alias)
                    };

                    if let Some(extra_f) = seg.filter_cond() {
                        let qual_f = qualify_cond_for_alias(extra_f, &assoc_def.name, &alias);
                        on_cond = SqlCond::And(Box::new(on_cond), Box::new(qual_f));
                    }

                    let join_kind = seg.join_kind().unwrap_or(JoinKind::LeftOuter);
                    self.effective_joins.push(SqlJoin {
                        kind: join_kind,
                        source: SqlSource {
                            kind: SqlSourceKind::NamedEntity {
                                name: assoc_def.target.clone(),
                                args: Vec::new(),
                            },
                            alias: alias.clone(),
                        },
                        on: on_cond,
                    });

                    self.injected
                        .insert(cache_key, (alias.clone(), assoc_def.target.clone()));
                    (alias, assoc_def.target)
                };

            parent_alias = internal_alias;
            current_assocs = resolve_view_assocs(self.cds_views, &target_entity);
            parent_entity = Some(target_entity);
            hops_resolved += 1;
        }

        if hops_resolved > 0 {
            let tail_start = start_hop + hops_resolved;
            let mut new_segs = Vec::with_capacity(1 + (segments.len() - tail_start));
            new_segs.push(PathSegment {
                name: parent_alias,
                filter: None,
                join_kind: None,
            });
            new_segs.extend(segments[tail_start..].iter().cloned());
            *segments = new_segs;
        }
    }
}

fn rewrite_chained_assoc_on_cond(
    cond: &SqlCond,
    parent_alias: &str,
    parent_view: Option<&CdsViewDef>,
    assoc_name: &str,
    internal_alias: &str,
) -> SqlCond {
    match cond {
        SqlCond::Compare { op, lhs, rhs } => SqlCond::Compare {
            op: *op,
            lhs: rewrite_chained_assoc_on_expr(
                lhs,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
            rhs: rewrite_chained_assoc_on_expr(
                rhs,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
        },
        SqlCond::Between {
            expr,
            low,
            high,
            negated,
        } => SqlCond::Between {
            expr: rewrite_chained_assoc_on_expr(
                expr,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
            low: rewrite_chained_assoc_on_expr(
                low,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
            high: rewrite_chained_assoc_on_expr(
                high,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
            negated: *negated,
        },
        SqlCond::Like {
            expr,
            pattern,
            negated,
        } => SqlCond::Like {
            expr: rewrite_chained_assoc_on_expr(
                expr,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
            pattern: rewrite_chained_assoc_on_expr(
                pattern,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
            negated: *negated,
        },
        SqlCond::InList {
            expr,
            values,
            negated,
        } => SqlCond::InList {
            expr: rewrite_chained_assoc_on_expr(
                expr,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
            values: values
                .iter()
                .map(|v| {
                    rewrite_chained_assoc_on_expr(
                        v,
                        parent_alias,
                        parent_view,
                        assoc_name,
                        internal_alias,
                    )
                })
                .collect(),
            negated: *negated,
        },
        SqlCond::IsNull { expr, negated } => SqlCond::IsNull {
            expr: rewrite_chained_assoc_on_expr(
                expr,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
            negated: *negated,
        },
        SqlCond::IsInitial { expr, negated } => SqlCond::IsInitial {
            expr: rewrite_chained_assoc_on_expr(
                expr,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            ),
            negated: *negated,
        },
        SqlCond::And(a, b) => SqlCond::And(
            Box::new(rewrite_chained_assoc_on_cond(
                a,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            )),
            Box::new(rewrite_chained_assoc_on_cond(
                b,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            )),
        ),
        SqlCond::Or(a, b) => SqlCond::Or(
            Box::new(rewrite_chained_assoc_on_cond(
                a,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            )),
            Box::new(rewrite_chained_assoc_on_cond(
                b,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            )),
        ),
        SqlCond::Not(c) => SqlCond::Not(Box::new(rewrite_chained_assoc_on_cond(
            c,
            parent_alias,
            parent_view,
            assoc_name,
            internal_alias,
        ))),
        other => other.clone(),
    }
}

fn map_parent_source_col(parent_view: Option<&CdsViewDef>, col: &str) -> String {
    let Some(pv) = parent_view else {
        return col.to_string();
    };
    for item in &pv.query.projections {
        if let SelectItem::Expr {
            expr: SqlExpr::ColumnPath { segments },
            alias: Some(al),
            ..
        } = item
            && segments.last().is_some_and(|s| s.name == col)
        {
            return al.clone();
        }
    }
    col.to_string()
}

fn rewrite_chained_assoc_on_expr(
    expr: &SqlExpr,
    parent_alias: &str,
    parent_view: Option<&CdsViewDef>,
    assoc_name: &str,
    internal_alias: &str,
) -> SqlExpr {
    match expr {
        SqlExpr::ProjectionRef(fname) => SqlExpr::ColumnPath {
            segments: vec![
                PathSegment {
                    name: parent_alias.to_string(),
                    filter: None,
                    join_kind: None,
                },
                PathSegment {
                    name: fname.clone(),
                    filter: None,
                    join_kind: None,
                },
            ],
        },
        SqlExpr::ColumnPath { segments } => {
            if segments.len() == 1 {
                let mapped = map_parent_source_col(parent_view, &segments[0].name);
                SqlExpr::ColumnPath {
                    segments: vec![
                        PathSegment {
                            name: parent_alias.to_string(),
                            filter: None,
                            join_kind: None,
                        },
                        PathSegment {
                            name: mapped,
                            filter: None,
                            join_kind: None,
                        },
                    ],
                }
            } else if segments.len() >= 2 && segments[0].name == assoc_name {
                let mut new_segs = segments.clone();
                new_segs[0].name = internal_alias.to_string();
                SqlExpr::ColumnPath { segments: new_segs }
            } else if segments.len() == 2 {
                let mapped = map_parent_source_col(parent_view, &segments[1].name);
                SqlExpr::ColumnPath {
                    segments: vec![
                        PathSegment {
                            name: parent_alias.to_string(),
                            filter: None,
                            join_kind: None,
                        },
                        PathSegment {
                            name: mapped,
                            filter: None,
                            join_kind: None,
                        },
                    ],
                }
            } else {
                expr.clone()
            }
        }
        SqlExpr::Binary { op, lhs, rhs } => SqlExpr::Binary {
            op: *op,
            lhs: Box::new(rewrite_chained_assoc_on_expr(
                lhs,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            )),
            rhs: Box::new(rewrite_chained_assoc_on_expr(
                rhs,
                parent_alias,
                parent_view,
                assoc_name,
                internal_alias,
            )),
        },
        SqlExpr::Neg(inner) => SqlExpr::Neg(Box::new(rewrite_chained_assoc_on_expr(
            inner,
            parent_alias,
            parent_view,
            assoc_name,
            internal_alias,
        ))),
        SqlExpr::FuncCall { name, args } => SqlExpr::FuncCall {
            name: name.clone(),
            args: args
                .iter()
                .map(|a| {
                    rewrite_chained_assoc_on_expr(
                        a,
                        parent_alias,
                        parent_view,
                        assoc_name,
                        internal_alias,
                    )
                })
                .collect(),
        },
        other => other.clone(),
    }
}

fn remap_alias_in_cond(cond: &SqlCond, from_alias: &str, to_alias: &str) -> SqlCond {
    if from_alias == to_alias {
        return cond.clone();
    }
    match cond {
        SqlCond::Compare { op, lhs, rhs } => SqlCond::Compare {
            op: *op,
            lhs: remap_alias_in_expr(lhs, from_alias, to_alias),
            rhs: remap_alias_in_expr(rhs, from_alias, to_alias),
        },
        SqlCond::Between {
            expr,
            low,
            high,
            negated,
        } => SqlCond::Between {
            expr: remap_alias_in_expr(expr, from_alias, to_alias),
            low: remap_alias_in_expr(low, from_alias, to_alias),
            high: remap_alias_in_expr(high, from_alias, to_alias),
            negated: *negated,
        },
        SqlCond::Like {
            expr,
            pattern,
            negated,
        } => SqlCond::Like {
            expr: remap_alias_in_expr(expr, from_alias, to_alias),
            pattern: remap_alias_in_expr(pattern, from_alias, to_alias),
            negated: *negated,
        },
        SqlCond::InList {
            expr,
            values,
            negated,
        } => SqlCond::InList {
            expr: remap_alias_in_expr(expr, from_alias, to_alias),
            values: values
                .iter()
                .map(|v| remap_alias_in_expr(v, from_alias, to_alias))
                .collect(),
            negated: *negated,
        },
        SqlCond::IsNull { expr, negated } => SqlCond::IsNull {
            expr: remap_alias_in_expr(expr, from_alias, to_alias),
            negated: *negated,
        },
        SqlCond::IsInitial { expr, negated } => SqlCond::IsInitial {
            expr: remap_alias_in_expr(expr, from_alias, to_alias),
            negated: *negated,
        },
        SqlCond::And(a, b) => SqlCond::And(
            Box::new(remap_alias_in_cond(a, from_alias, to_alias)),
            Box::new(remap_alias_in_cond(b, from_alias, to_alias)),
        ),
        SqlCond::Or(a, b) => SqlCond::Or(
            Box::new(remap_alias_in_cond(a, from_alias, to_alias)),
            Box::new(remap_alias_in_cond(b, from_alias, to_alias)),
        ),
        SqlCond::Not(c) => SqlCond::Not(Box::new(remap_alias_in_cond(c, from_alias, to_alias))),
        other => other.clone(),
    }
}

fn remap_alias_in_expr(expr: &SqlExpr, from_alias: &str, to_alias: &str) -> SqlExpr {
    match expr {
        SqlExpr::ColumnPath { segments }
            if segments.len() >= 2 && segments[0].name == from_alias =>
        {
            let mut new_segs = segments.clone();
            new_segs[0].name = to_alias.to_string();
            SqlExpr::ColumnPath { segments: new_segs }
        }
        SqlExpr::Binary { op, lhs, rhs } => SqlExpr::Binary {
            op: *op,
            lhs: Box::new(remap_alias_in_expr(lhs, from_alias, to_alias)),
            rhs: Box::new(remap_alias_in_expr(rhs, from_alias, to_alias)),
        },
        SqlExpr::Neg(inner) => {
            SqlExpr::Neg(Box::new(remap_alias_in_expr(inner, from_alias, to_alias)))
        }
        SqlExpr::FuncCall { name, args } => SqlExpr::FuncCall {
            name: name.clone(),
            args: args
                .iter()
                .map(|a| remap_alias_in_expr(a, from_alias, to_alias))
                .collect(),
        },
        other => other.clone(),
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

fn qualify_cond_for_alias(cond: &SqlCond, orig_assoc_name: &str, target_alias: &str) -> SqlCond {
    match cond {
        SqlCond::Compare { op, lhs, rhs } => SqlCond::Compare {
            op: *op,
            lhs: qualify_expr_for_alias(lhs, orig_assoc_name, target_alias),
            rhs: qualify_expr_for_alias(rhs, orig_assoc_name, target_alias),
        },
        SqlCond::Between {
            expr,
            low,
            high,
            negated,
        } => SqlCond::Between {
            expr: qualify_expr_for_alias(expr, orig_assoc_name, target_alias),
            low: qualify_expr_for_alias(low, orig_assoc_name, target_alias),
            high: qualify_expr_for_alias(high, orig_assoc_name, target_alias),
            negated: *negated,
        },
        SqlCond::Like {
            expr,
            pattern,
            negated,
        } => SqlCond::Like {
            expr: qualify_expr_for_alias(expr, orig_assoc_name, target_alias),
            pattern: qualify_expr_for_alias(pattern, orig_assoc_name, target_alias),
            negated: *negated,
        },
        SqlCond::InList {
            expr,
            values,
            negated,
        } => SqlCond::InList {
            expr: qualify_expr_for_alias(expr, orig_assoc_name, target_alias),
            values: values
                .iter()
                .map(|v| qualify_expr_for_alias(v, orig_assoc_name, target_alias))
                .collect(),
            negated: *negated,
        },
        SqlCond::IsNull { expr, negated } => SqlCond::IsNull {
            expr: qualify_expr_for_alias(expr, orig_assoc_name, target_alias),
            negated: *negated,
        },
        SqlCond::IsInitial { expr, negated } => SqlCond::IsInitial {
            expr: qualify_expr_for_alias(expr, orig_assoc_name, target_alias),
            negated: *negated,
        },
        SqlCond::And(a, b) => SqlCond::And(
            Box::new(qualify_cond_for_alias(a, orig_assoc_name, target_alias)),
            Box::new(qualify_cond_for_alias(b, orig_assoc_name, target_alias)),
        ),
        SqlCond::Or(a, b) => SqlCond::Or(
            Box::new(qualify_cond_for_alias(a, orig_assoc_name, target_alias)),
            Box::new(qualify_cond_for_alias(b, orig_assoc_name, target_alias)),
        ),
        SqlCond::Not(c) => SqlCond::Not(Box::new(qualify_cond_for_alias(
            c,
            orig_assoc_name,
            target_alias,
        ))),
        SqlCond::PathFilter { cond, .. } => {
            if let Some(inner) = cond {
                qualify_cond_for_alias(inner, orig_assoc_name, target_alias)
            } else {
                SqlCond::True
            }
        }
        other => other.clone(),
    }
}

fn qualify_expr_for_alias(expr: &SqlExpr, orig_assoc_name: &str, target_alias: &str) -> SqlExpr {
    match expr {
        SqlExpr::ColumnPath { segments } if segments.len() == 1 => SqlExpr::ColumnPath {
            segments: vec![
                PathSegment {
                    name: target_alias.to_string(),
                    filter: None,
                    join_kind: None,
                },
                segments[0].clone(),
            ],
        },
        SqlExpr::ColumnPath { segments }
            if segments.len() >= 2 && segments[0].name == orig_assoc_name =>
        {
            let mut new_segs = segments.clone();
            new_segs[0].name = target_alias.to_string();
            SqlExpr::ColumnPath { segments: new_segs }
        }
        SqlExpr::Binary { op, lhs, rhs } => SqlExpr::Binary {
            op: *op,
            lhs: Box::new(qualify_expr_for_alias(lhs, orig_assoc_name, target_alias)),
            rhs: Box::new(qualify_expr_for_alias(rhs, orig_assoc_name, target_alias)),
        },
        SqlExpr::Neg(inner) => SqlExpr::Neg(Box::new(qualify_expr_for_alias(
            inner,
            orig_assoc_name,
            target_alias,
        ))),
        SqlExpr::FuncCall { name, args } => SqlExpr::FuncCall {
            name: name.clone(),
            args: args
                .iter()
                .map(|a| qualify_expr_for_alias(a, orig_assoc_name, target_alias))
                .collect(),
        },
        other => other.clone(),
    }
}

fn sql_expr_column_name(expr: &SqlExpr) -> Option<String> {
    match expr {
        SqlExpr::ColumnPath { segments } => segments.last().map(|s| s.name.to_ascii_uppercase()),
        SqlExpr::ProjectionRef(c) => Some(c.to_ascii_uppercase()),
        _ => None,
    }
}

type RapRangeOption = (String, String, String, String);

fn build_rap_filter_ranges_value(entries: &[(String, Vec<RapRangeOption>)]) -> AbapValue {
    let rng_st = Rc::new(StructType {
        name: Some("IF_RAP_QUERY_FILTER~TY_RANGE_OPTION".into()),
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
    let rng_tt = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(&rng_st)),
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    });
    let pair_st = Rc::new(StructType {
        name: Some("IF_RAP_QUERY_FILTER~TY_NAME_RANGE_PAIRS".into()),
        fields: vec![
            StructField {
                name: "NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "RANGE".into(),
                ty: AbapType::Table(Rc::clone(&rng_tt)),
            },
        ],
    });
    let pair_tt = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(&pair_st)),
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    });
    let mut rows = Vec::with_capacity(entries.len());
    for (col, rngs) in entries {
        let mut r_rows = Vec::with_capacity(rngs.len());
        for (sign, opt, low, high) in rngs {
            r_rows.push(AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(&rng_st),
                fields: vec![
                    AbapValue::Char {
                        len: 1,
                        value: sign.clone(),
                    },
                    AbapValue::Char {
                        len: 2,
                        value: opt.clone(),
                    },
                    AbapValue::Str(Rc::from(low.as_str())),
                    AbapValue::Str(Rc::from(high.as_str())),
                ],
            })));
        }
        rows.push(AbapValue::Struct(Box::new(StructValue {
            ty: Rc::clone(&pair_st),
            fields: vec![
                AbapValue::Str(Rc::from(col.as_str())),
                AbapValue::Table(Rc::new(ItabData::from_rows(Rc::clone(&rng_tt), r_rows))),
            ],
        })));
    }
    AbapValue::Table(Rc::new(ItabData::from_rows(pair_tt, rows)))
}

fn build_rap_sort_elements_value(entries: &[(String, bool)]) -> AbapValue {
    let sort_st = Rc::new(StructType {
        name: Some("IF_RAP_QUERY_REQUEST~TY_SORT_ELEMENT".into()),
        fields: vec![
            StructField {
                name: "ELEMENT_NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "DESCENDING".into(),
                ty: AbapType::Bool,
            },
        ],
    });
    let sort_tt = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(&sort_st)),
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    });
    let rows = entries
        .iter()
        .map(|(el, desc)| {
            AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(&sort_st),
                fields: vec![
                    AbapValue::Str(Rc::from(el.as_str())),
                    AbapValue::Bool(*desc),
                ],
            }))
        })
        .collect();
    AbapValue::Table(Rc::new(ItabData::from_rows(sort_tt, rows)))
}

fn build_rap_string_table_value(entries: &[String]) -> AbapValue {
    let tt = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::String,
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    });
    let rows = entries
        .iter()
        .map(|s| AbapValue::Str(Rc::from(s.as_str())))
        .collect();
    AbapValue::Table(Rc::new(ItabData::from_rows(tt, rows)))
}

const _: Option<&CdsViewDef> = None;

#[cfg(test)]
mod gap_sql_engine_tests {
    use abap_cloud_hir::{SourceFileInput, lower_workspace};

    use crate::{ExecutionResult, RuntimeContext, Vm, VmConfig, compile_workspace, run_sources};

    fn run_files(files: &[(&str, &str)]) -> ExecutionResult {
        let hfiles: Vec<SourceFileInput> = files
            .iter()
            .map(|(n, c)| SourceFileInput {
                name: (*n).into(),
                content: (*c).into(),
            })
            .collect();
        let (ws, res) = run_sources(&hfiles, VmConfig::default(), false);
        assert!(
            !ws.has_errors(),
            "unexpected lowering errors: {:?}",
            ws.diagnostics
        );
        let exec = res.expect("expected execution result");
        assert!(
            exec.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            exec.runtime_error
        );
        exec
    }

    #[test]
    fn full_outer_join_preserves_matched_left_only_and_right_only_rows() {
        let res = run_files(&[(
            "zcl_full_join.clas.abap",
            r#"
CLASS zcl_full_join DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_full_join IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_l,
             k    TYPE c LENGTH 2,
             lval TYPE string,
           END OF ty_l,
           ty_l_tab TYPE STANDARD TABLE OF ty_l WITH EMPTY KEY,
           BEGIN OF ty_r,
             k    TYPE c LENGTH 2,
             rval TYPE string,
           END OF ty_r,
           ty_r_tab TYPE STANDARD TABLE OF ty_r WITH EMPTY KEY.

    DATA(lt_left) = VALUE ty_l_tab(
      ( k = 'A' lval = 'L_A' )
      ( k = 'B' lval = 'L_B' )
    ).
    DATA(lt_right) = VALUE ty_r_tab(
      ( k = 'B' rval = 'R_B' )
      ( k = 'C' rval = 'R_C' )
    ).

    SELECT FROM @lt_left AS l
      FULL OUTER JOIN @lt_right AS r ON l~k = r~k
      FIELDS
        COALESCE( l~k, r~k ) AS key_id,
        COALESCE( l~lval, '<NULL>' ) AS l_out,
        COALESCE( r~rval, '<NULL>' ) AS r_out
      ORDER BY key_id
      INTO TABLE @DATA(lt_joined).

    LOOP AT lt_joined INTO DATA(ls_j).
      out->write( |{ ls_j-key_id }:{ ls_j-l_out }/{ ls_j-r_out }| ).
    ENDLOOP.

    " Empty left side still preserves all right rows
    DATA lt_empty_l TYPE STANDARD TABLE OF ty_l WITH EMPTY KEY.
    SELECT FROM @lt_empty_l AS l
      FULL JOIN @lt_right AS r ON l~k = r~k
      FIELDS
        COALESCE( l~lval, 'NONE' ) AS l_out,
        r~rval AS r_out
      ORDER BY r_out
      INTO TABLE @DATA(lt_empty_left_res).
    out->write( |EMPTY_L={ lines( lt_empty_left_res ) }| ).
  ENDMETHOD.
ENDCLASS.
"#,
        )]);
        let text = res.console.plain_text();
        assert!(text.contains("A:L_A/<NULL>"), "got: {text}");
        assert!(text.contains("B:L_B/R_B"), "got: {text}");
        assert!(text.contains("C:<NULL>/R_C"), "got: {text}");
        assert!(text.contains("EMPTY_L=2"), "got: {text}");
    }

    #[test]
    fn decimal_shift_shifts_by_iso_currency_minor_units_and_handles_errors() {
        let res = run_files(&[(
            "zcl_dec_shift.clas.abap",
            r#"
CLASS zcl_dec_shift DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_dec_shift IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_amt,
             id   TYPE i,
             amt  TYPE p LENGTH 8 DECIMALS 2,
             curr TYPE c LENGTH 3,
           END OF ty_amt,
           ty_amt_tab TYPE STANDARD TABLE OF ty_amt WITH EMPTY KEY.
    DATA(lt_amts) = VALUE ty_amt_tab(
      ( id = 1 amt = '100.00' curr = 'JPY' )
      ( id = 2 amt = '123.45' curr = 'KRW' )
      ( id = 3 amt = '100.00' curr = 'KWD' )
      ( id = 4 amt = '123.45' curr = 'BHD' )
      ( id = 5 amt = '123.45' curr = 'EUR' )
      ( id = 6 amt = '99.95'  curr = 'USD' )
    ).

    SELECT FROM @lt_amts AS a
      FIELDS
        a~id,
        a~curr,
        DECIMAL_SHIFT( amount => a~amt, currency => a~curr ) AS shifted
      ORDER BY a~id
      INTO TABLE @DATA(lt_out).

    LOOP AT lt_out INTO DATA(ls_o).
      out->write( |{ ls_o-id }:{ ls_o-curr }={ ls_o-shifted }| ).
    ENDLOOP.

    " Test error_handling => 'SET_TO_NULL' and 'KEEP_UNCONVERTED'
    DATA(lt_bad) = VALUE ty_amt_tab(
      ( id = 1 amt = '50.00' curr = '' )
    ).
    SELECT FROM @lt_bad AS b
      FIELDS
        COALESCE( DECIMAL_SHIFT( amount => b~amt, currency => b~curr, error_handling => 'SET_TO_NULL' ), -1 ) AS null_fallback,
        DECIMAL_SHIFT( amount => b~amt, currency => b~curr, error_handling => 'KEEP_UNCONVERTED' ) AS kept
      INTO TABLE @DATA(lt_err).
    READ TABLE lt_err INTO DATA(ls_err) INDEX 1.
    out->write( |NULL_FB={ ls_err-null_fallback } KEPT={ ls_err-kept }| ).

    " Default FAIL_ON_ERROR raises CX_SY_OPEN_SQL_DB on empty currency
    DATA(lv_caught) = abap_false.
    TRY.
        SELECT FROM @lt_bad AS b
          FIELDS DECIMAL_SHIFT( amount => b~amt, currency => b~curr, error_handling => 'FAIL_ON_ERROR' ) AS fail_val
          INTO TABLE @DATA(lt_fail).
      CATCH cx_sy_open_sql_db.
        lv_caught = abap_true.
    ENDTRY.
    out->write( |CAUGHT_ERR={ lv_caught }| ).
  ENDMETHOD.
ENDCLASS.
"#,
        )]);
        let text = res.console.plain_text();
        assert!(text.contains("1:JPY=10000"), "got: {text}");
        assert!(text.contains("2:KRW=12345"), "got: {text}");
        assert!(text.contains("3:KWD=10.000"), "got: {text}");
        assert!(text.contains("4:BHD=12.345"), "got: {text}");
        assert!(text.contains("5:EUR=123.45"), "got: {text}");
        assert!(text.contains("6:USD=99.95"), "got: {text}");
        assert!(text.contains("NULL_FB=-1 KEPT=50.00"), "got: {text}");
        assert!(text.contains("CAUGHT_ERR=X"), "got: {text}");
    }

    #[test]
    fn expanded_scalar_functions_and_unknown_function_raises_error() {
        let res = run_files(&[(
            "zcl_sql_fns.clas.abap",
            r#"
CLASS zcl_sql_fns DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_fns IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT SINGLE FROM /dmo/carrier
      FIELDS
        INITCAP( 'hello WORLD-abap' ) AS ic,
        LOCATE( 'abracadabra', 'ra' ) AS loc1,
        LOCATE( 'abracadabra', 'ra', 4 ) AS loc2,
        LOCATE( 'abracadabra', 'ra', 1, 2 ) AS loc3,
        BTRIM( 'xxHelloxx', 'x' ) AS bt,
        REVERSE( 'ABAP' ) AS rev,
        POWER( 2, 10 ) AS pwr,
        SQRT( 81 ) AS sq,
        LN( 1 ) AS ln1,
        LOG10( 1000 ) AS lg,
        EXP( 0 ) AS ex,
        SIN( 0 ) AS sn,
        COS( 0 ) AS cs,
        TAN( 0 ) AS tn,
        GREATEST( 3, 9, 5 ) AS gr,
        LEAST( 3, 9, 5 ) AS ls,
        FLTP_TO_DEC( '12.345' AS DEC( 10, 2 ) ) AS ftd,
        EXTRACT_YEAR( '20270519' ) AS yr,
        EXTRACT_MONTH( '20270519' ) AS mo,
        EXTRACT_DAY( '20270519' ) AS dy,
        EXTRACT_HOUR( '143522' ) AS hr,
        EXTRACT_MINUTE( '143522' ) AS mn,
        EXTRACT_SECOND( '143522' ) AS sc,
        DATS_TIMS_TO_TSTMP( '20270519', '143522' ) AS ts,
        AS_BOOLEAN( 'X' ) AS ab
      INTO @DATA(ls_fn).

    out->write( |IC={ ls_fn-ic } LOC={ ls_fn-loc1 },{ ls_fn-loc2 },{ ls_fn-loc3 } BT={ ls_fn-bt } REV={ ls_fn-rev }| ).
    out->write( |MATH={ ls_fn-pwr },{ ls_fn-sq },{ ls_fn-ln1 },{ ls_fn-lg },{ ls_fn-ex },{ ls_fn-sn },{ ls_fn-cs },{ ls_fn-tn }| ).
    out->write( |EXT={ ls_fn-gr },{ ls_fn-ls },{ ls_fn-ftd },{ ls_fn-yr }-{ ls_fn-mo }-{ ls_fn-dy } { ls_fn-hr }:{ ls_fn-mn }:{ ls_fn-sc } TS={ ls_fn-ts } AB={ ls_fn-ab }| ).

    " Unknown scalar function MUST raise CX_SY_OPEN_SQL_DB instead of returning empty string!
    DATA(lv_unk_scalar) = abap_false.
    TRY.
        SELECT SINGLE FROM /dmo/carrier
          FIELDS TOTALLY_BOGUS_SCALAR_FN( carrier_id ) AS x
          INTO @DATA(ls_bad1).
      CATCH cx_sy_open_sql_db.
        lv_unk_scalar = abap_true.
    ENDTRY.

    " Unknown named function MUST raise CX_SY_OPEN_SQL_DB instead of returning 0!
    DATA(lv_unk_named) = abap_false.
    TRY.
        SELECT SINGLE FROM /dmo/carrier
          FIELDS TOTALLY_BOGUS_NAMED_FN( val => carrier_id ) AS y
          INTO @DATA(ls_bad2).
      CATCH cx_sy_open_sql_db.
        lv_unk_named = abap_true.
    ENDTRY.

    out->write( |UNK_SCALAR={ lv_unk_scalar } UNK_NAMED={ lv_unk_named }| ).
  ENDMETHOD.
ENDCLASS.
"#,
        )]);
        let text = res.console.plain_text();
        assert!(
            text.contains("IC=Hello World-Abap LOC=3,10,10 BT=Hello REV=PABA"),
            "got: {text}"
        );
        assert!(
            text.contains("MATH=1024.0,9.0,0.0,3.0,1.0,0.0,1.0,0.0"),
            "got: {text}"
        );
        assert!(
            text.contains("EXT=9,3,12.35,2027-5-19 14:35:22 TS=20270519143522 AB=X"),
            "got: {text}"
        );
        assert!(text.contains("UNK_SCALAR=X UNK_NAMED=X"), "got: {text}");
    }

    #[test]
    fn three_valued_sql_null_logic_semantics() {
        let res = run_files(&[(
            "zcl_sql_3vl.clas.abap",
            r#"
CLASS zcl_sql_3vl DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_3vl IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_a,
             id TYPE i,
             k  TYPE c LENGTH 1,
           END OF ty_a,
           ty_a_tab TYPE STANDARD TABLE OF ty_a WITH EMPTY KEY,
           BEGIN OF ty_b,
             k   TYPE c LENGTH 1,
             tag TYPE c LENGTH 1,
           END OF ty_b,
           ty_b_tab TYPE STANDARD TABLE OF ty_b WITH EMPTY KEY.

    DATA(lt_a) = VALUE ty_a_tab(
      ( id = 1 k = 'A' )
      ( id = 2 k = 'B' )
      ( id = 3 k = 'C' )
    ).
    DATA(lt_b) = VALUE ty_b_tab(
      ( k = 'A' tag = 'X' )
      ( k = 'B' tag = 'Y' )
    ).
    " After LEFT OUTER JOIN: id=1 has tag='X', id=2 has tag='Y', id=3 has tag=NULL!

    " 1. NOT (b~tag = 'X'): for id=3, b~tag is NULL -> (NULL = 'X') is UNKNOWN -> NOT UNKNOWN is UNKNOWN -> EXCLUDED!
    "    Only id=2 (tag='Y') survives!
    SELECT FROM @lt_a AS a
      LEFT OUTER JOIN @lt_b AS b ON a~k = b~k
      FIELDS a~id
      WHERE NOT ( b~tag = 'X' )
      ORDER BY a~id
      INTO TABLE @DATA(lt_not_eq).
    out->write( |NOT_EQ={ lines( lt_not_eq ) } ID1={ lt_not_eq[ 1 ]-id }| ).

    " 2. True OR Unknown -> True (id=3 survives when a~id = 3 OR b~tag = 'X')
    SELECT FROM @lt_a AS a
      LEFT OUTER JOIN @lt_b AS b ON a~k = b~k
      FIELDS a~id
      WHERE a~id = 3 OR b~tag = 'X'
      ORDER BY a~id
      INTO TABLE @DATA(lt_true_or_unk).
    out->write( |TRUE_OR_UNK={ lines( lt_true_or_unk ) }| ).

    " 3. False OR Unknown -> Unknown (id=3 excluded when a~id = 99 OR b~tag = 'X')
    SELECT FROM @lt_a AS a
      LEFT OUTER JOIN @lt_b AS b ON a~k = b~k
      FIELDS a~id
      WHERE a~id = 99 OR b~tag = 'X'
      INTO TABLE @DATA(lt_false_or_unk).
    out->write( |FALSE_OR_UNK={ lines( lt_false_or_unk ) }| ).

    " 4. NOT (False AND Unknown) -> NOT False -> True! (id=3 survives!)
    SELECT FROM @lt_a AS a
      LEFT OUTER JOIN @lt_b AS b ON a~k = b~k
      FIELDS a~id
      WHERE NOT ( a~id = 99 AND b~tag = 'X' )
      INTO TABLE @DATA(lt_not_false_and_unk).
    out->write( |NOT_FALSE_AND_UNK={ lines( lt_not_false_and_unk ) }| ).

    " 5. IS NULL / IS NOT NULL always True/False
    SELECT FROM @lt_a AS a
      LEFT OUTER JOIN @lt_b AS b ON a~k = b~k
      FIELDS a~id
      WHERE b~tag IS NULL
      INTO TABLE @DATA(lt_is_null).
    out->write( |IS_NULL={ lines( lt_is_null ) } ID={ lt_is_null[ 1 ]-id }| ).

    " 6. x IN ('A', NULL) -> True for 'A', Unknown for 'B'/'C' -> 1 row!
    SELECT FROM @lt_a AS a
      FIELDS a~id
      WHERE a~k IN ( 'A', NULL )
      INTO TABLE @DATA(lt_in_null).
    out->write( |IN_NULL={ lines( lt_in_null ) }| ).

    " 7. x NOT IN ('A', NULL) -> False for 'A', Unknown for 'B'/'C' -> 0 rows!
    SELECT FROM @lt_a AS a
      FIELDS a~id
      WHERE a~k NOT IN ( 'A', NULL )
      INTO TABLE @DATA(lt_not_in_null).
    out->write( |NOT_IN_NULL={ lines( lt_not_in_null ) }| ).

    " 8. x NOT IN ('A', 'C') -> True for 'B' -> 1 row!
    SELECT FROM @lt_a AS a
      FIELDS a~id
      WHERE a~k NOT IN ( 'A', 'C' )
      INTO TABLE @DATA(lt_not_in_clean).
    out->write( |NOT_IN_CLEAN={ lines( lt_not_in_clean ) } ID={ lt_not_in_clean[ 1 ]-id }| ).

    " 9. NULL NOT LIKE 'X%' -> Unknown -> id=3 excluded!
    SELECT FROM @lt_a AS a
      LEFT OUTER JOIN @lt_b AS b ON a~k = b~k
      FIELDS a~id
      WHERE b~tag NOT LIKE 'X%'
      INTO TABLE @DATA(lt_not_like).
    out->write( |NOT_LIKE={ lines( lt_not_like ) } ID={ lt_not_like[ 1 ]-id }| ).

    " 10. HAVING 3VL: group for id=3 has MAX(b~tag) = NULL -> NOT (MAX(b~tag) = 'X') is Unknown -> excluded!
    SELECT FROM @lt_a AS a
      LEFT OUTER JOIN @lt_b AS b ON a~k = b~k
      FIELDS a~id, MAX( b~tag ) AS max_tag
      GROUP BY a~id
      HAVING NOT ( MAX( b~tag ) = 'X' )
      INTO TABLE @DATA(lt_having_3vl).
    out->write( |HAVING_3VL={ lines( lt_having_3vl ) } ID={ lt_having_3vl[ 1 ]-id }| ).

    " 11. NOT IN subquery containing SQL NULL -> returns 0 rows!
    SELECT FROM @lt_a AS a
      FIELDS a~id
      WHERE a~k NOT IN (
        SELECT FROM @lt_a AS a2
          LEFT OUTER JOIN @lt_b AS b2 ON a2~k = b2~k
          FIELDS b2~k
      )
      INTO TABLE @DATA(lt_not_in_sub_null).
    out->write( |NOT_IN_SUB_NULL={ lines( lt_not_in_sub_null ) }| ).
  ENDMETHOD.
ENDCLASS.
"#,
        )]);
        let text = res.console.plain_text();
        assert!(text.contains("NOT_EQ=1 ID1=2"), "got: {text}");
        assert!(text.contains("TRUE_OR_UNK=2"), "got: {text}");
        assert!(text.contains("FALSE_OR_UNK=1"), "got: {text}");
        assert!(text.contains("NOT_FALSE_AND_UNK=3"), "got: {text}");
        assert!(text.contains("IS_NULL=1 ID=3"), "got: {text}");
        assert!(text.contains("IN_NULL=1"), "got: {text}");
        assert!(text.contains("NOT_IN_NULL=0"), "got: {text}");
        assert!(text.contains("NOT_IN_CLEAN=1 ID=2"), "got: {text}");
        assert!(text.contains("NOT_LIKE=1 ID=2"), "got: {text}");
        assert!(text.contains("HAVING_3VL=1 ID=2"), "got: {text}");
        assert!(text.contains("NOT_IN_SUB_NULL=0"), "got: {text}");
    }

    #[test]
    fn session_user_date_and_user_timezone_populated_from_context_and_defaults() {
        let files = vec![
            SourceFileInput {
                name: "zi_sess_test.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_SESS_TEST
  as select from /dmo/carrier
{
  key carrier_id            as CarrierId,
      $session.system_date  as SysDate,
      $session.user_date    as UserDate,
      $session.user_timezone as UserTz
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_sess_test.clas.abap".into(),
                content: r#"
CLASS zcl_sess_test DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sess_test IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT SINGLE FROM zi_sess_test
      FIELDS SysDate, UserDate, UserTz
      INTO @DATA(ls_s).
    out->write( |SYS={ ls_s-sysdate } UDATE={ ls_s-userdate } UTZ={ ls_s-usertz }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let ws = lower_workspace(&files);
        assert!(!ws.has_errors(), "errors: {:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);

        // 1. Default RuntimeContext -> user_date = sy-datum (20261227), user_timezone = 'UTC'
        let mut vm_def = Vm::new(&prog, VmConfig::default());
        let r1 = vm_def.execute(false);
        assert!(r1.runtime_error.is_none(), "{:?}", r1.runtime_error);
        let out1 = r1.console.plain_text();
        assert!(
            out1.contains("SYS=20261227 UDATE=20261227 UTZ=UTC"),
            "default got: {out1}"
        );

        // 2. RuntimeContext with datum -> both system_date and user_date reflect RuntimeContext.datum
        let ctx = RuntimeContext {
            datum: Some("20270515".into()),
            ..RuntimeContext::default()
        };
        let mut vm_ctx = Vm::with_context(&prog, VmConfig::default(), &ctx);
        let r2 = vm_ctx.execute(false);
        assert!(r2.runtime_error.is_none(), "{:?}", r2.runtime_error);
        let out2 = r2.console.plain_text();
        assert!(
            out2.contains("SYS=20270515 UDATE=20270515 UTZ=UTC"),
            "ctx got: {out2}"
        );

        // 3. Explicit user_date & user_timezone override on VM
        let mut vm_tz = Vm::with_context(&prog, VmConfig::default(), &ctx);
        vm_tz.set_user_date("20270516");
        vm_tz.set_user_timezone("EST");
        let r3 = vm_tz.execute(false);
        assert!(r3.runtime_error.is_none(), "{:?}", r3.runtime_error);
        let out3 = r3.console.plain_text();
        assert!(
            out3.contains("SYS=20270515 UDATE=20270516 UTZ=EST"),
            "tz got: {out3}"
        );
    }

    #[test]
    fn association_paths_support_multi_filters_join_kinds_and_multihop_traversal() {
        let res = run_files(&[
            (
                "zi_flight_mh.ddls.asddls",
                r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_FLIGHT_MH
  as select from /dmo/flight as Flight
  association [1..1] to /dmo/carrier as _Carrier
    on $projection.CarrierId = _Carrier.carrier_id
{
  key Flight.carrier_id    as CarrierId,
  key Flight.connection_id as ConnectionId,
  key Flight.flight_date   as FlightDate,
      Flight.price         as Price,
      _Carrier
}
"#,
            ),
            (
                "zi_booking_mh.ddls.asddls",
                r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_BOOKING_MH
  as select from /dmo/booking as Booking
  association [1..1] to ZI_FLIGHT_MH as _Flight
    on  $projection.CarrierId    = _Flight.CarrierId
    and $projection.ConnectionId = _Flight.ConnectionId
    and $projection.FlightDate   = _Flight.FlightDate
{
  key Booking.travel_id     as TravelId,
  key Booking.booking_id    as BookingId,
      Booking.carrier_id    as CarrierId,
      Booking.connection_id as ConnectionId,
      Booking.flight_date   as FlightDate,
      Booking.flight_price  as FlightPrice,
      _Flight
}
"#,
            ),
            (
                "zi_travel_mh.ddls.asddls",
                r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_TRAVEL_MH
  as select from /dmo/travel as Travel
  association [0..*] to ZI_BOOKING_MH as _Booking
    on $projection.TravelId = _Booking.TravelId
{
  key Travel.travel_id   as TravelId,
      Travel.description as Description,
      _Booking
}
"#,
            ),
            (
                "zi_travel_multifilter.ddls.asddls",
                r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_TRAVEL_MULTIFILTER
  as select from ZI_TRAVEL_MH as T
{
  key T.TravelId,
      T._Booking[1: CarrierId = 'LH'].FlightPrice  as LhPrice,
      T._Booking[1: CarrierId = 'AA'].FlightPrice  as AaPrice,
      T._Booking[1: CarrierId = 'LH']._Flight._Carrier.name as LhCarrierName
}
"#,
            ),
            (
                "zcl_assoc_mh.clas.abap",
                r#"
CLASS zcl_assoc_mh DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_assoc_mh IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " Seed a dedicated travel with TWO bookings: one LH (price 400) and one AA (price 750)
    " and another travel with NO bookings!
    DATA ls_t1 TYPE /dmo/travel.
    ls_t1-travel_id = '00990001'.
    ls_t1-description = 'Dual Carrier Trip'.
    INSERT /dmo/travel FROM @ls_t1.

    DATA ls_t2 TYPE /dmo/travel.
    ls_t2-travel_id = '00990002'.
    ls_t2-description = 'No Booking Trip'.
    INSERT /dmo/travel FROM @ls_t2.

    SELECT SINGLE FROM /dmo/flight
      FIELDS carrier_id, connection_id, flight_date
      WHERE carrier_id = 'LH'
      INTO @DATA(ls_fl_lh).
    SELECT SINGLE FROM /dmo/flight
      FIELDS carrier_id, connection_id, flight_date
      WHERE carrier_id = 'AA'
      INTO @DATA(ls_fl_aa).

    DATA ls_b1 TYPE /dmo/booking.
    ls_b1-travel_id = '00990001'.
    ls_b1-booking_id = '0001'.
    ls_b1-carrier_id = ls_fl_lh-carrier_id.
    ls_b1-connection_id = ls_fl_lh-connection_id.
    ls_b1-flight_date = ls_fl_lh-flight_date.
    ls_b1-flight_price = '400.00'.
    INSERT /dmo/booking FROM @ls_b1.

    DATA ls_b2 TYPE /dmo/booking.
    ls_b2-travel_id = '00990001'.
    ls_b2-booking_id = '0002'.
    ls_b2-carrier_id = ls_fl_aa-carrier_id.
    ls_b2-connection_id = ls_fl_aa-connection_id.
    ls_b2-flight_date = ls_fl_aa-flight_date.
    ls_b2-flight_price = '750.00'.
    INSERT /dmo/booking FROM @ls_b2.

    " 1. Multi-filtered + 3-hop CDS view entity
    SELECT SINGLE FROM zi_travel_multifilter
      FIELDS TravelId, LhPrice, AaPrice, LhCarrierName
      WHERE TravelId = '00990001'
      INTO @DATA(ls_mf).
    out->write( |CDS_MF: LH={ ls_mf-lhprice } AA={ ls_mf-aaprice } NAME={ ls_mf-lhcarriername }| ).

    " 2. ABAP SQL: default LEFT OUTER keeps travel 00990002 (no booking),
    "    while [ inner: ... ] excludes travel 00990002!
    SELECT FROM zi_travel_mh
      FIELDS TravelId, \_Booking[ CarrierId = 'AA' ]-FlightPrice AS aa_p
      WHERE TravelId IN ( '00990001', '00990002' )
      INTO TABLE @DATA(lt_lo).

    SELECT FROM zi_travel_mh
      FIELDS TravelId, \_Booking[ inner: CarrierId = 'AA' ]-FlightPrice AS aa_p
      WHERE TravelId IN ( '00990001', '00990002' )
      INTO TABLE @DATA(lt_in).

    " 3. ABAP SQL 3-hop path traversal `\_Booking[ inner: CarrierId = 'AA' ]\_Flight\_Carrier-name`
    SELECT SINGLE FROM zi_travel_mh
      FIELDS TravelId, \_Booking[ inner: CarrierId = 'AA' ]\_Flight\_Carrier-name AS aa_cname
      WHERE TravelId = '00990001'
      INTO @DATA(ls_3hop).

    " 4. ABAP SQL right outer path attribute preserves unmatched right rows (bookings with no matching travel)
    DATA ls_orphan_b TYPE /dmo/booking.
    ls_orphan_b-travel_id = '00999999'.
    ls_orphan_b-booking_id = '0001'.
    ls_orphan_b-carrier_id = ls_fl_aa-carrier_id.
    ls_orphan_b-connection_id = ls_fl_aa-connection_id.
    ls_orphan_b-flight_date = ls_fl_aa-flight_date.
    ls_orphan_b-flight_price = '999.00'.
    INSERT /dmo/booking FROM @ls_orphan_b.

    SELECT FROM zi_travel_mh
      FIELDS COALESCE( Description, 'ORPHAN' ) AS tid, \_Booking[ right outer: ]-TravelId AS b_tid
      WHERE \_Booking[ right outer: ]-TravelId = '00999999'
      INTO TABLE @DATA(lt_ro).

    out->write( |LO_CNT={ lines( lt_lo ) } IN_CNT={ lines( lt_in ) } HOP3={ ls_3hop-aa_cname } RO_CNT={ lines( lt_ro ) } RO_TID={ lt_ro[ 1 ]-tid }| ).
  ENDMETHOD.
ENDCLASS.
"#,
            ),
        ]);
        let text = res.console.plain_text();
        assert!(
            text.contains("CDS_MF: LH=400.00 AA=750.00 NAME=Lufthansa"),
            "got: {text}"
        );
        assert!(
            text.contains("LO_CNT=2 IN_CNT=1 HOP3=American Airlines RO_CNT=1 RO_TID=ORPHAN"),
            "got: {text}"
        );
    }

    #[test]
    fn runtime_context_timezone_filtered_aunit_and_msag_resolution() {
        let files = vec![
            SourceFileInput {
                name: "zmsg_unit.msag.json".into(),
                content: r#"{
                    "formatVersion": "1",
                    "messages": [
                        { "number": "001", "text": "Order &1 rejected for &2" }
                    ]
                }"#
                .into(),
            },
            SourceFileInput {
                name: "zi_tz_chk.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_TZ_CHK as select from /dmo/carrier {
  key carrier_id as CarrierId,
      $session.user_timezone as UserTz
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_tz_aunit.clas.abap".into(),
                content: r#"
CLASS zcl_tz_aunit DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_tz_aunit IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT SINGLE FROM zi_tz_chk FIELDS UserTz INTO @DATA(lv_tz).
    DATA lv_msg TYPE string.
    MESSAGE ID 'ZMSG_UNIT' TYPE 'E' NUMBER '001' WITH 'O-99' 'BUDGET' INTO lv_msg.
    DATA(lv_behv) = cl_abap_behv=>new_message(
      id     = 'ZMSG_UNIT'
      number = '001'
      v1     = 'O-77'
      v2     = 'LIMIT'
    ).
    out->write( |TZ={ lv_tz } MSG={ lv_msg } BEHV={ lv_behv }| ).
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_one DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS m_a FOR TESTING.
    METHODS m_b FOR TESTING.
ENDCLASS.
CLASS ltcl_one IMPLEMENTATION.
  METHOD m_a.
    cl_abap_unit_assert=>assert_equals( act = 1 exp = 1 ).
  ENDMETHOD.
  METHOD m_b.
    cl_abap_unit_assert=>assert_equals( act = 2 exp = 2 ).
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_two DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS m_x FOR TESTING.
    METHODS m_y FOR TESTING.
ENDCLASS.
CLASS ltcl_two IMPLEMENTATION.
  METHOD m_x.
    cl_abap_unit_assert=>assert_equals( act = 3 exp = 3 ).
  ENDMETHOD.
  METHOD m_y.
    cl_abap_unit_assert=>assert_equals( act = 4 exp = 4 ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let ws = lower_workspace(&files);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);

        let ctx = RuntimeContext {
            timezone: Some("CET".into()),
            ..RuntimeContext::default()
        };
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &ctx);
        let res = vm.execute_filtered(true, Some("ltcl_two"), Some("m_y"));
        assert!(res.runtime_error.is_none(), "{:?}", res.runtime_error);
        let out = res.console.plain_text();
        assert!(out.contains("TZ=CET"), "out={out}");
        assert!(
            out.contains("MSG=Order O-99 rejected for BUDGET"),
            "out={out}"
        );
        assert!(
            out.contains("BEHV=Order O-77 rejected for LIMIT"),
            "out={out}"
        );
        assert_eq!(res.unit_tests.len(), 1, "expected only 1 filtered method");
        assert_eq!(res.unit_tests[0].class_name, "LTCL_TWO");
        assert_eq!(res.unit_tests[0].method_name, "M_Y");
        assert!(res.unit_tests[0].passed);

        // Class-only filter runs both methods of ltcl_one
        let mut vm2 = Vm::with_context(&prog, VmConfig::default(), &ctx);
        let res2 = vm2.execute_filtered(true, Some("LTCL_ONE"), None);
        assert_eq!(res2.unit_tests.len(), 2);
        assert!(
            res2.unit_tests
                .iter()
                .all(|t| t.class_name == "LTCL_ONE" && t.passed)
        );
    }

    #[test]
    fn custom_entity_query_provider_receives_filter_sort_paging_and_search_pushdown() {
        let res = run_files(&[
            (
                "zce_push.ddls.asddls",
                r#"
@EndUserText.label: 'Pushdown Custom Entity'
@ObjectModel.query.implementedBy: 'ABAP:ZCL_PUSH_PROV'
define custom entity ZCE_PUSH {
  key id      : abap.char(10);
      carrier : abap.char(3);
      amount  : abap.int4;
      info    : abap.string;
}
"#,
            ),
            (
                "zcl_push_prov.clas.abap",
                r#"
CLASS zcl_push_prov DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_rap_query_provider.
ENDCLASS.
CLASS zcl_push_prov IMPLEMENTATION.
  METHOD if_rap_query_provider~select.
    DATA(lt_ranges) = io_request->get_filter( )->get_as_ranges( ).
    DATA(lv_sql) = io_request->get_filter( )->get_as_sql_string( ).
    DATA(lt_sort) = io_request->get_sort_elements( ).
    DATA(lv_page) = io_request->get_paging( )->get_page_size( ).
    DATA(lv_off) = io_request->get_paging( )->get_offset( ).
    DATA(lv_search) = io_request->get_search_expression( ).

    DATA lv_info TYPE string.
    lv_info = |R={ lines( lt_ranges ) } S={ lines( lt_sort ) } P={ lv_page } O={ lv_off } Q={ lv_search } SQL={ lv_sql }|.

    DATA lt_all TYPE STANDARD TABLE OF zce_push WITH EMPTY KEY.
    APPEND VALUE #( id = 'I1' carrier = 'LH' amount = 300 info = lv_info ) TO lt_all.
    APPEND VALUE #( id = 'I2' carrier = 'LH' amount = 200 info = lv_info ) TO lt_all.
    APPEND VALUE #( id = 'I3' carrier = 'LH' amount = 100 info = lv_info ) TO lt_all.

    DATA lt_out TYPE STANDARD TABLE OF zce_push WITH EMPTY KEY.
    DATA lv_idx TYPE i VALUE 0.
    LOOP AT lt_all INTO DATA(ls_row).
      lv_idx += 1.
      IF lv_idx > lv_off AND lines( lt_out ) < lv_page.
        APPEND ls_row TO lt_out.
      ENDIF.
    ENDLOOP.
    io_response->set_total_number_of_records( lines( lt_all ) ).
    io_response->set_data( lt_out ).
  ENDMETHOD.
ENDCLASS.
"#,
            ),
            (
                "zcl_push_run.clas.abap",
                r#"
CLASS zcl_push_run DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_push_run IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT FROM zce_push
      FIELDS id, carrier, amount, info
      WHERE carrier = 'LH' AND amount >= 100
      ORDER BY amount DESCENDING
      INTO TABLE @DATA(lt_res)
      UP TO 2 ROWS
      OFFSET 1.
    out->write( |CNT={ lines( lt_res ) } FIRST={ lt_res[ 1 ]-id } SECOND={ lt_res[ 2 ]-id } INFO={ lt_res[ 1 ]-info }| ).
  ENDMETHOD.
ENDCLASS.
"#,
            ),
        ]);
        let out = res.console.plain_text();
        assert!(out.contains("CNT=2 FIRST=I2 SECOND=I3"), "out={out}");
        assert!(out.contains("R=2 S=1 P=2 O=1"), "out={out}");
        assert!(out.contains("CARRIER = 'LH'"), "out={out}");
    }

    #[test]
    fn cds_hierarchy_multiple_parents_spantree_and_cycles_breakup() {
        let res = run_files(&[
            (
                "zh_edge.tabl.abap",
                r#"
define table zh_edge {
  key edge_id   : abap.char(10) not null;
      node_id   : abap.char(10);
      parent_id : abap.char(10);
}
"#,
            ),
            (
                "zi_h_src.ddls.asddls",
                r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_H_SRC
  as select from zh_edge
  association [0..*] to ZI_H_SRC as _Parent on $projection.ParentId = _Parent.NodeId
{
  key edge_id   as EdgeId,
      node_id   as NodeId,
      parent_id as ParentId,
      _Parent
}
"#,
            ),
            (
                "zi_h_multi.ddls.asddls",
                r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define hierarchy ZI_H_MULTI
  as parent child hierarchy (
    source ZI_H_SRC
    child to parent association _Parent
    start where ParentId = ''
    multiple parents allowed
  )
{
  NodeId,
  $node.hierarchy_rank as HRank,
  $node.hierarchy_level as HLevel
}
"#,
            ),
            (
                "zi_h_span.ddls.asddls",
                r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define hierarchy ZI_H_SPAN
  as parent child hierarchy (
    source ZI_H_SRC
    child to parent association _Parent
    start where ParentId = ''
    multiple parents allowed
    spantree
  )
{
  NodeId,
  $node.hierarchy_rank as HRank
}
"#,
            ),
            (
                "zi_h_cyc.ddls.asddls",
                r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define hierarchy ZI_H_CYC
  as parent child hierarchy (
    source ZI_H_SRC
    child to parent association _Parent
    start where NodeId = 'C1'
    cycles breakup
  )
{
  NodeId,
  $node.hierarchy_level as HLevel,
  $node.hierarchy_is_cycle as IsCycle
}
"#,
            ),
            (
                "zcl_h_pol_run.clas.abap",
                r#"
CLASS zcl_h_pol_run DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_h_pol_run IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " Diamond DAG: R -> P1, R -> P2, P1 -> LEAF, P2 -> LEAF (two edges with NodeId='P1'/'P2' or same node matching both parents)
    DATA lt_rows TYPE STANDARD TABLE OF zh_edge WITH EMPTY KEY.
    " Use two rows sharing ParentId='P' with two parents matching NodeId='P'
    lt_rows = VALUE #(
      ( edge_id = 'E1' node_id = 'R'  parent_id = '' )
      ( edge_id = 'E2' node_id = 'P'  parent_id = 'R' )
      ( edge_id = 'E3' node_id = 'P'  parent_id = 'R' )
      ( edge_id = 'E4' node_id = 'L'  parent_id = 'P' )
      ( edge_id = 'C1' node_id = 'C1' parent_id = 'C2' )
      ( edge_id = 'C2' node_id = 'C2' parent_id = 'C1' )
    ).
    INSERT zh_edge FROM TABLE @lt_rows.

    SELECT FROM zi_h_multi FIELDS NodeId INTO TABLE @DATA(lt_multi).
    SELECT FROM zi_h_span  FIELDS NodeId INTO TABLE @DATA(lt_span).
    SELECT FROM zi_h_cyc   FIELDS NodeId, HLevel, IsCycle INTO TABLE @DATA(lt_cyc).

    DATA lv_multi_l TYPE i VALUE 0.
    LOOP AT lt_multi INTO DATA(lm) WHERE NodeId = 'L'.
      lv_multi_l += 1.
    ENDLOOP.
    DATA lv_span_l TYPE i VALUE 0.
    LOOP AT lt_span INTO DATA(ls) WHERE NodeId = 'L'.
      lv_span_l += 1.
    ENDLOOP.
    DATA lv_cyc_flag TYPE i VALUE 0.
    LOOP AT lt_cyc INTO DATA(lc) WHERE IsCycle = 1.
      lv_cyc_flag += 1.
    ENDLOOP.

    out->write( |MULTI_L={ lv_multi_l } SPAN_L={ lv_span_l } CYC_ROWS={ lines( lt_cyc ) } CYC_FLAGS={ lv_cyc_flag }| ).
  ENDMETHOD.
ENDCLASS.
"#,
            ),
        ]);
        let out = res.console.plain_text();
        assert!(
            out.contains("MULTI_L=2 SPAN_L=1 CYC_ROWS=3 CYC_FLAGS=1"),
            "out={out}"
        );
    }
}
