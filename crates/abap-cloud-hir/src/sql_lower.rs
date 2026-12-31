//! ABAP Cloud OpenSQL (`SELECT`, `WITH +cte`, Window Functions, Subqueries, `FOR ALL ENTRIES`, DML)
//! token-slice parser into unified `QueryPlan` / `HirSelect`.

use std::rc::Rc;

use abap_cloud_syntax::abap::SyntaxKind as K;
use abap_cloud_syntax::abap::SyntaxToken;
use abap_cloud_value::{AbapType, AbapValue, PackedDecimal};

use crate::cds_lower::default_entity_alias;
use crate::expr_lower::ExprParser;
use crate::model::{BinOp, HirExpr, HirPlace, HirStmt};
use crate::sql_ir::{
    CdsHierarchySpec, DbDmlKind, HirSelect, IndicatorMode, JoinKind, OrderByItem, PathSegment,
    QueryPlan, SelectIntoTarget, SelectItem, SetOpKind, SqlAggFn, SqlCond, SqlExpr,
    SqlIndicatorsSpec, SqlJoin, SqlSource, SqlSourceKind, SqlWindowFn, UnionBranch, WindowFrame,
    WindowFrameBound,
};
use crate::types_lower::{TypeScope, kw_at};

/// Lowers `WITH +cte1 AS ( SELECT ... ), +cte2 AS ( SELECT ... ) SELECT ...`!
pub fn lower_abap_with_select(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
    loop_body: Vec<HirStmt>,
    is_select_loop: bool,
) -> Result<HirSelect, String> {
    if toks.is_empty() || !kw_at(toks, 0, "WITH") {
        return Err("expected WITH".into());
    }
    let mut cur = 1;
    let mut ctes: Vec<(String, QueryPlan)> = Vec::new();

    while cur < toks.len() {
        if kw_at(toks, cur, "SELECT") {
            break;
        }
        let _ = kw_at(toks, cur, ",");
        if toks[cur].kind() == K::Comma {
            cur += 1;
            continue;
        }

        // CTE name: `+top_flights` (either `Operator("+")` glued to `Ident` OR single `+name` word)
        let mut cte_name = String::new();
        if toks[cur].text() == "+" && cur + 1 < toks.len() {
            cte_name.push('+');
            cte_name.push_str(&toks[cur + 1].text().to_ascii_uppercase());
            cur += 2;
        } else {
            cte_name.push_str(&toks[cur].text().to_ascii_uppercase());
            cur += 1;
        }

        // Optional column alias list `+cte( c1, c2 )`
        if toks.get(cur).is_some_and(|t| t.kind() == K::LParen) && !kw_at(toks, cur + 1, "SELECT") {
            let mut d = 1i32;
            cur += 1;
            while cur < toks.len() && d > 0 {
                match toks[cur].kind() {
                    K::LParen => d += 1,
                    K::RParen => d -= 1,
                    _ => {}
                }
                cur += 1;
            }
        }

        if !kw_at(toks, cur, "AS") {
            return Err(format!("expected `AS` after CTE `{cte_name}`"));
        }
        cur += 1;
        if toks.get(cur).is_none_or(|t| t.kind() != K::LParen) {
            return Err(format!("expected `(` opening CTE `{cte_name}` subquery"));
        }
        let sub_start = cur + 1;
        let mut depth = 1i32;
        cur += 1;
        while cur < toks.len() && depth > 0 {
            match toks[cur].kind() {
                K::LParen => depth += 1,
                K::RParen => depth -= 1,
                _ => {}
            }
            if depth > 0 {
                cur += 1;
            }
        }
        let sub_slice = &toks[sub_start..cur];
        if cur < toks.len() && toks[cur].kind() == K::RParen {
            cur += 1;
        }

        let cte_plan = lower_subquery_plan(sub_slice, scope)?;
        ctes.push((cte_name, cte_plan));

        // Skip optional `WITH ASSOCIATIONS (...)`
        if kw_at(toks, cur, "WITH") && kw_at(toks, cur + 1, "ASSOCIATIONS") {
            cur += 2;
            if toks.get(cur).is_some_and(|t| t.kind() == K::LParen) {
                let mut d = 1i32;
                cur += 1;
                while cur < toks.len() && d > 0 {
                    match toks[cur].kind() {
                        K::LParen => d += 1,
                        K::RParen => d -= 1,
                        _ => {}
                    }
                    cur += 1;
                }
            }
        }
    }

    let mut sel = lower_abap_select(&toks[cur..], scope, loop_body, is_select_loop)?;
    sel.query.ctes = ctes;
    Ok(sel)
}

pub fn lower_abap_select(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
    loop_body: Vec<HirStmt>,
    is_select_loop: bool,
) -> Result<HirSelect, String> {
    // Split top-level `UNION [ALL] | INTERSECT | EXCEPT` branches before finding `INTO`
    let (main_toks, set_branches, extracted_into, extracted_appending, trailing_privileged) =
        split_set_operations_and_into(toks);

    if main_toks.is_empty() || !kw_at(&main_toks, 0, "SELECT") {
        return Err("expected SELECT".into());
    }

    let mut is_single = false;
    if kw_at(&main_toks, 1, "SINGLE") {
        is_single = true;
    }

    let core = lower_select_core(&main_toks, scope)?;
    let mut query = core.plan;
    if trailing_privileged {
        query.privileged_access = true;
    }

    for (op, branch_toks) in set_branches {
        let mut unwrapped = branch_toks.as_slice();
        if unwrapped.first().is_some_and(|t| t.kind() == K::LParen)
            && unwrapped.last().is_some_and(|t| t.kind() == K::RParen)
        {
            unwrapped = &unwrapped[1..unwrapped.len() - 1];
        }
        let mut branch_core = lower_select_core(unwrapped, scope)?;
        if query.privileged_access {
            branch_core.plan.privileged_access = true;
        }
        query.unions.push(UnionBranch {
            op,
            query: Box::new(branch_core.plan),
        });
    }

    let (into_toks, appending) = if !extracted_into.is_empty() {
        (extracted_into, extracted_appending)
    } else {
        (core.into, core.appending)
    };

    let target = parse_into_target(
        &into_toks,
        is_single || (is_select_loop && core.package_size.is_none()),
        appending,
        scope,
    )?;

    Ok(HirSelect {
        is_single,
        query,
        target,
        package_size: core.package_size,
        indicators: core.indicators,
        loop_body,
    })
}

/// Lowers `OPEN CURSOR [WITH HOLD] <cursor> FOR SELECT ...` (or `FOR WITH +cte ... SELECT ...`).
pub fn lower_open_cursor(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<(HirPlace, HirSelect), String> {
    if !kw_at(toks, 0, "OPEN") || !kw_at(toks, 1, "CURSOR") {
        return Err("expected OPEN CURSOR".into());
    }
    let mut cur = 2;
    if kw_at(toks, cur, "WITH") && kw_at(toks, cur + 1, "HOLD") {
        cur += 2;
    }

    // Find top-level `FOR` keyword separating cursor place from `SELECT` / `WITH`
    let mut depth = 0i32;
    let mut for_pos = None;
    for (i, t) in toks.iter().enumerate().skip(cur) {
        match t.kind() {
            K::LParen | K::LBracket => depth += 1,
            K::RParen | K::RBracket => depth = (depth - 1).max(0),
            _ if depth == 0 && kw_at(toks, i, "FOR") => {
                for_pos = Some(i);
                break;
            }
            _ => {}
        }
    }
    let Some(fp) = for_pos else {
        return Err("OPEN CURSOR is missing `FOR SELECT ...`".into());
    };
    let mut ep = ExprParser::new(&toks[cur..fp], scope);
    let cursor = ep.parse_place()?;

    let sel_toks = &toks[fp + 1..];
    let query = if kw_at(sel_toks, 0, "WITH") {
        let mut wcur = 1;
        let mut ctes: Vec<(String, QueryPlan)> = Vec::new();
        while wcur < sel_toks.len() {
            if kw_at(sel_toks, wcur, "SELECT") {
                break;
            }
            if sel_toks[wcur].kind() == K::Comma {
                wcur += 1;
                continue;
            }
            let mut cte_name = String::new();
            if sel_toks[wcur].text() == "+" && wcur + 1 < sel_toks.len() {
                cte_name.push('+');
                cte_name.push_str(&sel_toks[wcur + 1].text().to_ascii_uppercase());
                wcur += 2;
            } else {
                cte_name.push_str(&sel_toks[wcur].text().to_ascii_uppercase());
                wcur += 1;
            }
            if !kw_at(sel_toks, wcur, "AS") {
                return Err(format!("expected `AS` after CTE `{cte_name}`"));
            }
            wcur += 1;
            if sel_toks.get(wcur).is_none_or(|t| t.kind() != K::LParen) {
                return Err(format!("expected `(` opening CTE `{cte_name}` subquery"));
            }
            let sub_start = wcur + 1;
            let mut d = 1i32;
            wcur += 1;
            while wcur < sel_toks.len() && d > 0 {
                match sel_toks[wcur].kind() {
                    K::LParen => d += 1,
                    K::RParen => d -= 1,
                    _ => {}
                }
                if d > 0 {
                    wcur += 1;
                }
            }
            let sub_slice = &sel_toks[sub_start..wcur];
            if wcur < sel_toks.len() && sel_toks[wcur].kind() == K::RParen {
                wcur += 1;
            }
            ctes.push((cte_name, lower_subquery_plan(sub_slice, scope)?));
        }
        let mut plan = lower_subquery_plan(&sel_toks[wcur..], scope)?;
        plan.ctes = ctes;
        plan
    } else {
        lower_subquery_plan(sel_toks, scope)?
    };

    let select = HirSelect {
        is_single: false,
        query,
        target: SelectIntoTarget::ScalarList(Vec::new()),
        package_size: None,
        indicators: None,
        loop_body: Vec::new(),
    };
    Ok((cursor, select))
}

/// Lowers `FETCH NEXT CURSOR <c> (INTO|APPENDING) [CORRESPONDING FIELDS OF] [TABLE] <target> [PACKAGE SIZE <n>]`.
pub fn lower_fetch_cursor(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<(HirExpr, SelectIntoTarget, Option<SqlExpr>), String> {
    if !kw_at(toks, 0, "FETCH") {
        return Err("expected FETCH".into());
    }
    let mut cur = 1;
    if kw_at(toks, cur, "NEXT") {
        cur += 1;
    }
    if !kw_at(toks, cur, "CURSOR") {
        return Err("expected CURSOR in FETCH NEXT CURSOR".into());
    }
    cur += 1;

    let mut depth = 0i32;
    let mut into_pos = None;
    let mut appending = false;
    for (i, t) in toks.iter().enumerate().skip(cur) {
        match t.kind() {
            K::LParen | K::LBracket => depth += 1,
            K::RParen | K::RBracket => depth = (depth - 1).max(0),
            _ if depth == 0 && (kw_at(toks, i, "INTO") || kw_at(toks, i, "APPENDING")) => {
                into_pos = Some(i);
                appending = kw_at(toks, i, "APPENDING");
                break;
            }
            _ => {}
        }
    }
    let Some(ip) = into_pos else {
        return Err("FETCH NEXT CURSOR is missing an `INTO` target".into());
    };

    let mut ep = ExprParser::new(&toks[cur..ip], scope);
    let cursor = ep.parse_expr()?;

    // Check for trailing `PACKAGE SIZE <expr>` after `INTO` target
    let mut depth2 = 0i32;
    let mut pkg_pos = None;
    for (i, t) in toks.iter().enumerate().skip(ip + 1) {
        match t.kind() {
            K::LParen | K::LBracket => depth2 += 1,
            K::RParen | K::RBracket => depth2 = (depth2 - 1).max(0),
            _ if depth2 == 0 && kw_at(toks, i, "PACKAGE") && kw_at(toks, i + 1, "SIZE") => {
                pkg_pos = Some(i);
                break;
            }
            _ => {}
        }
    }

    let target_end = pkg_pos.unwrap_or(toks.len());
    let target = parse_into_target(&toks[ip + 1..target_end], true, appending, scope)?;
    let package_size = if let Some(pp) = pkg_pos {
        let pkg_toks = &toks[pp + 2..];
        if pkg_toks.is_empty() {
            return Err("expected size expression after `PACKAGE SIZE`".into());
        }
        let mut sp = SqlParser::new(pkg_toks, scope);
        Some(sp.parse_expr()?)
    } else {
        None
    };

    Ok((cursor, target, package_size))
}

/// Lowers `CLOSE CURSOR <c>`.
pub fn lower_close_cursor(toks: &[SyntaxToken], scope: &TypeScope<'_>) -> Result<HirExpr, String> {
    if !kw_at(toks, 0, "CLOSE") || !kw_at(toks, 1, "CURSOR") {
        return Err("expected CLOSE CURSOR".into());
    }
    let mut ep = ExprParser::new(&toks[2..], scope);
    ep.parse_expr()
}

fn lower_subquery_plan(toks: &[SyntaxToken], scope: &TypeScope<'_>) -> Result<QueryPlan, String> {
    let (main_toks, set_branches, _, _, trailing_privileged) = split_set_operations_and_into(toks);
    let mut plan = lower_select_core(&main_toks, scope)?.plan;
    if trailing_privileged {
        plan.privileged_access = true;
    }
    for (op, btoks) in set_branches {
        let mut bplan = lower_select_core(&btoks, scope)?.plan;
        if plan.privileged_access {
            bplan.privileged_access = true;
        }
        plan.unions.push(UnionBranch {
            op,
            query: Box::new(bplan),
        });
    }
    Ok(plan)
}

struct LoweredSelectCore {
    plan: QueryPlan,
    into: Vec<SyntaxToken>,
    appending: bool,
    package_size: Option<SqlExpr>,
    indicators: Option<SqlIndicatorsSpec>,
}

fn lower_select_core(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<LoweredSelectCore, String> {
    if toks.is_empty() || !kw_at(toks, 0, "SELECT") {
        return Err("expected SELECT".into());
    }
    let mut cur = 1;
    let mut distinct = false;

    if kw_at(toks, cur, "SINGLE") {
        cur += 1;
        if kw_at(toks, cur, "FOR") && kw_at(toks, cur + 1, "UPDATE") {
            cur += 2;
        }
    } else if kw_at(toks, cur, "DISTINCT") {
        distinct = true;
        cur += 1;
    }

    let clauses = split_select_clauses(&toks[cur..]);
    if clauses.has_fields_distinct {
        distinct = true;
    }

    let (from, joins) = parse_from_and_joins(&clauses.from, scope)?;

    let field_toks = if !clauses.fields.is_empty() {
        &clauses.fields
    } else {
        &clauses.pre_from
    };
    let projections = parse_select_list(field_toks, scope)?;

    let for_all_entries = if clauses.fae_toks.is_empty() {
        None
    } else {
        let mut p = SqlParser::new(&clauses.fae_toks, scope);
        let _ = p.eat_kind(K::At);
        Some(Box::new(p.parse_host_expr()?))
    };

    let where_clause = if clauses.where_toks.is_empty() {
        None
    } else {
        let mut p = SqlParser::new(&clauses.where_toks, scope);
        Some(p.parse_cond()?)
    };

    let (group_by, grouping_sets) = if clauses.group_by.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        parse_group_by(&clauses.group_by, scope)?
    };

    let having = if clauses.having.is_empty() {
        None
    } else {
        let mut p = SqlParser::new(&clauses.having, scope);
        Some(p.parse_cond()?)
    };

    let order_by = if clauses.order_by.is_empty() {
        Vec::new()
    } else {
        parse_order_by(&clauses.order_by, scope)?
    };

    let up_to_rows = if clauses.up_to.is_empty() {
        None
    } else {
        let end = clauses
            .up_to
            .iter()
            .position(|t| t.text().eq_ignore_ascii_case("ROWS"))
            .unwrap_or(clauses.up_to.len());
        let mut p = SqlParser::new(&clauses.up_to[..end], scope);
        Some(p.parse_expr()?)
    };

    let offset = if clauses.offset.is_empty() {
        None
    } else {
        let mut p = SqlParser::new(&clauses.offset, scope);
        Some(p.parse_expr()?)
    };

    let package_size = if clauses.package_size.is_empty() {
        None
    } else {
        let mut p = SqlParser::new(&clauses.package_size, scope);
        Some(p.parse_expr()?)
    };

    let indicators = if clauses.indicators.is_empty() {
        None
    } else {
        parse_indicators(&clauses.indicators)?
    };

    let plan = QueryPlan {
        ctes: Vec::new(),
        distinct,
        from,
        joins,
        associations: Vec::new(),
        for_all_entries,
        projections,
        where_clause,
        group_by,
        grouping_sets,
        having,
        order_by,
        up_to_rows,
        offset,
        unions: Vec::new(),
        privileged_access: clauses.privileged_access,
    };

    Ok(LoweredSelectCore {
        plan,
        into: clauses.into,
        appending: clauses.appending,
        package_size,
        indicators,
    })
}

#[allow(clippy::type_complexity)]
fn split_set_operations_and_into(
    toks: &[SyntaxToken],
) -> (
    Vec<SyntaxToken>,
    Vec<(SetOpKind, Vec<SyntaxToken>)>,
    Vec<SyntaxToken>,
    bool,
    bool,
) {
    let mut main_toks = Vec::new();
    let mut branches: Vec<(SetOpKind, Vec<SyntaxToken>)> = Vec::new();
    let mut current_op: Option<SetOpKind> = None;
    let mut current_buf: Vec<SyntaxToken> = Vec::new();
    let mut trailing_into: Vec<SyntaxToken> = Vec::new();
    let mut trailing_appending = false;
    let mut in_trailing_into = false;
    let mut trailing_privileged = false;

    let mut depth = 0i32;
    let mut i = 0;

    while i < toks.len() {
        let t = &toks[i];
        match t.kind() {
            K::LParen | K::LBracket => depth += 1,
            K::RParen | K::RBracket => depth = (depth - 1).max(0),
            _ => {}
        }

        if depth == 0 {
            if kw_at(toks, i, "WITH")
                && kw_at(toks, i + 1, "PRIVILEGED")
                && kw_at(toks, i + 2, "ACCESS")
            {
                trailing_privileged = true;
                i += 3;
                continue;
            }
            if current_op.is_some() && (kw_at(toks, i, "INTO") || kw_at(toks, i, "APPENDING")) {
                trailing_appending = kw_at(toks, i, "APPENDING");
                in_trailing_into = true;
                i += 1;
                continue;
            }
            if kw_at(toks, i, "UNION") || kw_at(toks, i, "INTERSECT") || kw_at(toks, i, "EXCEPT") {
                in_trailing_into = false;
                let kw = toks[i].text().to_ascii_uppercase();
                i += 1;
                let mut is_all = false;
                if kw_at(toks, i, "ALL") {
                    is_all = true;
                    i += 1;
                } else if kw_at(toks, i, "DISTINCT") {
                    i += 1;
                }
                let next_op = match kw.as_str() {
                    "INTERSECT" => SetOpKind::Intersect,
                    "EXCEPT" => SetOpKind::Except,
                    _ if is_all => SetOpKind::UnionAll,
                    _ => SetOpKind::UnionDistinct,
                };
                if let Some(prev_op) = current_op.replace(next_op) {
                    branches.push((prev_op, std::mem::take(&mut current_buf)));
                }
                continue;
            }
        }

        if in_trailing_into {
            trailing_into.push(t.clone());
        } else if current_op.is_some() {
            current_buf.push(t.clone());
        } else {
            main_toks.push(t.clone());
        }
        i += 1;
    }

    if let Some(last_op) = current_op {
        branches.push((last_op, current_buf));
    }

    (
        main_toks,
        branches,
        trailing_into,
        trailing_appending,
        trailing_privileged,
    )
}

pub fn lower_abap_db_dml(
    stmt_kind: K,
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<DbDmlKind, String> {
    match stmt_kind {
        K::InsertDatabaseStmt => {
            let mut cur = 1;
            if kw_at(toks, cur, "INTO") {
                cur += 1;
            }
            let (table, next_c) = read_db_entity_name(toks, cur)?;
            cur = next_c;
            if kw_at(toks, cur, "CLIENT") && kw_at(toks, cur + 1, "SPECIFIED") {
                cur += 2;
            }
            if kw_at(toks, cur, "VALUES") || kw_at(toks, cur, "FROM") {
                cur += 1;
            }
            if kw_at(toks, cur, "TABLE") {
                cur += 1;
            }
            // Subquery insert: `INSERT dbtab FROM ( SELECT ... )`
            if toks.get(cur).is_some_and(|t| t.kind() == K::LParen)
                && kw_at(toks, cur + 1, "SELECT")
            {
                let mut depth = 0i32;
                let mut close_idx = toks.len();
                for (i, t) in toks.iter().enumerate().skip(cur) {
                    match t.kind() {
                        K::LParen => depth += 1,
                        K::RParen => {
                            depth -= 1;
                            if depth == 0 {
                                close_idx = i;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let inner = &toks[cur + 1..close_idx];
                let plan = lower_select_core(inner, scope)?.plan;
                return Ok(DbDmlKind::InsertSubquery {
                    table,
                    query: Box::new(plan),
                });
            }
            let accepting_pos = toks[cur..]
                .iter()
                .position(|t| t.text().eq_ignore_ascii_case("ACCEPTING"))
                .map(|p| cur + p);
            let end = accepting_pos.unwrap_or(toks.len());
            let accepting_duplicate_keys = accepting_pos.is_some();
            let mut ep = ExprParser::new(&toks[cur..end], scope);
            let source = ep.parse_expr()?;
            Ok(DbDmlKind::Insert {
                table,
                source,
                accepting_duplicate_keys,
            })
        }
        K::ModifyDatabaseStmt => {
            let (table, mut cur) = read_db_entity_name(toks, 1)?;
            if kw_at(toks, cur, "FROM") {
                cur += 1;
            }
            if kw_at(toks, cur, "TABLE") {
                cur += 1;
            }
            let mut ep = ExprParser::new(&toks[cur..], scope);
            let source = ep.parse_expr()?;
            Ok(DbDmlKind::Modify { table, source })
        }
        K::UpdateDatabaseStmt => {
            let (table, mut cur) = read_db_entity_name(toks, 1)?;
            // `UPDATE dbtab SET col1 = expr1, col2 = expr2 [WHERE cond]`
            if kw_at(toks, cur, "SET") {
                cur += 1;
                let where_pos = toks[cur..]
                    .iter()
                    .position(|t| t.text().eq_ignore_ascii_case("WHERE"))
                    .map(|p| cur + p);
                let set_end = where_pos.unwrap_or(toks.len());
                let assignments = parse_update_set_list(&toks[cur..set_end], scope)?;
                let where_cond = if let Some(wp) = where_pos {
                    let mut sp = SqlParser::new(&toks[wp + 1..], scope);
                    Some(Box::new(sp.parse_cond()?))
                } else {
                    None
                };
                return Ok(DbDmlKind::UpdateSet {
                    table,
                    assignments,
                    where_cond,
                });
            }
            if kw_at(toks, cur, "FROM") {
                cur += 1;
            }
            if kw_at(toks, cur, "TABLE") {
                cur += 1;
            }
            let mut ep = ExprParser::new(&toks[cur..], scope);
            let source = ep.parse_expr()?;
            Ok(DbDmlKind::Update { table, source })
        }
        K::DeleteDatabaseStmt => {
            let mut cur = 1;
            if kw_at(toks, cur, "FROM") {
                cur += 1;
                let (table, next_c) = read_db_entity_name(toks, cur)?;
                cur = next_c;
                let where_cond = if kw_at(toks, cur, "WHERE") {
                    let mut sp = SqlParser::new(&toks[cur + 1..], scope);
                    Some(Box::new(sp.parse_cond()?))
                } else {
                    None
                };
                return Ok(DbDmlKind::DeleteWhere {
                    table,
                    where_cond,
                    source: None,
                });
            }
            let (table, mut next_c) = read_db_entity_name(toks, cur)?;
            if kw_at(toks, next_c, "FROM") {
                next_c += 1;
            }
            if kw_at(toks, next_c, "TABLE") {
                next_c += 1;
            }
            let mut ep = ExprParser::new(&toks[next_c..], scope);
            let source = ep.parse_expr()?;
            Ok(DbDmlKind::DeleteWhere {
                table,
                where_cond: None,
                source: Some(source),
            })
        }
        _ => Err("unsupported DB DML statement".into()),
    }
}

fn parse_update_set_list(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<Vec<(String, SqlExpr)>, String> {
    let mut list = Vec::new();
    let mut p = SqlParser::new(toks, scope);
    while !p.is_eof() {
        let _ = p.eat_kind(K::Comma);
        if p.is_eof() {
            break;
        }
        let col = p
            .bump()
            .ok_or("expected column name in UPDATE SET")?
            .text()
            .to_ascii_uppercase();
        let compound_op = match p.peek().map(|t| t.text()) {
            Some("=") => None,
            Some("+=") => Some(BinOp::Add),
            Some("-=") => Some(BinOp::Sub),
            _ => {
                return Err(format!(
                    "expected `=`, `+=`, or `-=` after `{col}` in UPDATE SET"
                ));
            }
        };
        p.pos += 1;
        let rhs = p.parse_expr()?;
        let val = if let Some(bin_op) = compound_op {
            SqlExpr::Binary {
                op: bin_op,
                lhs: Box::new(SqlExpr::ColumnPath {
                    segments: vec![PathSegment {
                        name: col.clone(),
                        filter: None,
                        join_kind: None,
                    }],
                }),
                rhs: Box::new(rhs),
            }
        } else {
            rhs
        };
        list.push((col, val));
    }
    Ok(list)
}

#[derive(Default)]
struct SelectClauses {
    pre_from: Vec<SyntaxToken>,
    from: Vec<SyntaxToken>,
    fields: Vec<SyntaxToken>,
    has_fields_distinct: bool,
    fae_toks: Vec<SyntaxToken>,
    where_toks: Vec<SyntaxToken>,
    group_by: Vec<SyntaxToken>,
    having: Vec<SyntaxToken>,
    order_by: Vec<SyntaxToken>,
    into: Vec<SyntaxToken>,
    appending: bool,
    up_to: Vec<SyntaxToken>,
    offset: Vec<SyntaxToken>,
    package_size: Vec<SyntaxToken>,
    indicators: Vec<SyntaxToken>,
    privileged_access: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClauseKind {
    PreFrom,
    From,
    Fields,
    ForAllEntries,
    Where,
    GroupBy,
    Having,
    OrderBy,
    Into,
    UpTo,
    Offset,
    PackageSize,
    Indicators,
    IgnoredTail,
}

fn split_select_clauses(toks: &[SyntaxToken]) -> SelectClauses {
    let mut out = SelectClauses::default();
    let mut current = ClauseKind::PreFrom;
    let mut depth = 0i32;
    let mut i = 0;

    while i < toks.len() {
        let t = &toks[i];
        match t.kind() {
            K::LParen | K::LBracket => depth += 1,
            K::RParen | K::RBracket => depth = (depth - 1).max(0),
            _ => {}
        }

        if depth == 0 {
            if kw_at(toks, i, "FROM") && current == ClauseKind::PreFrom {
                current = ClauseKind::From;
                i += 1;
                continue;
            }
            if kw_at(toks, i, "FIELDS")
                && current != ClauseKind::Into
                && !(i > 0 && kw_at(toks, i - 1, "CORRESPONDING"))
            {
                current = ClauseKind::Fields;
                i += 1;
                if kw_at(toks, i, "DISTINCT") {
                    out.has_fields_distinct = true;
                    i += 1;
                }
                continue;
            }
            if kw_at(toks, i, "FOR")
                && kw_at(toks, i + 1, "ALL")
                && kw_at(toks, i + 2, "ENTRIES")
                && kw_at(toks, i + 3, "IN")
            {
                current = ClauseKind::ForAllEntries;
                i += 4;
                continue;
            }
            if kw_at(toks, i, "WHERE") {
                current = ClauseKind::Where;
                i += 1;
                continue;
            }
            if kw_at(toks, i, "GROUP") && kw_at(toks, i + 1, "BY") {
                current = ClauseKind::GroupBy;
                i += 2;
                continue;
            }
            if kw_at(toks, i, "HAVING") {
                current = ClauseKind::Having;
                i += 1;
                continue;
            }
            if kw_at(toks, i, "ORDER") && kw_at(toks, i + 1, "BY") {
                current = ClauseKind::OrderBy;
                i += 2;
                continue;
            }
            if kw_at(toks, i, "INTO") {
                current = ClauseKind::Into;
                out.appending = false;
                i += 1;
                continue;
            }
            if kw_at(toks, i, "APPENDING") {
                current = ClauseKind::Into;
                out.appending = true;
                i += 1;
                continue;
            }
            if kw_at(toks, i, "UP") && kw_at(toks, i + 1, "TO") {
                current = ClauseKind::UpTo;
                i += 2;
                continue;
            }
            if kw_at(toks, i, "OFFSET") {
                current = ClauseKind::Offset;
                i += 1;
                continue;
            }
            if kw_at(toks, i, "PACKAGE") && kw_at(toks, i + 1, "SIZE") {
                current = ClauseKind::PackageSize;
                i += 2;
                continue;
            }
            if kw_at(toks, i, "INDICATORS") {
                current = ClauseKind::Indicators;
                i += 1;
                continue;
            }
            if kw_at(toks, i, "WITH")
                && kw_at(toks, i + 1, "PRIVILEGED")
                && kw_at(toks, i + 2, "ACCESS")
            {
                out.privileged_access = true;
                i += 3;
                continue;
            }
            if kw_at(toks, i, "PRIVILEGED") {
                out.privileged_access = true;
                if kw_at(toks, i + 1, "ACCESS") {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if kw_at(toks, i, "BYPASSING") || kw_at(toks, i, "CLIENT") {
                current = ClauseKind::IgnoredTail;
                i += 1;
                continue;
            }
            if current == ClauseKind::UpTo && kw_at(toks, i, "ROWS") {
                out.up_to.push(t.clone());
                current = ClauseKind::IgnoredTail;
                i += 1;
                continue;
            }
        }

        match current {
            ClauseKind::PreFrom => out.pre_from.push(t.clone()),
            ClauseKind::From => out.from.push(t.clone()),
            ClauseKind::Fields => out.fields.push(t.clone()),
            ClauseKind::ForAllEntries => out.fae_toks.push(t.clone()),
            ClauseKind::Where => out.where_toks.push(t.clone()),
            ClauseKind::GroupBy => out.group_by.push(t.clone()),
            ClauseKind::Having => out.having.push(t.clone()),
            ClauseKind::OrderBy => out.order_by.push(t.clone()),
            ClauseKind::Into => out.into.push(t.clone()),
            ClauseKind::UpTo => out.up_to.push(t.clone()),
            ClauseKind::Offset => out.offset.push(t.clone()),
            ClauseKind::PackageSize => out.package_size.push(t.clone()),
            ClauseKind::Indicators => out.indicators.push(t.clone()),
            ClauseKind::IgnoredTail => {}
        }
        i += 1;
    }

    out
}

fn parse_from_and_joins(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<(SqlSource, Vec<SqlJoin>), String> {
    if toks.is_empty() {
        return Err("missing FROM source in SELECT".into());
    }
    let mut p = SqlParser::new(toks, scope);
    let from = p.parse_data_source()?;
    let mut joins = Vec::new();

    while !p.is_eof() {
        let jkind = if p.eat_kw("INNER") {
            if !p.eat_kw("JOIN") {
                return Err("expected `JOIN` after `INNER` in FROM clause".into());
            }
            JoinKind::Inner
        } else if p.eat_kw("LEFT") {
            let _ = p.eat_kw("OUTER");
            if !p.eat_kw("JOIN") {
                return Err("expected `JOIN` after `LEFT [OUTER]` in FROM clause".into());
            }
            JoinKind::LeftOuter
        } else if p.eat_kw("RIGHT") {
            let _ = p.eat_kw("OUTER");
            if !p.eat_kw("JOIN") {
                return Err("expected `JOIN` after `RIGHT [OUTER]` in FROM clause".into());
            }
            JoinKind::RightOuter
        } else if p.eat_kw("FULL") {
            let _ = p.eat_kw("OUTER");
            if !p.eat_kw("JOIN") {
                return Err("expected `JOIN` after `FULL [OUTER]` in FROM clause".into());
            }
            JoinKind::FullOuter
        } else if p.eat_kw("CROSS") {
            if !p.eat_kw("JOIN") {
                return Err("expected `JOIN` after `CROSS` in FROM clause".into());
            }
            JoinKind::Cross
        } else if p.eat_kw("JOIN") {
            JoinKind::Inner
        } else {
            let unexpected = p.peek().map_or("<eof>", |t| t.text());
            return Err(format!(
                "unexpected token `{unexpected}` in FROM clause (expected JOIN keyword)"
            ));
        };

        let jsrc = p.parse_data_source()?;
        let on = if jkind != JoinKind::Cross && p.eat_kw("ON") {
            p.parse_cond_until_join()?
        } else {
            SqlCond::True
        };
        joins.push(SqlJoin {
            kind: jkind,
            source: jsrc,
            on,
        });
    }

    Ok((from, joins))
}

fn parse_select_list(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<Vec<SelectItem>, String> {
    if toks.is_empty() || (toks.len() == 1 && toks[0].text() == "*") {
        return Ok(vec![SelectItem::AllColumns]);
    }
    let mut items = Vec::new();
    let mut p = SqlParser::new(toks, scope);

    while !p.is_eof() {
        let _ = p.eat_kind(K::Comma);
        if p.is_eof() {
            break;
        }
        if p.peek().is_some_and(|t| t.text() == "*") {
            p.pos += 1;
            items.push(SelectItem::AllColumns);
            continue;
        }
        if let Some(t0) = p.peek()
            && let Some(t1) = p.peek_n(1)
            && t1.text() == "~"
            && p.peek_n(2).is_some_and(|t2| t2.text() == "*")
        {
            items.push(SelectItem::AllFromAlias(t0.text().to_ascii_uppercase()));
            p.pos += 3;
            continue;
        }

        let expr = p.parse_expr()?;
        let alias = if p.eat_kw("AS") {
            p.bump().map(|t| t.text().to_ascii_uppercase())
        } else {
            None
        };
        items.push(SelectItem::Expr {
            expr,
            alias,
            is_key: false,
        });
    }

    Ok(items)
}

fn parse_group_by(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<(Vec<SqlExpr>, Vec<Vec<SqlExpr>>), String> {
    let mut p = SqlParser::new(toks, scope);
    let mut item_sets: Vec<Vec<Vec<SqlExpr>>> = Vec::new();
    let mut has_grouping_ext = false;

    while !p.is_eof() {
        let _ = p.eat_kind(K::Comma);
        if p.is_eof() {
            break;
        }
        let (sets, is_ext) = parse_grouping_item(&mut p)?;
        if is_ext {
            has_grouping_ext = true;
        }
        item_sets.push(sets);
    }

    if !has_grouping_ext {
        let flat: Vec<SqlExpr> = item_sets
            .into_iter()
            .flat_map(|s| s.into_iter().flatten())
            .collect();
        return Ok((flat, Vec::new()));
    }

    // Cartesian product of all grouping items (e.g. `GROUP BY a, ROLLUP( b, c )`).
    let mut combined: Vec<Vec<SqlExpr>> = vec![Vec::new()];
    for item in item_sets {
        let mut next = Vec::new();
        for prefix in &combined {
            for suffix in &item {
                let mut merged = prefix.clone();
                merged.extend(suffix.iter().cloned());
                next.push(merged);
            }
        }
        combined = next;
    }

    // Collect distinct base expressions for `group_by`
    let mut all_exprs = Vec::new();
    let mut seen_names = std::collections::HashSet::new();
    for s in &combined {
        for e in s {
            let key =
                crate::cds_lower::infer_default_col_name(e).unwrap_or_else(|| format!("{e:?}"));
            if seen_names.insert(key) {
                all_exprs.push(e.clone());
            }
        }
    }

    Ok((all_exprs, combined))
}

fn parse_grouping_item(p: &mut SqlParser<'_, '_>) -> Result<(Vec<Vec<SqlExpr>>, bool), String> {
    if p.at_kw("GROUPING")
        && p.peek_n(1)
            .is_some_and(|t| t.text().eq_ignore_ascii_case("SETS"))
    {
        p.pos += 2;
        if !p.eat_kind(K::LParen) {
            return Err("expected `(` after `GROUPING SETS`".into());
        }
        let mut sets: Vec<Vec<SqlExpr>> = Vec::new();
        while !p.is_eof() && !p.at_kind(K::RParen) {
            let _ = p.eat_kind(K::Comma);
            if p.at_kind(K::RParen) {
                break;
            }
            if p.eat_kind(K::LParen) {
                let mut one = Vec::new();
                while !p.is_eof() && !p.at_kind(K::RParen) {
                    let _ = p.eat_kind(K::Comma);
                    if p.at_kind(K::RParen) {
                        break;
                    }
                    one.push(p.parse_expr()?);
                }
                let _ = p.eat_kind(K::RParen);
                sets.push(one);
            } else if p.at_kw("ROLLUP") || p.at_kw("CUBE") || p.at_kw("GROUPING") {
                let (nested, _) = parse_grouping_item(p)?;
                sets.extend(nested);
            } else {
                sets.push(vec![p.parse_expr()?]);
            }
        }
        let _ = p.eat_kind(K::RParen);
        return Ok((sets, true));
    }

    if p.eat_kw("ROLLUP") {
        if !p.eat_kind(K::LParen) {
            return Err("expected `(` after `ROLLUP`".into());
        }
        let mut elems = Vec::new();
        while !p.is_eof() && !p.at_kind(K::RParen) {
            let _ = p.eat_kind(K::Comma);
            if p.at_kind(K::RParen) {
                break;
            }
            elems.push(p.parse_expr()?);
        }
        let _ = p.eat_kind(K::RParen);
        let mut sets = Vec::with_capacity(elems.len() + 1);
        for k in (0..=elems.len()).rev() {
            sets.push(elems[..k].to_vec());
        }
        return Ok((sets, true));
    }

    if p.eat_kw("CUBE") {
        if !p.eat_kind(K::LParen) {
            return Err("expected `(` after `CUBE`".into());
        }
        let mut elems = Vec::new();
        while !p.is_eof() && !p.at_kind(K::RParen) {
            let _ = p.eat_kind(K::Comma);
            if p.at_kind(K::RParen) {
                break;
            }
            elems.push(p.parse_expr()?);
        }
        let _ = p.eat_kind(K::RParen);
        const MAX_CUBE_COLUMNS: usize = 8;
        if elems.len() > MAX_CUBE_COLUMNS {
            return Err(format!(
                "GROUP BY CUBE supports at most {MAX_CUBE_COLUMNS} grouping columns (got {})",
                elems.len()
            ));
        }
        let k = elems.len();
        let mut sets = Vec::with_capacity(1usize << k);
        for mask in (0..(1usize << k)).rev() {
            let mut s = Vec::new();
            for (bit, e) in elems.iter().enumerate() {
                if (mask & (1 << (k - 1 - bit))) != 0 {
                    s.push(e.clone());
                }
            }
            sets.push(s);
        }
        return Ok((sets, true));
    }

    Ok((vec![vec![p.parse_expr()?]], false))
}

fn parse_indicators(toks: &[SyntaxToken]) -> Result<Option<SqlIndicatorsSpec>, String> {
    let mut cur = 0;
    let mode = if kw_at(toks, cur, "NOT") && kw_at(toks, cur + 1, "SET") {
        cur += 2;
        IndicatorMode::NotSet
    } else if kw_at(toks, cur, "SET") {
        cur += 1;
        IndicatorMode::Set
    } else if kw_at(toks, cur, "NULL") {
        cur += 1;
        IndicatorMode::Null
    } else {
        IndicatorMode::Set
    };
    if kw_at(toks, cur, "STRUCTURE") {
        cur += 1;
    }
    let Some(name_tok) = toks.get(cur) else {
        return Err(
            "expected indicator structure field name after `INDICATORS ... STRUCTURE`".into(),
        );
    };
    Ok(Some(SqlIndicatorsSpec {
        mode,
        field_name: name_tok.text().to_ascii_uppercase(),
    }))
}

fn parse_order_by(toks: &[SyntaxToken], scope: &TypeScope<'_>) -> Result<Vec<OrderByItem>, String> {
    if kw_at(toks, 0, "PRIMARY") && kw_at(toks, 1, "KEY") {
        return Ok(Vec::new());
    }
    let mut list = Vec::new();
    let mut p = SqlParser::new(toks, scope);
    while !p.is_eof() {
        let _ = p.eat_kind(K::Comma);
        if p.is_eof() {
            break;
        }
        let expr = p.parse_expr()?;
        let mut descending = false;
        if p.eat_kw("DESCENDING") {
            descending = true;
        } else {
            let _ = p.eat_kw("ASCENDING");
        }
        list.push(OrderByItem { expr, descending });
    }
    Ok(list)
}

fn parse_into_target(
    toks: &[SyntaxToken],
    default_work_area: bool,
    appending: bool,
    scope: &TypeScope<'_>,
) -> Result<SelectIntoTarget, String> {
    if toks.is_empty() {
        return Err(
            "SELECT is missing an `INTO` target (e.g. `INTO TABLE @FINAL(lt_result)`)".into(),
        );
    }
    let mut cur = 0;
    let mut corresponding = false;
    if kw_at(toks, cur, "CORRESPONDING")
        && kw_at(toks, cur + 1, "FIELDS")
        && kw_at(toks, cur + 2, "OF")
    {
        corresponding = true;
        cur += 3;
    }

    let mut into_new = false;
    if kw_at(toks, cur, "NEW") {
        into_new = true;
        cur += 1;
    }

    let is_table = if kw_at(toks, cur, "TABLE") {
        cur += 1;
        true
    } else {
        appending && !default_work_area
    };

    if kw_at(toks, cur, "NEW") {
        into_new = true;
        cur += 1;
    }

    if !is_table && !into_new && toks.get(cur).is_some_and(|t| t.kind() == K::LParen) {
        cur += 1;
        let mut places = Vec::new();
        while cur < toks.len() && toks[cur].kind() != K::RParen {
            if toks[cur].kind() == K::Comma {
                cur += 1;
                continue;
            }
            let mut depth = 0i32;
            let mut end = toks.len();
            for (i, t) in toks.iter().enumerate().skip(cur) {
                match t.kind() {
                    K::LParen | K::LBracket => depth += 1,
                    K::RParen => {
                        if depth == 0 {
                            end = i;
                            break;
                        }
                        depth -= 1;
                    }
                    K::RBracket => depth = (depth - 1).max(0),
                    K::Comma if depth == 0 => {
                        end = i;
                        break;
                    }
                    _ => {}
                }
            }
            let mut ep = ExprParser::new(&toks[cur..end], scope);
            places.push(ep.parse_place()?);
            cur = end;
        }
        return Ok(SelectIntoTarget::ScalarList(places));
    }

    let mut ep = ExprParser::new(&toks[cur..], scope);
    let place = ep.parse_place()?;

    if is_table {
        Ok(SelectIntoTarget::Table {
            place,
            corresponding,
            appending,
            into_new,
        })
    } else {
        Ok(SelectIntoTarget::WorkArea {
            place,
            corresponding,
            into_new,
        })
    }
}

fn read_db_entity_name(toks: &[SyntaxToken], mut idx: usize) -> Result<(String, usize), String> {
    let Some(t) = toks.get(idx) else {
        return Err("expected database table, CDS view, or `+cte` name".into());
    };
    // CTE reference `+top_flights`
    let mut out = if t.text() == "+" && idx + 1 < toks.len() {
        idx += 2;
        format!("+{}", toks[idx - 1].text().to_ascii_uppercase())
    } else {
        idx += 1;
        t.text().to_ascii_uppercase()
    };
    while idx < toks.len()
        && toks[idx].text_range().start() == toks[idx - 1].text_range().end()
        && !matches!(toks[idx].kind(), K::LParen | K::RParen | K::Comma)
    {
        out.push_str(&toks[idx].text().to_ascii_uppercase());
        idx += 1;
    }
    Ok((out, idx))
}

struct SqlParser<'a, 's> {
    toks: &'a [SyntaxToken],
    pos: usize,
    scope: &'s TypeScope<'s>,
}

impl<'a, 's> SqlParser<'a, 's> {
    fn new(toks: &'a [SyntaxToken], scope: &'s TypeScope<'s>) -> Self {
        Self {
            toks,
            pos: 0,
            scope,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.toks.len()
    }

    fn peek(&self) -> Option<&'a SyntaxToken> {
        self.toks.get(self.pos)
    }

    fn peek_n(&self, n: usize) -> Option<&'a SyntaxToken> {
        self.toks.get(self.pos + n)
    }

    fn bump(&mut self) -> Option<&'a SyntaxToken> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn at_kw(&self, kw: &str) -> bool {
        kw_at(self.toks, self.pos, kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.at_kw(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn at_kind(&self, k: K) -> bool {
        self.peek().is_some_and(|t| t.kind() == k)
    }

    fn eat_kind(&mut self, k: K) -> bool {
        if self.at_kind(k) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn at_join_start(&self) -> bool {
        self.at_kw("INNER")
            || self.at_kw("LEFT")
            || self.at_kw("RIGHT")
            || self.at_kw("FULL")
            || self.at_kw("CROSS")
            || self.at_kw("JOIN")
    }

    fn parse_data_source(&mut self) -> Result<SqlSource, String> {
        if self.eat_kind(K::At) {
            let host_expr = self.parse_host_expr()?;
            let default_al = match &host_expr {
                HirExpr::Var(v) => v.clone(),
                _ => "ITAB".into(),
            };
            let alias = if self.eat_kw("AS") {
                self.bump()
                    .map_or(default_al, |t| t.text().to_ascii_uppercase())
            } else {
                default_al
            };
            return Ok(SqlSource {
                kind: SqlSourceKind::HostTable(Box::new(host_expr)),
                alias,
            });
        }

        if self.at_kw("HIERARCHY") && self.peek_n(1).is_some_and(|t| t.kind() == K::LParen) {
            return self.parse_inline_hierarchy_source();
        }

        let (name, next_i) = read_db_entity_name(self.toks, self.pos)?;
        self.pos = next_i;

        let mut args = Vec::new();
        if self.eat_kind(K::LParen) {
            while !self.is_eof() && !self.at_kind(K::RParen) {
                let _ = self.eat_kind(K::Comma);
                if self.at_kind(K::RParen) {
                    break;
                }
                let pname = self
                    .bump()
                    .ok_or("expected parameter name")?
                    .text()
                    .to_ascii_uppercase();
                if !self.peek().is_some_and(|t| t.text() == "=") {
                    return Err("expected `=` in CDS parameter binding".into());
                }
                self.pos += 1;
                let pval = self.parse_expr()?;
                args.push((pname, pval));
            }
            let _ = self.eat_kind(K::RParen);
        }

        let alias = if self.eat_kw("AS") {
            self.bump().map_or_else(
                || default_entity_alias(&name),
                |t| t.text().to_ascii_uppercase(),
            )
        } else {
            default_entity_alias(&name)
        };

        Ok(SqlSource {
            kind: SqlSourceKind::NamedEntity { name, args },
            alias,
        })
    }

    fn parse_inline_hierarchy_source(&mut self) -> Result<SqlSource, String> {
        self.pos += 2; // consume `HIERARCHY` + `(`
        let inner_start = self.pos;
        let mut depth = 1i32;
        while self.pos < self.toks.len() && depth > 0 {
            match self.toks[self.pos].kind() {
                K::LParen => depth += 1,
                K::RParen => depth -= 1,
                _ => {}
            }
            if depth > 0 {
                self.pos += 1;
            }
        }
        let inner = &self.toks[inner_start..self.pos];
        let _ = self.eat_kind(K::RParen);

        let is_hier_clause_kw = |toks: &[SyntaxToken], idx: usize| -> bool {
            kw_at(toks, idx, "SOURCE")
                || (kw_at(toks, idx, "CHILD")
                    && kw_at(toks, idx + 1, "TO")
                    && kw_at(toks, idx + 2, "PARENT"))
                || (kw_at(toks, idx, "START") && kw_at(toks, idx + 1, "WHERE"))
                || (kw_at(toks, idx, "SIBLINGS")
                    && kw_at(toks, idx + 1, "ORDER")
                    && kw_at(toks, idx + 2, "BY"))
                || kw_at(toks, idx, "ORPHANS")
                || kw_at(toks, idx, "MULTIPLE")
                || kw_at(toks, idx, "CYCLES")
                || kw_at(toks, idx, "CACHE")
                || kw_at(toks, idx, "DIRECTORY")
                || kw_at(toks, idx, "LOAD")
                || kw_at(toks, idx, "DEPTH")
                || kw_at(toks, idx, "NODETYPE")
        };

        let mut source: Option<SqlSource> = None;
        let mut child_to_parent_assoc: Option<String> = None;
        let mut start_where: Option<SqlCond> = None;
        let mut siblings_order_by: Vec<OrderByItem> = Vec::new();
        let mut orphans_as_root = false;
        let mut multiple_parents = false;
        let mut spantree = false;
        let mut cycles_breakup = false;

        let mut i = 0;
        while i < inner.len() {
            if kw_at(inner, i, "SOURCE") {
                i += 1;
                let s_start = i;
                let mut d = 0i32;
                while i < inner.len() {
                    match inner[i].kind() {
                        K::LParen | K::LBracket => d += 1,
                        K::RParen | K::RBracket => d = (d - 1).max(0),
                        _ => {}
                    }
                    if d == 0 && is_hier_clause_kw(inner, i) {
                        break;
                    }
                    i += 1;
                }
                let mut sp = SqlParser::new(&inner[s_start..i], self.scope);
                source = Some(sp.parse_data_source()?);
                continue;
            }
            if kw_at(inner, i, "CHILD")
                && kw_at(inner, i + 1, "TO")
                && kw_at(inner, i + 2, "PARENT")
            {
                i += 3;
                if kw_at(inner, i, "ASSOCIATION") {
                    i += 1;
                }
                if let Some(atok) = inner.get(i) {
                    let clean = atok.text().trim_start_matches('\\').to_ascii_uppercase();
                    child_to_parent_assoc = Some(clean);
                    i += 1;
                }
                continue;
            }
            if kw_at(inner, i, "START") && kw_at(inner, i + 1, "WHERE") {
                i += 2;
                let w_start = i;
                let mut d = 0i32;
                while i < inner.len() {
                    match inner[i].kind() {
                        K::LParen | K::LBracket => d += 1,
                        K::RParen | K::RBracket => d = (d - 1).max(0),
                        _ => {}
                    }
                    if d == 0 && is_hier_clause_kw(inner, i) {
                        break;
                    }
                    i += 1;
                }
                let mut sp = SqlParser::new(&inner[w_start..i], self.scope);
                start_where = Some(sp.parse_cond()?);
                continue;
            }
            if kw_at(inner, i, "SIBLINGS")
                && kw_at(inner, i + 1, "ORDER")
                && kw_at(inner, i + 2, "BY")
            {
                i += 3;
                let o_start = i;
                let mut d = 0i32;
                while i < inner.len() {
                    match inner[i].kind() {
                        K::LParen | K::LBracket => d += 1,
                        K::RParen | K::RBracket => d = (d - 1).max(0),
                        _ => {}
                    }
                    if d == 0 && is_hier_clause_kw(inner, i) {
                        break;
                    }
                    i += 1;
                }
                siblings_order_by = parse_order_by(&inner[o_start..i], self.scope)?;
                continue;
            }
            if kw_at(inner, i, "ORPHANS") {
                i += 1;
                if kw_at(inner, i, "ROOT") {
                    orphans_as_root = true;
                    i += 1;
                }
                continue;
            }
            if kw_at(inner, i, "MULTIPLE")
                && kw_at(inner, i + 1, "PARENTS")
                && kw_at(inner, i + 2, "ALLOWED")
            {
                multiple_parents = true;
                i += 3;
                continue;
            }
            if kw_at(inner, i, "SPANTREE") {
                spantree = true;
                i += 1;
                continue;
            }
            if kw_at(inner, i, "CYCLES") && kw_at(inner, i + 1, "BREAKUP") {
                cycles_breakup = true;
                i += 2;
                continue;
            }
            i += 1;
        }

        let source = source.ok_or("HIERARCHY( ... ) is missing `SOURCE <entity>`")?;
        let child_to_parent_assoc = child_to_parent_assoc
            .ok_or("HIERARCHY( ... ) is missing `CHILD TO PARENT ASSOCIATION <assoc>`")?;

        let default_alias = source.alias.clone();
        let alias = if self.eat_kw("AS") {
            self.bump()
                .map_or(default_alias, |t| t.text().to_ascii_uppercase())
        } else {
            default_alias
        };

        Ok(SqlSource {
            kind: SqlSourceKind::Hierarchy(Box::new(CdsHierarchySpec {
                source,
                child_to_parent_assoc,
                start_where,
                siblings_order_by,
                orphans_as_root,
                multiple_parents,
                spantree,
                cycles_breakup,
            })),
            alias,
        })
    }

    fn parse_cond_until_join(&mut self) -> Result<SqlCond, String> {
        let start = self.pos;
        let mut depth = 0i32;
        while self.pos < self.toks.len() {
            match self.toks[self.pos].kind() {
                K::LParen => depth += 1,
                K::RParen => depth = (depth - 1).max(0),
                _ => {}
            }
            if depth == 0 && self.at_join_start() {
                break;
            }
            self.pos += 1;
        }
        let sub = &self.toks[start..self.pos];
        let mut sub_p = SqlParser::new(sub, self.scope);
        let cond = sub_p.parse_cond()?;
        if !sub_p.is_eof() {
            let unexpected = sub_p.peek().map_or("<eof>", |t| t.text());
            return Err(format!("unexpected token `{unexpected}` in JOIN ON clause"));
        }
        Ok(cond)
    }

    fn parse_cond(&mut self) -> Result<SqlCond, String> {
        let mut lhs = self.parse_and()?;
        while self.eat_kw("OR") {
            let rhs = self.parse_and()?;
            lhs = SqlCond::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<SqlCond, String> {
        let mut lhs = self.parse_not()?;
        while self.eat_kw("AND") {
            let rhs = self.parse_not()?;
            lhs = SqlCond::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<SqlCond, String> {
        // `[NOT] EXISTS ( SELECT ... )`
        if self.at_kw("EXISTS") && self.peek_n(1).is_some_and(|t| t.kind() == K::LParen) {
            self.pos += 1;
            let sub = self.consume_paren_subquery()?;
            return Ok(SqlCond::Exists {
                subquery: Box::new(sub),
                negated: false,
            });
        }
        if self.eat_kw("NOT") {
            if self.at_kw("EXISTS") && self.peek_n(1).is_some_and(|t| t.kind() == K::LParen) {
                self.pos += 1;
                let sub = self.consume_paren_subquery()?;
                return Ok(SqlCond::Exists {
                    subquery: Box::new(sub),
                    negated: true,
                });
            }
            return Ok(SqlCond::Not(Box::new(self.parse_not()?)));
        }
        if self.at_kind(K::LParen) && self.looks_like_paren_cond() {
            self.pos += 1;
            let c = self.parse_cond()?;
            let _ = self.eat_kind(K::RParen);
            return Ok(c);
        }
        self.parse_predicate()
    }

    fn consume_paren_subquery(&mut self) -> Result<QueryPlan, String> {
        if !self.eat_kind(K::LParen) {
            return Err("expected `(` before subquery".into());
        }
        let start = self.pos;
        let mut depth = 1i32;
        while self.pos < self.toks.len() && depth > 0 {
            match self.toks[self.pos].kind() {
                K::LParen => depth += 1,
                K::RParen => depth -= 1,
                _ => {}
            }
            if depth > 0 {
                self.pos += 1;
            }
        }
        let slice = &self.toks[start..self.pos];
        let _ = self.eat_kind(K::RParen);
        lower_subquery_plan(slice, self.scope)
    }

    fn looks_like_paren_cond(&self) -> bool {
        let mut d = 0i32;
        for t in &self.toks[self.pos..] {
            match t.kind() {
                K::LParen => d += 1,
                K::RParen => {
                    d -= 1;
                    if d == 0 {
                        break;
                    }
                }
                _ if d == 1 => {
                    let up = t.text().to_ascii_uppercase();
                    if matches!(
                        up.as_str(),
                        "=" | "<>"
                            | "<"
                            | "<="
                            | ">"
                            | ">="
                            | "EQ"
                            | "NE"
                            | "LT"
                            | "LE"
                            | "GT"
                            | "GE"
                            | "LIKE"
                            | "BETWEEN"
                            | "IN"
                            | "IS"
                            | "AND"
                            | "OR"
                            | "EXISTS"
                    ) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn parse_predicate(&mut self) -> Result<SqlCond, String> {
        let lhs = self.parse_expr()?;

        if self.eat_kw("IS") {
            let negated = self.eat_kw("NOT");
            if self.eat_kw("NULL") {
                return Ok(SqlCond::IsNull { expr: lhs, negated });
            }
            if self.eat_kw("INITIAL") {
                return Ok(SqlCond::IsInitial { expr: lhs, negated });
            }
        }

        let negated_kw = if self.at_kw("NOT")
            && self.peek_n(1).is_some_and(|t| {
                matches!(
                    t.text().to_ascii_uppercase().as_str(),
                    "BETWEEN" | "LIKE" | "IN"
                )
            }) {
            self.pos += 1;
            true
        } else {
            false
        };

        if self.eat_kw("BETWEEN") {
            let low = self.parse_expr()?;
            if !self.eat_kw("AND") {
                return Err("expected AND in SQL BETWEEN".into());
            }
            let high = self.parse_expr()?;
            return Ok(SqlCond::Between {
                expr: lhs,
                low,
                high,
                negated: negated_kw,
            });
        }

        if self.eat_kw("LIKE") {
            let pattern = self.parse_expr()?;
            return Ok(SqlCond::Like {
                expr: lhs,
                pattern,
                negated: negated_kw,
            });
        }

        if self.eat_kw("IN") {
            // 1. `IN ( SELECT ... )` subquery!
            if self.at_kind(K::LParen)
                && self
                    .peek_n(1)
                    .is_some_and(|t| t.text().eq_ignore_ascii_case("SELECT"))
            {
                let sub = self.consume_paren_subquery()?;
                return Ok(SqlCond::InSubquery {
                    expr: lhs,
                    subquery: Box::new(sub),
                    negated: negated_kw,
                });
            }
            // 2. `IN ( v1, v2, ... )` value list
            if self.eat_kind(K::LParen) {
                let mut values = Vec::new();
                while !self.is_eof() && !self.at_kind(K::RParen) {
                    let _ = self.eat_kind(K::Comma);
                    if self.at_kind(K::RParen) {
                        break;
                    }
                    values.push(self.parse_expr()?);
                }
                let _ = self.eat_kind(K::RParen);
                return Ok(SqlCond::InList {
                    expr: lhs,
                    values,
                    negated: negated_kw,
                });
            }
            // 3. `IN @lt_range` range table!
            let _ = self.eat_kind(K::At);
            let host_table = self.parse_host_expr()?;
            return Ok(SqlCond::InRangeTable {
                expr: lhs,
                host_table: Box::new(host_table),
                negated: negated_kw,
            });
        }

        let op = self.parse_cmp_op()?;
        let rhs = self.parse_expr()?;
        Ok(SqlCond::Compare { op, lhs, rhs })
    }

    fn parse_cmp_op(&mut self) -> Result<BinOp, String> {
        let Some(t) = self.peek() else {
            return Err("expected SQL comparison operator".into());
        };
        if t.text() == "<"
            && let Some(n) = self.peek_n(1)
            && n.text_range().start() == t.text_range().end()
        {
            if n.text() == ">" {
                self.pos += 2;
                return Ok(BinOp::Ne);
            }
            if n.text() == "=" {
                self.pos += 2;
                return Ok(BinOp::Le);
            }
        }
        if t.text() == ">"
            && let Some(n) = self.peek_n(1)
            && n.text_range().start() == t.text_range().end()
            && n.text() == "="
        {
            self.pos += 2;
            return Ok(BinOp::Ge);
        }
        let op = match t.text().to_ascii_uppercase().as_str() {
            "=" | "EQ" => BinOp::Eq,
            "<>" | "NE" => BinOp::Ne,
            "<" | "LT" => BinOp::Lt,
            "<=" | "LE" => BinOp::Le,
            ">" | "GT" => BinOp::Gt,
            ">=" | "GE" => BinOp::Ge,
            _ => return Err(format!("unexpected SQL comparison operator `{}`", t.text())),
        };
        self.pos += 1;
        Ok(op)
    }

    fn parse_expr(&mut self) -> Result<SqlExpr, String> {
        self.parse_additive()
    }

    fn parse_additive(&mut self) -> Result<SqlExpr, String> {
        let mut lhs = self.parse_multiplicative()?;
        while let Some(t) = self.peek() {
            let op = if t.text() == "+" {
                BinOp::Add
            } else if t.text() == "-" {
                BinOp::Sub
            } else if t.text() == "&&" {
                BinOp::Concat
            } else {
                break;
            };
            self.pos += 1;
            let rhs = self.parse_multiplicative()?;
            lhs = SqlExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self) -> Result<SqlExpr, String> {
        let mut lhs = self.parse_unary()?;
        while let Some(t) = self.peek() {
            let op = match t.text() {
                "*" => BinOp::Mul,
                "/" => BinOp::Div,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = SqlExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<SqlExpr, String> {
        if self.peek().is_some_and(|t| t.text() == "-") {
            self.pos += 1;
            return Ok(SqlExpr::Neg(Box::new(self.parse_unary()?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<SqlExpr, String> {
        let Some(tok) = self.peek() else {
            return Err("unexpected end of SQL expression".into());
        };

        if tok.kind() == K::LParen {
            self.pos += 1;
            let inner = self.parse_expr()?;
            let _ = self.eat_kind(K::RParen);
            return Ok(inner);
        }

        if tok.kind() == K::At {
            self.pos += 1;
            let host = self.parse_host_expr()?;
            return Ok(SqlExpr::HostExpr(Box::new(host)));
        }

        if tok.kind() == K::Number {
            let txt = tok.text();
            self.pos += 1;
            if let Ok(v) = txt.parse::<i32>() {
                return Ok(SqlExpr::Literal(AbapValue::Int4(v)));
            }
            if let Ok(p) = PackedDecimal::parse_str(txt, 16, 4) {
                return Ok(SqlExpr::Literal(AbapValue::Packed(p)));
            }
        }

        if tok.kind() == K::CharLiteral {
            let raw = tok
                .text()
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(tok.text())
                .replace("''", "'");
            let len = raw.chars().count().max(1);
            self.pos += 1;
            return Ok(SqlExpr::Literal(AbapValue::Char {
                value: raw.trim_end_matches(' ').to_string(),
                len,
            }));
        }

        if tok.kind() == K::StringLiteral {
            let raw = tok
                .text()
                .strip_prefix('`')
                .and_then(|s| s.strip_suffix('`'))
                .unwrap_or(tok.text())
                .replace("``", "`");
            self.pos += 1;
            return Ok(SqlExpr::Literal(AbapValue::Str(Rc::from(raw))));
        }

        // ABAP SQL / 2611 Typed Literal (`d`20270115``, `char`LH``, `int8`42``, ...)
        if matches!(tok.kind(), K::Ident | K::Keyword | K::Word)
            && let Some(lit_t) = self.peek_n(1)
            && lit_t.text_range().start() == tok.text_range().end()
            && matches!(lit_t.kind(), K::StringLiteral | K::CharLiteral)
        {
            let prefix = tok.text();
            let qchar = if lit_t.kind() == K::CharLiteral {
                '\''
            } else {
                '`'
            };
            let raw = lit_t
                .text()
                .strip_prefix(qchar)
                .and_then(|s| s.strip_suffix(qchar))
                .unwrap_or(lit_t.text());
            self.pos += 2;
            let val = crate::expr_lower::parse_typed_literal_value(prefix, raw, qchar)?;
            return Ok(SqlExpr::Literal(val));
        }

        if self.at_kw("NULL")
            && !self
                .peek_n(1)
                .is_some_and(|t| matches!(t.text(), "~" | "-" | "("))
        {
            self.pos += 1;
            return Ok(SqlExpr::Null);
        }

        if self.eat_kw("CASE") {
            return self.parse_sql_case();
        }

        if self.at_kw("CAST") && self.peek_n(1).is_some_and(|t| t.kind() == K::LParen) {
            self.pos += 2;
            let inner = self.parse_expr()?;
            if !self.eat_kw("AS") {
                return Err("expected `AS <type>` in SQL `CAST( ... )`".into());
            }
            let target_type = self.parse_cast_target_type()?;
            return Ok(SqlExpr::Cast {
                expr: Box::new(inner),
                target_type,
            });
        }

        if self.at_kw("FLTP_TO_DEC") && self.peek_n(1).is_some_and(|t| t.kind() == K::LParen) {
            self.pos += 2;
            let inner = self.parse_expr()?;
            if self.eat_kw("AS") {
                let target_type = self.parse_cast_target_type()?;
                return Ok(SqlExpr::Cast {
                    expr: Box::new(inner),
                    target_type,
                });
            }
            let mut args = vec![inner];
            while !self.is_eof() && !self.at_kind(K::RParen) {
                let _ = self.eat_kind(K::Comma);
                if self.at_kind(K::RParen) {
                    break;
                }
                args.push(self.parse_expr()?);
            }
            let _ = self.eat_kind(K::RParen);
            return Ok(SqlExpr::FuncCall {
                name: "FLTP_TO_DEC".into(),
                args,
            });
        }

        let word_up = tok.text().to_ascii_uppercase();
        if self.peek_n(1).is_some_and(|t| t.kind() == K::LParen) {
            self.pos += 2; // name + `(`

            // Ranking window functions `ROW_NUMBER( ) OVER(...)`, `RANK( ) OVER(...)`, `DENSE_RANK( ) OVER(...)`
            if matches!(word_up.as_str(), "ROW_NUMBER" | "RANK" | "DENSE_RANK") {
                let _ = self.eat_kind(K::RParen);
                let wfn = match word_up.as_str() {
                    "ROW_NUMBER" => SqlWindowFn::RowNumber,
                    "RANK" => SqlWindowFn::Rank,
                    _ => SqlWindowFn::DenseRank,
                };
                let (partition_by, order_by, frame) = self.parse_over_clause()?;
                return Ok(SqlExpr::Window {
                    func: wfn,
                    arg: None,
                    extra_args: Vec::new(),
                    partition_by,
                    order_by,
                    frame,
                });
            }

            // Analytic / value window functions: `LEAD`, `LAG`, `FIRST_VALUE`, `LAST_VALUE`, `NTILE`
            if matches!(
                word_up.as_str(),
                "LEAD" | "LAG" | "FIRST_VALUE" | "LAST_VALUE" | "NTILE"
            ) {
                let mut wargs = Vec::new();
                while !self.is_eof() && !self.at_kind(K::RParen) {
                    let _ = self.eat_kind(K::Comma);
                    if self.at_kind(K::RParen) {
                        break;
                    }
                    wargs.push(self.parse_expr()?);
                }
                let _ = self.eat_kind(K::RParen);
                let arg = if wargs.is_empty() {
                    None
                } else {
                    Some(Box::new(wargs.remove(0)))
                };
                let wfn = match word_up.as_str() {
                    "LEAD" => SqlWindowFn::Lead,
                    "LAG" => SqlWindowFn::Lag,
                    "FIRST_VALUE" => SqlWindowFn::FirstValue,
                    "LAST_VALUE" => SqlWindowFn::LastValue,
                    _ => SqlWindowFn::Ntile,
                };
                let (partition_by, order_by, frame) = self.parse_over_clause()?;
                return Ok(SqlExpr::Window {
                    func: wfn,
                    arg,
                    extra_args: wargs,
                    partition_by,
                    order_by,
                    frame,
                });
            }

            // `GROUPING( col )` subtotal indicator aggregate
            if word_up == "GROUPING" {
                let arg = self.parse_expr()?;
                let _ = self.eat_kind(K::RParen);
                return Ok(SqlExpr::Aggregate {
                    func: SqlAggFn::Grouping,
                    arg: Some(Box::new(arg)),
                    separator: None,
                    order_by: Vec::new(),
                });
            }

            // `STRING_AGG( [DISTINCT] col, sep [ORDER BY ...] )`
            if word_up == "STRING_AGG" {
                let _is_distinct = self.eat_kw("DISTINCT");
                let arg = self.parse_expr()?;
                let separator = if self.eat_kind(K::Comma) {
                    Some(Box::new(self.parse_expr()?))
                } else {
                    None
                };
                let mut order_by = Vec::new();
                if self.eat_kw("ORDER") && self.eat_kw("BY") {
                    while !self.is_eof() && !self.at_kind(K::RParen) {
                        let _ = self.eat_kind(K::Comma);
                        if self.at_kind(K::RParen) {
                            break;
                        }
                        let e = self.parse_expr()?;
                        let mut desc = false;
                        if self.eat_kw("DESCENDING") || self.eat_kw("DESC") {
                            desc = true;
                        } else {
                            let _ = self.eat_kw("ASCENDING") || self.eat_kw("ASC");
                        }
                        order_by.push(OrderByItem {
                            expr: e,
                            descending: desc,
                        });
                    }
                }
                let _ = self.eat_kind(K::RParen);

                if self.at_kw("OVER") {
                    let (partition_by, win_order_by, frame) = self.parse_over_clause()?;
                    return Ok(SqlExpr::Window {
                        func: SqlWindowFn::Agg(SqlAggFn::StringAgg),
                        arg: Some(Box::new(arg)),
                        extra_args: separator.into_iter().map(|s| *s).collect(),
                        partition_by,
                        order_by: if !win_order_by.is_empty() {
                            win_order_by
                        } else {
                            order_by
                        },
                        frame,
                    });
                }

                return Ok(SqlExpr::Aggregate {
                    func: SqlAggFn::StringAgg,
                    arg: Some(Box::new(arg)),
                    separator,
                    order_by,
                });
            }

            // Aggregates (with optional `OVER(...)` turning them into window aggregates!)
            if matches!(word_up.as_str(), "COUNT" | "SUM" | "AVG" | "MIN" | "MAX") {
                let is_distinct = self.eat_kw("DISTINCT");
                let (func, arg_opt) = if self.peek().is_some_and(|t| t.text() == "*") {
                    self.pos += 1;
                    (SqlAggFn::CountAll, None)
                } else {
                    let arg = self.parse_expr()?;
                    let f = match word_up.as_str() {
                        "COUNT" if is_distinct => SqlAggFn::CountDistinct,
                        "COUNT" => SqlAggFn::CountAll,
                        "SUM" => SqlAggFn::Sum,
                        "AVG" => SqlAggFn::Avg,
                        "MIN" => SqlAggFn::Min,
                        _ => SqlAggFn::Max,
                    };
                    (f, Some(Box::new(arg)))
                };
                let _ = self.eat_kind(K::RParen);

                if self.at_kw("OVER") {
                    let (partition_by, order_by, frame) = self.parse_over_clause()?;
                    return Ok(SqlExpr::Window {
                        func: SqlWindowFn::Agg(func),
                        arg: arg_opt,
                        extra_args: Vec::new(),
                        partition_by,
                        order_by,
                        frame,
                    });
                }

                return Ok(SqlExpr::Aggregate {
                    func,
                    arg: arg_opt,
                    separator: None,
                    order_by: Vec::new(),
                });
            }

            // Named-argument SQL functions (`CURRENCY_CONVERSION( amount = price, ... )` or `amount => price`)
            let mut pos_args = Vec::new();
            let mut named_args = Vec::new();
            while !self.is_eof() && !self.at_kind(K::RParen) {
                let _ = self.eat_kind(K::Comma);
                if self.at_kind(K::RParen) {
                    break;
                }
                if self
                    .peek_n(1)
                    .is_some_and(|t| t.text() == "=" || t.text() == "=>")
                {
                    let pname = self.bump().unwrap().text().to_ascii_uppercase();
                    self.pos += 1; // `=` or `=>`
                    let pval = self.parse_expr()?;
                    named_args.push((pname, pval));
                } else {
                    pos_args.push(self.parse_expr()?);
                }
            }
            let _ = self.eat_kind(K::RParen);

            if !named_args.is_empty() {
                return Ok(SqlExpr::NamedFuncCall {
                    name: word_up,
                    named_args,
                });
            }
            return Ok(SqlExpr::FuncCall {
                name: word_up,
                args: pos_args,
            });
        }

        self.parse_column_or_assoc_path()
    }

    #[allow(clippy::type_complexity)]
    fn parse_over_clause(
        &mut self,
    ) -> Result<(Vec<SqlExpr>, Vec<OrderByItem>, Option<WindowFrame>), String> {
        if !self.eat_kw("OVER") || !self.eat_kind(K::LParen) {
            return Ok((Vec::new(), Vec::new(), None));
        }
        let mut partition_by = Vec::new();
        let mut order_by = Vec::new();
        let mut frame = None;

        if self.eat_kw("PARTITION") && self.eat_kw("BY") {
            while !self.is_eof()
                && !self.at_kind(K::RParen)
                && !self.at_kw("ORDER")
                && !self.at_kw("ROWS")
                && !self.at_kw("RANGE")
            {
                let _ = self.eat_kind(K::Comma);
                if self.at_kind(K::RParen)
                    || self.at_kw("ORDER")
                    || self.at_kw("ROWS")
                    || self.at_kw("RANGE")
                {
                    break;
                }
                partition_by.push(self.parse_expr()?);
            }
        }

        if self.eat_kw("ORDER") && self.eat_kw("BY") {
            while !self.is_eof()
                && !self.at_kind(K::RParen)
                && !self.at_kw("ROWS")
                && !self.at_kw("RANGE")
            {
                let _ = self.eat_kind(K::Comma);
                if self.at_kind(K::RParen) || self.at_kw("ROWS") || self.at_kw("RANGE") {
                    break;
                }
                let e = self.parse_expr()?;
                let mut desc = false;
                if self.eat_kw("DESCENDING") || self.eat_kw("DESC") {
                    desc = true;
                } else {
                    let _ = self.eat_kw("ASCENDING") || self.eat_kw("ASC");
                }
                order_by.push(OrderByItem {
                    expr: e,
                    descending: desc,
                });
            }
        }

        if self.eat_kw("ROWS") || self.eat_kw("RANGE") {
            if self.eat_kw("BETWEEN") {
                let start = self.parse_frame_bound()?;
                let _ = self.eat_kw("AND");
                let end = self.parse_frame_bound()?;
                frame = Some(WindowFrame { start, end });
            } else {
                let start = self.parse_frame_bound()?;
                frame = Some(WindowFrame {
                    start,
                    end: WindowFrameBound::CurrentRow,
                });
            }
        }

        let _ = self.eat_kind(K::RParen);
        Ok((partition_by, order_by, frame))
    }

    fn parse_frame_bound(&mut self) -> Result<WindowFrameBound, String> {
        if self.eat_kw("UNBOUNDED") {
            if self.eat_kw("PRECEDING") {
                return Ok(WindowFrameBound::UnboundedPreceding);
            }
            if self.eat_kw("FOLLOWING") {
                return Ok(WindowFrameBound::UnboundedFollowing);
            }
            return Err("expected `PRECEDING` or `FOLLOWING` after `UNBOUNDED`".into());
        }
        if self.eat_kw("CURRENT") {
            let _ = self.eat_kw("ROW");
            return Ok(WindowFrameBound::CurrentRow);
        }
        let n_tok = self
            .bump()
            .ok_or("expected window frame bound (`UNBOUNDED`, `CURRENT ROW`, or `<n> PRECEDING|FOLLOWING`)")?;
        let n = n_tok.text().parse::<usize>().unwrap_or(0);
        if self.eat_kw("PRECEDING") {
            Ok(WindowFrameBound::Preceding(n))
        } else if self.eat_kw("FOLLOWING") {
            Ok(WindowFrameBound::Following(n))
        } else {
            Err("expected `PRECEDING` or `FOLLOWING` in window frame bound".into())
        }
    }

    fn parse_cast_target_type(&mut self) -> Result<AbapType, String> {
        let mut ty_raw = String::new();
        let mut pdepth = 0i32;
        while !self.is_eof() {
            if self.at_kind(K::RParen) && pdepth == 0 {
                break;
            }
            if pdepth == 0
                && self.at_kw("PRESERVING")
                && self
                    .peek_n(1)
                    .is_some_and(|t| t.text().eq_ignore_ascii_case("TYPE"))
            {
                self.pos += 2;
                break;
            }
            if self.at_kind(K::LParen) {
                pdepth += 1;
            } else if self.at_kind(K::RParen) {
                pdepth -= 1;
            }
            ty_raw.push_str(self.bump().unwrap().text());
        }
        let _ = self.eat_kind(K::RParen);
        parse_sql_cast_type(&ty_raw, self.scope)
    }

    fn parse_column_or_assoc_path(&mut self) -> Result<SqlExpr, String> {
        let mut segments = Vec::new();

        while let Some(t) = self.bump() {
            let raw = t.text().trim_start_matches('\\');
            if !raw.is_empty() {
                segments.push(PathSegment {
                    name: raw.to_ascii_uppercase(),
                    filter: None,
                    join_kind: None,
                });
            }
            if self.eat_kind(K::LBracket) {
                let mut depth = 1i32;
                let fstart = self.pos;
                while self.pos < self.toks.len() && depth > 0 {
                    match self.toks[self.pos].kind() {
                        K::LBracket => depth += 1,
                        K::RBracket => depth -= 1,
                        _ => {}
                    }
                    if depth > 0 {
                        self.pos += 1;
                    }
                }
                let sub = &self.toks[fstart..self.pos];
                let _ = self.eat_kind(K::RBracket);
                if let Some(last) = segments.last_mut()
                    && !sub.is_empty()
                {
                    let (join_kind, filter_cond) = parse_path_filter_tokens(sub, self.scope);
                    *last =
                        PathSegment::with_join_filter(last.name.clone(), join_kind, filter_cond);
                }
            }

            if self.peek().is_some_and(|nxt| nxt.text() == "~") {
                self.pos += 1;
                continue;
            }
            if self.peek().is_some_and(|nxt| nxt.kind() == K::Dash) {
                // Support both `\_Carrier-name` AND `@lt_fae-travel_id` inside `FOR ALL ENTRIES`!
                self.pos += 1;
                continue;
            }
            if self.peek().is_some_and(|nxt| nxt.text() == "\\") {
                // Multi-hop association path `\_Booking\_Flight\_Carrier-name`
                self.pos += 1;
                continue;
            }
            if self
                .peek()
                .is_some_and(|nxt| nxt.text().starts_with('\\') && nxt.text().len() > 1)
            {
                // Multi-hop association path after `[ ... ]`: `\_Booking[ ... ]\_Flight-name`
                continue;
            }
            break;
        }

        if segments.is_empty() {
            return Err("expected column name in SQL expression".into());
        }
        Ok(SqlExpr::ColumnPath { segments })
    }

    fn parse_sql_case(&mut self) -> Result<SqlExpr, String> {
        let is_searched = self.at_kw("WHEN");
        if is_searched {
            let mut branches = Vec::new();
            while self.eat_kw("WHEN") {
                let c = self.parse_cond()?;
                let _ = self.eat_kw("THEN");
                let v = self.parse_expr()?;
                branches.push((c, v));
            }
            let else_expr = if self.eat_kw("ELSE") {
                Some(Box::new(self.parse_expr()?))
            } else {
                None
            };
            let _ = self.eat_kw("END");
            let _ = self.eat_kw("ENDCASE");
            Ok(SqlExpr::CaseSearched {
                branches,
                else_expr,
            })
        } else {
            let op = self.parse_expr()?;
            let mut branches = Vec::new();
            while self.eat_kw("WHEN") {
                let mv = self.parse_expr()?;
                let _ = self.eat_kw("THEN");
                let rv = self.parse_expr()?;
                branches.push((mv, rv));
            }
            let else_expr = if self.eat_kw("ELSE") {
                Some(Box::new(self.parse_expr()?))
            } else {
                None
            };
            let _ = self.eat_kw("END");
            Ok(SqlExpr::CaseSimple {
                operand: Box::new(op),
                branches,
                else_expr,
            })
        }
    }

    fn parse_host_expr(&mut self) -> Result<HirExpr, String> {
        if self.at_kind(K::LParen) {
            let start = self.pos + 1;
            let mut depth = 1i32;
            self.pos += 1;
            while self.pos < self.toks.len() && depth > 0 {
                match self.toks[self.pos].kind() {
                    K::LParen => depth += 1,
                    K::RParen => depth -= 1,
                    _ => {}
                }
                if depth > 0 {
                    self.pos += 1;
                }
            }
            let slice = &self.toks[start..self.pos];
            let _ = self.eat_kind(K::RParen);
            let mut ep = ExprParser::new(slice, self.scope);
            return ep.parse_expr();
        }

        let start = self.pos;
        if self.pos < self.toks.len() {
            self.pos += 1;
            while self.pos + 1 < self.toks.len()
                && self.toks[self.pos].kind() == K::Dash
                && self.toks[self.pos].text_range().start()
                    == self.toks[self.pos - 1].text_range().end()
            {
                self.pos += 2;
            }
        }
        let mut ep = ExprParser::new(&self.toks[start..self.pos], self.scope);
        ep.parse_expr()
    }
}

fn parse_sql_cast_type(raw: &str, scope: &TypeScope<'_>) -> Result<AbapType, String> {
    let clean = raw
        .trim()
        .trim_start_matches(':')
        .trim()
        .to_ascii_uppercase();
    if clean.is_empty() {
        return Err("missing target type in SQL `CAST( ... AS <type> )`".into());
    }
    let base = clean.strip_prefix("ABAP.").unwrap_or(&clean);

    let (head, nums) = match base.split_once('(') {
        Some((h, rest)) => {
            let Some(inner) = rest.strip_suffix(')') else {
                return Err(format!(
                    "malformed parameterized target type `{}` in SQL `CAST`",
                    raw.trim()
                ));
            };
            let mut parsed = Vec::new();
            for part in inner.split(',') {
                let pt = part.trim();
                if pt.is_empty() {
                    return Err(format!(
                        "empty length/scale argument in SQL `CAST` target type `{}`",
                        raw.trim()
                    ));
                }
                let n = pt.parse::<usize>().map_err(|_| {
                    format!(
                        "invalid numeric length/scale `{pt}` in SQL `CAST` target type `{}`",
                        raw.trim()
                    )
                })?;
                parsed.push(n);
            }
            (h.trim(), Some(parsed))
        }
        None => (base, None),
    };

    let nums_slice = nums.as_deref().unwrap_or(&[]);
    match head {
        "INT1" | "INT2" | "INT4" | "I" => Ok(AbapType::Int4),
        "INT8" => Ok(AbapType::Int8),
        "FLTP" | "F" => Ok(AbapType::Float),
        "DECFLOAT16" | "D16N" | "DF16_DEC" | "DF16_RAW" => Ok(AbapType::DecFloat16),
        "DECFLOAT34" | "D34N" | "DF34_DEC" | "DF34_RAW" => Ok(AbapType::DecFloat34),
        "DEC" | "CURR" | "QUAN" | "P" => {
            let digits = nums_slice.first().copied().unwrap_or(15);
            let dec = nums_slice.get(1).copied().unwrap_or(2) as u8;
            let byte_len = digits.div_ceil(2).clamp(1, 16) as u8;
            Ok(AbapType::Packed {
                len: byte_len,
                decimals: dec.min(14),
            })
        }
        "CHAR" | "CUKY" | "UNIT" | "CLNT" | "LANG" | "C" | "ACCP" => {
            Ok(AbapType::Char(nums_slice.first().copied().unwrap_or(1)))
        }
        "NUMC" | "N" => Ok(AbapType::Numc(nums_slice.first().copied().unwrap_or(1))),
        "DATS" | "DATN" | "D" => Ok(AbapType::Date),
        "TIMS" | "TIMN" | "T" => Ok(AbapType::Time),
        "STRING" | "SSTRING" | "STRG" | "UTCLONG" | "UTCL" => Ok(AbapType::String),
        "RAW" | "RAWSTRING" | "XSTRING" | "LRAW" | "X" => Ok(AbapType::XString),
        "BOOL" | "BOOLEAN" | "ABAP_BOOL" | "ABAP_BOOLEAN" => Ok(AbapType::Bool),
        _ => {
            if nums.is_none()
                && let Some(resolved) = scope.resolve_named(&clean)
                && !matches!(
                    resolved,
                    AbapType::ObjRef(_) | AbapType::Table(_) | AbapType::Struct(_)
                )
            {
                return Ok(resolved);
            }
            Err(format!(
                "unrecognized or unsupported target type `{}` in SQL `CAST`",
                raw.trim()
            ))
        }
    }
}

fn parse_path_join_attr(toks: &[SyntaxToken]) -> Option<JoinKind> {
    let mut i = 0;
    while i < toks.len() {
        let up = toks[i].text().to_ascii_uppercase();
        match up.as_str() {
            "INNER" => return Some(JoinKind::Inner),
            "LEFT" => return Some(JoinKind::LeftOuter),
            "RIGHT" => return Some(JoinKind::RightOuter),
            "FULL" => return Some(JoinKind::FullOuter),
            _ => i += 1,
        }
    }
    None
}

fn parse_path_filter_tokens(
    sub: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> (Option<JoinKind>, Option<SqlCond>) {
    // Look for top-level `:` separating path attributes (`1`, `INNER`, `LEFT OUTER`, `RIGHT OUTER`) from condition.
    let mut depth = 0i32;
    let mut colon_idx = None;
    for (idx, tok) in sub.iter().enumerate() {
        match tok.kind() {
            K::LParen | K::LBracket => depth += 1,
            K::RParen | K::RBracket => depth = (depth - 1).max(0),
            _ if depth == 0 && tok.text() == ":" => {
                colon_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }

    if let Some(cidx) = colon_idx {
        let attr_toks = &sub[..cidx];
        let cond_toks = &sub[cidx + 1..];
        let join_kind = parse_path_join_attr(attr_toks);
        let cond = if cond_toks.is_empty() {
            None
        } else {
            let mut fp = SqlParser::new(cond_toks, scope);
            fp.parse_cond().ok()
        };
        return (join_kind, cond);
    }

    // Standalone join/cardinality attribute with no condition, e.g. `[ inner ]` or `[ right outer ]`
    let all_attrs = sub.iter().all(|t| {
        matches!(
            t.text().to_ascii_uppercase().as_str(),
            "INNER" | "LEFT" | "RIGHT" | "FULL" | "OUTER" | "1" | "MANY" | "*" | ","
        )
    });
    if all_attrs {
        return (parse_path_join_attr(sub), None);
    }

    let mut fp = SqlParser::new(sub, scope);
    (None, fp.parse_cond().ok())
}

#[cfg(test)]
mod gap_sql_lower_tests {
    use crate::{JoinKind, SourceFileInput, SqlExpr, lower_workspace};

    fn lower_single(code: &str) -> crate::HirWorkspace {
        lower_workspace(&[SourceFileInput {
            name: "zcl_sql_test.clas.abap".into(),
            content: code.into(),
        }])
    }

    #[test]
    fn lowers_full_outer_join_and_rejects_unrecognized_from_tokens() {
        let ok_ws = lower_single(
            r#"
CLASS zcl_sql_test DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_test IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT FROM /dmo/flight AS f
      FULL OUTER JOIN /dmo/carrier AS c ON f~carrier_id = c~carrier_id
      FIELDS f~carrier_id, c~name
      INTO TABLE @DATA(lt_res).
    SELECT FROM /dmo/flight AS f
      FULL JOIN /dmo/carrier AS c ON f~carrier_id = c~carrier_id
      FIELDS f~carrier_id, c~name
      INTO TABLE @DATA(lt_res2).
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert!(
            !ok_ws.has_errors(),
            "unexpected lowering errors: {:?}",
            ok_ws.diagnostics
        );
        let cls = ok_ws
            .classes
            .iter()
            .find(|c| c.name == "ZCL_SQL_TEST")
            .expect("class");
        let main = cls
            .methods
            .iter()
            .find(|m| m.sig.name == "IF_OO_ADT_CLASSRUN~MAIN")
            .expect("main");
        let mut full_joins = 0usize;
        for stmt in &main.body {
            if let crate::HirStmtKind::Select(sel) = &stmt.kind {
                for j in &sel.query.joins {
                    if j.kind == JoinKind::FullOuter {
                        full_joins += 1;
                    }
                }
            }
        }
        assert_eq!(full_joins, 2);

        // Unrecognized join keyword in FROM must emit a lowering diagnostic (not silently drop table!)
        let bad_ws = lower_single(
            r#"
CLASS zcl_sql_test DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_test IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT FROM /dmo/flight AS f
      NATURAL JOIN /dmo/carrier AS c ON f~carrier_id = c~carrier_id
      FIELDS f~carrier_id
      INTO TABLE @DATA(lt_res).
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert!(
            bad_ws.has_errors(),
            "expected lowering error for unrecognized FROM token `NATURAL`"
        );
        assert!(
            bad_ws
                .diagnostics
                .iter()
                .any(|d| d.message.contains("FROM") || d.message.contains("NATURAL")),
            "unexpected diagnostics: {:?}",
            bad_ws.diagnostics
        );

        // Missing JOIN after FULL
        let bad_full = lower_single(
            r#"
CLASS zcl_sql_test DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_test IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT FROM /dmo/flight AS f
      FULL /dmo/carrier AS c ON f~carrier_id = c~carrier_id
      FIELDS f~carrier_id
      INTO TABLE @DATA(lt_res).
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert!(
            bad_full.has_errors(),
            "expected lowering error when JOIN is missing after FULL"
        );
    }

    #[test]
    fn cast_validates_target_type_and_cube_rejects_over_8_columns() {
        // Valid built-in, CDS, and DDIC CAST types succeed
        let ok_cast = lower_single(
            r#"
CLASS zcl_sql_test DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_test IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT FROM /dmo/flight
      FIELDS
        CAST( price AS DEC( 12, 2 ) ) AS p1,
        CAST( price AS /dmo/flight_price ) AS p2,
        CAST( seats_max AS INT8 ) AS s8,
        CAST( carrier_id AS CHAR( 5 ) ) AS c5,
        CAST( flight_date AS DATS ) AS fd
      INTO TABLE @DATA(lt_ok).
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert!(
            !ok_cast.has_errors(),
            "valid CAST types failed: {:?}",
            ok_cast.diagnostics
        );

        // Unrecognized CAST target type fails with an explicit lowering error
        let bad_cast = lower_single(
            r#"
CLASS zcl_sql_test DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_test IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT FROM /dmo/flight
      FIELDS CAST( price AS z_totally_bogus_type ) AS p1
      INTO TABLE @DATA(lt_bad).
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert!(
            bad_cast.has_errors(),
            "expected lowering error for unrecognized CAST target type"
        );
        assert!(
            bad_cast
                .diagnostics
                .iter()
                .any(|d| d.message.contains("CAST") && d.message.contains("z_totally_bogus_type")),
            "unexpected diagnostics: {:?}",
            bad_cast.diagnostics
        );

        // CUBE with > 8 columns fails with explicit diagnostic instead of silently truncating
        let bad_cube = lower_single(
            r#"
CLASS zcl_sql_test DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_test IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT FROM /dmo/flight
      FIELDS carrier_id, COUNT( * ) AS cnt
      GROUP BY CUBE( c1, c2, c3, c4, c5, c6, c7, c8, c9 )
      INTO TABLE @DATA(lt_cube).
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert!(
            bad_cube.has_errors(),
            "expected lowering error for CUBE with > 8 columns"
        );
        assert!(
            bad_cube
                .diagnostics
                .iter()
                .any(|d| d.message.contains("CUBE") && d.message.contains('8')),
            "unexpected diagnostics: {:?}",
            bad_cube.diagnostics
        );
    }

    #[test]
    fn lowers_assoc_path_join_attributes_and_multihop_paths() {
        let ws = lower_single(
            r#"
CLASS zcl_sql_test DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_test IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT FROM zi_travel
      FIELDS
        \_Booking[ inner: carrier_id = 'LH' ]-flight_price AS p_in,
        \_Booking[ right outer: carrier_id = 'AA' ]-flight_price AS p_ro,
        \_Booking\_Flight\_Carrier-name AS cname
      INTO TABLE @DATA(lt_res).
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert!(!ws.has_errors(), "unexpected errors: {:?}", ws.diagnostics);
        let cls = ws
            .classes
            .iter()
            .find(|c| c.name == "ZCL_SQL_TEST")
            .expect("class");
        let main = cls
            .methods
            .iter()
            .find(|m| m.sig.name == "IF_OO_ADT_CLASSRUN~MAIN")
            .expect("main");
        let crate::HirStmtKind::Select(sel) = &main.body[0].kind else {
            panic!("expected SELECT");
        };
        assert_eq!(sel.query.projections.len(), 3);

        if let crate::SelectItem::Expr {
            expr: SqlExpr::ColumnPath { segments },
            ..
        } = &sel.query.projections[0]
        {
            assert_eq!(segments.len(), 2);
            assert_eq!(segments[0].name, "_BOOKING");
            assert_eq!(segments[0].join_kind(), Some(JoinKind::Inner));
            assert!(segments[0].filter_cond().is_some());
        } else {
            panic!("expected ColumnPath for p_in");
        }

        if let crate::SelectItem::Expr {
            expr: SqlExpr::ColumnPath { segments },
            ..
        } = &sel.query.projections[1]
        {
            assert_eq!(segments.len(), 2);
            assert_eq!(segments[0].join_kind(), Some(JoinKind::RightOuter));
            assert!(segments[0].filter_cond().is_some());
        } else {
            panic!("expected ColumnPath for p_ro");
        }

        if let crate::SelectItem::Expr {
            expr: SqlExpr::ColumnPath { segments },
            ..
        } = &sel.query.projections[2]
        {
            let names: Vec<&str> = segments.iter().map(|s| s.name.as_str()).collect();
            assert_eq!(names, vec!["_BOOKING", "_FLIGHT", "_CARRIER", "NAME"]);
        } else {
            panic!("expected ColumnPath for cname");
        }
    }
}
