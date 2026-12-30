//! Static ABAP OO visibility & semantic checker:
//! - `PUBLIC` / `PROTECTED` / `PRIVATE SECTION` on methods & attributes
//! - Inheritance, `FRIENDS` / `GLOBAL FRIENDS`, and `LOCAL FRIENDS`
//! - `CREATE PRIVATE` / `CREATE PROTECTED` and `ABSTRACT` class instantiation
//! - Unimplemented `ABSTRACT` & workspace `INTERFACE` methods on concrete classes
//! - `READ-ONLY` / `CONSTANTS` / `FINAL(...)` / `IMPORTING` write protection
//! - Missing mandatory `IMPORTING` parameters on user class method calls

use std::collections::{HashMap, HashSet};

use abap_cloud_value::AbapType;

use crate::diagnostics::{CloudDiagnostic, Severity, SourceLoc};
use crate::model::{
    CallReceiver, HirAttrDecl, HirCallArg, HirClass, HirExpr, HirInterface, HirMethod,
    HirMethodSig, HirPlace, HirStmt, HirStmtKind, ParamKind, Visibility,
};

struct MethodCheckEnv {
    types: HashMap<String, AbapType>,
    /// Uppercase variable names declared in scope (params, locals, attrs, inline decls, FOR/LET/CATCH vars).
    declared: HashSet<String>,
    /// Uppercase variable names that cannot be reassigned (`FINAL(...)`, `CONSTANTS`, `IMPORTING` params).
    readonly_vars: HashSet<String>,
}

/// Inspect all lowered classes and emit static OO visibility & semantic diagnostics.
pub fn check_oo_visibility(
    classes: &[HirClass],
    interfaces: &[HirInterface],
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let class_map: HashMap<&str, &HirClass> =
        classes.iter().map(|c| (c.name.as_str(), c)).collect();
    let intf_map: HashMap<&str, &HirInterface> =
        interfaces.iter().map(|i| (i.name.as_str(), i)).collect();

    // 1. Class inheritance / FINAL / REDEFINITION / ABSTRACT / INTERFACE completeness checks
    for cls in classes {
        if cls.name == crate::lower::SCRATCHPAD_CLASS_NAME {
            continue;
        }
        check_class_inheritance_rules(cls, &class_map, diagnostics);
        if !cls.is_abstract {
            check_concrete_class_completeness(cls, &class_map, &intf_map, diagnostics);
        }
    }

    // 2. Per-method visibility, FINAL/READ-ONLY/IMPORTING write, ABSTRACT instantiation, & mandatory-param checks
    for cls in classes {
        for method in &cls.methods {
            let mut env = build_method_check_env(cls, method, &class_map);
            check_stmts(&cls.name, &method.body, &mut env, &class_map, diagnostics);
        }
    }
}

fn check_class_inheritance_rules(
    cls: &HirClass,
    classes: &HashMap<&str, &HirClass>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let Some(sup_name) = &cls.superclass else {
        return;
    };
    let loc = cls
        .methods
        .first()
        .map_or_else(|| SourceLoc::synthetic(&cls.name), |m| m.loc.clone());

    if let Some(sup) = classes.get(sup_name.as_str())
        && sup.is_final
    {
        report_diag(
            diagnostics,
            "OO_FINAL_CLASS",
            &loc,
            format!(
                "Class `{}` cannot inherit from FINAL class `{}`.",
                cls.name, sup.name
            ),
        );
    }

    // Check every method declared on `cls` against inherited superclass methods
    for m in &cls.methods {
        let mname = &m.sig.name;
        if mname == "CONSTRUCTOR"
            || mname == "CLASS_CONSTRUCTOR"
            || mname.contains('~')
            || m.sig.rap_handler.is_some()
        {
            continue;
        }
        if let Some((sup_decl, sup_sig)) = resolve_method_sig(sup_name, mname, classes) {
            if sup_sig.is_final {
                report_diag(
                    diagnostics,
                    "OO_FINAL_METHOD",
                    &m.loc,
                    format!(
                        "Class `{}` cannot redefine FINAL method `{mname}` of `{sup_decl}`.",
                        cls.name
                    ),
                );
            } else if !m.sig.is_redefinition && !sup_sig.is_abstract {
                report_diag(
                    diagnostics,
                    "OO_MISSING_REDEFINITION",
                    &m.loc,
                    format!(
                        "Method `{mname}` in `{}` overrides `{sup_decl}=>{mname}` without `REDEFINITION`.",
                        cls.name
                    ),
                );
            }
        }
    }
}

fn check_concrete_class_completeness(
    cls: &HirClass,
    classes: &HashMap<&str, &HirClass>,
    interfaces: &HashMap<&str, &HirInterface>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let loc = cls
        .methods
        .first()
        .map_or_else(|| SourceLoc::synthetic(&cls.name), |m| m.loc.clone());

    // Collect all concrete (non-abstract) methods implemented on `cls` or its superclasses
    let mut implemented: HashSet<String> = HashSet::new();
    let mut required_abstract: Vec<(String, String)> = Vec::new();
    let mut cur = Some(cls.name.as_str());
    let mut seen = HashSet::new();
    while let Some(cname) = cur {
        if !seen.insert(cname) {
            break;
        }
        if let Some(cd) = classes.get(cname) {
            for m in &cd.methods {
                if m.sig.is_abstract {
                    required_abstract.push((cd.name.clone(), m.sig.name.clone()));
                } else {
                    implemented.insert(m.sig.name.clone());
                }
            }
            for target in cd.aliases.values() {
                if implemented.contains(target) {
                    implemented.insert(target.clone());
                }
            }
            cur = cd.superclass.as_deref();
        } else {
            break;
        }
    }

    for (decl_cls, mname) in required_abstract {
        if !implemented.contains(&mname) {
            diagnostics.push(CloudDiagnostic {
                code: "OO_UNIMPLEMENTED_METHOD".into(),
                severity: Severity::Error,
                message: format!(
                    "Concrete class `{}` must implement inherited ABSTRACT method `{mname}` from `{decl_cls}`.",
                    cls.name
                ),
                loc: loc.clone(),
                quick_fix: None,
            });
        }
    }

    // Check workspace-declared interfaces implemented by `cls`
    for iname in &cls.interfaces {
        if let Some(idef) = interfaces.get(iname.as_str()) {
            for im in &idef.methods {
                let qual = format!("{iname}~{}", im.name);
                if !implemented.contains(&qual) && !implemented.contains(&im.name) {
                    diagnostics.push(CloudDiagnostic {
                        code: "OO_UNIMPLEMENTED_METHOD".into(),
                        severity: Severity::Error,
                        message: format!(
                            "Concrete class `{}` must implement interface method `{qual}`.",
                            cls.name
                        ),
                        loc: loc.clone(),
                        quick_fix: None,
                    });
                }
            }
        }
    }
}

/// Returns `true` if `caller_cls` may access a member declared on `declaring_cls` with `vis`.
#[must_use]
pub fn is_member_accessible(
    caller_cls: &str,
    declaring_cls: &str,
    vis: Visibility,
    classes: &HashMap<&str, &HirClass>,
) -> bool {
    match vis {
        Visibility::Public => true,
        Visibility::Protected => {
            caller_cls.eq_ignore_ascii_case(declaring_cls)
                || is_subclass_of(caller_cls, declaring_cls, classes)
                || is_friend_of(caller_cls, declaring_cls, classes)
        }
        Visibility::Private => {
            caller_cls.eq_ignore_ascii_case(declaring_cls)
                || is_friend_of(caller_cls, declaring_cls, classes)
        }
    }
}

#[must_use]
fn can_write_readonly(
    caller_cls: &str,
    declaring_cls: &str,
    is_constant: bool,
    classes: &HashMap<&str, &HirClass>,
) -> bool {
    if is_constant {
        return false;
    }
    caller_cls.eq_ignore_ascii_case(declaring_cls)
        || is_subclass_of(caller_cls, declaring_cls, classes)
        || is_friend_of(caller_cls, declaring_cls, classes)
}

fn is_subclass_of(sub: &str, ancestor: &str, classes: &HashMap<&str, &HirClass>) -> bool {
    let mut cur = classes.get(sub).and_then(|c| c.superclass.as_deref());
    let mut seen = HashSet::new();
    while let Some(c) = cur {
        if !seen.insert(c) {
            break;
        }
        if c.eq_ignore_ascii_case(ancestor) {
            return true;
        }
        cur = classes.get(c).and_then(|cd| cd.superclass.as_deref());
    }
    false
}

/// In ABAP, friendship declared by `target` (or a superclass of `target`) grants access to:
/// - the friend class itself,
/// - any subclass of a friend class, and
/// - any class implementing a friend interface.
fn is_friend_of(caller: &str, target: &str, classes: &HashMap<&str, &HirClass>) -> bool {
    let mut caller_identities: HashSet<&str> = HashSet::new();
    let mut cur_c = Some(caller);
    while let Some(c) = cur_c {
        if !caller_identities.insert(c) {
            break;
        }
        if let Some(cd) = classes.get(c) {
            for intf in &cd.interfaces {
                caller_identities.insert(intf.as_str());
            }
            cur_c = cd.superclass.as_deref();
        } else {
            break;
        }
    }

    let mut cur_t = Some(target);
    let mut seen_t = HashSet::new();
    while let Some(t) = cur_t {
        if !seen_t.insert(t) {
            break;
        }
        if let Some(td) = classes.get(t) {
            if td
                .friends
                .iter()
                .any(|f| caller_identities.contains(f.as_str()))
            {
                return true;
            }
            cur_t = td.superclass.as_deref();
        } else {
            break;
        }
    }
    false
}

fn build_method_check_env(
    cls: &HirClass,
    method: &HirMethod,
    classes: &HashMap<&str, &HirClass>,
) -> MethodCheckEnv {
    let mut types = HashMap::new();
    let mut declared: HashSet<String> = [
        "SY",
        "SYST",
        "ME",
        "SUPER",
        "OUT",
        "ABAP_TRUE",
        "ABAP_FALSE",
        "ABAP_UNDEFINED",
        "SPACE",
        "TRUE",
        "FALSE",
        "TABLE_LINE",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let mut readonly_vars = HashSet::new();
    types.insert("ME".into(), AbapType::ObjRef(cls.name.clone()));
    if let Some(sup) = &cls.superclass {
        types.insert("SUPER".into(), AbapType::ObjRef(sup.clone()));
    }
    let mut cur = Some(cls.name.as_str());
    let mut seen = HashSet::new();
    while let Some(cname) = cur {
        if !seen.insert(cname) {
            break;
        }
        if let Some(cd) = classes.get(cname) {
            for a in &cd.attributes {
                types.entry(a.name.clone()).or_insert_with(|| a.ty.clone());
                declared.insert(a.name.clone());
                if a.is_constant {
                    readonly_vars.insert(a.name.clone());
                }
            }
            cur = cd.superclass.as_deref();
        } else {
            break;
        }
    }
    for p in &method.sig.params {
        types.insert(p.name.clone(), p.ty.clone());
        declared.insert(p.name.clone());
        if p.kind == ParamKind::Importing {
            readonly_vars.insert(p.name.clone());
        }
    }
    for l in &method.locals {
        types.insert(l.name.clone(), l.ty.clone());
        declared.insert(l.name.clone());
    }
    MethodCheckEnv {
        types,
        declared,
        readonly_vars,
    }
}

fn infer_obj_ref_class(
    expr: &HirExpr,
    env: &MethodCheckEnv,
    caller_cls: &str,
    classes: &HashMap<&str, &HirClass>,
) -> Option<String> {
    match expr {
        HirExpr::Var(name) => match env.types.get(name) {
            Some(AbapType::ObjRef(cls)) => Some(cls.clone()),
            _ => None,
        },
        HirExpr::ConstructorNew {
            type_name: Some(cls),
            ..
        }
        | HirExpr::Cast { type_name: cls, .. } => Some(cls.clone()),
        HirExpr::ConstructorConv {
            type_spec: Some(AbapType::ObjRef(cls)),
            ..
        } => Some(cls.clone()),
        HirExpr::MethodCall {
            receiver, method, ..
        } => {
            let recv_cls = match receiver {
                CallReceiver::ImplicitMe => Some(caller_cls.to_string()),
                CallReceiver::Super => classes.get(caller_cls).and_then(|c| c.superclass.clone()),
                CallReceiver::Static(c) => Some(c.clone()),
                CallReceiver::Expr(inner) => infer_obj_ref_class(inner, env, caller_cls, classes),
            }?;
            let (_, sig) = resolve_method_sig(&recv_cls, method, classes)?;
            sig.params.iter().find_map(|p| {
                if p.kind == ParamKind::Returning
                    && let AbapType::ObjRef(ret_cls) = &p.ty
                {
                    Some(ret_cls.clone())
                } else {
                    None
                }
            })
        }
        _ => None,
    }
}

fn resolve_method_sig<'a>(
    target_cls: &str,
    method_name: &str,
    classes: &'a HashMap<&str, &'a HirClass>,
) -> Option<(&'a str, &'a HirMethodSig)> {
    let mut cur = Some(target_cls);
    let mut seen = HashSet::new();
    while let Some(cname) = cur {
        if !seen.insert(cname) {
            break;
        }
        let cd = classes.get(cname)?;
        let lookup = cd
            .aliases
            .get(&method_name.to_ascii_uppercase())
            .map_or(method_name, String::as_str);
        if let Some(m) = cd
            .methods
            .iter()
            .find(|m| m.sig.name.eq_ignore_ascii_case(lookup))
        {
            return Some((cd.name.as_str(), &m.sig));
        }
        cur = cd.superclass.as_deref();
    }
    None
}

fn resolve_attr_decl<'a>(
    target_cls: &str,
    attr_name: &str,
    classes: &'a HashMap<&str, &'a HirClass>,
) -> Option<(&'a str, &'a HirAttrDecl)> {
    let mut cur = Some(target_cls);
    let mut seen = HashSet::new();
    while let Some(cname) = cur {
        if !seen.insert(cname) {
            break;
        }
        let cd = classes.get(cname)?;
        if let Some(a) = cd
            .attributes
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(attr_name))
        {
            return Some((cd.name.as_str(), a));
        }
        cur = cd.superclass.as_deref();
    }
    None
}

fn report_diag(
    diagnostics: &mut Vec<CloudDiagnostic>,
    code: &str,
    loc: &SourceLoc,
    message: String,
) {
    diagnostics.push(CloudDiagnostic {
        code: code.into(),
        severity: Severity::Error,
        message,
        loc: loc.clone(),
        quick_fix: None,
    });
}

fn record_place_decls(place: &HirPlace, env: &mut MethodCheckEnv) {
    if let HirPlace::Ident {
        name,
        inline_decl: true,
        is_final,
    } = place
    {
        env.declared.insert(name.clone());
        if *is_final {
            env.readonly_vars.insert(name.clone());
        }
    }
}

fn check_stmts(
    caller_cls: &str,
    stmts: &[HirStmt],
    env: &mut MethodCheckEnv,
    classes: &HashMap<&str, &HirClass>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    for stmt in stmts {
        let loc = &stmt.loc;
        match &stmt.kind {
            HirStmtKind::Declare {
                name,
                ty,
                init,
                is_readonly,
                ..
            } => {
                env.types.insert(name.clone(), ty.clone());
                env.declared.insert(name.clone());
                if *is_readonly {
                    env.readonly_vars.insert(name.clone());
                }
                if let Some(e) = init {
                    check_expr(caller_cls, e, Some(ty), loc, env, classes, diagnostics);
                }
            }
            HirStmtKind::DeclareFieldSymbol { name, ty } => {
                env.types.insert(name.clone(), ty.clone());
                env.declared.insert(name.clone());
            }
            HirStmtKind::AssignFieldSymbol { fs_name, target } => {
                env.declared.insert(fs_name.clone());
                check_place(caller_cls, target, false, loc, env, classes, diagnostics);
            }
            HirStmtKind::Assign { target, value, .. } => {
                if let HirPlace::Ident {
                    name,
                    inline_decl: true,
                    is_final,
                } = target
                {
                    env.declared.insert(name.clone());
                    if let Some(cls) = infer_obj_ref_class(value, env, caller_cls, classes) {
                        env.types.insert(name.clone(), AbapType::ObjRef(cls));
                    }
                    if *is_final {
                        env.readonly_vars.insert(name.clone());
                    }
                } else {
                    check_place(caller_cls, target, true, loc, env, classes, diagnostics);
                }
                let target_ty = match target {
                    HirPlace::Ident { name, .. } => env.types.get(name).cloned(),
                    _ => None,
                };
                check_expr(
                    caller_cls,
                    value,
                    target_ty.as_ref(),
                    loc,
                    env,
                    classes,
                    diagnostics,
                );
            }
            HirStmtKind::AssignComponent {
                component,
                structure,
                fs_name,
            } => {
                env.declared.insert(fs_name.clone());
                check_expr(caller_cls, component, None, loc, env, classes, diagnostics);
                check_place(caller_cls, structure, false, loc, env, classes, diagnostics);
            }
            HirStmtKind::Expr(e) | HirStmtKind::Check(e) | HirStmtKind::Assert(e) => {
                check_expr(caller_cls, e, None, loc, env, classes, diagnostics);
            }
            HirStmtKind::Return(Some(e)) => {
                check_expr(caller_cls, e, None, loc, env, classes, diagnostics);
            }
            HirStmtKind::Clear(p) => {
                check_place(caller_cls, p, true, loc, env, classes, diagnostics);
            }
            HirStmtKind::If {
                branches,
                else_body,
            } => {
                for (cond, body) in branches {
                    check_expr(caller_cls, cond, None, loc, env, classes, diagnostics);
                    check_stmts(caller_cls, body, env, classes, diagnostics);
                }
                check_stmts(caller_cls, else_body, env, classes, diagnostics);
            }
            HirStmtKind::Case {
                operand,
                arms,
                others_body,
            } => {
                check_expr(caller_cls, operand, None, loc, env, classes, diagnostics);
                for (vals, body) in arms {
                    for v in vals {
                        check_expr(caller_cls, v, None, loc, env, classes, diagnostics);
                    }
                    check_stmts(caller_cls, body, env, classes, diagnostics);
                }
                check_stmts(caller_cls, others_body, env, classes, diagnostics);
            }
            HirStmtKind::CaseTypeOf {
                operand,
                arms,
                others_body,
            } => {
                check_expr(caller_cls, operand, None, loc, env, classes, diagnostics);
                for arm in arms {
                    if let Some((vname, is_final)) = &arm.into_var {
                        env.declared.insert(vname.clone());
                        env.types
                            .insert(vname.clone(), AbapType::ObjRef(arm.class_name.clone()));
                        if *is_final {
                            env.readonly_vars.insert(vname.clone());
                        }
                    }
                    check_stmts(caller_cls, &arm.body, env, classes, diagnostics);
                }
                check_stmts(caller_cls, others_body, env, classes, diagnostics);
            }
            HirStmtKind::CaseDataTypeOf {
                operand,
                arms,
                others_body,
            } => {
                check_expr(caller_cls, operand, None, loc, env, classes, diagnostics);
                for (_, fs_opt, body) in arms {
                    if let Some(fs) = fs_opt {
                        env.declared.insert(fs.clone());
                    }
                    check_stmts(caller_cls, body, env, classes, diagnostics);
                }
                check_stmts(caller_cls, others_body, env, classes, diagnostics);
            }
            HirStmtKind::Do { times, body } => {
                if let Some(t) = times {
                    check_expr(caller_cls, t, None, loc, env, classes, diagnostics);
                }
                check_stmts(caller_cls, body, env, classes, diagnostics);
            }
            HirStmtKind::While { cond, body } => {
                check_expr(caller_cls, cond, None, loc, env, classes, diagnostics);
                check_stmts(caller_cls, body, env, classes, diagnostics);
            }
            HirStmtKind::LoopAt(lp) => {
                check_expr(caller_cls, &lp.table, None, loc, env, classes, diagnostics);
                match &lp.target {
                    crate::model::LoopTarget::Into { place, .. } => {
                        record_place_decls(place, env);
                    }
                    crate::model::LoopTarget::Assigning { fs_name } => {
                        env.declared.insert(fs_name.clone());
                    }
                    crate::model::LoopTarget::TransportingNoFields => {}
                }
                if let Some(gb) = &lp.group_by {
                    if let Some(p) = &gb.into_group {
                        record_place_decls(p, env);
                    }
                    if let Some(fs) = &gb.assigning_group_fs {
                        env.declared.insert(fs.clone());
                    }
                }
                check_stmts(caller_cls, &lp.body, env, classes, diagnostics);
            }
            HirStmtKind::ReadTable { table, target, .. } => {
                check_expr(caller_cls, table, None, loc, env, classes, diagnostics);
                match target {
                    crate::model::ReadTarget::Into { place, .. } => record_place_decls(place, env),
                    crate::model::ReadTarget::Assigning { fs_name } => {
                        env.declared.insert(fs_name.clone());
                    }
                    crate::model::ReadTarget::TransportingNoFields => {}
                }
            }
            HirStmtKind::Try {
                body,
                catches,
                cleanup,
            } => {
                check_stmts(caller_cls, body, env, classes, diagnostics);
                for c in catches {
                    if let Some((vname, _)) = &c.into_var {
                        env.declared.insert(vname.clone());
                    }
                    check_stmts(caller_cls, &c.body, env, classes, diagnostics);
                }
                check_stmts(caller_cls, cleanup, env, classes, diagnostics);
            }
            HirStmtKind::RaiseException {
                class_name,
                args,
                instance,
                ..
            } => {
                if let Some(c) = class_name {
                    check_instantiation(caller_cls, c, loc, classes, diagnostics);
                }
                if let Some(e) = instance {
                    check_expr(caller_cls, e, None, loc, env, classes, diagnostics);
                }
                for a in args {
                    check_expr(caller_cls, &a.expr, None, loc, env, classes, diagnostics);
                }
            }
            HirStmtKind::Append {
                value,
                table,
                assigning_fs,
            } => {
                if let Some(v) = value {
                    check_expr(caller_cls, v, None, loc, env, classes, diagnostics);
                }
                if let Some(fs) = assigning_fs {
                    env.declared.insert(fs.clone());
                }
                check_place(caller_cls, table, true, loc, env, classes, diagnostics);
            }
            HirStmtKind::Select(sel) => {
                match &sel.target {
                    crate::sql_ir::SelectIntoTarget::Table { place, .. }
                    | crate::sql_ir::SelectIntoTarget::WorkArea { place, .. } => {
                        record_place_decls(place, env);
                    }
                    crate::sql_ir::SelectIntoTarget::ScalarList(list) => {
                        for p in list {
                            record_place_decls(p, env);
                        }
                    }
                }
                check_stmts(caller_cls, &sel.loop_body, env, classes, diagnostics);
            }
            HirStmtKind::EmlModify(m) => {
                for p in [&m.mapped_target, &m.failed_target, &m.reported_target]
                    .into_iter()
                    .flatten()
                {
                    record_place_decls(p, env);
                }
                for op in &m.operations {
                    if let crate::rap_ir::EmlModifyOp::ExecuteAction {
                        result_target: Some(r),
                        ..
                    } = op
                    {
                        record_place_decls(r, env);
                    }
                }
            }
            HirStmtKind::EmlRead(r) => {
                for p in [&r.failed_target, &r.reported_target].into_iter().flatten() {
                    record_place_decls(p, env);
                }
                for op in &r.reads {
                    if let Some(rt) = &op.result_target {
                        record_place_decls(rt, env);
                    }
                    if let Some(lt) = &op.link_target {
                        record_place_decls(lt, env);
                    }
                }
            }
            HirStmtKind::EmlCommit(c) => {
                for p in [&c.failed_target, &c.reported_target].into_iter().flatten() {
                    record_place_decls(p, env);
                }
            }
            HirStmtKind::Split {
                into_table,
                into_vars,
                ..
            } => {
                if let Some(p) = into_table {
                    record_place_decls(p, env);
                }
                for p in into_vars {
                    record_place_decls(p, env);
                }
            }
            HirStmtKind::Find {
                match_offset,
                match_length,
                match_count,
                ..
            } => {
                for p in [match_offset, match_length, match_count]
                    .into_iter()
                    .flatten()
                {
                    record_place_decls(p, env);
                }
            }
            HirStmtKind::ConvertTimeStamp {
                into_date,
                into_time,
                ..
            } => {
                for p in [into_date, into_time].into_iter().flatten() {
                    record_place_decls(p, env);
                }
            }
            HirStmtKind::ConvertDateToTimeStamp { into_timestamp, .. } => {
                record_place_decls(into_timestamp, env);
            }
            HirStmtKind::GetTimeStamp { target }
            | HirStmtKind::Concatenate { target, .. }
            | HirStmtKind::CreateData { target, .. } => {
                record_place_decls(target, env);
            }
            HirStmtKind::CallTransformation {
                result_raw,
                results,
                ..
            } => {
                if let Some(p) = result_raw {
                    record_place_decls(p, env);
                }
                for (_, p) in results {
                    record_place_decls(p, env);
                }
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_method_call(
    caller_cls: &str,
    receiver: &CallReceiver,
    method: &str,
    args: &[HirCallArg],
    loc: &SourceLoc,
    env: &mut MethodCheckEnv,
    classes: &HashMap<&str, &HirClass>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let target_cls = match receiver {
        CallReceiver::ImplicitMe => Some(caller_cls.to_string()),
        CallReceiver::Super => classes.get(caller_cls).and_then(|c| c.superclass.clone()),
        CallReceiver::Static(cls) => Some(cls.clone()),
        CallReceiver::Expr(e) => {
            check_expr(caller_cls, e, None, loc, env, classes, diagnostics);
            infer_obj_ref_class(e, env, caller_cls, classes)
        }
    };

    if let Some(tcls) = target_cls
        && !method.eq_ignore_ascii_case("CONSTRUCTOR")
        && !method.eq_ignore_ascii_case("CLASS_CONSTRUCTOR")
    {
        if let Some((decl_cls, sig)) = resolve_method_sig(&tcls, method, classes) {
            if !is_member_accessible(caller_cls, decl_cls, sig.visibility, classes) {
                let label = match sig.visibility {
                    Visibility::Private => "private",
                    Visibility::Protected => "protected",
                    Visibility::Public => "public",
                };
                report_diag(
                    diagnostics,
                    "OO_VISIBILITY_ERROR",
                    loc,
                    format!(
                        "Cannot call {label} method `{method}` of class `{decl_cls}` from `{caller_cls}`."
                    ),
                );
            }

            // Check mandatory IMPORTING parameters on resolved user class methods
            if sig.rap_handler.is_none() {
                let mandatory_imp: Vec<&str> = sig
                    .params
                    .iter()
                    .filter(|p| {
                        p.kind == ParamKind::Importing && !p.is_optional && p.default_expr.is_none()
                    })
                    .map(|p| p.name.as_str())
                    .collect();
                let has_positional = args.iter().any(|a| a.name.is_none());
                if !(mandatory_imp.len() == 1 && has_positional) {
                    for req in mandatory_imp {
                        let supplied = args.iter().any(|a| {
                            a.name
                                .as_deref()
                                .is_some_and(|n| n.eq_ignore_ascii_case(req))
                        });
                        if !supplied {
                            report_diag(
                                diagnostics,
                                "OO_MISSING_MANDATORY_PARAM",
                                loc,
                                format!(
                                    "Missing mandatory IMPORTING parameter `{req}` in call to `{decl_cls}=>{method}`."
                                ),
                            );
                        }
                    }
                }
            }
        } else if let Some(cd) = classes.get(tcls.as_str()) {
            let suffix = format!("~{}", method.to_ascii_uppercase());
            let on_intf = cd.methods.iter().any(|m| m.sig.name.ends_with(&suffix));
            let is_framework_builtin = matches!(
                method.to_ascii_uppercase().as_str(),
                "GET_TEXT" | "NEW_MESSAGE" | "NEW_MESSAGE_WITH_TEXT"
            );
            let has_external_super = cd
                .superclass
                .as_deref()
                .is_some_and(|s| !classes.contains_key(s));
            if !on_intf && !is_framework_builtin && !has_external_super {
                report_diag(
                    diagnostics,
                    "OO_UNKNOWN_METHOD",
                    loc,
                    format!("Method `{method}` does not exist on class `{tcls}`."),
                );
            }
        }
    }
}

fn check_instantiation(
    caller_cls: &str,
    target_cls: &str,
    loc: &SourceLoc,
    classes: &HashMap<&str, &HirClass>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    if let Some(cd) = classes.get(target_cls) {
        if cd.is_abstract {
            report_diag(
                diagnostics,
                "OO_ABSTRACT_CLASS",
                loc,
                format!("Cannot instantiate ABSTRACT class `{}`.", cd.name),
            );
        }
        if !is_member_accessible(caller_cls, &cd.name, cd.create_visibility, classes) {
            let label = match cd.create_visibility {
                Visibility::Private => "CREATE PRIVATE",
                Visibility::Protected => "CREATE PROTECTED",
                Visibility::Public => "CREATE PUBLIC",
            };
            report_diag(
                diagnostics,
                "OO_VISIBILITY_ERROR",
                loc,
                format!(
                    "Cannot instantiate `{}` ({label}) from `{caller_cls}`.",
                    cd.name
                ),
            );
        }
    }
}

fn check_place(
    caller_cls: &str,
    place: &HirPlace,
    is_write: bool,
    loc: &SourceLoc,
    env: &mut MethodCheckEnv,
    classes: &HashMap<&str, &HirClass>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    match place {
        HirPlace::Ident {
            name,
            inline_decl: false,
            ..
        } if is_write => {
            if !env.declared.contains(name) && !classes.contains_key(name.as_str()) {
                report_diag(
                    diagnostics,
                    "SEMANTIC_UNDECLARED_VAR",
                    loc,
                    format!("Undeclared variable `{name}` in `{caller_cls}`."),
                );
            } else if env.readonly_vars.contains(name) {
                report_diag(
                    diagnostics,
                    "SEMANTIC_FINAL_WRITE",
                    loc,
                    format!(
                        "Cannot modify read-only/FINAL/IMPORTING variable `{name}` in `{caller_cls}`."
                    ),
                );
            }
        }
        HirPlace::Attr { receiver, attr } => {
            check_expr(caller_cls, receiver, None, loc, env, classes, diagnostics);
            if let Some(tcls) = infer_obj_ref_class(receiver, env, caller_cls, classes) {
                check_attr_access(caller_cls, &tcls, attr, is_write, loc, classes, diagnostics);
            }
        }
        HirPlace::StaticAttr { class_name, attr } => {
            check_attr_access(
                caller_cls,
                class_name,
                attr,
                is_write,
                loc,
                classes,
                diagnostics,
            );
        }
        HirPlace::Field { base, .. } => {
            check_place(caller_cls, base, is_write, loc, env, classes, diagnostics);
        }
        HirPlace::TableRow { table, .. } => {
            check_place(caller_cls, table, is_write, loc, env, classes, diagnostics);
        }
        HirPlace::Ident { .. } => {}
    }
}

fn check_attr_access(
    caller_cls: &str,
    target_cls: &str,
    attr: &str,
    is_write: bool,
    loc: &SourceLoc,
    classes: &HashMap<&str, &HirClass>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let Some((decl_cls, adecl)) = resolve_attr_decl(target_cls, attr, classes) else {
        return;
    };
    if !is_member_accessible(caller_cls, decl_cls, adecl.visibility, classes) {
        let label = match adecl.visibility {
            Visibility::Private => "private",
            Visibility::Protected => "protected",
            Visibility::Public => "public",
        };
        report_diag(
            diagnostics,
            "OO_VISIBILITY_ERROR",
            loc,
            format!(
                "Cannot access {label} attribute `{attr}` of class `{decl_cls}` from `{caller_cls}`."
            ),
        );
    } else if is_write
        && (adecl.is_read_only || adecl.is_constant)
        && !can_write_readonly(caller_cls, decl_cls, adecl.is_constant, classes)
    {
        let label = if adecl.is_constant {
            "constant"
        } else {
            "READ-ONLY attribute"
        };
        report_diag(
            diagnostics,
            "OO_VISIBILITY_ERROR",
            loc,
            format!("Cannot modify {label} `{attr}` of class `{decl_cls}` from `{caller_cls}`."),
        );
    }
}

fn check_expr(
    caller_cls: &str,
    expr: &HirExpr,
    expected_ty: Option<&AbapType>,
    loc: &SourceLoc,
    env: &mut MethodCheckEnv,
    classes: &HashMap<&str, &HirClass>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    match expr {
        HirExpr::Var(name) => {
            if !env.declared.contains(name) && !classes.contains_key(name.as_str()) {
                report_diag(
                    diagnostics,
                    "SEMANTIC_UNDECLARED_VAR",
                    loc,
                    format!("Undeclared variable `{name}` in `{caller_cls}`."),
                );
            }
        }
        HirExpr::MethodCall {
            receiver,
            method,
            args,
        } => {
            check_method_call(
                caller_cls,
                receiver,
                method,
                args,
                loc,
                env,
                classes,
                diagnostics,
            );
            for a in args {
                if let Some(tp) = &a.target_place {
                    record_place_decls(tp, env);
                    check_place(caller_cls, tp, true, loc, env, classes, diagnostics);
                } else {
                    check_expr(caller_cls, &a.expr, None, loc, env, classes, diagnostics);
                }
            }
        }
        HirExpr::Field { base, field } => {
            check_expr(caller_cls, base, None, loc, env, classes, diagnostics);
            if let Some(tcls) = infer_obj_ref_class(base, env, caller_cls, classes) {
                check_attr_access(caller_cls, &tcls, field, false, loc, classes, diagnostics);
            }
        }
        HirExpr::Substring {
            base,
            offset,
            length,
        } => {
            check_expr(caller_cls, base, None, loc, env, classes, diagnostics);
            if let Some(o) = offset {
                check_expr(caller_cls, o, None, loc, env, classes, diagnostics);
            }
            if let Some(l) = length {
                check_expr(caller_cls, l, None, loc, env, classes, diagnostics);
            }
        }
        HirExpr::StaticMember { class_name, member } => {
            check_attr_access(
                caller_cls,
                class_name,
                member,
                false,
                loc,
                classes,
                diagnostics,
            );
        }
        HirExpr::ConstructorNew { type_name, args } => {
            let inferred = type_name.as_deref().or(match expected_ty {
                Some(AbapType::ObjRef(cls)) => Some(cls.as_str()),
                _ => None,
            });
            if let Some(c) = inferred {
                check_instantiation(caller_cls, c, loc, classes, diagnostics);
            }
            for a in args {
                check_expr(caller_cls, &a.expr, None, loc, env, classes, diagnostics);
            }
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            check_expr(caller_cls, lhs, None, loc, env, classes, diagnostics);
            check_expr(caller_cls, rhs, None, loc, env, classes, diagnostics);
        }
        HirExpr::Unary { expr: inner, .. }
        | HirExpr::ConstructorConv { expr: inner, .. }
        | HirExpr::ConstructorExact { expr: inner, .. }
        | HirExpr::Cast { expr: inner, .. }
        | HirExpr::ConstructorRef { expr: inner, .. }
        | HirExpr::IsInitial { expr: inner, .. }
        | HirExpr::IsBound { expr: inner, .. }
        | HirExpr::IsInstanceOf { expr: inner, .. }
        | HirExpr::IsCompatibleWith { expr: inner, .. } => {
            check_expr(caller_cls, inner, None, loc, env, classes, diagnostics);
        }
        HirExpr::Between {
            expr, low, high, ..
        } => {
            check_expr(caller_cls, expr, None, loc, env, classes, diagnostics);
            check_expr(caller_cls, low, None, loc, env, classes, diagnostics);
            check_expr(caller_cls, high, None, loc, env, classes, diagnostics);
        }
        HirExpr::BuiltinCall { args, .. } => {
            for a in args {
                check_expr(caller_cls, &a.expr, None, loc, env, classes, diagnostics);
            }
        }
        HirExpr::Template(parts) => {
            for p in parts {
                if let crate::model::HirTemplatePart::Embed { expr, .. } = p {
                    check_expr(caller_cls, expr, None, loc, env, classes, diagnostics);
                }
            }
        }
        HirExpr::ConstructorCond {
            branches,
            else_expr,
            ..
        } => {
            for (c, e) in branches {
                check_expr(caller_cls, c, None, loc, env, classes, diagnostics);
                check_expr(caller_cls, e, None, loc, env, classes, diagnostics);
            }
            if let Some(el) = else_expr {
                check_expr(caller_cls, el, None, loc, env, classes, diagnostics);
            }
        }
        HirExpr::ConstructorSwitch {
            operand,
            branches,
            else_expr,
            ..
        } => {
            check_expr(caller_cls, operand, None, loc, env, classes, diagnostics);
            for (v, e) in branches {
                check_expr(caller_cls, v, None, loc, env, classes, diagnostics);
                check_expr(caller_cls, e, None, loc, env, classes, diagnostics);
            }
            if let Some(el) = else_expr {
                check_expr(caller_cls, el, None, loc, env, classes, diagnostics);
            }
        }
        HirExpr::TableExpr { table, default, .. } => {
            check_expr(caller_cls, table, None, loc, env, classes, diagnostics);
            if let Some(d) = default {
                check_expr(caller_cls, d, None, loc, env, classes, diagnostics);
            }
        }
        HirExpr::Let { bindings, body } => {
            let mut added = Vec::new();
            for (bname, e) in bindings {
                check_expr(caller_cls, e, None, loc, env, classes, diagnostics);
                if env.declared.insert(bname.clone()) {
                    added.push(bname.clone());
                }
            }
            check_expr(
                caller_cls,
                body,
                expected_ty,
                loc,
                env,
                classes,
                diagnostics,
            );
            for bname in added {
                env.declared.remove(&bname);
            }
        }
        _ => {}
    }
}
