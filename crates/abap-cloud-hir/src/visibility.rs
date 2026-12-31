//! Static ABAP OO visibility & semantic checker:
//! - `PUBLIC` / `PROTECTED` / `PRIVATE SECTION` on methods & attributes
//! - Inheritance, `FRIENDS` / `GLOBAL FRIENDS`, and `LOCAL FRIENDS`
//! - `CREATE PRIVATE` / `CREATE PROTECTED` and `ABSTRACT` class instantiation
//! - Unimplemented `ABSTRACT` & workspace `INTERFACE` methods on concrete classes
//! - `READ-ONLY` / `CONSTANTS` / `FINAL(...)` / `IMPORTING` write protection
//! - Missing mandatory `IMPORTING` parameters & unknown named parameters on user class method calls
//! - Unknown structure component accesses (`SEMANTIC_UNKNOWN_COMPONENT`)
//! - Incompatible assignment types (`SEMANTIC_TYPE_MISMATCH`)
//! - Unhandled `CX_STATIC_CHECK` exceptions (`SEMANTIC_UNHANDLED_STATIC_CHECK`)

use std::collections::{HashMap, HashSet};

use abap_cloud_syntax::SourceText;
use abap_cloud_value::AbapType;

use crate::diagnostics::{CloudDiagnostic, QuickFix, Severity, SourceLoc, Utf16Map};
use crate::model::{
    AssignCast, AssignOp, BinOp, CallReceiver, CorrespondingMapping, DeleteSelector, HirAttrDecl,
    HirCallArg, HirClass, HirExpr, HirInterface, HirMethod, HirMethodSig, HirPlace, HirStmt,
    HirStmtKind, MeshAssociation, MethodDefault, ParamKind, StructGroup, UnaryOp, Visibility,
};

struct CheckerCtx<'a> {
    classes: &'a HashMap<&'a str, &'a HirClass>,
    interfaces: &'a HashMap<&'a str, &'a HirInterface>,
    global_types: &'a HashMap<String, AbapType>,
    sources: &'a HashMap<&'a str, &'a SourceText>,
    mesh_associations: &'a HashMap<String, Vec<MeshAssociation>>,
    struct_groups: &'a HashMap<String, Vec<StructGroup>>,
}

struct MethodCheckEnv {
    types: HashMap<String, AbapType>,
    /// Uppercase variable names declared in scope (params, locals, attrs, inline decls, FOR/LET/CATCH vars).
    declared: HashSet<String>,
    /// Uppercase variable names that cannot be reassigned (`FINAL(...)`, `CONSTANTS`, `IMPORTING` params).
    readonly_vars: HashSet<String>,
    /// Source locations of inline `FINAL(var)` declarations for deterministic `FINAL(` -> `DATA(` Quick Fixes.
    final_decl_locs: HashMap<String, SourceLoc>,
    /// Exception classes declared in the current method's `RAISING` clause.
    method_raising: Vec<String>,
    /// Exception classes actively caught by enclosing `TRY ... CATCH` blocks.
    active_catches: Vec<String>,
}

/// Inspect all lowered classes and emit static OO visibility & semantic diagnostics.
pub fn check_oo_visibility(
    classes: &[HirClass],
    interfaces: &[HirInterface],
    global_types: &HashMap<String, AbapType>,
    sources: &HashMap<&str, &SourceText>,
    mesh_associations: &HashMap<String, Vec<MeshAssociation>>,
    struct_groups: &HashMap<String, Vec<StructGroup>>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let class_map: HashMap<&str, &HirClass> =
        classes.iter().map(|c| (c.name.as_str(), c)).collect();
    let intf_map: HashMap<&str, &HirInterface> =
        interfaces.iter().map(|i| (i.name.as_str(), i)).collect();
    let ctx = CheckerCtx {
        classes: &class_map,
        interfaces: &intf_map,
        global_types,
        sources,
        mesh_associations,
        struct_groups,
    };

    // 1. Class inheritance / FINAL / REDEFINITION / ABSTRACT / INTERFACE completeness checks
    for cls in classes {
        if cls.name == crate::lower::SCRATCHPAD_CLASS_NAME {
            continue;
        }
        check_class_inheritance_rules(cls, &class_map, sources, diagnostics);
        if !cls.is_abstract {
            check_concrete_class_completeness(cls, &class_map, &intf_map, diagnostics);
        }
    }

    // 2. Per-method visibility, FINAL/READ-ONLY/IMPORTING write, ABSTRACT instantiation,
    //    parameter, struct component, assignment type, & CX_STATIC_CHECK checks
    for cls in classes {
        for method in &cls.methods {
            let mut env = build_method_check_env(cls, method, &class_map, &intf_map);
            check_stmts(&cls.name, &method.body, &mut env, &ctx, diagnostics);
        }
    }
}

fn expand_transitive_interfaces(
    direct: &[String],
    interfaces: &HashMap<&str, &HirInterface>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<String> = direct.iter().rev().cloned().collect();
    while let Some(iname) = stack.pop() {
        let up = iname.to_ascii_uppercase();
        if !seen.insert(up.clone()) {
            continue;
        }
        out.push(up.clone());
        if let Some(idef) = interfaces.get(up.as_str()) {
            for parent in idef.interfaces.iter().rev() {
                let pup = parent.to_ascii_uppercase();
                if !seen.contains(&pup) {
                    stack.push(pup);
                }
            }
        }
    }
    out
}

fn interface_includes(
    intf_name: &str,
    target_intf: &str,
    interfaces: &HashMap<&str, &HirInterface>,
) -> bool {
    let target_up = target_intf.to_ascii_uppercase();
    expand_transitive_interfaces(&[intf_name.to_ascii_uppercase()], interfaces)
        .iter()
        .any(|i| i == &target_up)
}

fn check_class_inheritance_rules(
    cls: &HirClass,
    classes: &HashMap<&str, &HirClass>,
    sources: &HashMap<&str, &SourceText>,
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
                let diag_loc = m.decl_loc.as_ref().unwrap_or(&m.loc);
                report_diag(
                    diagnostics,
                    "OO_FINAL_METHOD",
                    diag_loc,
                    format!(
                        "Class `{}` cannot redefine FINAL method `{mname}` of `{sup_decl}`.",
                        cls.name
                    ),
                );
            } else if !m.sig.is_redefinition && !sup_sig.is_abstract {
                let diag_loc = m.decl_loc.as_ref().unwrap_or(&m.loc);
                let quick_fix = m
                    .decl_loc
                    .as_ref()
                    .and_then(|dloc| build_redefinition_quick_fix(dloc, mname, sources));
                diagnostics.push(CloudDiagnostic {
                    code: "OO_MISSING_REDEFINITION".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Method `{mname}` in `{}` overrides `{sup_decl}=>{mname}` without `REDEFINITION`.",
                        cls.name
                    ),
                    loc: diag_loc.clone(),
                    quick_fix,
                });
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

    // Check workspace-declared interfaces implemented by `cls` (including transitively composed parent interfaces!)
    for iname in expand_transitive_interfaces(&cls.interfaces, interfaces) {
        if let Some(idef) = interfaces.get(iname.as_str()) {
            for im in &idef.methods {
                // `DEFAULT IGNORE` and `DEFAULT FAIL` interface methods are optional to implement!
                if im.default_behavior != MethodDefault::None {
                    continue;
                }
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

fn std_class_superclass(cls_upper: &str) -> Option<&'static str> {
    match cls_upper {
        "CX_ROOT" => None,
        "CX_STATIC_CHECK" | "CX_DYNAMIC_CHECK" | "CX_NO_CHECK" => Some("CX_ROOT"),
        "CX_WEB_HTTP_CLIENT_ERROR"
        | "CX_HTTP_DEST_PROVIDER_ERROR"
        | "CX_NUMBER_RANGES"
        | "/DMO/CM_FLIGHT_MESSAGES" => Some("CX_STATIC_CHECK"),
        s if s.starts_with("CX_SY_") => Some("CX_DYNAMIC_CHECK"),
        s if s.starts_with("CX_") => Some("CX_ROOT"),
        "CL_ABAP_ELEMDESCR" | "CL_ABAP_STRUCTDESCR" | "CL_ABAP_TABLEDESCR" => {
            Some("CL_ABAP_DATADESCR")
        }
        "CL_ABAP_CLASSDESCR" | "CL_ABAP_INTFDESCR" => Some("CL_ABAP_OBJECTDESCR"),
        "CL_ABAP_DATADESCR" | "CL_ABAP_OBJECTDESCR" => Some("CL_ABAP_TYPEDESCR"),
        _ => None,
    }
}

fn std_class_implements(cls_upper: &str, intf_upper: &str) -> bool {
    matches!(
        (cls_upper, intf_upper),
        ("CL_CSV_WRITER", "IF_CSV_WRITER")
            | ("/DMO/CM_FLIGHT_MESSAGES", "IF_ABAP_BEHV_MESSAGE")
            | ("CL_CDS_TEST_ENVIRONMENT", "IF_CDS_TEST_ENVIRONMENT")
            | ("CL_OSQL_TEST_ENVIRONMENT", "IF_OSQL_TEST_ENVIRONMENT")
            | ("CL_SXML_STRING_WRITER", "IF_SXML_WRITER" | "IF_SXML")
            | ("CL_SXML_STRING_READER", "IF_SXML_READER" | "IF_SXML")
            | ("IF_SXML_WRITER" | "IF_SXML_READER", "IF_SXML")
            | ("CL_ABAP_RUNTIME", "IF_ABAP_RUNTIME")
    )
}

fn is_known_stdlib_nominal(name_upper: &str) -> bool {
    matches!(
        name_upper,
        "OBJECT"
            | "IF_OO_ADT_CLASSRUN"
            | "IF_OO_ADT_CLASSRUN_OUT"
            | "IF_HTTP_SERVICE_EXTENSION"
            | "IF_WEB_HTTP_REQUEST"
            | "IF_WEB_HTTP_RESPONSE"
            | "CL_HTTP_DESTINATION_PROVIDER"
            | "IF_HTTP_DESTINATION"
            | "CL_WEB_HTTP_CLIENT_MANAGER"
            | "IF_WEB_HTTP_CLIENT"
            | "CX_WEB_HTTP_CLIENT_ERROR"
            | "CX_HTTP_DEST_PROVIDER_ERROR"
            | "CL_ABAP_UNIT_ASSERT"
            | "IF_AUNIT_CONSTANTS"
            | "IF_CONSTRAINT"
            | "CL_ABAP_TESTDOUBLE"
            | "IF_ABAP_TESTDOUBLE_CONFIG"
            | "IF_ABAP_TESTDOUBLE_MATCHER"
            | "CX_ROOT"
            | "CX_STATIC_CHECK"
            | "CX_DYNAMIC_CHECK"
            | "CX_NO_CHECK"
            | "CL_ABAP_BEHAVIOR_HANDLER"
            | "CL_ABAP_BEHAVIOR_SAVER"
            | "CL_ABAP_BEHV_EVENT_HANDLER"
            | "IF_ABAP_BEHV_MESSAGE"
            | "IF_ABAP_BEHV"
            | "CL_CSV_WRITER"
            | "CL_CSV_FACTORY"
            | "IF_CSV_WRITER"
            | "/UI2/CL_JSON"
            | "XCO_CP_JSON"
            | "CL_SYSTEM_UUID"
            | "CL_ABAP_CONTEXT_INFO"
            | "CL_ABAP_TYPEDESCR"
            | "CL_ABAP_DATADESCR"
            | "CL_ABAP_COMPLEXDESCR"
            | "CL_ABAP_OBJECTDESCR"
            | "CL_ABAP_ELEMDESCR"
            | "CL_ABAP_STRUCTDESCR"
            | "CL_ABAP_TABLEDESCR"
            | "CL_ABAP_REFDESCR"
            | "CL_ABAP_CLASSDESCR"
            | "CL_ABAP_INTFDESCR"
            | "CL_ABAP_REGEX"
            | "CL_ABAP_MATCHER"
            | "CL_ABAP_RANDOM_INT"
            | "CL_ABAP_RANDOM_FLOAT"
            | "CL_ABAP_RANDOM_PACKED"
            | "CL_ABAP_RANDOM_DECFLOAT34"
            | "CL_ABAP_CONV_CODEPAGE"
            | "CL_ABAP_CHAR_UTILITIES"
            | "CL_ABAP_TSTMP"
            | "/DMO/CM_FLIGHT_MESSAGES"
            | "CL_CDS_TEST_ENVIRONMENT"
            | "IF_CDS_TEST_ENVIRONMENT"
            | "CL_OSQL_TEST_ENVIRONMENT"
            | "IF_OSQL_TEST_ENVIRONMENT"
            | "CL_NUMBERRANGE_RUNTIME"
            | "CX_NUMBER_RANGES"
            | "CL_ABAP_MATH"
            | "CL_ABAP_FORMAT"
            | "XCO_CP"
            | "CL_ABAP_STRING_UTILITIES"
            | "CL_SXML_STRING_WRITER"
            | "CL_SXML_STRING_READER"
            | "IF_SXML"
            | "IF_SXML_NODE"
            | "IF_SXML_WRITER"
            | "IF_SXML_READER"
            | "CL_ABAP_GZIP"
            | "CL_ABAP_RUNTIME"
            | "IF_ABAP_RUNTIME"
            | "CL_ABAP_EXCEPTIONAL_VALUES"
            | "CL_ABAP_DATFM"
            | "CL_ABAP_TIMEFM"
            | "CL_ABAP_BEHV_AUX"
    ) || name_upper.starts_with("CX_SY_")
}

fn is_known_nominal(name: &str, ctx: &CheckerCtx<'_>) -> bool {
    let up = name.to_ascii_uppercase();
    ctx.classes.contains_key(up.as_str())
        || ctx.interfaces.contains_key(up.as_str())
        || is_known_stdlib_nominal(&up)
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

fn is_subclass_of_with_stdlib(
    sub: &str,
    ancestor: &str,
    classes: &HashMap<&str, &HirClass>,
) -> bool {
    let sub_up = sub.to_ascii_uppercase();
    let mut cur: Option<String> = classes
        .get(sub_up.as_str())
        .and_then(|c| c.superclass.clone())
        .or_else(|| std_class_superclass(&sub_up).map(str::to_string));
    let mut seen = HashSet::new();
    seen.insert(sub_up);
    while let Some(c) = cur {
        let cup = c.to_ascii_uppercase();
        if cup.eq_ignore_ascii_case(ancestor) {
            return true;
        }
        if !seen.insert(cup.clone()) {
            break;
        }
        cur = classes
            .get(cup.as_str())
            .and_then(|cd| cd.superclass.clone())
            .or_else(|| std_class_superclass(&cup).map(str::to_string));
    }
    false
}

fn implements_interface(
    cls_name: &str,
    intf_name: &str,
    classes: &HashMap<&str, &HirClass>,
    interfaces: &HashMap<&str, &HirInterface>,
) -> bool {
    let cls_up = cls_name.to_ascii_uppercase();
    let intf_up = intf_name.to_ascii_uppercase();
    if interfaces.contains_key(cls_up.as_str()) && interface_includes(&cls_up, &intf_up, interfaces)
    {
        return true;
    }
    let mut cur: Option<String> = Some(cls_up);
    let mut seen = HashSet::new();
    while let Some(c) = cur {
        let cup = c.to_ascii_uppercase();
        if !seen.insert(cup.clone()) {
            break;
        }
        if std_class_implements(&cup, &intf_up) {
            return true;
        }
        if let Some(cd) = classes.get(cup.as_str()) {
            if expand_transitive_interfaces(&cd.interfaces, interfaces)
                .iter()
                .any(|i| i.eq_ignore_ascii_case(&intf_up))
            {
                return true;
            }
            cur = cd
                .superclass
                .clone()
                .or_else(|| std_class_superclass(&cup).map(str::to_string));
        } else {
            cur = std_class_superclass(&cup).map(str::to_string);
        }
    }
    false
}

fn is_obj_assignable(src: &str, target: &str, ctx: &CheckerCtx<'_>) -> bool {
    target.eq_ignore_ascii_case("OBJECT")
        || src.eq_ignore_ascii_case(target)
        || is_subclass_of_with_stdlib(src, target, ctx.classes)
        || implements_interface(src, target, ctx.classes, ctx.interfaces)
}

fn is_static_check_exception(cx: &str, classes: &HashMap<&str, &HirClass>) -> bool {
    cx.eq_ignore_ascii_case("CX_STATIC_CHECK")
        || is_subclass_of_with_stdlib(cx, "CX_STATIC_CHECK", classes)
}

fn is_exception_handled(
    cx: &str,
    env: &MethodCheckEnv,
    classes: &HashMap<&str, &HirClass>,
) -> bool {
    env.active_catches
        .iter()
        .chain(env.method_raising.iter())
        .any(|h| cx.eq_ignore_ascii_case(h) || is_subclass_of_with_stdlib(cx, h, classes))
}

fn check_raised_exception(
    caller_cls: &str,
    cx: &str,
    loc: &SourceLoc,
    env: &MethodCheckEnv,
    ctx: &CheckerCtx<'_>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    if is_static_check_exception(cx, ctx.classes) && !is_exception_handled(cx, env, ctx.classes) {
        report_diag(
            diagnostics,
            "SEMANTIC_UNHANDLED_STATIC_CHECK",
            loc,
            format!(
                "Unhandled CX_STATIC_CHECK exception `{cx}` in `{caller_cls}`: catch it in `TRY ... CATCH` or declare `RAISING {cx}`."
            ),
        );
    }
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
    interfaces: &HashMap<&str, &HirInterface>,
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
    types.insert("ABAP_TRUE".into(), AbapType::Bool);
    types.insert("ABAP_FALSE".into(), AbapType::Bool);
    types.insert("TRUE".into(), AbapType::Bool);
    types.insert("FALSE".into(), AbapType::Bool);
    types.insert("SPACE".into(), AbapType::Char(1));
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
            for iname in expand_transitive_interfaces(&cd.interfaces, interfaces) {
                if let Some(idef) = interfaces.get(iname.as_str()) {
                    for a in idef.attributes.iter().chain(idef.constants.iter()) {
                        let qual = format!("{iname}~{}", a.name);
                        types.entry(qual.clone()).or_insert_with(|| a.ty.clone());
                        declared.insert(qual.clone());
                        if a.is_constant {
                            readonly_vars.insert(qual);
                            types.entry(a.name.clone()).or_insert_with(|| a.ty.clone());
                            declared.insert(a.name.clone());
                            readonly_vars.insert(a.name.clone());
                        }
                    }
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
        final_decl_locs: HashMap::new(),
        method_raising: method.sig.raising.clone(),
        active_catches: Vec::new(),
    }
}

fn lookup_named_type<'a>(
    name_upper: &str,
    caller_cls: &str,
    ctx: &'a CheckerCtx<'a>,
) -> Option<&'a AbapType> {
    if let Some((owner, tname)) = name_upper.split_once("=>") {
        if let Some(cd) = ctx.classes.get(owner)
            && let Some(t) = cd.types.get(tname)
        {
            return Some(t);
        }
        if let Some(idef) = ctx.interfaces.get(owner) {
            if let Some(t) = idef.types.get(tname) {
                return Some(t);
            }
            for piname in expand_transitive_interfaces(&idef.interfaces, ctx.interfaces) {
                if let Some(pdef) = ctx.interfaces.get(piname.as_str())
                    && let Some(t) = pdef.types.get(tname)
                {
                    return Some(t);
                }
            }
        }
    }
    let mut cur = Some(caller_cls);
    let mut seen = HashSet::new();
    while let Some(cname) = cur {
        if !seen.insert(cname) {
            break;
        }
        if let Some(cd) = ctx.classes.get(cname) {
            if let Some(t) = cd.types.get(name_upper) {
                return Some(t);
            }
            for iname in expand_transitive_interfaces(&cd.interfaces, ctx.interfaces) {
                if let Some(idef) = ctx.interfaces.get(iname.as_str())
                    && let Some(t) = idef.types.get(name_upper)
                {
                    return Some(t);
                }
            }
            cur = cd.superclass.as_deref();
        } else {
            break;
        }
    }
    ctx.global_types.get(name_upper)
}

fn resolve_type(ty: &AbapType, caller_cls: &str, ctx: &CheckerCtx<'_>) -> AbapType {
    let mut cur = ty.clone();
    let mut seen = HashSet::new();
    while let AbapType::NamedDataType(name) = cur {
        let up = name.to_ascii_uppercase();
        if !seen.insert(up.clone()) {
            return AbapType::NamedDataType(name);
        }
        if let Some(resolved) = lookup_named_type(&up, caller_cls, ctx) {
            cur = resolved.clone();
        } else {
            return AbapType::NamedDataType(name);
        }
    }
    cur
}

fn builtin_scalar_type(name_upper: &str) -> Option<AbapType> {
    match name_upper {
        "INT1" => Some(AbapType::Int1),
        "INT2" => Some(AbapType::Int2),
        "I" | "INT4" => Some(AbapType::Int4),
        "INT8" => Some(AbapType::Int8),
        "F" => Some(AbapType::Float),
        "DECFLOAT16" => Some(AbapType::DecFloat16),
        "DECFLOAT34" => Some(AbapType::DecFloat34),
        "P" => Some(AbapType::Packed {
            len: 8,
            decimals: 0,
        }),
        "STRING" => Some(AbapType::String),
        "C" => Some(AbapType::Char(1)),
        "N" => Some(AbapType::Numc(1)),
        "D" => Some(AbapType::Date),
        "T" => Some(AbapType::Time),
        "ABAP_BOOL" | "B" => Some(AbapType::Bool),
        "XSTRING" => Some(AbapType::XString),
        "X" => Some(AbapType::Hex(1)),
        _ => None,
    }
}

fn resolve_ctor_type(
    type_spec: Option<&AbapType>,
    type_name: Option<&str>,
    caller_cls: &str,
    ctx: &CheckerCtx<'_>,
) -> Option<AbapType> {
    if let Some(ts) = type_spec {
        return Some(resolve_type(ts, caller_cls, ctx));
    }
    let name = type_name?;
    let up = name.to_ascii_uppercase();
    if let Some(b) = builtin_scalar_type(&up) {
        return Some(b);
    }
    if let Some(t) = lookup_named_type(&up, caller_cls, ctx) {
        return Some(resolve_type(t, caller_cls, ctx));
    }
    None
}

fn infer_obj_ref_class(
    expr: &HirExpr,
    env: &MethodCheckEnv,
    caller_cls: &str,
    ctx: &CheckerCtx<'_>,
) -> Option<String> {
    match infer_expr_type(expr, env, caller_cls, ctx) {
        AbapType::ObjRef(cls) => Some(cls),
        _ => None,
    }
}

fn infer_expr_type(
    expr: &HirExpr,
    env: &MethodCheckEnv,
    caller_cls: &str,
    ctx: &CheckerCtx<'_>,
) -> AbapType {
    match expr {
        HirExpr::Literal(v) => v.abap_type(),
        HirExpr::Template(_) => AbapType::String,
        HirExpr::Var(name) => env.types.get(name).cloned().unwrap_or(AbapType::Any),
        HirExpr::Substring { base, .. } => {
            match resolve_type(
                &infer_expr_type(base, env, caller_cls, ctx),
                caller_cls,
                ctx,
            ) {
                AbapType::XString | AbapType::Hex(_) => AbapType::XString,
                _ => AbapType::String,
            }
        }
        HirExpr::Field { base, field } => {
            let base_ty = resolve_type(
                &infer_expr_type(base, env, caller_cls, ctx),
                caller_cls,
                ctx,
            );
            if field == "*" {
                return match base_ty {
                    AbapType::DataRef(inner) => resolve_type(&inner, caller_cls, ctx),
                    _ => AbapType::Any,
                };
            }
            match base_ty {
                AbapType::Struct(st) | AbapType::PolymorphicStruct(st) => st
                    .field_type(field)
                    .map(|t| resolve_type(t, caller_cls, ctx))
                    .or_else(|| {
                        find_struct_group(&st, field, caller_cls, ctx)
                            .map(|g| AbapType::Struct(std::rc::Rc::clone(&g.ty)))
                    })
                    .unwrap_or(AbapType::Any),
                AbapType::DataRef(inner) => match resolve_type(&inner, caller_cls, ctx) {
                    AbapType::Struct(st) | AbapType::PolymorphicStruct(st) => st
                        .field_type(field)
                        .map(|t| resolve_type(t, caller_cls, ctx))
                        .or_else(|| {
                            find_struct_group(&st, field, caller_cls, ctx)
                                .map(|g| AbapType::Struct(std::rc::Rc::clone(&g.ty)))
                        })
                        .unwrap_or(AbapType::Any),
                    _ => AbapType::Any,
                },
                AbapType::ObjRef(cls) => {
                    resolve_attr_decl(&cls, field, ctx.classes, ctx.interfaces)
                        .map(|(_, a)| resolve_type(&a.ty, caller_cls, ctx))
                        .unwrap_or(AbapType::Any)
                }
                _ => AbapType::Any,
            }
        }
        HirExpr::StaticMember { class_name, member } => {
            resolve_attr_decl(class_name, member, ctx.classes, ctx.interfaces)
                .map(|(_, a)| resolve_type(&a.ty, caller_cls, ctx))
                .unwrap_or(AbapType::Any)
        }
        HirExpr::TableExpr { table, .. } => {
            match resolve_type(
                &infer_expr_type(table, env, caller_cls, ctx),
                caller_cls,
                ctx,
            ) {
                AbapType::Table(t) => resolve_type(&t.row_type, caller_cls, ctx),
                _ => AbapType::Any,
            }
        }
        HirExpr::ConstructorNew {
            type_name: Some(tname),
            ..
        } => {
            let up = tname.to_ascii_uppercase();
            if up == "/DMO/CM_FLIGHT_MESSAGES" {
                AbapType::Any
            } else if ctx.classes.contains_key(up.as_str()) || is_known_stdlib_nominal(&up) {
                AbapType::ObjRef(up)
            } else if let Some(b) = builtin_scalar_type(&up) {
                AbapType::DataRef(Box::new(b))
            } else if lookup_named_type(&up, caller_cls, ctx).is_some() {
                AbapType::DataRef(Box::new(AbapType::NamedDataType(up)))
            } else {
                AbapType::ObjRef(up)
            }
        }
        HirExpr::ConstructorNew {
            type_name: None, ..
        } => AbapType::Any,
        HirExpr::Cast {
            type_name,
            type_spec,
            ..
        } => {
            if let Some(ts) = type_spec {
                let rt = resolve_type(ts, caller_cls, ctx);
                match rt {
                    AbapType::ObjRef(_) | AbapType::DataRef(_) => rt,
                    other => AbapType::DataRef(Box::new(other)),
                }
            } else if type_name == "#" {
                AbapType::Any
            } else if let Some(b) = builtin_scalar_type(&type_name.to_ascii_uppercase()) {
                AbapType::DataRef(Box::new(b))
            } else if let Some(t) =
                lookup_named_type(&type_name.to_ascii_uppercase(), caller_cls, ctx)
            {
                let rt = resolve_type(t, caller_cls, ctx);
                match rt {
                    AbapType::ObjRef(_) | AbapType::DataRef(_) => rt,
                    other => AbapType::DataRef(Box::new(other)),
                }
            } else if type_name.eq_ignore_ascii_case("DATA")
                || type_name.eq_ignore_ascii_case("ANY")
            {
                AbapType::DataRef(Box::new(AbapType::Any))
            } else {
                AbapType::ObjRef(type_name.clone())
            }
        }
        HirExpr::ConstructorRef {
            type_spec,
            type_name,
            expr: inner,
        } => {
            let inner_ty =
                resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), caller_cls, ctx)
                    .unwrap_or_else(|| infer_expr_type(inner, env, caller_cls, ctx));
            AbapType::DataRef(Box::new(inner_ty))
        }
        HirExpr::ConstructorValue {
            type_spec,
            type_name,
            base,
            ..
        }
        | HirExpr::ConstructorCorresponding {
            type_spec,
            type_name,
            base,
            ..
        } => resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), caller_cls, ctx)
            .or_else(|| {
                base.as_ref()
                    .map(|b| infer_expr_type(b, env, caller_cls, ctx))
            })
            .unwrap_or(AbapType::Any),
        HirExpr::ConstructorConv {
            type_spec,
            type_name,
            ..
        }
        | HirExpr::ConstructorExact {
            type_spec,
            type_name,
            ..
        }
        | HirExpr::ConstructorCond {
            type_spec,
            type_name,
            ..
        }
        | HirExpr::ConstructorSwitch {
            type_spec,
            type_name,
            ..
        }
        | HirExpr::ConstructorReduce {
            type_spec,
            type_name,
            ..
        } => resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), caller_cls, ctx)
            .unwrap_or(AbapType::Any),
        HirExpr::ConstructorFilter {
            type_spec,
            type_name,
            table,
            ..
        } => resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), caller_cls, ctx)
            .unwrap_or_else(|| infer_expr_type(table, env, caller_cls, ctx)),
        HirExpr::MethodCall {
            receiver, method, ..
        } => {
            let recv_cls = match receiver {
                CallReceiver::ImplicitMe => Some(caller_cls.to_string()),
                CallReceiver::Super => ctx
                    .classes
                    .get(caller_cls)
                    .and_then(|c| c.superclass.clone()),
                CallReceiver::Static(c) => Some(c.clone()),
                CallReceiver::Expr(inner) => infer_obj_ref_class(inner, env, caller_cls, ctx),
            };
            let Some(rcls) = recv_cls else {
                return AbapType::Any;
            };
            let Some((_, sig)) = resolve_method_sig_or_intf(&rcls, method, ctx) else {
                return AbapType::Any;
            };
            sig.params
                .iter()
                .find(|p| p.kind == ParamKind::Returning)
                .map(|p| resolve_type(&p.ty, caller_cls, ctx))
                .unwrap_or(AbapType::Any)
        }
        HirExpr::Binary { op, lhs, .. } => match op {
            BinOp::Concat => AbapType::String,
            BinOp::Eq
            | BinOp::Ne
            | BinOp::Lt
            | BinOp::Le
            | BinOp::Gt
            | BinOp::Ge
            | BinOp::Co
            | BinOp::Cn
            | BinOp::Ca
            | BinOp::Na
            | BinOp::Cs
            | BinOp::Ns
            | BinOp::Cp
            | BinOp::Np
            | BinOp::ByteCo
            | BinOp::ByteCn
            | BinOp::ByteCa
            | BinOp::ByteNa
            | BinOp::ByteCs
            | BinOp::ByteNs
            | BinOp::BitO
            | BinOp::BitZ
            | BinOp::BitM
            | BinOp::InRange
            | BinOp::NotInRange
            | BinOp::And
            | BinOp::Or => AbapType::Bool,
            BinOp::Add
            | BinOp::Sub
            | BinOp::Mul
            | BinOp::Div
            | BinOp::IntDiv
            | BinOp::Mod
            | BinOp::Pow
            | BinOp::BitAnd
            | BinOp::BitOr
            | BinOp::BitXor => {
                let lt = infer_expr_type(lhs, env, caller_cls, ctx);
                if is_scalar_type(&lt) {
                    lt
                } else {
                    AbapType::Int4
                }
            }
        },
        HirExpr::Unary { op, expr: inner } => match op {
            UnaryOp::Not => AbapType::Bool,
            UnaryOp::Neg | UnaryOp::BitNot => {
                let it = infer_expr_type(inner, env, caller_cls, ctx);
                if is_scalar_type(&it) {
                    it
                } else {
                    AbapType::Int4
                }
            }
        },
        HirExpr::IsInitial { .. }
        | HirExpr::IsBound { .. }
        | HirExpr::IsAssigned { .. }
        | HirExpr::IsSupplied { .. }
        | HirExpr::IsInstanceOf { .. }
        | HirExpr::Between { .. }
        | HirExpr::IsCompatibleWith { .. } => AbapType::Bool,
        HirExpr::BuiltinCall { name, .. } => match name.to_ascii_uppercase().as_str() {
            "LINES" | "STRLEN" | "FIND" | "COUNT" | "CHARLEN" | "NUMOFCHAR" | "ABS" | "SIGN"
            | "CEIL" | "FLOOR" | "TRUNC" | "FRAC" | "ROUND" | "IPOW" | "LINE_INDEX" => {
                AbapType::Int4
            }
            "TO_UPPER" | "TO_LOWER" | "TO_MIXED" | "FROM_MIXED" | "CONDENSE"
            | "CONCAT_LINES_OF" | "SUBSTRING" | "SUBSTRING_AFTER" | "SUBSTRING_BEFORE"
            | "SUBSTRING_FROM" | "SUBSTRING_TO" | "REPLACE" | "REVERSE" | "REPEAT"
            | "SHIFT_LEFT" | "SHIFT_RIGHT" | "SEGMENT" | "ESCAPE" | "MATCH" => AbapType::String,
            "LINE_EXISTS" | "CONTAINS" | "MATCHES" | "BOOLC" | "XSDBOOL" => AbapType::Bool,
            _ => AbapType::Any,
        },
        HirExpr::Let { body, .. } => infer_expr_type(body, env, caller_cls, ctx),
        HirExpr::MeshPath { base, assoc, .. } => {
            infer_mesh_path_row_type(base, assoc, env, caller_cls, ctx).unwrap_or(AbapType::Any)
        }
        HirExpr::Throw { .. } => AbapType::Any,
    }
}

fn infer_mesh_path_row_type(
    base: &HirExpr,
    assoc: &str,
    env: &MethodCheckEnv,
    caller_cls: &str,
    ctx: &CheckerCtx<'_>,
) -> Option<AbapType> {
    let (mesh_st, src_node) = match base {
        HirExpr::Field {
            base: mesh_base,
            field,
        } => {
            let mty = resolve_type(
                &infer_expr_type(mesh_base, env, caller_cls, ctx),
                caller_cls,
                ctx,
            );
            let AbapType::Struct(st) = mty else {
                return None;
            };
            (st, field.to_ascii_uppercase())
        }
        _ => return None,
    };
    let mesh_name = mesh_st.name.as_deref()?;
    let qual_key = format!("{caller_cls}=>{mesh_name}");
    let assocs = ctx
        .mesh_associations
        .get(&qual_key)
        .or_else(|| ctx.mesh_associations.get(mesh_name))?;
    let ma = assocs
        .iter()
        .find(|a| a.source_node == src_node && a.name.eq_ignore_ascii_case(assoc))?;
    let target_tab_ty = resolve_type(mesh_st.field_type(&ma.target_node)?, caller_cls, ctx);
    if let AbapType::Table(tt) = target_tab_ty {
        Some(resolve_type(&tt.row_type, caller_cls, ctx))
    } else {
        None
    }
}

fn infer_place_type(
    place: &HirPlace,
    env: &MethodCheckEnv,
    caller_cls: &str,
    ctx: &CheckerCtx<'_>,
) -> AbapType {
    match place {
        HirPlace::Ident { name, .. } => env.types.get(name).cloned().unwrap_or(AbapType::Any),
        HirPlace::Field { base, field } => {
            let base_ty = resolve_type(
                &infer_place_type(base, env, caller_cls, ctx),
                caller_cls,
                ctx,
            );
            if field == "*" {
                return match base_ty {
                    AbapType::DataRef(inner) => resolve_type(&inner, caller_cls, ctx),
                    _ => AbapType::Any,
                };
            }
            match base_ty {
                AbapType::Struct(st) | AbapType::PolymorphicStruct(st) => st
                    .field_type(field)
                    .map(|t| resolve_type(t, caller_cls, ctx))
                    .or_else(|| {
                        find_struct_group(&st, field, caller_cls, ctx)
                            .map(|g| AbapType::Struct(std::rc::Rc::clone(&g.ty)))
                    })
                    .unwrap_or(AbapType::Any),
                AbapType::DataRef(inner) => match resolve_type(&inner, caller_cls, ctx) {
                    AbapType::Struct(st) | AbapType::PolymorphicStruct(st) => st
                        .field_type(field)
                        .map(|t| resolve_type(t, caller_cls, ctx))
                        .or_else(|| {
                            find_struct_group(&st, field, caller_cls, ctx)
                                .map(|g| AbapType::Struct(std::rc::Rc::clone(&g.ty)))
                        })
                        .unwrap_or(AbapType::Any),
                    _ => AbapType::Any,
                },
                _ => AbapType::Any,
            }
        }
        HirPlace::Attr { receiver, attr } => {
            let recv_ty = resolve_type(
                &infer_expr_type(receiver, env, caller_cls, ctx),
                caller_cls,
                ctx,
            );
            if attr == "*" {
                return match recv_ty {
                    AbapType::DataRef(inner) => resolve_type(&inner, caller_cls, ctx),
                    _ => AbapType::Any,
                };
            }
            match recv_ty {
                AbapType::ObjRef(cls) => resolve_attr_decl(&cls, attr, ctx.classes, ctx.interfaces)
                    .map(|(_, a)| resolve_type(&a.ty, caller_cls, ctx))
                    .unwrap_or(AbapType::Any),
                AbapType::DataRef(inner) => match resolve_type(&inner, caller_cls, ctx) {
                    AbapType::Struct(st) | AbapType::PolymorphicStruct(st) => st
                        .field_type(attr)
                        .map(|t| resolve_type(t, caller_cls, ctx))
                        .unwrap_or(AbapType::Any),
                    _ => AbapType::Any,
                },
                _ => AbapType::Any,
            }
        }
        HirPlace::StaticAttr { class_name, attr } => {
            resolve_attr_decl(class_name, attr, ctx.classes, ctx.interfaces)
                .map(|(_, a)| resolve_type(&a.ty, caller_cls, ctx))
                .unwrap_or(AbapType::Any)
        }
        HirPlace::TableRow { table, .. } => {
            match resolve_type(
                &infer_place_type(table, env, caller_cls, ctx),
                caller_cls,
                ctx,
            ) {
                AbapType::Table(t) => resolve_type(&t.row_type, caller_cls, ctx),
                _ => AbapType::Any,
            }
        }
    }
}

const fn is_scalar_type(ty: &AbapType) -> bool {
    matches!(
        ty,
        AbapType::Int1
            | AbapType::Int2
            | AbapType::Int4
            | AbapType::Int8
            | AbapType::Float
            | AbapType::Packed { .. }
            | AbapType::DecFloat16
            | AbapType::DecFloat34
            | AbapType::Char(_)
            | AbapType::Numc(_)
            | AbapType::String
            | AbapType::XString
            | AbapType::Hex(_)
            | AbapType::Date
            | AbapType::Time
            | AbapType::Bool
    )
}

const fn is_struct_type(ty: &AbapType) -> bool {
    matches!(ty, AbapType::Struct(_) | AbapType::PolymorphicStruct(_))
}

fn check_assign_type_compat(
    caller_cls: &str,
    lhs_ty: &AbapType,
    value: &HirExpr,
    loc: &SourceLoc,
    env: &MethodCheckEnv,
    ctx: &CheckerCtx<'_>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let lhs = resolve_type(lhs_ty, caller_cls, ctx);
    if lhs.is_unconstrained_generic() {
        return;
    }
    let rhs = resolve_type(
        &infer_expr_type(value, env, caller_cls, ctx),
        caller_cls,
        ctx,
    );
    if rhs.is_unconstrained_generic() {
        return;
    }

    let mismatch = match (&lhs, &rhs) {
        (AbapType::Generic(_), r) => !r.is_compatible_with(&lhs),
        (AbapType::ObjRef(_), r)
            if is_scalar_type(r) || is_struct_type(r) || matches!(r, AbapType::Table(_)) =>
        {
            true
        }
        (l, AbapType::ObjRef(_))
            if is_scalar_type(l) || is_struct_type(l) || matches!(l, AbapType::Table(_)) =>
        {
            true
        }
        (AbapType::Table(_), r) if is_scalar_type(r) || is_struct_type(r) => true,
        (l, AbapType::Table(_)) if is_scalar_type(l) || is_struct_type(l) => true,
        (AbapType::ObjRef(target_cls), AbapType::ObjRef(src_cls)) => {
            is_known_nominal(target_cls, ctx)
                && is_known_nominal(src_cls, ctx)
                && !is_obj_assignable(src_cls, target_cls, ctx)
        }
        _ => false,
    };

    if mismatch {
        report_diag(
            diagnostics,
            "SEMANTIC_TYPE_MISMATCH",
            loc,
            format!(
                "Incompatible assignment in `{caller_cls}`: cannot assign `{}` to `{}`.",
                rhs.label(),
                lhs.label()
            ),
        );
    }
}

fn find_struct_group<'a>(
    st: &abap_cloud_value::StructType,
    field: &str,
    caller_cls: &str,
    ctx: &'a CheckerCtx<'a>,
) -> Option<&'a StructGroup> {
    let sname = st.name.as_deref()?;
    let qual = format!("{caller_cls}=>{sname}");
    let groups = ctx
        .struct_groups
        .get(&qual)
        .or_else(|| ctx.struct_groups.get(sname))?;
    groups.iter().find(|g| g.name.eq_ignore_ascii_case(field))
}

fn check_struct_component(
    caller_cls: &str,
    base_ty: &AbapType,
    field: &str,
    loc: &SourceLoc,
    ctx: &CheckerCtx<'_>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    if field.starts_with('%') || field == "*" {
        return;
    }
    let resolved = resolve_type(base_ty, caller_cls, ctx);
    let maybe_struct = match &resolved {
        AbapType::Struct(st) => Some(st.clone()),
        AbapType::DataRef(inner) => match resolve_type(inner, caller_cls, ctx) {
            AbapType::Struct(st) => Some(st),
            _ => None,
        },
        _ => None,
    };
    if let Some(st) = maybe_struct
        && !st.fields.is_empty()
        && st.field_index(field).is_none()
        && find_struct_group(&st, field, caller_cls, ctx).is_none()
    {
        let sname = st.name.as_deref().unwrap_or("structure");
        report_diag(
            diagnostics,
            "SEMANTIC_UNKNOWN_COMPONENT",
            loc,
            format!("Unknown component `{field}` on structure `{sname}` in `{caller_cls}`."),
        );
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

fn resolve_method_sig_or_intf<'a>(
    target_cls: &str,
    method_name: &str,
    ctx: &'a CheckerCtx<'a>,
) -> Option<(&'a str, &'a HirMethodSig)> {
    if let Some(found) = resolve_method_sig(target_cls, method_name, ctx.classes) {
        return Some(found);
    }
    let m_up = method_name.to_ascii_uppercase();
    // If `target_cls` is a class, also check its transitive interfaces (e.g. `DEFAULT IGNORE` / `DEFAULT FAIL` methods)
    let mut cur = Some(target_cls);
    let mut seen = HashSet::new();
    while let Some(cname) = cur {
        if !seen.insert(cname) {
            break;
        }
        if let Some(cd) = ctx.classes.get(cname) {
            let eff = cd.aliases.get(&m_up).map_or(m_up.as_str(), String::as_str);
            for iname in expand_transitive_interfaces(&cd.interfaces, ctx.interfaces) {
                if let Some(idef) = ctx.interfaces.get(iname.as_str()) {
                    if let Some((qual_i, qual_m)) = eff.split_once('~') {
                        if qual_i.eq_ignore_ascii_case(&idef.name)
                            && let Some(sig) = idef
                                .methods
                                .iter()
                                .find(|m| m.name.eq_ignore_ascii_case(qual_m))
                        {
                            return Some((idef.name.as_str(), sig));
                        }
                    } else if let Some(sig) = idef
                        .methods
                        .iter()
                        .find(|m| m.name.eq_ignore_ascii_case(eff))
                    {
                        return Some((idef.name.as_str(), sig));
                    }
                }
            }
            cur = cd.superclass.as_deref();
        } else {
            break;
        }
    }
    // If `target_cls` is an interface, check it AND all transitively included parent interfaces
    if ctx.interfaces.contains_key(target_cls) {
        let short = method_name
            .split_once('~')
            .map_or(method_name, |(_, rhs)| rhs);
        let qual_owner = method_name.split_once('~').map(|(lhs, _)| lhs);
        for iname in expand_transitive_interfaces(&[target_cls.to_string()], ctx.interfaces) {
            if let Some(idef) = ctx.interfaces.get(iname.as_str()) {
                if let Some(qo) = qual_owner
                    && !qo.eq_ignore_ascii_case(&idef.name)
                {
                    continue;
                }
                let lookup = idef
                    .aliases
                    .get(&short.to_ascii_uppercase())
                    .map_or(short, String::as_str);
                if let Some(sig) = idef
                    .methods
                    .iter()
                    .find(|m| m.name.eq_ignore_ascii_case(lookup))
                {
                    return Some((idef.name.as_str(), sig));
                }
            }
        }
    }
    None
}

fn resolve_attr_decl<'a>(
    target_cls: &str,
    attr_name: &str,
    classes: &'a HashMap<&str, &'a HirClass>,
    interfaces: &'a HashMap<&str, &'a HirInterface>,
) -> Option<(&'a str, &'a HirAttrDecl)> {
    // Direct interface-qualified attribute `ZIF_X~MV_ATTR`
    if let Some((iname, short)) = attr_name.split_once('~')
        && let Some(idef) = interfaces.get(iname.to_ascii_uppercase().as_str())
        && let Some(a) = idef
            .attributes
            .iter()
            .chain(idef.constants.iter())
            .find(|a| a.name.eq_ignore_ascii_case(short))
    {
        return Some((idef.name.as_str(), a));
    }
    // Interface static/instance attribute lookup (`zif_x=>sv_attr` or `lo_intf->mv_attr`)
    if interfaces.contains_key(target_cls) {
        let short = attr_name.split_once('~').map_or(attr_name, |(_, rhs)| rhs);
        for iname in expand_transitive_interfaces(&[target_cls.to_string()], interfaces) {
            if let Some(idef) = interfaces.get(iname.as_str())
                && let Some(a) = idef
                    .attributes
                    .iter()
                    .chain(idef.constants.iter())
                    .find(|a| a.name.eq_ignore_ascii_case(short))
            {
                return Some((idef.name.as_str(), a));
            }
        }
        return None;
    }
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
        for iname in expand_transitive_interfaces(&cd.interfaces, interfaces) {
            if let Some(idef) = interfaces.get(iname.as_str())
                && let Some(a) = idef
                    .attributes
                    .iter()
                    .chain(idef.constants.iter())
                    .find(|a| {
                        a.name.eq_ignore_ascii_case(attr_name)
                            || format!("{iname}~{}", a.name).eq_ignore_ascii_case(attr_name)
                    })
            {
                return Some((idef.name.as_str(), a));
            }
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

fn record_place_decls(place: &HirPlace, loc: &SourceLoc, env: &mut MethodCheckEnv) {
    if let HirPlace::Ident {
        name,
        inline_decl: true,
        is_final,
    } = place
    {
        env.declared.insert(name.clone());
        if *is_final {
            env.readonly_vars.insert(name.clone());
            env.final_decl_locs.insert(name.clone(), loc.clone());
        }
    }
}

fn is_rap_behavior_class(cls_name: &str, classes: &HashMap<&str, &HirClass>) -> bool {
    if is_subclass_of_with_stdlib(cls_name, "CL_ABAP_BEHAVIOR_HANDLER", classes)
        || is_subclass_of_with_stdlib(cls_name, "CL_ABAP_BEHAVIOR_SAVER", classes)
        || is_subclass_of_with_stdlib(cls_name, "CL_ABAP_BEHAVIOR_SAVER_FAILED", classes)
    {
        return true;
    }
    classes
        .get(cls_name)
        .is_some_and(|c| c.methods.iter().any(|m| m.sig.rap_handler.is_some()))
}

fn build_redefinition_quick_fix(
    decl_loc: &SourceLoc,
    method_name: &str,
    sources: &HashMap<&str, &SourceText>,
) -> Option<QuickFix> {
    let src = sources.get(decl_loc.file.as_str())?;
    let text = src.text();
    let start_s = decl_loc.start_byte as usize;
    let end_s = decl_loc.end_byte as usize;
    let slice = text.get(start_s..end_s)?;
    if slice.is_empty() {
        return None;
    }
    let (insert_byte, end_byte) = if let Some(before_dot) = slice.strip_suffix('.') {
        let trimmed = before_dot.trim_end_matches([' ', '\t']);
        let ins = decl_loc.start_byte + trimmed.len() as u32;
        let dot_pos = decl_loc.end_byte - 1;
        (ins, dot_pos)
    } else {
        let trimmed = slice.trim_end_matches([' ', '\t']);
        let ins = decl_loc.start_byte + trimmed.len() as u32;
        (ins, ins)
    };
    let u16_map = Utf16Map::new(text);
    Some(QuickFix {
        title: format!("Add `REDEFINITION` to method `{method_name}`"),
        start_byte: insert_byte,
        end_byte,
        start_utf16: u16_map.byte_to_utf16(insert_byte),
        end_utf16: u16_map.byte_to_utf16(end_byte),
        replacement: " REDEFINITION".into(),
    })
}

fn build_final_to_data_quick_fix(
    var_name: &str,
    decl_loc: &SourceLoc,
    sources: &HashMap<&str, &SourceText>,
) -> Option<QuickFix> {
    let src = sources.get(decl_loc.file.as_str())?;
    let text = src.text();
    let start_s = decl_loc.start_byte as usize;
    let end_s = decl_loc.end_byte as usize;
    let slice = text.get(start_s..end_s)?;
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'`' => {
                let quote = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == quote {
                        if i + 1 < bytes.len() && bytes[i + 1] == quote {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            _ => {}
        }
        let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_ident
            && i + 6 <= bytes.len()
            && slice.is_char_boundary(i)
            && slice.is_char_boundary(i + 6)
            && slice[i..i + 6].eq_ignore_ascii_case("FINAL(")
        {
            let mut j = i + 6;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let id_start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'/')
            {
                j += 1;
            }
            let id_end = j;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if id_end > id_start
                && j < bytes.len()
                && bytes[j] == b')'
                && slice[id_start..id_end].eq_ignore_ascii_case(var_name)
            {
                let u16_map = Utf16Map::new(text);
                let start_byte = decl_loc.start_byte + i as u32;
                let end_byte = start_byte + 6;
                let start_utf16 = u16_map.byte_to_utf16(start_byte);
                let end_utf16 = u16_map.byte_to_utf16(end_byte);
                let raw_var = &slice[id_start..id_end];
                return Some(QuickFix {
                    title: format!("Change `FINAL({raw_var})` to `DATA({raw_var})`"),
                    start_byte,
                    end_byte,
                    start_utf16,
                    end_utf16,
                    replacement: "DATA(".into(),
                });
            }
        }
        i += 1;
    }
    None
}

fn check_stmts(
    caller_cls: &str,
    stmts: &[HirStmt],
    env: &mut MethodCheckEnv,
    ctx: &CheckerCtx<'_>,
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
                    check_expr(caller_cls, e, Some(ty), loc, env, ctx, diagnostics);
                }
            }
            HirStmtKind::DeclareFieldSymbol { name, ty } => {
                env.types.insert(name.clone(), ty.clone());
                env.declared.insert(name.clone());
            }
            HirStmtKind::AssignFieldSymbol {
                fs_name,
                target,
                cast,
            } => {
                env.declared.insert(fs_name.clone());
                check_place(caller_cls, target, false, loc, env, ctx, diagnostics);
                if let Some(c) = cast {
                    match c {
                        AssignCast::Type(ty) => {
                            env.types.insert(fs_name.clone(), ty.clone());
                        }
                        AssignCast::Like(e) => {
                            check_expr(caller_cls, e, None, loc, env, ctx, diagnostics);
                            let lt = infer_expr_type(e, env, caller_cls, ctx);
                            if lt != AbapType::Any {
                                env.types.insert(fs_name.clone(), lt);
                            }
                        }
                        AssignCast::Implicit => {}
                    }
                }
            }
            HirStmtKind::Assign { target, op, value } => {
                if let HirPlace::Ident {
                    name,
                    inline_decl: true,
                    is_final,
                } = target
                {
                    env.declared.insert(name.clone());
                    let inferred = infer_expr_type(value, env, caller_cls, ctx);
                    if inferred != AbapType::Any {
                        env.types.insert(name.clone(), inferred);
                    }
                    if *is_final {
                        env.readonly_vars.insert(name.clone());
                        env.final_decl_locs.insert(name.clone(), loc.clone());
                    }
                    check_expr(caller_cls, value, None, loc, env, ctx, diagnostics);
                } else {
                    check_place(caller_cls, target, true, loc, env, ctx, diagnostics);
                    let target_ty = infer_place_type(target, env, caller_cls, ctx);
                    let expected = if target_ty == AbapType::Any {
                        None
                    } else {
                        Some(&target_ty)
                    };
                    check_expr(caller_cls, value, expected, loc, env, ctx, diagnostics);
                    if *op == AssignOp::Assign && !matches!(value, HirExpr::Cast { .. }) {
                        check_assign_type_compat(
                            caller_cls,
                            &target_ty,
                            value,
                            loc,
                            env,
                            ctx,
                            diagnostics,
                        );
                    }
                }
            }
            HirStmtKind::AssignComponent {
                component,
                structure,
                fs_name,
            } => {
                env.declared.insert(fs_name.clone());
                check_expr(caller_cls, component, None, loc, env, ctx, diagnostics);
                check_place(caller_cls, structure, false, loc, env, ctx, diagnostics);
            }
            HirStmtKind::AssignDynamic {
                receiver,
                name_expr,
                fs_name,
                ..
            } => {
                env.declared.insert(fs_name.clone());
                if let Some(r) = receiver {
                    check_expr(caller_cls, r, None, loc, env, ctx, diagnostics);
                }
                check_expr(caller_cls, name_expr, None, loc, env, ctx, diagnostics);
            }
            HirStmtKind::DynamicCallMethod {
                target,
                args,
                param_table,
                exception_table,
            } => {
                match target {
                    crate::model::DynamicCallTarget::Instance { receiver, method } => {
                        check_expr(caller_cls, receiver, None, loc, env, ctx, diagnostics);
                        if let crate::model::DynamicName::Dynamic(me) = method {
                            check_expr(caller_cls, me, None, loc, env, ctx, diagnostics);
                        }
                    }
                    crate::model::DynamicCallTarget::Static { class_name, method } => {
                        if let crate::model::DynamicName::Dynamic(ce) = class_name {
                            check_expr(caller_cls, ce, None, loc, env, ctx, diagnostics);
                        }
                        if let crate::model::DynamicName::Dynamic(me) = method {
                            check_expr(caller_cls, me, None, loc, env, ctx, diagnostics);
                        }
                    }
                    crate::model::DynamicCallTarget::ImplicitMe { method } => {
                        if let crate::model::DynamicName::Dynamic(me) = method {
                            check_expr(caller_cls, me, None, loc, env, ctx, diagnostics);
                        }
                    }
                }
                for a in args {
                    if let Some(tp) = &a.target_place {
                        record_place_decls(tp, loc, env);
                        check_place(caller_cls, tp, true, loc, env, ctx, diagnostics);
                    } else {
                        check_expr(caller_cls, &a.expr, None, loc, env, ctx, diagnostics);
                    }
                }
                if let Some(pt) = param_table {
                    check_expr(caller_cls, pt, None, loc, env, ctx, diagnostics);
                }
                if let Some(et) = exception_table {
                    check_expr(caller_cls, et, None, loc, env, ctx, diagnostics);
                }
            }
            HirStmtKind::CreateObjectDynamic {
                target,
                class_name,
                args,
                param_table,
                exception_table,
            } => {
                record_place_decls(target, loc, env);
                check_place(caller_cls, target, true, loc, env, ctx, diagnostics);
                if let crate::model::DynamicName::Dynamic(ce) = class_name {
                    check_expr(caller_cls, ce, None, loc, env, ctx, diagnostics);
                }
                for a in args {
                    if let Some(tp) = &a.target_place {
                        record_place_decls(tp, loc, env);
                        check_place(caller_cls, tp, true, loc, env, ctx, diagnostics);
                    } else {
                        check_expr(caller_cls, &a.expr, None, loc, env, ctx, diagnostics);
                    }
                }
                if let Some(pt) = param_table {
                    check_expr(caller_cls, pt, None, loc, env, ctx, diagnostics);
                }
                if let Some(et) = exception_table {
                    check_expr(caller_cls, et, None, loc, env, ctx, diagnostics);
                }
            }
            HirStmtKind::Expr(e) | HirStmtKind::Check(e) | HirStmtKind::Assert(e) => {
                check_expr(caller_cls, e, None, loc, env, ctx, diagnostics);
            }
            HirStmtKind::Return(Some(e)) => {
                check_expr(caller_cls, e, None, loc, env, ctx, diagnostics);
            }
            HirStmtKind::Clear {
                target, with_val, ..
            } => {
                check_place(caller_cls, target, true, loc, env, ctx, diagnostics);
                if let Some(w) = with_val {
                    check_expr(caller_cls, w, None, loc, env, ctx, diagnostics);
                }
            }
            HirStmtKind::GetBit {
                pos,
                source,
                target,
            } => {
                check_expr(caller_cls, pos, None, loc, env, ctx, diagnostics);
                check_expr(caller_cls, source, None, loc, env, ctx, diagnostics);
                record_place_decls(target, loc, env);
                if let HirPlace::Ident {
                    name,
                    inline_decl: true,
                    ..
                } = target
                {
                    env.types.insert(name.clone(), AbapType::Int4);
                }
                check_place(caller_cls, target, true, loc, env, ctx, diagnostics);
            }
            HirStmtKind::SetBit { pos, target, value } => {
                check_expr(caller_cls, pos, None, loc, env, ctx, diagnostics);
                check_place(caller_cls, target, true, loc, env, ctx, diagnostics);
                if let Some(v) = value {
                    check_expr(caller_cls, v, None, loc, env, ctx, diagnostics);
                }
            }
            HirStmtKind::Message { spec, into_target } => {
                if let crate::model::RaiseMessageSpec::Explicit {
                    msg_id,
                    msg_ty,
                    msg_no,
                    with_args,
                } = spec.as_ref()
                {
                    check_expr(caller_cls, msg_id, None, loc, env, ctx, diagnostics);
                    check_expr(caller_cls, msg_ty, None, loc, env, ctx, diagnostics);
                    check_expr(caller_cls, msg_no, None, loc, env, ctx, diagnostics);
                    for w in with_args {
                        check_expr(caller_cls, w, None, loc, env, ctx, diagnostics);
                    }
                }
                if let Some(t) = into_target {
                    record_place_decls(t, loc, env);
                    if let HirPlace::Ident {
                        name,
                        inline_decl: true,
                        ..
                    } = t
                    {
                        env.types.insert(name.clone(), AbapType::String);
                    }
                    check_place(caller_cls, t, true, loc, env, ctx, diagnostics);
                }
            }
            HirStmtKind::Wait(e) => {
                check_expr(caller_cls, e, None, loc, env, ctx, diagnostics);
            }
            HirStmtKind::LogPoint => {}
            HirStmtKind::If {
                branches,
                else_body,
            } => {
                for (cond, body) in branches {
                    check_expr(caller_cls, cond, None, loc, env, ctx, diagnostics);
                    check_stmts(caller_cls, body, env, ctx, diagnostics);
                }
                check_stmts(caller_cls, else_body, env, ctx, diagnostics);
            }
            HirStmtKind::Case {
                operand,
                arms,
                others_body,
            } => {
                check_expr(caller_cls, operand, None, loc, env, ctx, diagnostics);
                for (vals, body) in arms {
                    for v in vals {
                        check_expr(caller_cls, v, None, loc, env, ctx, diagnostics);
                    }
                    check_stmts(caller_cls, body, env, ctx, diagnostics);
                }
                check_stmts(caller_cls, others_body, env, ctx, diagnostics);
            }
            HirStmtKind::CaseTypeOf {
                operand,
                arms,
                others_body,
            } => {
                check_expr(caller_cls, operand, None, loc, env, ctx, diagnostics);
                for arm in arms {
                    if let Some((vname, is_final)) = &arm.into_var {
                        env.declared.insert(vname.clone());
                        env.types
                            .insert(vname.clone(), AbapType::ObjRef(arm.class_name.clone()));
                        if *is_final {
                            env.readonly_vars.insert(vname.clone());
                        }
                    }
                    check_stmts(caller_cls, &arm.body, env, ctx, diagnostics);
                }
                check_stmts(caller_cls, others_body, env, ctx, diagnostics);
            }
            HirStmtKind::CaseDataTypeOf {
                operand,
                arms,
                others_body,
            } => {
                check_expr(caller_cls, operand, None, loc, env, ctx, diagnostics);
                for (_, fs_opt, body) in arms {
                    if let Some(fs) = fs_opt {
                        env.declared.insert(fs.clone());
                    }
                    check_stmts(caller_cls, body, env, ctx, diagnostics);
                }
                check_stmts(caller_cls, others_body, env, ctx, diagnostics);
            }
            HirStmtKind::Do { times, body } => {
                if let Some(t) = times {
                    check_expr(caller_cls, t, None, loc, env, ctx, diagnostics);
                }
                check_stmts(caller_cls, body, env, ctx, diagnostics);
            }
            HirStmtKind::While { cond, body } => {
                check_expr(caller_cls, cond, None, loc, env, ctx, diagnostics);
                check_stmts(caller_cls, body, env, ctx, diagnostics);
            }
            HirStmtKind::LoopAt(lp) => {
                check_expr(caller_cls, &lp.table, None, loc, env, ctx, diagnostics);
                let row_ty = if matches!(lp.table, HirExpr::MeshPath { .. }) {
                    let rt = resolve_type(
                        &infer_expr_type(&lp.table, env, caller_cls, ctx),
                        caller_cls,
                        ctx,
                    );
                    (rt != AbapType::Any).then_some(rt)
                } else {
                    match resolve_type(
                        &infer_expr_type(&lp.table, env, caller_cls, ctx),
                        caller_cls,
                        ctx,
                    ) {
                        AbapType::Table(t) if t.row_type != AbapType::Any => {
                            Some(t.row_type.clone())
                        }
                        _ => None,
                    }
                };
                match &lp.target {
                    crate::model::LoopTarget::Into { place, .. }
                    | crate::model::LoopTarget::ReferenceInto { place, .. } => {
                        record_place_decls(place, loc, env);
                        if let Some(rt) = &row_ty
                            && let HirPlace::Ident {
                                name,
                                inline_decl: true,
                                ..
                            } = place
                        {
                            env.types.insert(name.clone(), rt.clone());
                        }
                    }
                    crate::model::LoopTarget::Assigning { fs_name } => {
                        env.declared.insert(fs_name.clone());
                        if let Some(rt) = &row_ty {
                            env.types
                                .entry(fs_name.clone())
                                .or_insert_with(|| rt.clone());
                        }
                    }
                    crate::model::LoopTarget::TransportingNoFields => {}
                }
                if let Some(fe) = &lp.from_idx {
                    check_expr(caller_cls, fe, None, loc, env, ctx, diagnostics);
                }
                if let Some(te) = &lp.to_idx {
                    check_expr(caller_cls, te, None, loc, env, ctx, diagnostics);
                }
                if let Some(se) = &lp.step {
                    check_expr(caller_cls, se, None, loc, env, ctx, diagnostics);
                }
                if let Some(gb) = &lp.group_by {
                    if let Some(p) = &gb.into_group {
                        record_place_decls(p, loc, env);
                    }
                    if let Some(fs) = &gb.assigning_group_fs {
                        env.declared.insert(fs.clone());
                    }
                }
                check_stmts(caller_cls, &lp.body, env, ctx, diagnostics);
            }
            HirStmtKind::AtBreak { body, .. } => {
                check_stmts(caller_cls, body, env, ctx, diagnostics);
            }
            HirStmtKind::TestSeam { body, .. } => {
                check_stmts(caller_cls, body, env, ctx, diagnostics);
            }
            HirStmtKind::TestInjection { .. } => {
                // Injection body executes in the target production TEST-SEAM's scope,
                // not the test method's local scope.
            }
            HirStmtKind::ReadTable { table, target, .. } => {
                check_expr(caller_cls, table, None, loc, env, ctx, diagnostics);
                let row_ty = match resolve_type(
                    &infer_expr_type(table, env, caller_cls, ctx),
                    caller_cls,
                    ctx,
                ) {
                    AbapType::Table(t) if t.row_type != AbapType::Any => Some(t.row_type.clone()),
                    _ => None,
                };
                match target {
                    crate::model::ReadTarget::Into { place, .. } => {
                        record_place_decls(place, loc, env);
                        if let Some(rt) = &row_ty
                            && let HirPlace::Ident {
                                name,
                                inline_decl: true,
                                ..
                            } = place
                        {
                            env.types.insert(name.clone(), rt.clone());
                        }
                    }
                    crate::model::ReadTarget::ReferenceInto { place, .. } => {
                        record_place_decls(place, loc, env);
                        if let Some(rt) = &row_ty
                            && let HirPlace::Ident {
                                name,
                                inline_decl: true,
                                ..
                            } = place
                        {
                            env.types
                                .insert(name.clone(), AbapType::DataRef(Box::new(rt.clone())));
                        }
                    }
                    crate::model::ReadTarget::Assigning { fs_name } => {
                        env.declared.insert(fs_name.clone());
                        if let Some(rt) = &row_ty {
                            env.types
                                .entry(fs_name.clone())
                                .or_insert_with(|| rt.clone());
                        }
                    }
                    crate::model::ReadTarget::TransportingNoFields => {}
                }
            }
            HirStmtKind::Try {
                body,
                catches,
                cleanup,
            } => {
                let prev_len = env.active_catches.len();
                for c in catches {
                    env.active_catches
                        .extend(c.exception_classes.iter().cloned());
                }
                check_stmts(caller_cls, body, env, ctx, diagnostics);
                env.active_catches.truncate(prev_len);

                for c in catches {
                    if let Some((vname, is_inline)) = &c.into_var {
                        env.declared.insert(vname.clone());
                        if *is_inline {
                            let caught_ty = if c.exception_classes.len() == 1 {
                                AbapType::ObjRef(c.exception_classes[0].clone())
                            } else {
                                AbapType::ObjRef("CX_ROOT".into())
                            };
                            env.types.insert(vname.clone(), caught_ty);
                        }
                    }
                    check_stmts(caller_cls, &c.body, env, ctx, diagnostics);
                }
                check_stmts(caller_cls, cleanup, env, ctx, diagnostics);
            }
            HirStmtKind::RaiseException {
                class_name,
                args,
                instance,
                message,
                ..
            } => {
                if let Some(c) = class_name {
                    check_instantiation(caller_cls, c, loc, ctx.classes, diagnostics);
                }
                if let Some(e) = instance {
                    check_expr(caller_cls, e, None, loc, env, ctx, diagnostics);
                }
                for a in args {
                    check_expr(caller_cls, &a.expr, None, loc, env, ctx, diagnostics);
                }
                let raised_cx = class_name.clone().or_else(|| {
                    instance
                        .as_ref()
                        .and_then(|e| infer_obj_ref_class(e, env, caller_cls, ctx))
                });
                if let Some(cx) = raised_cx {
                    check_raised_exception(caller_cls, &cx, loc, env, ctx, diagnostics);
                }
                if let Some(msg) = message.as_deref()
                    && let crate::model::RaiseMessageSpec::Explicit {
                        msg_id,
                        msg_ty,
                        msg_no,
                        with_args,
                    } = msg
                {
                    check_expr(caller_cls, msg_id, None, loc, env, ctx, diagnostics);
                    check_expr(caller_cls, msg_ty, None, loc, env, ctx, diagnostics);
                    check_expr(caller_cls, msg_no, None, loc, env, ctx, diagnostics);
                    for w in with_args {
                        check_expr(caller_cls, w, None, loc, env, ctx, diagnostics);
                    }
                }
            }
            HirStmtKind::Append {
                value,
                table,
                assigning_fs,
                reference_into,
            } => {
                if let Some(v) = value {
                    check_expr(caller_cls, v, None, loc, env, ctx, diagnostics);
                }
                if let Some(fs) = assigning_fs {
                    env.declared.insert(fs.clone());
                }
                if let Some(p) = reference_into {
                    record_place_decls(p, loc, env);
                }
                check_place(caller_cls, table, true, loc, env, ctx, diagnostics);
            }
            HirStmtKind::InsertTable {
                source,
                table,
                index,
                assigning_fs,
                reference_into,
            } => {
                match source {
                    crate::model::InsertSource::Row(v) => {
                        check_expr(caller_cls, v, None, loc, env, ctx, diagnostics);
                    }
                    crate::model::InsertSource::InitialLine => {}
                    crate::model::InsertSource::LinesOf {
                        source: src,
                        from_idx,
                        to_idx,
                    } => {
                        check_expr(caller_cls, src, None, loc, env, ctx, diagnostics);
                        if let Some(f) = from_idx {
                            check_expr(caller_cls, f, None, loc, env, ctx, diagnostics);
                        }
                        if let Some(t) = to_idx {
                            check_expr(caller_cls, t, None, loc, env, ctx, diagnostics);
                        }
                    }
                }
                if let Some(i) = index {
                    check_expr(caller_cls, i, None, loc, env, ctx, diagnostics);
                }
                if let Some(fs) = assigning_fs {
                    env.declared.insert(fs.clone());
                }
                if let Some(p) = reference_into {
                    record_place_decls(p, loc, env);
                }
                check_place(caller_cls, table, true, loc, env, ctx, diagnostics);
            }
            HirStmtKind::ModifyTable {
                table,
                index,
                value,
                ..
            } => {
                check_expr(caller_cls, value, None, loc, env, ctx, diagnostics);
                if let Some(i) = index {
                    check_expr(caller_cls, i, None, loc, env, ctx, diagnostics);
                }
                check_place(caller_cls, table, true, loc, env, ctx, diagnostics);
            }
            HirStmtKind::Collect {
                value,
                table,
                assigning_fs,
                reference_into,
            } => {
                check_expr(caller_cls, value, None, loc, env, ctx, diagnostics);
                if let Some(fs) = assigning_fs {
                    env.declared.insert(fs.clone());
                }
                if let Some(p) = reference_into {
                    record_place_decls(p, loc, env);
                }
                check_place(caller_cls, table, true, loc, env, ctx, diagnostics);
            }
            HirStmtKind::DeleteTable { table, selector } => {
                check_place(caller_cls, table, true, loc, env, ctx, diagnostics);
                match selector {
                    DeleteSelector::Index { index, .. } => {
                        check_expr(caller_cls, index, None, loc, env, ctx, diagnostics);
                    }
                    DeleteSelector::Range { from, to, .. } => {
                        if let Some(fe) = from {
                            check_expr(caller_cls, fe, None, loc, env, ctx, diagnostics);
                        }
                        if let Some(te) = to {
                            check_expr(caller_cls, te, None, loc, env, ctx, diagnostics);
                        }
                    }
                    DeleteSelector::TableKey { keys, .. } => {
                        for (_, ke) in keys {
                            check_expr(caller_cls, ke, None, loc, env, ctx, diagnostics);
                        }
                    }
                    _ => {}
                }
            }
            HirStmtKind::Select(sel) => {
                match &sel.target {
                    crate::sql_ir::SelectIntoTarget::Table { place, .. }
                    | crate::sql_ir::SelectIntoTarget::WorkArea { place, .. } => {
                        record_place_decls(place, loc, env);
                    }
                    crate::sql_ir::SelectIntoTarget::ScalarList(list) => {
                        for p in list {
                            record_place_decls(p, loc, env);
                        }
                    }
                }
                check_stmts(caller_cls, &sel.loop_body, env, ctx, diagnostics);
            }
            HirStmtKind::OpenCursor { cursor, .. } => {
                record_place_decls(cursor, loc, env);
            }
            HirStmtKind::FetchNextCursor { cursor, target, .. } => {
                check_expr(caller_cls, cursor, None, loc, env, ctx, diagnostics);
                match target {
                    crate::sql_ir::SelectIntoTarget::Table { place, .. }
                    | crate::sql_ir::SelectIntoTarget::WorkArea { place, .. } => {
                        record_place_decls(place, loc, env);
                    }
                    crate::sql_ir::SelectIntoTarget::ScalarList(list) => {
                        for p in list {
                            record_place_decls(p, loc, env);
                        }
                    }
                }
            }
            HirStmtKind::CloseCursor { cursor } => {
                check_expr(caller_cls, cursor, None, loc, env, ctx, diagnostics);
            }
            HirStmtKind::EmlModify(m) => {
                for p in [&m.mapped_target, &m.failed_target, &m.reported_target]
                    .into_iter()
                    .flatten()
                {
                    record_place_decls(p, loc, env);
                }
                for op in &m.operations {
                    if let crate::rap_ir::EmlModifyOp::ExecuteAction {
                        result_target: Some(r),
                        ..
                    } = op
                    {
                        record_place_decls(r, loc, env);
                    }
                }
            }
            HirStmtKind::EmlRead(r) => {
                for p in [&r.failed_target, &r.reported_target].into_iter().flatten() {
                    record_place_decls(p, loc, env);
                }
                for op in &r.reads {
                    if let Some(rt) = &op.result_target {
                        record_place_decls(rt, loc, env);
                    }
                    if let Some(lt) = &op.link_target {
                        record_place_decls(lt, loc, env);
                    }
                }
            }
            HirStmtKind::EmlCommit(c) => {
                for p in [&c.failed_target, &c.reported_target].into_iter().flatten() {
                    record_place_decls(p, loc, env);
                }
            }
            HirStmtKind::EmlSetLocks(sl) => {
                for lk in &sl.locks {
                    check_expr(caller_cls, &lk.keys, None, loc, env, ctx, diagnostics);
                }
                for p in [&sl.failed_target, &sl.reported_target]
                    .into_iter()
                    .flatten()
                {
                    record_place_decls(p, loc, env);
                }
            }
            HirStmtKind::EmlGetPermissions(gp) => {
                for op in &gp.operations {
                    if let Some(k) = &op.keys {
                        check_expr(caller_cls, k, None, loc, env, ctx, diagnostics);
                    }
                    check_expr(caller_cls, &op.request, None, loc, env, ctx, diagnostics);
                    if let Some(rt) = &op.result_target {
                        record_place_decls(rt, loc, env);
                    }
                }
                for p in [&gp.failed_target, &gp.reported_target]
                    .into_iter()
                    .flatten()
                {
                    record_place_decls(p, loc, env);
                }
            }
            HirStmtKind::RaiseEntityEvent { from_expr, .. } => {
                check_expr(caller_cls, from_expr, None, loc, env, ctx, diagnostics);
            }
            HirStmtKind::Split {
                into_table,
                into_vars,
                ..
            } => {
                if let Some(p) = into_table {
                    record_place_decls(p, loc, env);
                }
                for p in into_vars {
                    record_place_decls(p, loc, env);
                }
            }
            HirStmtKind::Find {
                results,
                submatches,
                match_line,
                match_offset,
                match_length,
                match_count,
                ..
            } => {
                for p in [results, match_line, match_offset, match_length, match_count]
                    .into_iter()
                    .flatten()
                {
                    record_place_decls(p, loc, env);
                }
                for p in submatches {
                    record_place_decls(p, loc, env);
                }
            }
            HirStmtKind::ReplaceIn {
                pattern,
                with,
                target,
                replacement_count,
                replacement_offset,
                replacement_length,
                replacement_line,
                ..
            } => {
                check_expr(caller_cls, pattern, None, loc, env, ctx, diagnostics);
                check_expr(caller_cls, with, None, loc, env, ctx, diagnostics);
                check_place(caller_cls, target, true, loc, env, ctx, diagnostics);
                for p in [
                    replacement_count,
                    replacement_offset,
                    replacement_length,
                    replacement_line,
                ]
                .into_iter()
                .flatten()
                {
                    record_place_decls(p, loc, env);
                }
            }
            HirStmtKind::ConvertTimeStamp {
                into_date,
                into_time,
                ..
            } => {
                for p in [into_date, into_time].into_iter().flatten() {
                    record_place_decls(p, loc, env);
                }
            }
            HirStmtKind::ConvertDateToTimeStamp { into_timestamp, .. } => {
                record_place_decls(into_timestamp, loc, env);
            }
            HirStmtKind::GetTimeStamp { target }
            | HirStmtKind::Concatenate { target, .. }
            | HirStmtKind::CreateData { target, .. } => {
                record_place_decls(target, loc, env);
            }
            HirStmtKind::CallTransformation {
                result_raw,
                results,
                ..
            } => {
                if let Some(p) = result_raw {
                    record_place_decls(p, loc, env);
                }
                for (_, p) in results {
                    record_place_decls(p, loc, env);
                }
            }
            HirStmtKind::CommitWork | HirStmtKind::RollbackWork
                if is_rap_behavior_class(caller_cls, ctx.classes) =>
            {
                let already_reported = diagnostics.iter().any(|d| {
                    d.code == "CLOUD_RAP_NO_COMMIT_WORK"
                        && d.loc.file == loc.file
                        && d.loc.start_byte == loc.start_byte
                });
                if !already_reported {
                    let kw = if matches!(stmt.kind, HirStmtKind::RollbackWork) {
                        "ROLLBACK WORK"
                    } else {
                        "COMMIT WORK"
                    };
                    report_diag(
                        diagnostics,
                        "CLOUD_RAP_NO_COMMIT_WORK",
                        loc,
                        format!(
                            "Explicit `{kw}` inside RAP behavior handler/saver class `{caller_cls}` violates the RAP transactional LUW. Let the RAP framework manage commits and rollbacks via the save sequence."
                        ),
                    );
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
    ctx: &CheckerCtx<'_>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let target_cls = match receiver {
        CallReceiver::ImplicitMe => Some(caller_cls.to_string()),
        CallReceiver::Super => ctx
            .classes
            .get(caller_cls)
            .and_then(|c| c.superclass.clone()),
        CallReceiver::Static(cls) => Some(cls.clone()),
        CallReceiver::Expr(e) => {
            check_expr(caller_cls, e, None, loc, env, ctx, diagnostics);
            infer_obj_ref_class(e, env, caller_cls, ctx)
        }
    };

    if let Some(tcls) = target_cls
        && !method.eq_ignore_ascii_case("CONSTRUCTOR")
        && !method.eq_ignore_ascii_case("CLASS_CONSTRUCTOR")
    {
        if let Some((decl_cls, sig)) = resolve_method_sig_or_intf(&tcls, method, ctx) {
            if ctx.classes.contains_key(decl_cls)
                && !is_member_accessible(caller_cls, decl_cls, sig.visibility, ctx.classes)
            {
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

            // Check mandatory IMPORTING parameters & unknown named parameters on resolved user methods
            if sig.rap_handler.is_none() {
                let is_external_intf_stub = sig.params.is_empty()
                    && sig.name.split_once('~').is_some_and(|(iname, _)| {
                        !ctx.interfaces.contains_key(iname)
                            && !matches!(
                                iname,
                                "IF_OO_ADT_CLASSRUN" | "IF_HTTP_SERVICE_EXTENSION" | "IF_MESSAGE"
                            )
                    });

                let mandatory_imp: Vec<&str> = sig
                    .params
                    .iter()
                    .filter(|p| {
                        p.kind == ParamKind::Importing && !p.is_optional && p.default_expr.is_none()
                    })
                    .map(|p| p.name.as_str())
                    .collect();
                let has_positional = args.iter().any(|a| a.name.is_none());
                let pref_satisfied = |req: &str| {
                    has_positional
                        && sig
                            .preferred_param
                            .as_deref()
                            .is_some_and(|p| p.eq_ignore_ascii_case(req))
                };
                if !(mandatory_imp.len() == 1 && has_positional) {
                    for req in mandatory_imp {
                        let supplied = pref_satisfied(req)
                            || args.iter().any(|a| {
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

                if !is_external_intf_stub {
                    let single_imp_param = {
                        let imps: Vec<_> = sig
                            .params
                            .iter()
                            .filter(|p| p.kind == ParamKind::Importing)
                            .collect();
                        if imps.len() == 1 {
                            Some(imps[0])
                        } else if let Some(pref) = &sig.preferred_param {
                            sig.params
                                .iter()
                                .find(|p| p.name.eq_ignore_ascii_case(pref))
                        } else {
                            None
                        }
                    };
                    for a in args {
                        if let Some(pname) = &a.name {
                            let up = pname.to_ascii_uppercase();
                            if matches!(
                                up.as_str(),
                                "RECEIVING" | "EXPORTING" | "IMPORTING" | "CHANGING"
                            ) {
                                continue;
                            }
                            if let Some(formal) = sig
                                .params
                                .iter()
                                .find(|p| p.name.eq_ignore_ascii_case(pname))
                            {
                                if a.target_place.is_none()
                                    && matches!(formal.ty, AbapType::Generic(_))
                                    && !formal.ty.is_unconstrained_generic()
                                {
                                    check_assign_type_compat(
                                        caller_cls,
                                        &formal.ty,
                                        &a.expr,
                                        loc,
                                        env,
                                        ctx,
                                        diagnostics,
                                    );
                                }
                            } else {
                                report_diag(
                                    diagnostics,
                                    "OO_UNKNOWN_PARAM",
                                    loc,
                                    format!(
                                        "Unknown parameter `{pname}` in call to `{decl_cls}=>{method}`."
                                    ),
                                );
                            }
                        } else if a.target_place.is_none()
                            && let Some(formal) = single_imp_param
                            && matches!(formal.ty, AbapType::Generic(_))
                            && !formal.ty.is_unconstrained_generic()
                        {
                            check_assign_type_compat(
                                caller_cls,
                                &formal.ty,
                                &a.expr,
                                loc,
                                env,
                                ctx,
                                diagnostics,
                            );
                        }
                    }
                }
            }

            // Check unhandled CX_STATIC_CHECK exceptions declared in callee's `RAISING` clause
            for cx in &sig.raising {
                check_raised_exception(caller_cls, cx, loc, env, ctx, diagnostics);
            }
        } else if let Some(cd) = ctx.classes.get(tcls.as_str()) {
            let suffix = format!("~{}", method.to_ascii_uppercase());
            let on_intf = cd.methods.iter().any(|m| m.sig.name.ends_with(&suffix));
            let is_framework_builtin = matches!(
                method.to_ascii_uppercase().as_str(),
                "GET_TEXT" | "NEW_MESSAGE" | "NEW_MESSAGE_WITH_TEXT"
            );
            let has_external_super = cd
                .superclass
                .as_deref()
                .is_some_and(|s| !ctx.classes.contains_key(s));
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
    ctx: &CheckerCtx<'_>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    match place {
        HirPlace::Ident {
            name,
            inline_decl: false,
            ..
        } if is_write => {
            if !env.declared.contains(name) && !ctx.classes.contains_key(name.as_str()) {
                report_diag(
                    diagnostics,
                    "SEMANTIC_UNDECLARED_VAR",
                    loc,
                    format!("Undeclared variable `{name}` in `{caller_cls}`."),
                );
            } else if env.readonly_vars.contains(name) {
                let quick_fix = env
                    .final_decl_locs
                    .get(name)
                    .and_then(|dloc| build_final_to_data_quick_fix(name, dloc, ctx.sources));
                diagnostics.push(CloudDiagnostic {
                    code: "SEMANTIC_FINAL_WRITE".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Cannot modify read-only/FINAL/IMPORTING variable `{name}` in `{caller_cls}`."
                    ),
                    loc: loc.clone(),
                    quick_fix,
                });
            }
        }
        HirPlace::Attr { receiver, attr } => {
            check_expr(caller_cls, receiver, None, loc, env, ctx, diagnostics);
            let recv_ty = resolve_type(
                &infer_expr_type(receiver, env, caller_cls, ctx),
                caller_cls,
                ctx,
            );
            if let AbapType::ObjRef(tcls) = &recv_ty {
                check_attr_access(
                    caller_cls,
                    tcls,
                    attr,
                    is_write,
                    loc,
                    ctx.classes,
                    ctx.interfaces,
                    diagnostics,
                );
            } else {
                check_struct_component(caller_cls, &recv_ty, attr, loc, ctx, diagnostics);
            }
        }
        HirPlace::StaticAttr { class_name, attr } => {
            check_attr_access(
                caller_cls,
                class_name,
                attr,
                is_write,
                loc,
                ctx.classes,
                ctx.interfaces,
                diagnostics,
            );
        }
        HirPlace::Field { base, field } => {
            check_place(caller_cls, base, is_write, loc, env, ctx, diagnostics);
            let base_ty = infer_place_type(base, env, caller_cls, ctx);
            check_struct_component(caller_cls, &base_ty, field, loc, ctx, diagnostics);
        }
        HirPlace::TableRow { table, .. } => {
            check_place(caller_cls, table, is_write, loc, env, ctx, diagnostics);
        }
        HirPlace::Ident { .. } => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn check_attr_access(
    caller_cls: &str,
    target_cls: &str,
    attr: &str,
    is_write: bool,
    loc: &SourceLoc,
    classes: &HashMap<&str, &HirClass>,
    interfaces: &HashMap<&str, &HirInterface>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let Some((decl_cls, adecl)) = resolve_attr_decl(target_cls, attr, classes, interfaces) else {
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
    ctx: &CheckerCtx<'_>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    match expr {
        HirExpr::Var(name) => {
            if !env.declared.contains(name) && !ctx.classes.contains_key(name.as_str()) {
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
                ctx,
                diagnostics,
            );
            for a in args {
                if let Some(tp) = &a.target_place {
                    record_place_decls(tp, loc, env);
                    check_place(caller_cls, tp, true, loc, env, ctx, diagnostics);
                } else {
                    check_expr(caller_cls, &a.expr, None, loc, env, ctx, diagnostics);
                }
            }
        }
        HirExpr::Field { base, field } => {
            check_expr(caller_cls, base, None, loc, env, ctx, diagnostics);
            let base_ty = resolve_type(
                &infer_expr_type(base, env, caller_cls, ctx),
                caller_cls,
                ctx,
            );
            if let AbapType::ObjRef(tcls) = &base_ty {
                check_attr_access(
                    caller_cls,
                    tcls,
                    field,
                    false,
                    loc,
                    ctx.classes,
                    ctx.interfaces,
                    diagnostics,
                );
            } else {
                check_struct_component(caller_cls, &base_ty, field, loc, ctx, diagnostics);
            }
        }
        HirExpr::Substring {
            base,
            offset,
            length,
        } => {
            check_expr(caller_cls, base, None, loc, env, ctx, diagnostics);
            if let Some(o) = offset {
                check_expr(caller_cls, o, None, loc, env, ctx, diagnostics);
            }
            if let Some(l) = length {
                check_expr(caller_cls, l, None, loc, env, ctx, diagnostics);
            }
        }
        HirExpr::StaticMember { class_name, member } => {
            check_attr_access(
                caller_cls,
                class_name,
                member,
                false,
                loc,
                ctx.classes,
                ctx.interfaces,
                diagnostics,
            );
        }
        HirExpr::ConstructorNew { type_name, args } => {
            let inferred = type_name.as_deref().or(match expected_ty {
                Some(AbapType::ObjRef(cls)) => Some(cls.as_str()),
                _ => None,
            });
            if let Some(c) = inferred {
                check_instantiation(caller_cls, c, loc, ctx.classes, diagnostics);
            }
            for a in args {
                check_expr(caller_cls, &a.expr, None, loc, env, ctx, diagnostics);
            }
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            check_expr(caller_cls, lhs, None, loc, env, ctx, diagnostics);
            check_expr(caller_cls, rhs, None, loc, env, ctx, diagnostics);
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
            check_expr(caller_cls, inner, None, loc, env, ctx, diagnostics);
        }
        HirExpr::Between {
            expr, low, high, ..
        } => {
            check_expr(caller_cls, expr, None, loc, env, ctx, diagnostics);
            check_expr(caller_cls, low, None, loc, env, ctx, diagnostics);
            check_expr(caller_cls, high, None, loc, env, ctx, diagnostics);
        }
        HirExpr::BuiltinCall { args, .. } => {
            for a in args {
                check_expr(caller_cls, &a.expr, None, loc, env, ctx, diagnostics);
            }
        }
        HirExpr::Template(parts) => {
            for p in parts {
                if let crate::model::HirTemplatePart::Embed {
                    expr,
                    country,
                    extra,
                    ..
                } = p
                {
                    check_expr(caller_cls, expr, None, loc, env, ctx, diagnostics);
                    if let Some(c) = country {
                        check_expr(caller_cls, c, None, loc, env, ctx, diagnostics);
                    }
                    if let Some(ex) = extra {
                        if let Some(cur) = &ex.currency {
                            check_expr(caller_cls, cur, None, loc, env, ctx, diagnostics);
                        }
                        if let Some(tz) = &ex.timezone {
                            check_expr(caller_cls, tz, None, loc, env, ctx, diagnostics);
                        }
                        for bad_opt in &ex.unknown_options {
                            diagnostics.push(CloudDiagnostic {
                                code: "TEMPLATE_UNKNOWN_FORMAT_OPTION".into(),
                                severity: Severity::Warning,
                                message: format!(
                                    "Unknown string template formatting option `{bad_opt}` in `{caller_cls}`."
                                ),
                                loc: loc.clone(),
                                quick_fix: None,
                            });
                        }
                    }
                }
            }
        }
        HirExpr::ConstructorCond {
            branches,
            else_expr,
            ..
        } => {
            for (c, e) in branches {
                check_expr(caller_cls, c, None, loc, env, ctx, diagnostics);
                check_expr(caller_cls, e, None, loc, env, ctx, diagnostics);
            }
            if let Some(el) = else_expr {
                check_expr(caller_cls, el, None, loc, env, ctx, diagnostics);
            }
        }
        HirExpr::ConstructorSwitch {
            operand,
            branches,
            else_expr,
            ..
        } => {
            check_expr(caller_cls, operand, None, loc, env, ctx, diagnostics);
            for (v, e) in branches {
                check_expr(caller_cls, v, None, loc, env, ctx, diagnostics);
                check_expr(caller_cls, e, None, loc, env, ctx, diagnostics);
            }
            if let Some(el) = else_expr {
                check_expr(caller_cls, el, None, loc, env, ctx, diagnostics);
            }
        }
        HirExpr::TableExpr { table, default, .. } => {
            check_expr(caller_cls, table, None, loc, env, ctx, diagnostics);
            if let Some(d) = default {
                check_expr(caller_cls, d, None, loc, env, ctx, diagnostics);
            }
        }
        HirExpr::Throw {
            class_name,
            args,
            message,
            ..
        } => {
            check_instantiation(caller_cls, class_name, loc, ctx.classes, diagnostics);
            for a in args {
                check_expr(caller_cls, &a.expr, None, loc, env, ctx, diagnostics);
            }
            if let Some(msg) = message.as_deref()
                && let crate::model::RaiseMessageSpec::Explicit {
                    msg_id,
                    msg_ty,
                    msg_no,
                    with_args,
                } = msg
            {
                check_expr(caller_cls, msg_id, None, loc, env, ctx, diagnostics);
                check_expr(caller_cls, msg_ty, None, loc, env, ctx, diagnostics);
                check_expr(caller_cls, msg_no, None, loc, env, ctx, diagnostics);
                for w in with_args {
                    check_expr(caller_cls, w, None, loc, env, ctx, diagnostics);
                }
            }
        }
        HirExpr::ConstructorCorresponding {
            base,
            source,
            lookup_from,
            mappings,
            ..
        } => {
            if let Some(b) = base {
                check_expr(caller_cls, b, None, loc, env, ctx, diagnostics);
            }
            check_expr(caller_cls, source, None, loc, env, ctx, diagnostics);
            if let Some(lf) = lookup_from {
                check_expr(caller_cls, lf, None, loc, env, ctx, diagnostics);
            }
            check_corresponding_mappings(caller_cls, mappings, loc, env, ctx, diagnostics);
        }
        HirExpr::MeshPath {
            base,
            source_row,
            extra_keys,
            default,
            ..
        } => {
            check_expr(caller_cls, base, None, loc, env, ctx, diagnostics);
            if let Some(sr) = source_row {
                check_expr(caller_cls, sr, None, loc, env, ctx, diagnostics);
            }
            for (_, v) in extra_keys {
                check_expr(caller_cls, v, None, loc, env, ctx, diagnostics);
            }
            if let Some(d) = default {
                check_expr(caller_cls, d, None, loc, env, ctx, diagnostics);
            }
        }
        HirExpr::Let { bindings, body } => {
            let mut added = Vec::new();
            let mut prev_types = Vec::new();
            for (bname, e) in bindings {
                check_expr(caller_cls, e, None, loc, env, ctx, diagnostics);
                let bty = infer_expr_type(e, env, caller_cls, ctx);
                let old_ty = env.types.insert(bname.clone(), bty);
                prev_types.push((bname.clone(), old_ty));
                if env.declared.insert(bname.clone()) {
                    added.push(bname.clone());
                }
            }
            check_expr(caller_cls, body, expected_ty, loc, env, ctx, diagnostics);
            for (bname, old_ty) in prev_types.into_iter().rev() {
                if let Some(t) = old_ty {
                    env.types.insert(bname, t);
                } else {
                    env.types.remove(&bname);
                }
            }
            for bname in added {
                env.declared.remove(&bname);
            }
        }
        _ => {}
    }
}

fn check_corresponding_mappings(
    caller_cls: &str,
    mappings: &[CorrespondingMapping],
    loc: &SourceLoc,
    env: &mut MethodCheckEnv,
    ctx: &CheckerCtx<'_>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    for m in mappings {
        if let Some(def_e) = &m.default_expr {
            check_expr(caller_cls, def_e, None, loc, env, ctx, diagnostics);
        }
        if !m.nested.is_empty() {
            check_corresponding_mappings(caller_cls, &m.nested, loc, env, ctx, diagnostics);
        }
    }
}
