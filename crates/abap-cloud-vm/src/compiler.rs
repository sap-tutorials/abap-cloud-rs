//! HIR-to-Bytecode compiler (`compile_workspace`).
//!
//! Assigns method-scoped indexed local variable slots (`u16`) and lowers hot `HirExpr`
//! variants (`Literal`, `Var`, `Field`, `Binary` including short-circuit `AND`/`OR`,
//! `Unary`, `IsInitial`/`IsBound`/`IsAssigned`/`Between`, `Cond`/`Switch`/`Conv`,
//! pure built-ins, string templates, table expressions, and `REDUCE`/`VALUE ... FOR`
//! comprehensions) into flat stack-based bytecode.

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_hir::{
    AssignOp, BinOp, DynamicCallTarget, DynamicName, HirExpr, HirForClause, HirMethodSig, HirPlace,
    HirStmt, HirStmtKind, HirTemplatePart, HirValueRow, HirWorkspace, InsertSource, LoopTarget,
    RaiseMessageSpec, ReadTarget, SelectIntoTarget, SourceLoc, TableLookup,
};
use abap_cloud_value::{AbapType, AbapValue, StructType};

use crate::bytecode::{
    BuiltinCallDescriptor, CatchDescriptor, Chunk, CompiledClass, CompiledMethod, CompiledProgram,
    LoopAtDescriptor, Op, SelectDescriptor, StructBuildDescriptor, TableLookupDescriptor,
    TemplateDescriptor, TemplateSegment, TestInjectionDescriptor, TestSeamDescriptor,
    TryDescriptor,
};
use crate::stdlib::SyField;

#[derive(Default)]
struct LoopPatchFrame {
    exit_jumps: Vec<u32>,
    continue_jumps: Vec<u32>,
}

/// Method-scoped local variable slot allocator shared across a method's main `Chunk`
/// and all nested `TRY` / `LOOP AT` / `SELECT` sub-chunks (which execute in the same `CallFrame`).
struct MethodSlotTable<'a> {
    names: Vec<String>,
    map: HashMap<String, u16>,
    local_types: HashMap<String, AbapType>,
    class_types: &'a HashMap<String, AbapType>,
    global_types: &'a HashMap<String, AbapType>,
    synth_counter: u32,
}

impl<'a> MethodSlotTable<'a> {
    fn new(
        class_types: &'a HashMap<String, AbapType>,
        global_types: &'a HashMap<String, AbapType>,
    ) -> Self {
        Self {
            names: Vec::new(),
            map: HashMap::new(),
            local_types: HashMap::new(),
            class_types,
            global_types,
            synth_counter: 0,
        }
    }

    fn alloc_slot(&mut self, name: &str) -> Option<u16> {
        let up = name.to_ascii_uppercase();
        if up.is_empty() || up.starts_with('<') || up == "SY" || up == "SYST" {
            return None;
        }
        if let Some(&existing) = self.map.get(&up) {
            return Some(existing);
        }
        let idx = u16::try_from(self.names.len()).ok()?;
        self.names.push(up.clone());
        self.map.insert(up, idx);
        Some(idx)
    }

    fn alloc_synthetic(&mut self, prefix: &str) -> u16 {
        loop {
            let id = self.synth_counter;
            self.synth_counter = self.synth_counter.wrapping_add(1);
            let name = format!("__{prefix}_{id}");
            if let Some(slot) = self.alloc_slot(&name) {
                return slot;
            }
        }
    }

    fn get(&self, name: &str) -> Option<u16> {
        if name.starts_with('<') {
            return None;
        }
        if let Some(&slot) = self.map.get(name) {
            return Some(slot);
        }
        let up = name.to_ascii_uppercase();
        self.map.get(&up).copied()
    }

    fn resolve_type(&self, ty: &AbapType) -> AbapType {
        match ty {
            AbapType::NamedDataType(n) => self.resolve_named_type(n).unwrap_or_else(|| ty.clone()),
            _ => ty.clone(),
        }
    }

    fn resolve_named_type(&self, name: &str) -> Option<AbapType> {
        let up = name.to_ascii_uppercase();
        if let Some(t) = self.class_types.get(&up) {
            return Some(self.resolve_type(t));
        }
        if let Some(t) = self.global_types.get(&up) {
            return Some(self.resolve_type(t));
        }
        abap_cloud_hir::types_lower::builtin_type_by_name(&up)
    }

    fn resolve_ctor_type(
        &self,
        type_spec: Option<&AbapType>,
        type_name: Option<&str>,
    ) -> Option<AbapType> {
        if let Some(ts) = type_spec
            && *ts != AbapType::Any
        {
            return Some(self.resolve_type(ts));
        }
        if let Some(tn) = type_name {
            return self.resolve_named_type(tn);
        }
        None
    }

    fn record_local_type(&mut self, name: &str, ty: AbapType) {
        let resolved = self.resolve_type(&ty);
        if resolved != AbapType::Any {
            self.local_types.insert(name.to_ascii_uppercase(), resolved);
        }
    }

    fn local_type(&self, name: &str) -> Option<&AbapType> {
        self.local_types
            .get(name)
            .or_else(|| self.local_types.get(&name.to_ascii_uppercase()))
    }

    fn infer_expr_type(&self, expr: &HirExpr) -> Option<AbapType> {
        match expr {
            HirExpr::Var(v) => self.local_type(v).cloned(),
            HirExpr::ConstructorValue {
                type_spec,
                type_name,
                ..
            }
            | HirExpr::ConstructorReduce {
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
            | HirExpr::ConstructorConv {
                type_spec,
                type_name,
                ..
            } => self.resolve_ctor_type(type_spec.as_ref(), type_name.as_deref()),
            _ => None,
        }
    }

    fn collect_method(&mut self, sig: &HirMethodSig, body: &[HirStmt]) {
        for p in &sig.params {
            self.alloc_slot(&p.name);
            self.record_local_type(&p.name, p.ty.clone());
        }
        self.alloc_slot("ME");
        for s in body {
            self.collect_stmt(s);
        }
    }

    fn collect_stmt(&mut self, stmt: &HirStmt) {
        match &stmt.kind {
            HirStmtKind::Declare { name, ty, init, .. } => {
                self.alloc_slot(name);
                let resolved = self.resolve_type(ty);
                if resolved != AbapType::Any {
                    self.record_local_type(name, resolved);
                } else if let Some(ie) = init
                    && let Some(inferred) = self.infer_expr_type(ie)
                {
                    self.record_local_type(name, inferred);
                }
                if let Some(ie) = init {
                    self.collect_expr(ie);
                }
            }
            HirStmtKind::Assign { target, value, .. } => {
                self.collect_place(target);
                self.collect_expr(value);
                if let HirPlace::Ident {
                    name,
                    inline_decl: true,
                    ..
                } = target
                    && let Some(inferred) = self.infer_expr_type(value)
                {
                    self.record_local_type(name, inferred);
                }
            }
            HirStmtKind::AssignFieldSymbol { target, cast, .. } => {
                self.collect_place(target);
                if let Some(abap_cloud_hir::AssignCast::Like(e)) = cast {
                    self.collect_expr(e);
                }
            }
            HirStmtKind::Clear {
                target, with_val, ..
            } => {
                self.collect_place(target);
                if let Some(w) = with_val {
                    self.collect_expr(w);
                }
            }
            HirStmtKind::AssignComponent {
                component,
                structure,
                ..
            } => {
                self.collect_expr(component);
                self.collect_place(structure);
            }
            HirStmtKind::AssignDynamic {
                receiver,
                name_expr,
                ..
            } => {
                if let Some(r) = receiver {
                    self.collect_expr(r);
                }
                self.collect_expr(name_expr);
            }
            HirStmtKind::DynamicCallMethod {
                target,
                args,
                param_table,
                exception_table,
            } => {
                match target {
                    DynamicCallTarget::Instance { receiver, method } => {
                        self.collect_expr(receiver);
                        if let DynamicName::Dynamic(me) = method {
                            self.collect_expr(me);
                        }
                    }
                    DynamicCallTarget::Static { class_name, method } => {
                        if let DynamicName::Dynamic(ce) = class_name {
                            self.collect_expr(ce);
                        }
                        if let DynamicName::Dynamic(me) = method {
                            self.collect_expr(me);
                        }
                    }
                    DynamicCallTarget::ImplicitMe { method } => {
                        if let DynamicName::Dynamic(me) = method {
                            self.collect_expr(me);
                        }
                    }
                }
                for a in args {
                    self.collect_expr(&a.expr);
                    if let Some(p) = &a.target_place {
                        self.collect_place(p);
                    }
                }
                if let Some(pt) = param_table {
                    self.collect_expr(pt);
                }
                if let Some(et) = exception_table {
                    self.collect_expr(et);
                }
            }
            HirStmtKind::CreateObjectDynamic {
                target,
                class_name,
                args,
                param_table,
                exception_table,
            } => {
                self.collect_place(target);
                if let DynamicName::Dynamic(ce) = class_name {
                    self.collect_expr(ce);
                }
                for a in args {
                    self.collect_expr(&a.expr);
                    if let Some(p) = &a.target_place {
                        self.collect_place(p);
                    }
                }
                if let Some(pt) = param_table {
                    self.collect_expr(pt);
                }
                if let Some(et) = exception_table {
                    self.collect_expr(et);
                }
            }
            HirStmtKind::Expr(e) | HirStmtKind::Check(e) | HirStmtKind::Assert(e) => {
                self.collect_expr(e);
            }
            HirStmtKind::Return(Some(e)) => self.collect_expr(e),
            HirStmtKind::If {
                branches,
                else_body,
            } => {
                for (c, b) in branches {
                    self.collect_expr(c);
                    for s in b {
                        self.collect_stmt(s);
                    }
                }
                for s in else_body {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::Case {
                operand,
                arms,
                others_body,
            } => {
                self.collect_expr(operand);
                for (vals, b) in arms {
                    for v in vals {
                        self.collect_expr(v);
                    }
                    for s in b {
                        self.collect_stmt(s);
                    }
                }
                for s in others_body {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::CaseTypeOf {
                operand,
                arms,
                others_body,
            } => {
                self.collect_expr(operand);
                for arm in arms {
                    if let Some((vname, _)) = &arm.into_var {
                        self.alloc_slot(vname);
                        self.record_local_type(vname, AbapType::ObjRef(arm.class_name.clone()));
                    }
                    for s in &arm.body {
                        self.collect_stmt(s);
                    }
                }
                for s in others_body {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::CaseDataTypeOf {
                operand,
                arms,
                others_body,
            } => {
                self.collect_expr(operand);
                for (_, _, b) in arms {
                    for s in b {
                        self.collect_stmt(s);
                    }
                }
                for s in others_body {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::Retry | HirStmtKind::Resume => {}
            HirStmtKind::RaiseEvent { args, .. } => {
                for a in args {
                    self.collect_expr(&a.expr);
                }
            }
            HirStmtKind::SetHandler {
                handlers,
                target,
                activation,
                ..
            } => {
                for (r, _) in handlers {
                    if let abap_cloud_hir::CallReceiver::Expr(e) = r {
                        self.collect_expr(e);
                    }
                }
                if let Some(t) = target {
                    self.collect_expr(t);
                }
                if let Some(a) = activation {
                    self.collect_expr(a);
                }
            }
            HirStmtKind::Shift {
                target,
                places,
                deleting_leading,
                deleting_trailing,
                up_to,
                ..
            } => {
                self.collect_place(target);
                if let Some(p) = places {
                    self.collect_expr(p);
                }
                if let Some(e) = deleting_leading {
                    self.collect_expr(e);
                }
                if let Some(e) = deleting_trailing {
                    self.collect_expr(e);
                }
                if let Some(e) = up_to {
                    self.collect_expr(e);
                }
            }
            HirStmtKind::Translate { target, .. } | HirStmtKind::GetTimeStamp { target } => {
                self.collect_place(target);
            }
            HirStmtKind::Find {
                pattern,
                source,
                results,
                submatches,
                match_line,
                match_offset,
                match_length,
                match_count,
                ..
            } => {
                self.collect_expr(pattern);
                self.collect_expr(source);
                for p in [results, match_line, match_offset, match_length, match_count]
                    .into_iter()
                    .flatten()
                {
                    self.collect_place(p);
                }
                for p in submatches {
                    self.collect_place(p);
                }
            }
            HirStmtKind::ConvertTimeStamp {
                timestamp,
                time_zone,
                into_date,
                into_time,
            } => {
                self.collect_expr(timestamp);
                self.collect_expr(time_zone);
                if let Some(p) = into_date {
                    self.collect_place(p);
                }
                if let Some(p) = into_time {
                    self.collect_place(p);
                }
            }
            HirStmtKind::ConvertDateToTimeStamp {
                date,
                time,
                into_timestamp,
                time_zone,
            } => {
                self.collect_expr(date);
                if let Some(t) = time {
                    self.collect_expr(t);
                }
                self.collect_place(into_timestamp);
                self.collect_expr(time_zone);
            }
            HirStmtKind::CreateData { target, handle, .. } => {
                self.collect_place(target);
                if let Some(h) = handle {
                    self.collect_expr(h);
                }
            }
            HirStmtKind::CallTransformation {
                options,
                source_raw,
                sources,
                result_raw,
                results,
                ..
            } => {
                for (_, e) in options {
                    self.collect_expr(e);
                }
                if let Some(e) = source_raw {
                    self.collect_expr(e);
                }
                for (_, e) in sources {
                    self.collect_expr(e);
                }
                if let Some(p) = result_raw {
                    self.collect_place(p);
                }
                for (_, p) in results {
                    self.collect_place(p);
                }
            }
            HirStmtKind::Do { times, body } => {
                if let Some(t) = times {
                    self.collect_expr(t);
                }
                for s in body {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::While { cond, body } => {
                self.collect_expr(cond);
                for s in body {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::LoopAt(lp) => {
                self.collect_expr(&lp.table);
                match &lp.target {
                    LoopTarget::Into { place, .. } | LoopTarget::ReferenceInto { place, .. } => {
                        self.collect_place(place);
                    }
                    _ => {}
                }
                if let Some(wc) = &lp.where_cond {
                    self.collect_expr(wc);
                }
                if let Some(fe) = &lp.from_idx {
                    self.collect_expr(fe);
                }
                if let Some(te) = &lp.to_idx {
                    self.collect_expr(te);
                }
                if let Some(se) = &lp.step {
                    self.collect_expr(se);
                }
                if let Some(gb) = &lp.group_by {
                    for (_, ke) in &gb.key_fields {
                        self.collect_expr(ke);
                    }
                    if let Some(gp) = &gb.into_group {
                        self.collect_place(gp);
                    }
                }
                for s in &lp.body {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::AtBreak { body, .. } | HirStmtKind::TestSeam { body, .. } => {
                for s in body {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::TestInjection { .. } => {}
            HirStmtKind::Try {
                body,
                catches,
                cleanup,
            } => {
                for s in body {
                    self.collect_stmt(s);
                }
                for c in catches {
                    if let Some((vname, _)) = &c.into_var {
                        self.alloc_slot(vname);
                    }
                    for s in &c.body {
                        self.collect_stmt(s);
                    }
                }
                for s in cleanup {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::RaiseException {
                args,
                instance,
                message,
                ..
            } => {
                for a in args {
                    self.collect_expr(&a.expr);
                    if let Some(p) = &a.target_place {
                        self.collect_place(p);
                    }
                }
                if let Some(inst) = instance {
                    self.collect_expr(inst);
                }
                if let Some(msg) = message.as_deref()
                    && let RaiseMessageSpec::Explicit {
                        msg_id,
                        msg_ty,
                        msg_no,
                        with_args,
                    } = msg
                {
                    self.collect_expr(msg_id);
                    self.collect_expr(msg_ty);
                    self.collect_expr(msg_no);
                    for w in with_args {
                        self.collect_expr(w);
                    }
                }
            }
            HirStmtKind::Append {
                value,
                table,
                reference_into,
                ..
            } => {
                if let Some(v) = value {
                    self.collect_expr(v);
                }
                self.collect_place(table);
                if let Some(p) = reference_into {
                    self.collect_place(p);
                }
            }
            HirStmtKind::InsertTable {
                source,
                table,
                index,
                reference_into,
                ..
            } => {
                match source {
                    InsertSource::Row(v) => self.collect_expr(v),
                    InsertSource::InitialLine => {}
                    InsertSource::LinesOf {
                        source: src,
                        from_idx,
                        to_idx,
                    } => {
                        self.collect_expr(src);
                        if let Some(f) = from_idx {
                            self.collect_expr(f);
                        }
                        if let Some(t) = to_idx {
                            self.collect_expr(t);
                        }
                    }
                }
                self.collect_place(table);
                if let Some(ie) = index {
                    self.collect_expr(ie);
                }
                if let Some(p) = reference_into {
                    self.collect_place(p);
                }
            }
            HirStmtKind::ReadTable {
                table,
                lookup,
                target,
            } => {
                self.collect_expr(table);
                self.collect_lookup(lookup);
                match target {
                    ReadTarget::Into { place, .. } | ReadTarget::ReferenceInto { place, .. } => {
                        self.collect_place(place);
                    }
                    _ => {}
                }
            }
            HirStmtKind::ModifyTable {
                table,
                index,
                value,
                where_cond,
                ..
            } => {
                self.collect_place(table);
                if let Some(ie) = index {
                    self.collect_expr(ie);
                }
                self.collect_expr(value);
                if let Some(wc) = where_cond {
                    self.collect_expr(wc);
                }
            }
            HirStmtKind::Collect {
                value,
                table,
                reference_into,
                ..
            } => {
                self.collect_expr(value);
                self.collect_place(table);
                if let Some(p) = reference_into {
                    self.collect_place(p);
                }
            }
            HirStmtKind::DeleteTable { table, selector } => {
                self.collect_place(table);
                match selector {
                    abap_cloud_hir::DeleteSelector::Index { index: e, .. }
                    | abap_cloud_hir::DeleteSelector::Where { cond: e, .. } => self.collect_expr(e),
                    abap_cloud_hir::DeleteSelector::Range { from, to, .. } => {
                        if let Some(fe) = from {
                            self.collect_expr(fe);
                        }
                        if let Some(te) = to {
                            self.collect_expr(te);
                        }
                    }
                    abap_cloud_hir::DeleteSelector::TableKey { keys, .. } => {
                        for (_, ke) in keys {
                            self.collect_expr(ke);
                        }
                    }
                    _ => {}
                }
            }
            HirStmtKind::SortTable { table, .. } | HirStmtKind::Condense { target: table, .. } => {
                self.collect_place(table);
            }
            HirStmtKind::Split {
                source,
                sep,
                into_table,
                into_vars,
            } => {
                self.collect_expr(source);
                self.collect_expr(sep);
                if let Some(p) = into_table {
                    self.collect_place(p);
                }
                for p in into_vars {
                    self.collect_place(p);
                }
            }
            HirStmtKind::Concatenate { parts, target, sep } => {
                for p in parts {
                    self.collect_expr(p);
                }
                self.collect_place(target);
                if let Some(s) = sep {
                    self.collect_expr(s);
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
                self.collect_expr(pattern);
                self.collect_expr(with);
                self.collect_place(target);
                for p in [
                    replacement_count,
                    replacement_offset,
                    replacement_length,
                    replacement_line,
                ]
                .into_iter()
                .flatten()
                {
                    self.collect_place(p);
                }
            }
            HirStmtKind::Select(sel) => {
                match &sel.target {
                    SelectIntoTarget::Table { place, .. }
                    | SelectIntoTarget::WorkArea { place, .. } => self.collect_place(place),
                    SelectIntoTarget::ScalarList(places) => {
                        for p in places {
                            self.collect_place(p);
                        }
                    }
                }
                for s in &sel.loop_body {
                    self.collect_stmt(s);
                }
            }
            HirStmtKind::OpenCursor { cursor, .. } => {
                self.collect_place(cursor);
            }
            HirStmtKind::FetchNextCursor { cursor, target, .. } => {
                self.collect_expr(cursor);
                match target {
                    SelectIntoTarget::Table { place, .. }
                    | SelectIntoTarget::WorkArea { place, .. } => self.collect_place(place),
                    SelectIntoTarget::ScalarList(places) => {
                        for p in places {
                            self.collect_place(p);
                        }
                    }
                }
            }
            HirStmtKind::CloseCursor { cursor } => {
                self.collect_expr(cursor);
            }
            HirStmtKind::EmlModify(eml) => {
                for p in [&eml.mapped_target, &eml.failed_target, &eml.reported_target]
                    .into_iter()
                    .flatten()
                {
                    self.collect_place(p);
                }
                for op in &eml.operations {
                    if let abap_cloud_hir::rap_ir::EmlModifyOp::ExecuteAction {
                        result_target: Some(p),
                        ..
                    } = op
                    {
                        self.collect_place(p);
                    }
                }
            }
            HirStmtKind::EmlRead(eml) => {
                for p in [&eml.failed_target, &eml.reported_target]
                    .into_iter()
                    .flatten()
                {
                    self.collect_place(p);
                }
                for op in &eml.reads {
                    if let Some(p) = &op.result_target {
                        self.collect_place(p);
                    }
                }
            }
            HirStmtKind::EmlCommit(eml) => {
                for p in [&eml.failed_target, &eml.reported_target]
                    .into_iter()
                    .flatten()
                {
                    self.collect_place(p);
                }
            }
            HirStmtKind::EmlSetLocks(eml) => {
                for lk in &eml.locks {
                    self.collect_expr(&lk.keys);
                }
                for p in [&eml.failed_target, &eml.reported_target]
                    .into_iter()
                    .flatten()
                {
                    self.collect_place(p);
                }
            }
            HirStmtKind::EmlGetPermissions(eml) => {
                for op in &eml.operations {
                    if let Some(k) = &op.keys {
                        self.collect_expr(k);
                    }
                    self.collect_expr(&op.request);
                    if let Some(p) = &op.result_target {
                        self.collect_place(p);
                    }
                }
                for p in [&eml.failed_target, &eml.reported_target]
                    .into_iter()
                    .flatten()
                {
                    self.collect_place(p);
                }
            }
            HirStmtKind::RaiseEntityEvent { from_expr, .. } => {
                self.collect_expr(from_expr);
            }
            HirStmtKind::GetBit {
                pos,
                source,
                target,
            } => {
                self.collect_expr(pos);
                self.collect_expr(source);
                self.collect_place(target);
            }
            HirStmtKind::SetBit { pos, target, value } => {
                self.collect_expr(pos);
                self.collect_place(target);
                if let Some(v) = value {
                    self.collect_expr(v);
                }
            }
            HirStmtKind::Message { spec, into_target } => {
                if let RaiseMessageSpec::Explicit {
                    msg_id,
                    msg_ty,
                    msg_no,
                    with_args,
                } = spec.as_ref()
                {
                    self.collect_expr(msg_id);
                    self.collect_expr(msg_ty);
                    self.collect_expr(msg_no);
                    for w in with_args {
                        self.collect_expr(w);
                    }
                }
                if let Some(t) = into_target {
                    self.collect_place(t);
                }
            }
            HirStmtKind::Wait(e) => {
                self.collect_expr(e);
            }
            HirStmtKind::DeclareFieldSymbol { .. }
            | HirStmtKind::UnassignFieldSymbol { .. }
            | HirStmtKind::Exit
            | HirStmtKind::Continue
            | HirStmtKind::Return(None)
            | HirStmtKind::DbDml(_)
            | HirStmtKind::EmlRollback
            | HirStmtKind::CommitWork
            | HirStmtKind::RollbackWork
            | HirStmtKind::LogPoint
            | HirStmtKind::BreakPoint => {}
        }
    }

    fn collect_place(&mut self, place: &HirPlace) {
        match place {
            HirPlace::Ident {
                name, inline_decl, ..
            } => {
                if *inline_decl {
                    self.alloc_slot(name);
                }
            }
            HirPlace::Field { base, .. } => self.collect_place(base),
            HirPlace::Attr { receiver, .. } => self.collect_expr(receiver),
            HirPlace::TableRow { table, lookup } => {
                self.collect_place(table);
                self.collect_lookup(lookup);
            }
            HirPlace::StaticAttr { .. } => {}
        }
    }

    fn collect_lookup(&mut self, lookup: &TableLookup) {
        match lookup {
            TableLookup::Index { index: e, .. } => self.collect_expr(e),
            TableLookup::Keys { keys: ks, .. } => {
                for (_, e) in ks {
                    self.collect_expr(e);
                }
            }
        }
    }

    fn collect_for_clauses(&mut self, clauses: &[HirForClause]) {
        for c in clauses {
            match c {
                HirForClause::InTable {
                    var_name,
                    index_into,
                    table_expr,
                    from_idx,
                    to_idx,
                    step,
                    where_cond,
                } => {
                    self.alloc_slot(var_name);
                    if let Some(iv) = index_into {
                        self.alloc_slot(iv);
                    }
                    self.collect_expr(table_expr);
                    if let Some(fe) = from_idx {
                        self.collect_expr(fe);
                    }
                    if let Some(te) = to_idx {
                        self.collect_expr(te);
                    }
                    if let Some(se) = step {
                        self.collect_expr(se);
                    }
                    if let Some(wc) = where_cond {
                        self.collect_expr(wc);
                    }
                }
                HirForClause::IterCond {
                    var_name,
                    init_expr,
                    step_expr,
                    cond_expr,
                    ..
                } => {
                    self.alloc_slot(var_name);
                    self.collect_expr(init_expr);
                    if let Some(se) = step_expr {
                        self.collect_expr(se);
                    }
                    self.collect_expr(cond_expr);
                }
                HirForClause::Groups {
                    group_var,
                    row_var,
                    table_expr,
                    index_into,
                    where_cond,
                    key_fields,
                    ..
                } => {
                    self.alloc_slot(group_var);
                    self.alloc_slot(row_var);
                    if let Some(iv) = index_into {
                        self.alloc_slot(iv);
                    }
                    self.collect_expr(table_expr);
                    if let Some(wc) = where_cond {
                        self.collect_expr(wc);
                    }
                    for (_, ke) in key_fields {
                        self.collect_expr(ke);
                    }
                }
            }
        }
    }

    fn collect_expr(&mut self, expr: &HirExpr) {
        match expr {
            HirExpr::Template(parts) => {
                for p in parts {
                    if let HirTemplatePart::Embed {
                        expr: e,
                        country,
                        extra,
                        ..
                    } = p
                    {
                        self.collect_expr(e);
                        if let Some(c_expr) = country {
                            self.collect_expr(c_expr);
                        }
                        if let Some(ex) = extra {
                            if let Some(cur_expr) = &ex.currency {
                                self.collect_expr(cur_expr);
                            }
                            if let Some(tz_expr) = &ex.timezone {
                                self.collect_expr(tz_expr);
                            }
                        }
                    }
                }
            }
            HirExpr::Substring {
                base,
                offset,
                length,
            } => {
                self.collect_expr(base);
                if let Some(o) = offset {
                    self.collect_expr(o);
                }
                if let Some(l) = length {
                    self.collect_expr(l);
                }
            }
            HirExpr::Field { base, .. }
            | HirExpr::Unary { expr: base, .. }
            | HirExpr::IsInitial { expr: base, .. }
            | HirExpr::IsBound { expr: base, .. }
            | HirExpr::IsInstanceOf { expr: base, .. }
            | HirExpr::IsCompatibleWith { expr: base, .. }
            | HirExpr::ConstructorConv { expr: base, .. }
            | HirExpr::ConstructorExact { expr: base, .. }
            | HirExpr::ConstructorRef { expr: base, .. }
            | HirExpr::Cast { expr: base, .. } => self.collect_expr(base),
            HirExpr::Binary { lhs, rhs, .. } => {
                self.collect_expr(lhs);
                self.collect_expr(rhs);
            }
            HirExpr::Between {
                expr: e, low, high, ..
            } => {
                self.collect_expr(e);
                self.collect_expr(low);
                self.collect_expr(high);
            }
            HirExpr::TableExpr {
                table,
                lookup,
                default,
                ..
            } => {
                self.collect_expr(table);
                self.collect_lookup(lookup);
                if let Some(d) = default {
                    self.collect_expr(d);
                }
            }
            HirExpr::MethodCall { receiver, args, .. } => {
                if let abap_cloud_hir::CallReceiver::Expr(re) = receiver {
                    self.collect_expr(re);
                }
                for a in args {
                    self.collect_expr(&a.expr);
                    if let Some(p) = &a.target_place {
                        self.collect_place(p);
                    }
                }
            }
            HirExpr::BuiltinCall { args, .. } | HirExpr::ConstructorNew { args, .. } => {
                for a in args {
                    self.collect_expr(&a.expr);
                    if let Some(p) = &a.target_place {
                        self.collect_place(p);
                    }
                }
            }
            HirExpr::ConstructorCond {
                branches,
                else_expr,
                ..
            } => {
                for (c, r) in branches {
                    self.collect_expr(c);
                    self.collect_expr(r);
                }
                if let Some(e) = else_expr {
                    self.collect_expr(e);
                }
            }
            HirExpr::ConstructorSwitch {
                operand,
                branches,
                else_expr,
                ..
            } => {
                self.collect_expr(operand);
                for (m, r) in branches {
                    self.collect_expr(m);
                    self.collect_expr(r);
                }
                if let Some(e) = else_expr {
                    self.collect_expr(e);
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
                    self.collect_expr(b);
                }
                self.collect_expr(source);
                if let Some(lf) = lookup_from {
                    self.collect_expr(lf);
                }
                self.collect_corresponding_mappings(mappings);
            }
            HirExpr::ConstructorFilter {
                table,
                filter_table,
                where_cond,
                ..
            } => {
                self.collect_expr(table);
                if let Some(ft) = filter_table {
                    self.collect_expr(ft);
                }
                self.collect_expr(where_cond);
            }
            HirExpr::Throw { args, message, .. } => {
                for a in args {
                    self.collect_expr(&a.expr);
                }
                if let Some(msg) = message.as_deref()
                    && let RaiseMessageSpec::Explicit {
                        msg_id,
                        msg_ty,
                        msg_no,
                        with_args,
                    } = msg
                {
                    self.collect_expr(msg_id);
                    self.collect_expr(msg_ty);
                    self.collect_expr(msg_no);
                    for w in with_args {
                        self.collect_expr(w);
                    }
                }
            }
            HirExpr::ConstructorReduce {
                inits,
                for_clauses,
                nexts,
                ..
            } => {
                for (acc_name, _, init_e) in inits {
                    self.alloc_slot(acc_name);
                    self.collect_expr(init_e);
                }
                self.collect_for_clauses(for_clauses);
                for (acc_name, next_e) in nexts {
                    self.alloc_slot(acc_name);
                    self.collect_expr(next_e);
                }
            }
            HirExpr::ConstructorValue {
                base,
                fields,
                rows,
                for_clauses,
                ..
            } => {
                if let Some(b) = base {
                    self.collect_expr(b);
                }
                for (_, fe) in fields {
                    self.collect_expr(fe);
                }
                self.collect_for_clauses(for_clauses);
                for r in rows {
                    match r {
                        HirValueRow::Expr(e) => self.collect_expr(e),
                        HirValueRow::Fields(fs) => {
                            for (_, fe) in fs {
                                self.collect_expr(fe);
                            }
                        }
                        HirValueRow::LinesOf {
                            source,
                            from_idx,
                            to_idx,
                        } => {
                            self.collect_expr(source);
                            if let Some(f) = from_idx {
                                self.collect_expr(f);
                            }
                            if let Some(t) = to_idx {
                                self.collect_expr(t);
                            }
                        }
                    }
                }
            }
            HirExpr::Let { bindings, body } => {
                for (vname, rhs) in bindings {
                    self.alloc_slot(vname);
                    self.collect_expr(rhs);
                }
                self.collect_expr(body);
            }
            HirExpr::MeshPath {
                base,
                source_row,
                extra_keys,
                default,
                ..
            } => {
                self.collect_expr(base);
                if let Some(sr) = source_row {
                    self.collect_expr(sr);
                }
                for (_, v) in extra_keys {
                    self.collect_expr(v);
                }
                if let Some(d) = default {
                    self.collect_expr(d);
                }
            }
            HirExpr::Literal(_)
            | HirExpr::Var(_)
            | HirExpr::StaticMember { .. }
            | HirExpr::IsAssigned { .. }
            | HirExpr::IsSupplied { .. } => {}
        }
    }

    fn collect_corresponding_mappings(
        &mut self,
        mappings: &[abap_cloud_hir::CorrespondingMapping],
    ) {
        for m in mappings {
            if let Some(def_e) = &m.default_expr {
                self.collect_expr(def_e);
            }
            if !m.nested.is_empty() {
                self.collect_corresponding_mappings(&m.nested);
            }
        }
    }
}

fn expand_transitive_interfaces(
    direct: &[String],
    intf_map: &HashMap<String, &abap_cloud_hir::HirInterface>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut stack: Vec<String> = direct.iter().rev().cloned().collect();
    while let Some(iname) = stack.pop() {
        if !seen.insert(iname.clone()) {
            continue;
        }
        out.push(iname.clone());
        if let Some(idef) = intf_map.get(&iname) {
            for p in idef.interfaces.iter().rev() {
                if !seen.contains(p) {
                    stack.push(p.clone());
                }
            }
        }
    }
    out
}

#[must_use]
pub fn compile_workspace(ws: &HirWorkspace) -> CompiledProgram {
    let mut classes = HashMap::new();
    let mut class_order = Vec::new();

    // Merge interface attributes/constants/types (including transitively composed parent interfaces)
    // into implementing classes so `zif_foo~mv_attr`, `zif_foo~c_val`, & `c_val` resolve cleanly.
    let intf_map: HashMap<String, _> = ws.interfaces.iter().map(|i| (i.name.clone(), i)).collect();

    for hcls in &ws.classes {
        let mut attributes = hcls.attributes.clone();
        let mut types = hcls.types.clone();

        for iname in expand_transitive_interfaces(&hcls.interfaces, &intf_map) {
            if let Some(intf) = intf_map.get(&iname) {
                for a in &intf.attributes {
                    let mut qual = a.clone();
                    qual.name = format!("{iname}~{}", a.name);
                    if !attributes.iter().any(|x| x.name == qual.name) {
                        attributes.push(qual);
                    }
                }
                for c in &intf.constants {
                    let mut qual = c.clone();
                    qual.name = format!("{iname}~{}", c.name);
                    if !attributes.iter().any(|x| x.name == qual.name) {
                        attributes.push(qual);
                    }
                    if !attributes.iter().any(|a| a.name == c.name) {
                        attributes.push(c.clone());
                    }
                }
                for (tname, tty) in &intf.types {
                    types.insert(format!("{iname}~{tname}"), tty.clone());
                    types.entry(tname.clone()).or_insert_with(|| tty.clone());
                }
            }
        }

        let mut methods = HashMap::new();
        let mut method_order = Vec::new();
        for hm in &hcls.methods {
            let mut slot_table = MethodSlotTable::new(&types, &ws.global_types);
            slot_table.collect_method(&hm.sig, &hm.body);
            let chunk = compile_stmts(&hm.body, &hm.loc, &mut slot_table);
            let mname = hm.sig.name.clone();
            method_order.push(mname.clone());
            methods.insert(
                mname,
                CompiledMethod {
                    sig: hm.sig.clone(),
                    chunk,
                    loc: hm.loc.clone(),
                    local_names: Rc::new(slot_table.names),
                    local_slots: Rc::new(slot_table.map),
                },
            );
        }

        class_order.push(hcls.name.clone());
        classes.insert(
            hcls.name.clone(),
            CompiledClass {
                name: hcls.name.clone(),
                superclass: hcls.superclass.clone(),
                interfaces: hcls.interfaces.clone(),
                friends: hcls.friends.clone(),
                aliases: hcls.aliases.clone(),
                create_visibility: hcls.create_visibility,
                is_for_testing: hcls.is_for_testing,
                is_abstract: hcls.is_abstract,
                attributes,
                methods,
                method_order,
                types,
                behavior_pool_for: hcls.behavior_pool_for.clone(),
            },
        );
    }

    let mut cds_views = HashMap::new();
    let mut cds_view_order = Vec::new();
    for cv in &ws.cds_views {
        cds_view_order.push(cv.name.clone());
        cds_views.insert(cv.name.clone(), cv.clone());
    }

    let mut bdefs = HashMap::new();
    for bdef in &ws.bdefs {
        bdefs.insert(bdef.root_entity.clone(), bdef.clone());
    }

    let mut services = HashMap::new();
    let mut service_order = Vec::new();
    for srv in &ws.services {
        service_order.push(srv.name.clone());
        services.insert(srv.name.clone(), srv.clone());
    }

    let interfaces: HashMap<String, _> = ws
        .interfaces
        .iter()
        .map(|i| (i.name.clone(), i.clone()))
        .collect();

    CompiledProgram {
        mode: ws.mode,
        entrypoint_class: ws.entrypoint_class.clone(),
        test_classes: ws.test_classes.clone(),
        interfaces,
        classes,
        class_order,
        cds_views,
        cds_view_order,
        bdefs,
        services,
        service_order,
        dcl_roles: ws.dcl_roles.clone(),
        dcl_aspects: ws.dcl_aspects.clone(),
        ui_metadata: ws.ui_metadata.clone(),
        extra_tables: ws.extra_tables.clone(),
        global_types: ws.global_types.clone(),
        message_classes: ws.message_classes.clone(),
        service_bindings: ws.service_bindings.clone(),
        mesh_associations: ws.mesh_associations.clone(),
        struct_groups: ws.struct_groups.clone(),
    }
}

struct ChunkBuilder<'s, 'a> {
    chunk: Chunk,
    name_intern: HashMap<String, u32>,
    loop_stack: Vec<LoopPatchFrame>,
    slots: &'s mut MethodSlotTable<'a>,
}

impl<'s, 'a> ChunkBuilder<'s, 'a> {
    fn new(slots: &'s mut MethodSlotTable<'a>) -> Self {
        Self {
            chunk: Chunk::new(),
            name_intern: HashMap::new(),
            loop_stack: Vec::new(),
            slots,
        }
    }

    fn intern_name(&mut self, name: &str) -> u32 {
        let up = name.to_ascii_uppercase();
        if let Some(&idx) = self.name_intern.get(&up) {
            return idx;
        }
        let idx = self.chunk.names.len() as u32;
        self.chunk.names.push(up.clone());
        self.name_intern.insert(up, idx);
        idx
    }

    fn add_const(&mut self, val: AbapValue) -> u32 {
        let idx = self.chunk.constants.len() as u32;
        self.chunk.constants.push(val);
        idx
    }

    fn add_type(&mut self, ty: AbapType) -> u32 {
        let idx = self.chunk.types.len() as u32;
        self.chunk.types.push(ty);
        idx
    }

    fn add_place(&mut self, place: HirPlace) -> u32 {
        let idx = self.chunk.places.len() as u32;
        self.chunk.places.push(place);
        idx
    }

    fn add_expr(&mut self, expr: HirExpr) -> u32 {
        let idx = self.chunk.exprs.len() as u32;
        self.chunk.exprs.push(expr);
        idx
    }

    fn emit_const(&mut self, val: AbapValue, loc: &SourceLoc) {
        let cidx = self.add_const(val);
        self.chunk.emit(Op::LoadConst(cidx), loc.clone());
    }

    fn emit_optional_convert(&mut self, ty: Option<&AbapType>, loc: &SourceLoc) {
        if let Some(t) = ty
            && *t != AbapType::Any
        {
            let ty_idx = self.add_type(t.clone());
            self.chunk.emit(Op::ConvertTo(ty_idx), loc.clone());
        }
    }

    fn emit_expr(&mut self, expr: &HirExpr, loc: &SourceLoc) {
        match expr {
            HirExpr::Literal(val) => {
                self.emit_const(val.clone(), loc);
            }
            HirExpr::Var(name) => {
                let up = name.to_ascii_uppercase();
                if let Some(slot) = self.slots.get(&up) {
                    self.chunk.emit(Op::LoadSlot(slot), loc.clone());
                } else if up == "TRUE" {
                    self.emit_const(AbapValue::Bool(true), loc);
                } else if up == "FALSE" {
                    self.emit_const(AbapValue::Bool(false), loc);
                } else {
                    let nidx = self.intern_name(&up);
                    self.chunk.emit(Op::LoadVar(nidx), loc.clone());
                }
            }
            HirExpr::Field { base, field } => {
                if let HirExpr::Var(v) = base.as_ref()
                    && (v.eq_ignore_ascii_case("SY") || v.eq_ignore_ascii_case("SYST"))
                {
                    self.chunk
                        .emit(Op::LoadSyField(SyField::from_name(field)), loc.clone());
                    return;
                }
                if let HirExpr::Var(v) = base.as_ref()
                    && let Some(slot) = self.slots.get(v)
                {
                    let fidx = self.intern_name(field);
                    self.chunk.emit(
                        Op::LoadSlotField {
                            slot,
                            field_idx: fidx,
                        },
                        loc.clone(),
                    );
                    return;
                }
                self.emit_expr(base, loc);
                let fidx = self.intern_name(field);
                self.chunk.emit(Op::LoadField(fidx), loc.clone());
            }
            HirExpr::Binary {
                op: BinOp::And,
                lhs,
                rhs,
            } => {
                self.emit_expr(lhs, loc);
                let j_false = self.chunk.emit(Op::JumpIfFalse(0), loc.clone());
                self.emit_expr(rhs, loc);
                self.chunk.emit(Op::ToBool, loc.clone());
                let j_end = self.chunk.emit(Op::Jump(0), loc.clone());
                let false_target = self.chunk.code.len() as u32;
                self.patch_jump(j_false, false_target);
                self.emit_const(AbapValue::Bool(false), loc);
                let end_target = self.chunk.code.len() as u32;
                self.patch_jump(j_end, end_target);
            }
            HirExpr::Binary {
                op: BinOp::Or,
                lhs,
                rhs,
            } => {
                self.emit_expr(lhs, loc);
                let j_true = self.chunk.emit(Op::JumpIfTrue(0), loc.clone());
                self.emit_expr(rhs, loc);
                self.chunk.emit(Op::ToBool, loc.clone());
                let j_end = self.chunk.emit(Op::Jump(0), loc.clone());
                let true_target = self.chunk.code.len() as u32;
                self.patch_jump(j_true, true_target);
                self.emit_const(AbapValue::Bool(true), loc);
                let end_target = self.chunk.code.len() as u32;
                self.patch_jump(j_end, end_target);
            }
            HirExpr::Binary { op, lhs, rhs } => {
                self.emit_expr(lhs, loc);
                self.emit_expr(rhs, loc);
                self.chunk.emit(Op::Binary(*op), loc.clone());
            }
            HirExpr::Unary { op, expr: inner } => {
                self.emit_expr(inner, loc);
                self.chunk.emit(Op::Unary(*op), loc.clone());
            }
            HirExpr::IsInitial {
                expr: inner,
                negated,
            } => {
                self.emit_expr(inner, loc);
                self.chunk
                    .emit(Op::IsInitial { negated: *negated }, loc.clone());
            }
            HirExpr::IsBound {
                expr: inner,
                negated,
            } => {
                self.emit_expr(inner, loc);
                self.chunk
                    .emit(Op::IsBound { negated: *negated }, loc.clone());
            }
            HirExpr::IsAssigned { fs_name, negated } => {
                let nidx = self.intern_name(fs_name);
                self.chunk.emit(
                    Op::IsAssigned {
                        fs_name_idx: nidx,
                        negated: *negated,
                    },
                    loc.clone(),
                );
            }
            HirExpr::Between {
                expr: inner,
                low,
                high,
                negated,
            } => {
                self.emit_expr(inner, loc);
                self.emit_expr(low, loc);
                self.emit_expr(high, loc);
                self.chunk
                    .emit(Op::Between { negated: *negated }, loc.clone());
            }
            HirExpr::ConstructorConv {
                type_spec,
                type_name,
                expr: inner,
            } if !needs_target_type_inference(inner) => {
                let resolved_ty = self
                    .slots
                    .resolve_ctor_type(type_spec.as_ref(), type_name.as_deref());
                // Only lower if we know the target type at compile time (or no explicit type name).
                if resolved_ty.is_some() || type_name.is_none() {
                    self.emit_expr(inner, loc);
                    self.emit_optional_convert(resolved_ty.as_ref(), loc);
                } else {
                    let eidx = self.add_expr(expr.clone());
                    self.chunk.emit(Op::EvalExpr(eidx), loc.clone());
                }
            }
            HirExpr::ConstructorCond {
                type_spec,
                type_name,
                branches,
                else_expr,
            } if can_lower_cond_or_switch(branches, else_expr.as_deref()) => {
                let resolved_ty = self
                    .slots
                    .resolve_ctor_type(type_spec.as_ref(), type_name.as_deref());
                if type_name.is_some() && resolved_ty.is_none() {
                    let eidx = self.add_expr(expr.clone());
                    self.chunk.emit(Op::EvalExpr(eidx), loc.clone());
                    return;
                }
                let mut end_jumps = Vec::with_capacity(branches.len());
                for (cond, res_e) in branches {
                    self.emit_expr(cond, loc);
                    let j_next = self.chunk.emit(Op::JumpIfFalse(0), loc.clone());
                    self.emit_expr(res_e, loc);
                    self.emit_optional_convert(resolved_ty.as_ref(), loc);
                    end_jumps.push(self.chunk.emit(Op::Jump(0), loc.clone()));
                    let next_ip = self.chunk.code.len() as u32;
                    self.patch_jump(j_next, next_ip);
                }
                if let Some(ee) = else_expr {
                    self.emit_expr(ee, loc);
                    self.emit_optional_convert(resolved_ty.as_ref(), loc);
                } else {
                    let init_ty = resolved_ty.unwrap_or(AbapType::String);
                    let ty_idx = self.add_type(init_ty);
                    self.chunk.emit(Op::LoadInitial(ty_idx), loc.clone());
                }
                let after = self.chunk.code.len() as u32;
                for j in end_jumps {
                    self.patch_jump(j, after);
                }
            }
            HirExpr::ConstructorSwitch {
                type_spec,
                type_name,
                operand,
                branches,
                else_expr,
            } if can_lower_cond_or_switch(branches, else_expr.as_deref()) => {
                let resolved_ty = self
                    .slots
                    .resolve_ctor_type(type_spec.as_ref(), type_name.as_deref());
                if type_name.is_some() && resolved_ty.is_none() {
                    let eidx = self.add_expr(expr.clone());
                    self.chunk.emit(Op::EvalExpr(eidx), loc.clone());
                    return;
                }
                let tmp_slot = self.slots.alloc_synthetic("SW");
                self.emit_expr(operand, loc);
                self.chunk.emit(
                    Op::StoreSlot {
                        slot: tmp_slot,
                        op: AssignOp::Assign,
                        inline_decl: true,
                    },
                    loc.clone(),
                );
                let mut end_jumps = Vec::with_capacity(branches.len());
                for (match_e, res_e) in branches {
                    self.chunk.emit(Op::LoadSlot(tmp_slot), loc.clone());
                    self.emit_expr(match_e, loc);
                    self.chunk.emit(Op::Binary(BinOp::Eq), loc.clone());
                    let j_next = self.chunk.emit(Op::JumpIfFalse(0), loc.clone());
                    self.emit_expr(res_e, loc);
                    self.emit_optional_convert(resolved_ty.as_ref(), loc);
                    end_jumps.push(self.chunk.emit(Op::Jump(0), loc.clone()));
                    let next_ip = self.chunk.code.len() as u32;
                    self.patch_jump(j_next, next_ip);
                }
                if let Some(ee) = else_expr {
                    self.emit_expr(ee, loc);
                    self.emit_optional_convert(resolved_ty.as_ref(), loc);
                } else {
                    let init_ty = resolved_ty.unwrap_or(AbapType::String);
                    let ty_idx = self.add_type(init_ty);
                    self.chunk.emit(Op::LoadInitial(ty_idx), loc.clone());
                }
                let after = self.chunk.code.len() as u32;
                for j in end_jumps {
                    self.patch_jump(j, after);
                }
            }
            HirExpr::BuiltinCall { name, args }
                if !matches!(name.as_str(), "LINE_EXISTS" | "LINE_INDEX")
                    && args.iter().all(|a| a.target_place.is_none()) =>
            {
                let mut arg_names = Vec::with_capacity(args.len());
                for a in args {
                    self.emit_expr(&a.expr, loc);
                    arg_names.push(a.name.clone());
                }
                let bidx = self.chunk.builtins.len() as u32;
                self.chunk.builtins.push(BuiltinCallDescriptor {
                    name: name.clone(),
                    arg_names,
                });
                self.chunk.emit(Op::CallBuiltin(bidx), loc.clone());
            }
            HirExpr::Template(parts) => {
                let has_extended = parts.iter().any(|p| {
                    matches!(
                        p,
                        HirTemplatePart::Embed {
                            extra: Some(ex),
                            ..
                        } if ex.has_runtime_options()
                    )
                });
                if has_extended {
                    let eidx = self.chunk.exprs.len() as u32;
                    self.chunk.exprs.push(expr.clone());
                    self.chunk.emit(Op::EvalExpr(eidx), loc.clone());
                    return;
                }
                let mut segments = Vec::with_capacity(parts.len());
                let mut embed_count = 0usize;
                let mut static_len = 0usize;
                for part in parts {
                    match part {
                        HirTemplatePart::Text(t) => {
                            static_len += t.len();
                            segments.push(TemplateSegment::Text(t.clone()));
                        }
                        HirTemplatePart::Embed {
                            expr: inner,
                            width,
                            align,
                            pad,
                            case,
                            date,
                            time,
                            timestamp,
                            number,
                            xsd,
                            country,
                            ..
                        } => {
                            self.emit_expr(inner, loc);
                            embed_count += 1;
                            let has_country = if let Some(c_expr) = country {
                                self.emit_expr(c_expr, loc);
                                embed_count += 1;
                                true
                            } else {
                                false
                            };
                            segments.push(TemplateSegment::Embed {
                                width: *width,
                                align: *align,
                                pad: *pad,
                                case: *case,
                                date: *date,
                                time: *time,
                                timestamp: *timestamp,
                                number: *number,
                                xsd: *xsd,
                                has_country,
                            });
                        }
                    }
                }
                let tidx = self.chunk.templates.len() as u32;
                self.chunk.templates.push(TemplateDescriptor {
                    segments,
                    embed_count,
                    static_len,
                });
                self.chunk.emit(Op::FormatTemplate(tidx), loc.clone());
            }
            HirExpr::TableExpr {
                table,
                lookup,
                optional,
                default,
            } if default
                .as_deref()
                .is_none_or(|d| !needs_target_type_inference(d))
                && matches!(
                    lookup,
                    TableLookup::Index {
                        using_key: None,
                        ..
                    } | TableLookup::Keys {
                        using_key: None,
                        ..
                    }
                ) =>
            {
                self.emit_expr(table, loc);
                match lookup {
                    TableLookup::Index { index: ie, .. } => {
                        self.emit_expr(ie, loc);
                        if let Some(def_e) = default {
                            let lookup_ip = self.chunk.emit(
                                Op::TableLookupIndex {
                                    optional: false,
                                    miss_jump: Some(0),
                                },
                                loc.clone(),
                            );
                            let j_hit_end = self.chunk.emit(Op::Jump(0), loc.clone());
                            let miss_ip = self.chunk.code.len() as u32;
                            self.patch_miss_jump(lookup_ip, miss_ip);
                            self.emit_expr(def_e, loc);
                            let end_ip = self.chunk.code.len() as u32;
                            self.patch_jump(j_hit_end, end_ip);
                        } else {
                            self.chunk.emit(
                                Op::TableLookupIndex {
                                    optional: *optional,
                                    miss_jump: None,
                                },
                                loc.clone(),
                            );
                        }
                    }
                    TableLookup::Keys { keys: kexprs, .. } => {
                        let mut keys = Vec::with_capacity(kexprs.len());
                        for (k, ke) in kexprs {
                            self.emit_expr(ke, loc);
                            keys.push(k.clone());
                        }
                        let didx = self.chunk.table_lookups.len() as u32;
                        self.chunk.table_lookups.push(TableLookupDescriptor {
                            keys,
                            optional: *optional && default.is_none(),
                        });
                        if let Some(def_e) = default {
                            let lookup_ip = self.chunk.emit(
                                Op::TableLookupKeys {
                                    desc_idx: didx,
                                    miss_jump: Some(0),
                                },
                                loc.clone(),
                            );
                            let j_hit_end = self.chunk.emit(Op::Jump(0), loc.clone());
                            let miss_ip = self.chunk.code.len() as u32;
                            self.patch_miss_jump(lookup_ip, miss_ip);
                            self.emit_expr(def_e, loc);
                            let end_ip = self.chunk.code.len() as u32;
                            self.patch_jump(j_hit_end, end_ip);
                        } else {
                            self.chunk.emit(
                                Op::TableLookupKeys {
                                    desc_idx: didx,
                                    miss_jump: None,
                                },
                                loc.clone(),
                            );
                        }
                    }
                }
            }
            HirExpr::ConstructorReduce {
                type_spec,
                type_name,
                inits,
                for_clauses,
                nexts,
            } => {
                if !self.try_emit_reduce(
                    type_spec.as_ref(),
                    type_name.as_deref(),
                    inits,
                    for_clauses,
                    nexts,
                    loc,
                ) {
                    let eidx = self.add_expr(expr.clone());
                    self.chunk.emit(Op::EvalExpr(eidx), loc.clone());
                }
            }
            HirExpr::ConstructorValue {
                type_spec,
                type_name,
                base,
                fields,
                rows,
                for_clauses,
            } => {
                if !self.try_emit_value_for(
                    type_spec.as_ref(),
                    type_name.as_deref(),
                    base.as_deref(),
                    fields,
                    rows,
                    for_clauses,
                    loc,
                ) {
                    let eidx = self.add_expr(expr.clone());
                    self.chunk.emit(Op::EvalExpr(eidx), loc.clone());
                }
            }
            HirExpr::Let { bindings, body } if !needs_target_type_inference(body) => {
                let mut saved_slots = Vec::with_capacity(bindings.len());
                let mut all_slotted = true;
                for (vname, _) in bindings {
                    if let Some(s) = self.slots.get(vname) {
                        saved_slots.push(s);
                    } else {
                        all_slotted = false;
                        break;
                    }
                }
                if all_slotted {
                    for ((_, rhs), &slot) in bindings.iter().zip(&saved_slots) {
                        self.emit_expr(rhs, loc);
                        self.chunk.emit(Op::SaveSlot(slot), loc.clone());
                        self.chunk.emit(
                            Op::StoreSlot {
                                slot,
                                op: AssignOp::Assign,
                                inline_decl: true,
                            },
                            loc.clone(),
                        );
                    }
                    self.emit_expr(body, loc);
                    for &slot in saved_slots.iter().rev() {
                        self.chunk.emit(Op::RestoreSlot(slot), loc.clone());
                    }
                } else {
                    let eidx = self.add_expr(expr.clone());
                    self.chunk.emit(Op::EvalExpr(eidx), loc.clone());
                }
            }
            other => {
                let eidx = self.add_expr(other.clone());
                self.chunk.emit(Op::EvalExpr(eidx), loc.clone());
            }
        }
    }

    /// Lower `REDUCE ty( INIT ... FOR ... NEXT ... )` into flat bytecode loops with indexed slots.
    fn try_emit_reduce(
        &mut self,
        type_spec: Option<&AbapType>,
        type_name: Option<&str>,
        inits: &[(String, Option<AbapType>, HirExpr)],
        for_clauses: &[HirForClause],
        nexts: &[(String, HirExpr)],
        loc: &SourceLoc,
    ) -> bool {
        if inits.is_empty() {
            return false;
        }
        let res_ty = self.slots.resolve_ctor_type(type_spec, type_name);
        if type_name.is_some() && res_ty.is_none() {
            return false;
        }
        if inits.iter().any(|(_, _, e)| needs_target_type_inference(e))
            || nexts.iter().any(|(_, e)| needs_target_type_inference(e))
        {
            return false;
        }

        let mut init_slots = Vec::with_capacity(inits.len());
        for (name, _, _) in inits {
            let Some(s) = self.slots.get(name) else {
                return false;
            };
            init_slots.push(s);
        }
        let mut next_slots = Vec::with_capacity(nexts.len());
        for (name, _) in nexts {
            let Some(s) = self.slots.get(name) else {
                return false;
            };
            next_slots.push(s);
        }
        if !self.for_clauses_all_slotted(for_clauses) {
            return false;
        }

        // Save & initialize accumulators
        for (idx, ((_, acc_explicit_ty, init_e), &slot)) in
            inits.iter().zip(&init_slots).enumerate()
        {
            let target_acc_ty = acc_explicit_ty
                .as_ref()
                .map(|t| self.slots.resolve_type(t))
                .or_else(|| if idx == 0 { res_ty.clone() } else { None });
            self.emit_expr(init_e, loc);
            self.emit_optional_convert(target_acc_ty.as_ref(), loc);
            self.chunk.emit(Op::SaveSlot(slot), loc.clone());
            self.chunk.emit(
                Op::StoreSlot {
                    slot,
                    op: AssignOp::Assign,
                    inline_decl: true,
                },
                loc.clone(),
            );
        }

        // Emit nested FOR clauses with simultaneous NEXT evaluation at leaf
        self.emit_for_clauses(for_clauses, 0, loc, &mut |b| {
            for (_, next_e) in nexts {
                b.emit_expr(next_e, loc);
            }
            for &nslot in next_slots.iter().rev() {
                b.chunk.emit(
                    Op::StoreSlot {
                        slot: nslot,
                        op: AssignOp::Assign,
                        inline_decl: false,
                    },
                    loc.clone(),
                );
            }
        });

        // Push result (first accumulator), restore saved accumulator slots, apply optional final conversion
        self.chunk.emit(Op::LoadSlot(init_slots[0]), loc.clone());
        for &slot in init_slots.iter().rev() {
            self.chunk.emit(Op::RestoreSlot(slot), loc.clone());
        }
        self.emit_optional_convert(res_ty.as_ref(), loc);
        true
    }

    /// Lower `VALUE tt( FOR ... ( field = expr ... ) )` into flat bytecode with indexed slots.
    #[allow(clippy::too_many_arguments)]
    fn try_emit_value_for(
        &mut self,
        type_spec: Option<&AbapType>,
        type_name: Option<&str>,
        base: Option<&HirExpr>,
        fields: &[(String, HirExpr)],
        rows: &[HirValueRow],
        for_clauses: &[HirForClause],
        loc: &SourceLoc,
    ) -> bool {
        if base.is_some() || !fields.is_empty() || for_clauses.is_empty() || rows.is_empty() {
            return false;
        }
        let Some(AbapType::Table(tt)) = self.slots.resolve_ctor_type(type_spec, type_name) else {
            return false;
        };
        if !self.for_clauses_all_slotted(for_clauses) {
            return false;
        }

        // Pre-validate all rows can be lowered cleanly
        enum LoweredRow<'r> {
            Expr(&'r HirExpr),
            StructFields {
                st: Rc<StructType>,
                field_indices: Vec<usize>,
                exprs: Vec<&'r HirExpr>,
            },
        }
        let mut plan = Vec::with_capacity(rows.len());
        for r in rows {
            match r {
                HirValueRow::Expr(e) => {
                    if needs_target_type_inference(e) {
                        return false;
                    }
                    plan.push(LoweredRow::Expr(e));
                }
                HirValueRow::Fields(fassigns) => {
                    let AbapType::Struct(st) = &tt.row_type else {
                        return false;
                    };
                    // Skip RAP structs that require `%KEY`/`%TKY`/`%DATA` group synchronization
                    if st.fields.iter().any(|f| f.name.starts_with('%')) {
                        return false;
                    }
                    let mut fidxs = Vec::with_capacity(fassigns.len());
                    let mut exprs = Vec::with_capacity(fassigns.len());
                    for (fname, fe) in fassigns {
                        if fname.contains('-') || needs_target_type_inference(fe) {
                            return false;
                        }
                        let Some(idx) = st.field_index(fname) else {
                            return false;
                        };
                        fidxs.push(idx);
                        exprs.push(fe);
                    }
                    plan.push(LoweredRow::StructFields {
                        st: Rc::clone(st),
                        field_indices: fidxs,
                        exprs,
                    });
                }
                HirValueRow::LinesOf { .. } => return false,
            }
        }

        let out_slot = self.slots.alloc_synthetic("VAL_OUT");
        let tt_idx = self.add_type(AbapType::Table(Rc::clone(&tt)));
        self.chunk.emit(Op::NewTable(tt_idx), loc.clone());
        self.chunk.emit(
            Op::StoreSlot {
                slot: out_slot,
                op: AssignOp::Assign,
                inline_decl: true,
            },
            loc.clone(),
        );

        let row_ty = tt.row_type.clone();
        self.emit_for_clauses(for_clauses, 0, loc, &mut |b| {
            for item in &plan {
                match item {
                    LoweredRow::Expr(e) => {
                        b.emit_expr(e, loc);
                        b.emit_optional_convert(Some(&row_ty), loc);
                        b.chunk.emit(
                            Op::TableAppendSlot {
                                tab_slot: out_slot,
                                set_sy: false,
                            },
                            loc.clone(),
                        );
                    }
                    LoweredRow::StructFields {
                        st,
                        field_indices,
                        exprs,
                    } => {
                        for fe in exprs {
                            b.emit_expr(fe, loc);
                        }
                        let sty_idx = b.add_type(AbapType::Struct(Rc::clone(st)));
                        let didx = b.chunk.struct_builds.len() as u32;
                        b.chunk.struct_builds.push(StructBuildDescriptor {
                            ty_idx: sty_idx,
                            field_indices: field_indices.clone(),
                        });
                        b.chunk.emit(Op::MakeStruct(didx), loc.clone());
                        b.chunk.emit(
                            Op::TableAppendSlot {
                                tab_slot: out_slot,
                                set_sy: false,
                            },
                            loc.clone(),
                        );
                    }
                }
            }
        });

        self.chunk.emit(Op::LoadSlot(out_slot), loc.clone());
        true
    }

    fn for_clauses_all_slotted(&self, clauses: &[HirForClause]) -> bool {
        clauses.iter().all(|c| match c {
            HirForClause::InTable {
                var_name,
                index_into,
                from_idx,
                to_idx,
                step,
                ..
            } => {
                from_idx.is_none()
                    && to_idx.is_none()
                    && step.is_none()
                    && self.slots.get(var_name).is_some()
                    && index_into
                        .as_deref()
                        .is_none_or(|iv| self.slots.get(iv).is_some())
            }
            HirForClause::IterCond { var_name, .. } => self.slots.get(var_name).is_some(),
            HirForClause::Groups { .. } => false,
        })
    }

    fn emit_for_clauses<F>(
        &mut self,
        clauses: &[HirForClause],
        depth: usize,
        loc: &SourceLoc,
        leaf: &mut F,
    ) where
        F: FnMut(&mut Self),
    {
        if depth >= clauses.len() {
            leaf(self);
            return;
        }

        match &clauses[depth] {
            HirForClause::InTable {
                var_name,
                index_into,
                table_expr,
                where_cond,
                ..
            } => {
                let row_slot = self.slots.get(var_name).unwrap();
                let index_into_slot = index_into.as_deref().and_then(|iv| self.slots.get(iv));
                let tab_slot = self.slots.alloc_synthetic("FOR_TAB");
                let idx_slot = self.slots.alloc_synthetic("FOR_IDX");

                // Check if table's static row type is a known `StructType` so `WHERE ( field = ... )` compiles flat!
                let static_row_struct =
                    self.slots
                        .infer_expr_type(table_expr)
                        .and_then(|t| match t {
                            AbapType::Table(tt) => match &tt.row_type {
                                AbapType::Struct(st) => Some(Rc::clone(st)),
                                _ => None,
                            },
                            _ => None,
                        });

                self.emit_expr(table_expr, loc);
                self.chunk.emit(
                    Op::StoreSlot {
                        slot: tab_slot,
                        op: AssignOp::Assign,
                        inline_decl: true,
                    },
                    loc.clone(),
                );
                self.emit_const(AbapValue::Int8(0), loc);
                self.chunk.emit(
                    Op::StoreSlot {
                        slot: idx_slot,
                        op: AssignOp::Assign,
                        inline_decl: true,
                    },
                    loc.clone(),
                );
                self.chunk.emit(Op::SaveSlot(row_slot), loc.clone());
                if let Some(is) = index_into_slot {
                    self.chunk.emit(Op::SaveSlot(is), loc.clone());
                }

                let loop_head = self.chunk.code.len() as u32;
                let iter_ip = self.chunk.emit(
                    Op::TableIterNext {
                        tab_slot,
                        idx_slot,
                        row_slot,
                        index_into_slot,
                        end_target: 0,
                    },
                    loc.clone(),
                );

                let skip_jump = if let Some(wc) = where_cond {
                    if let Some(st) = &static_row_struct
                        && let Some(rewritten) = rewrite_where_for_row(wc, var_name, st)
                    {
                        self.emit_expr(&rewritten, loc);
                        Some(self.chunk.emit(Op::JumpIfFalse(0), loc.clone()))
                    } else {
                        let eidx = self.add_expr(wc.clone());
                        Some(self.chunk.emit(
                            Op::CheckRowWhere {
                                row_slot,
                                cond_expr_idx: eidx,
                                skip_target: 0,
                            },
                            loc.clone(),
                        ))
                    }
                } else {
                    None
                };

                self.emit_for_clauses(clauses, depth + 1, loc, leaf);

                let back_edge = self.chunk.code.len() as u32;
                if let Some(sj) = skip_jump {
                    self.patch_jump(sj, back_edge);
                }
                self.chunk.emit(Op::Jump(loop_head), loc.clone());

                let end_ip = self.chunk.code.len() as u32;
                if let Op::TableIterNext { end_target, .. } = &mut self.chunk.code[iter_ip as usize]
                {
                    *end_target = end_ip;
                }
                if let Some(is) = index_into_slot {
                    self.chunk.emit(Op::RestoreSlot(is), loc.clone());
                }
                self.chunk.emit(Op::RestoreSlot(row_slot), loc.clone());
            }
            HirForClause::IterCond {
                var_name,
                init_expr,
                step_expr,
                until,
                cond_expr,
            } => {
                let var_slot = self.slots.get(var_name).unwrap();
                self.emit_expr(init_expr, loc);
                self.chunk.emit(Op::SaveSlot(var_slot), loc.clone());
                self.chunk.emit(
                    Op::StoreSlot {
                        slot: var_slot,
                        op: AssignOp::Assign,
                        inline_decl: true,
                    },
                    loc.clone(),
                );

                let loop_head = self.chunk.code.len() as u32;
                self.chunk.emit(
                    Op::LoopTick {
                        bump_sy_index: false,
                    },
                    loc.clone(),
                );
                self.emit_expr(cond_expr, loc);
                let exit_jump = if *until {
                    self.chunk.emit(Op::JumpIfTrue(0), loc.clone())
                } else {
                    self.chunk.emit(Op::JumpIfFalse(0), loc.clone())
                };

                self.emit_for_clauses(clauses, depth + 1, loc, leaf);

                if let Some(se) = step_expr {
                    self.emit_expr(se, loc);
                } else {
                    self.chunk.emit(Op::LoadSlot(var_slot), loc.clone());
                    self.emit_const(AbapValue::Int8(1), loc);
                    self.chunk.emit(Op::Binary(BinOp::Add), loc.clone());
                }
                self.chunk.emit(
                    Op::StoreSlot {
                        slot: var_slot,
                        op: AssignOp::Assign,
                        inline_decl: true,
                    },
                    loc.clone(),
                );
                self.chunk.emit(Op::Jump(loop_head), loc.clone());

                let end_ip = self.chunk.code.len() as u32;
                self.patch_jump(exit_jump, end_ip);
                self.chunk.emit(Op::RestoreSlot(var_slot), loc.clone());
            }
            HirForClause::Groups { .. } => {
                // `for_clauses_all_slotted` returns false for `Groups`, so handled by VM `exec_for_clauses`.
            }
        }
    }

    fn compile_stmt(&mut self, stmt: &HirStmt) {
        let loc = &stmt.loc;
        match &stmt.kind {
            HirStmtKind::Declare {
                name,
                ty,
                init,
                is_readonly,
                is_static_local,
            } => {
                let has_init = if let Some(init_e) = init {
                    self.emit_expr(init_e, loc);
                    true
                } else {
                    false
                };
                let ty_idx = self.add_type(ty.clone());
                if let Some(slot) = self.slots.get(name) {
                    self.chunk.emit(
                        Op::DeclareLocalSlot {
                            slot,
                            ty_idx,
                            has_init,
                            is_readonly: *is_readonly,
                            is_static_local: *is_static_local,
                        },
                        loc.clone(),
                    );
                } else {
                    // Fallback if slot table overflowed u16::MAX
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(stmt.kind.clone());
                    if has_init {
                        self.chunk.emit(Op::Pop, loc.clone());
                    }
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                }
            }
            HirStmtKind::DeclareFieldSymbol { name, ty } => {
                let name_idx = self.intern_name(name);
                let ty_idx = self.add_type(ty.clone());
                self.chunk
                    .emit(Op::DeclareFs { name_idx, ty_idx }, loc.clone());
            }
            HirStmtKind::Assign { target, op, value } => {
                if needs_target_type_inference(value) {
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(stmt.kind.clone());
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                } else {
                    self.emit_expr(value, loc);
                    match target {
                        HirPlace::Ident {
                            name, inline_decl, ..
                        } if !name.starts_with('<') => {
                            if let Some(slot) = self.slots.get(name) {
                                self.chunk.emit(
                                    Op::StoreSlot {
                                        slot,
                                        op: *op,
                                        inline_decl: *inline_decl,
                                    },
                                    loc.clone(),
                                );
                            } else {
                                let pidx = self.add_place(target.clone());
                                self.chunk.emit(
                                    Op::StorePlace {
                                        place_idx: pidx,
                                        op: *op,
                                    },
                                    loc.clone(),
                                );
                            }
                        }
                        HirPlace::Field { base, field }
                            if matches!(
                                base.as_ref(),
                                HirPlace::Ident {
                                    name,
                                    inline_decl: false,
                                    ..
                                } if !name.starts_with('<')
                                    && !name.eq_ignore_ascii_case("SY")
                                    && !name.eq_ignore_ascii_case("SYST")
                            ) =>
                        {
                            let HirPlace::Ident { name, .. } = base.as_ref() else {
                                unreachable!()
                            };
                            if let Some(slot) = self.slots.get(name) {
                                let field_idx = self.intern_name(field);
                                self.chunk.emit(
                                    Op::StoreSlotField {
                                        slot,
                                        field_idx,
                                        op: *op,
                                    },
                                    loc.clone(),
                                );
                            } else {
                                let pidx = self.add_place(target.clone());
                                self.chunk.emit(
                                    Op::StorePlace {
                                        place_idx: pidx,
                                        op: *op,
                                    },
                                    loc.clone(),
                                );
                            }
                        }
                        _ => {
                            let pidx = self.add_place(target.clone());
                            self.chunk.emit(
                                Op::StorePlace {
                                    place_idx: pidx,
                                    op: *op,
                                },
                                loc.clone(),
                            );
                        }
                    }
                }
            }
            HirStmtKind::Append {
                value: Some(val_e),
                table: HirPlace::Ident { name, .. },
                assigning_fs: None,
                reference_into: None,
            } if !needs_target_type_inference(val_e) && !name.starts_with('<') => {
                if let Some(tab_slot) = self.slots.get(name) {
                    self.emit_expr(val_e, loc);
                    self.chunk.emit(
                        Op::TableAppendSlot {
                            tab_slot,
                            set_sy: true,
                        },
                        loc.clone(),
                    );
                } else {
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(stmt.kind.clone());
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                }
            }
            HirStmtKind::AssignFieldSymbol {
                fs_name,
                target,
                cast: None,
            } => {
                let fs_name_idx = self.intern_name(fs_name);
                let pidx = self.add_place(target.clone());
                self.chunk.emit(
                    Op::AssignFs {
                        fs_name_idx,
                        place_idx: pidx,
                    },
                    loc.clone(),
                );
            }
            HirStmtKind::AssignFieldSymbol { cast: Some(_), .. } => {
                let sidx = self.chunk.stmts.len() as u32;
                self.chunk.stmts.push(stmt.kind.clone());
                self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
            }
            HirStmtKind::UnassignFieldSymbol { fs_name } => {
                let fs_name_idx = self.intern_name(fs_name);
                self.chunk.emit(Op::UnassignFs(fs_name_idx), loc.clone());
            }
            HirStmtKind::Expr(expr) => {
                self.emit_expr(expr, loc);
                self.chunk.emit(Op::Pop, loc.clone());
            }
            HirStmtKind::Clear {
                target: place,
                with_val: None,
                ..
            } => {
                if let HirPlace::Ident { name, .. } = place
                    && !name.starts_with('<')
                    && let Some(slot) = self.slots.get(name)
                {
                    self.chunk.emit(Op::ClearSlot(slot), loc.clone());
                } else {
                    let pidx = self.add_place(place.clone());
                    self.chunk.emit(Op::ClearPlace(pidx), loc.clone());
                }
            }
            HirStmtKind::Clear {
                with_val: Some(_), ..
            } => {
                let sidx = self.chunk.stmts.len() as u32;
                self.chunk.stmts.push(stmt.kind.clone());
                self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
            }
            HirStmtKind::If {
                branches,
                else_body,
            } => {
                let mut end_jumps = Vec::new();
                for (cond, body) in branches {
                    self.emit_expr(cond, loc);
                    let jfalse = self.chunk.emit(Op::JumpIfFalse(0), loc.clone());
                    for s in body {
                        self.compile_stmt(s);
                    }
                    end_jumps.push(self.chunk.emit(Op::Jump(0), loc.clone()));
                    let next_branch = self.chunk.code.len() as u32;
                    self.patch_jump(jfalse, next_branch);
                }
                for s in else_body {
                    self.compile_stmt(s);
                }
                let after_if = self.chunk.code.len() as u32;
                for j in end_jumps {
                    self.patch_jump(j, after_if);
                }
            }
            HirStmtKind::Case {
                operand,
                arms,
                others_body,
            } => {
                let tmp_slot = self.slots.alloc_synthetic("CASE");
                self.emit_expr(operand, loc);
                self.chunk.emit(
                    Op::StoreSlot {
                        slot: tmp_slot,
                        op: AssignOp::Assign,
                        inline_decl: true,
                    },
                    loc.clone(),
                );

                let mut end_jumps = Vec::new();
                for (vals, body) in arms {
                    let mut arm_true_jumps = Vec::new();
                    for v in vals {
                        self.chunk.emit(Op::LoadSlot(tmp_slot), loc.clone());
                        self.emit_expr(v, loc);
                        self.chunk.emit(Op::Binary(BinOp::Eq), loc.clone());
                        arm_true_jumps.push(self.chunk.emit(Op::JumpIfTrue(0), loc.clone()));
                    }
                    let skip_arm = self.chunk.emit(Op::Jump(0), loc.clone());
                    let body_start = self.chunk.code.len() as u32;
                    for jt in arm_true_jumps {
                        self.patch_jump(jt, body_start);
                    }
                    for s in body {
                        self.compile_stmt(s);
                    }
                    end_jumps.push(self.chunk.emit(Op::Jump(0), loc.clone()));
                    let next_arm = self.chunk.code.len() as u32;
                    self.patch_jump(skip_arm, next_arm);
                }
                for s in others_body {
                    self.compile_stmt(s);
                }
                let after_case = self.chunk.code.len() as u32;
                for j in end_jumps {
                    self.patch_jump(j, after_case);
                }
            }
            HirStmtKind::Do { times, body } => {
                let limit_slot = times.as_ref().map(|t_expr| {
                    let slot = self.slots.alloc_synthetic("DO_LIM");
                    self.emit_expr(t_expr, loc);
                    let int_ty = self.add_type(AbapType::Int8);
                    self.chunk.emit(
                        Op::DeclareLocalSlot {
                            slot,
                            ty_idx: int_ty,
                            has_init: true,
                            is_readonly: false,
                            is_static_local: false,
                        },
                        loc.clone(),
                    );
                    slot
                });

                self.chunk.emit(Op::EnterCountLoop, loc.clone());
                let loop_head = self.chunk.code.len() as u32;
                self.chunk.emit(
                    Op::LoopTick {
                        bump_sy_index: true,
                    },
                    loc.clone(),
                );

                let mut limit_exit = None;
                if let Some(lslot) = limit_slot {
                    self.chunk
                        .emit(Op::LoadSyField(SyField::Index), loc.clone());
                    self.chunk.emit(Op::LoadSlot(lslot), loc.clone());
                    self.chunk.emit(Op::Binary(BinOp::Le), loc.clone());
                    limit_exit = Some(self.chunk.emit(Op::JumpIfFalse(0), loc.clone()));
                }

                self.loop_stack.push(LoopPatchFrame::default());
                for s in body {
                    self.compile_stmt(s);
                }
                let frame = self.loop_stack.pop().unwrap_or_default();
                let cont_target = self.chunk.code.len() as u32;
                for cj in frame.continue_jumps {
                    self.patch_jump(cj, cont_target);
                }
                self.chunk.emit(Op::Jump(loop_head), loc.clone());

                let exit_target = self.chunk.code.len() as u32;
                if let Some(le) = limit_exit {
                    self.patch_jump(le, exit_target);
                }
                for ej in frame.exit_jumps {
                    self.patch_jump(ej, exit_target);
                }
                self.chunk.emit(Op::LeaveCountLoop, loc.clone());
            }
            HirStmtKind::While { cond, body } => {
                self.chunk.emit(Op::EnterCountLoop, loc.clone());
                let loop_head = self.chunk.code.len() as u32;
                self.chunk.emit(
                    Op::LoopTick {
                        bump_sy_index: true,
                    },
                    loc.clone(),
                );
                self.emit_expr(cond, loc);
                let cond_exit = self.chunk.emit(Op::JumpIfFalse(0), loc.clone());

                self.loop_stack.push(LoopPatchFrame::default());
                for s in body {
                    self.compile_stmt(s);
                }
                let frame = self.loop_stack.pop().unwrap_or_default();
                let cont_target = self.chunk.code.len() as u32;
                for cj in frame.continue_jumps {
                    self.patch_jump(cj, cont_target);
                }
                self.chunk.emit(Op::Jump(loop_head), loc.clone());

                let exit_target = self.chunk.code.len() as u32;
                self.patch_jump(cond_exit, exit_target);
                for ej in frame.exit_jumps {
                    self.patch_jump(ej, exit_target);
                }
                self.chunk.emit(Op::LeaveCountLoop, loc.clone());
            }
            HirStmtKind::LoopAt(loop_box) => {
                let table_slot = match &loop_box.table {
                    HirExpr::Var(v) => self.slots.get(v),
                    _ => None,
                };
                let (into_slot, into_inline_decl) = match &loop_box.target {
                    LoopTarget::Into {
                        place:
                            HirPlace::Ident {
                                name, inline_decl, ..
                            },
                        ..
                    } => (self.slots.get(name), *inline_decl),
                    _ => (None, false),
                };
                let sub_chunk = compile_stmts_in_loop(&loop_box.body, loc, self.slots);
                let has_at_break = stmts_contain_at_break(&loop_box.body);
                let lidx = self.chunk.loops.len() as u32;
                self.chunk.loops.push(LoopAtDescriptor {
                    spec: (**loop_box).clone(),
                    table_slot,
                    into_slot,
                    into_inline_decl,
                    has_at_break,
                    body: sub_chunk,
                });
                self.chunk.emit(Op::ExecLoopAt(lidx), loc.clone());
            }
            HirStmtKind::AtBreak { kind, body } => {
                self.chunk.emit(Op::CheckAtBreak(kind.clone()), loc.clone());
                let skip_jump = self.chunk.emit(Op::JumpIfFalse(0), loc.clone());
                for s in body {
                    self.compile_stmt(s);
                }
                let after_at = self.chunk.code.len() as u32;
                self.patch_jump(skip_jump, after_at);
            }
            HirStmtKind::TestSeam { name, body } => {
                let default_body = compile_stmts_in_loop(body, loc, self.slots);
                let idx = self.chunk.test_seams.len() as u32;
                self.chunk.test_seams.push(TestSeamDescriptor {
                    name: name.to_ascii_uppercase(),
                    default_body,
                });
                self.chunk.emit(Op::ExecTestSeam(idx), loc.clone());
            }
            HirStmtKind::TestInjection { name, body } => {
                let inj_chunk = if body.is_empty() {
                    Chunk::new()
                } else {
                    let mut empty_slots =
                        MethodSlotTable::new(self.slots.class_types, self.slots.global_types);
                    let compiled = compile_stmts_in_loop(body, loc, &mut empty_slots);
                    if empty_slots.names.is_empty() {
                        compiled
                    } else {
                        // Injection used synthetic slots (e.g. DO/CASE/VALUE/FOR); defer slot binding
                        // until execution inside the target production frame.
                        let mut deferred = Chunk::new();
                        deferred.stmts.push(HirStmtKind::TestSeam {
                            name: name.to_ascii_uppercase(),
                            body: body.clone(),
                        });
                        deferred.emit(Op::ExecStmt(0), loc.clone());
                        deferred
                    }
                };
                let idx = self.chunk.test_injections.len() as u32;
                self.chunk.test_injections.push(TestInjectionDescriptor {
                    name: name.to_ascii_uppercase(),
                    body: inj_chunk,
                });
                self.chunk.emit(Op::RegisterTestInjection(idx), loc.clone());
            }
            HirStmtKind::Select(sel_box) => {
                let sub_chunk = compile_stmts_in_loop(&sel_box.loop_body, loc, self.slots);
                let sidx = self.chunk.selects.len() as u32;
                self.chunk.selects.push(SelectDescriptor {
                    spec: (**sel_box).clone(),
                    loop_body: sub_chunk,
                });
                self.chunk.emit(Op::ExecSelect(sidx), loc.clone());
            }
            HirStmtKind::Exit => {
                if let Some(top) = self.loop_stack.last_mut() {
                    let j = self.chunk.emit(Op::Jump(0), loc.clone());
                    top.exit_jumps.push(j);
                } else {
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(HirStmtKind::Exit);
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                }
            }
            HirStmtKind::Continue => {
                if let Some(top) = self.loop_stack.last_mut() {
                    let j = self.chunk.emit(Op::Jump(0), loc.clone());
                    top.continue_jumps.push(j);
                } else {
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(HirStmtKind::Continue);
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                }
            }
            HirStmtKind::Check(cond) => {
                self.emit_expr(cond, loc);
                let ok_jump = self.chunk.emit(Op::JumpIfTrue(0), loc.clone());
                if let Some(top) = self.loop_stack.last_mut() {
                    let j = self.chunk.emit(Op::Jump(0), loc.clone());
                    top.continue_jumps.push(j);
                } else {
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(HirStmtKind::Continue);
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                }
                let after_check = self.chunk.code.len() as u32;
                self.patch_jump(ok_jump, after_check);
            }
            HirStmtKind::Return(val) => {
                let has_val = if let Some(v) = val {
                    self.emit_expr(v, loc);
                    true
                } else {
                    false
                };
                self.chunk.emit(Op::Return { has_val }, loc.clone());
            }
            HirStmtKind::Try {
                body,
                catches,
                cleanup,
            } => {
                let body_chunk = compile_stmts(body, loc, self.slots);
                let catch_descs = catches
                    .iter()
                    .map(|c| {
                        let into_slot = c.into_var.as_ref().and_then(|(v, _)| self.slots.get(v));
                        CatchDescriptor {
                            exception_classes: c.exception_classes.clone(),
                            into_var: c.into_var.clone(),
                            into_slot,
                            before_unwind: c.before_unwind,
                            body: compile_stmts(&c.body, loc, self.slots),
                        }
                    })
                    .collect();
                let cleanup_chunk = compile_stmts(cleanup, loc, self.slots);
                let tidx = self.chunk.tries.len() as u32;
                self.chunk.tries.push(TryDescriptor {
                    body: body_chunk,
                    catches: catch_descs,
                    cleanup: cleanup_chunk,
                });
                self.chunk.emit(Op::ExecTry(tidx), loc.clone());
            }
            other => {
                let sidx = self.chunk.stmts.len() as u32;
                self.chunk.stmts.push(other.clone());
                self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
            }
        }
    }

    fn patch_jump(&mut self, ip: u32, target: u32) {
        match &mut self.chunk.code[ip as usize] {
            Op::Jump(t) | Op::JumpIfFalse(t) | Op::JumpIfTrue(t) => *t = target,
            Op::CheckRowWhere { skip_target, .. } => *skip_target = target,
            _ => {}
        }
    }

    fn patch_miss_jump(&mut self, ip: u32, target: u32) {
        match &mut self.chunk.code[ip as usize] {
            Op::TableLookupIndex { miss_jump, .. } | Op::TableLookupKeys { miss_jump, .. } => {
                *miss_jump = Some(target);
            }
            _ => {}
        }
    }
}

fn compile_stmts(
    stmts: &[HirStmt],
    fallback_loc: &SourceLoc,
    slots: &mut MethodSlotTable<'_>,
) -> Chunk {
    let mut b = ChunkBuilder::new(slots);
    for s in stmts {
        b.compile_stmt(s);
    }
    if b.chunk.code.is_empty() {
        b.chunk
            .emit(Op::Return { has_val: false }, fallback_loc.clone());
    }
    b.chunk
}

fn compile_stmts_in_loop(
    stmts: &[HirStmt],
    _fallback_loc: &SourceLoc,
    slots: &mut MethodSlotTable<'_>,
) -> Chunk {
    let mut b = ChunkBuilder::new(slots);
    for s in stmts {
        b.compile_stmt(s);
    }
    b.chunk
}

/// Compile ad-hoc statements inside an existing `CallFrame` (used by `CASE DATA TYPE OF` arms),
/// preserving all existing slot indices and returning any newly allocated slot names/map.
pub(crate) fn compile_stmts_with_existing_slots(
    stmts: &[HirStmt],
    existing_names: &[String],
    existing_map: &HashMap<String, u16>,
) -> (Chunk, Vec<String>, HashMap<String, u16>) {
    let empty_types = HashMap::new();
    let mut slots = MethodSlotTable {
        names: existing_names.to_vec(),
        map: existing_map.clone(),
        local_types: HashMap::new(),
        class_types: &empty_types,
        global_types: &empty_types,
        synth_counter: existing_names.len() as u32,
    };
    for s in stmts {
        slots.collect_stmt(s);
    }
    let mut b = ChunkBuilder::new(&mut slots);
    for s in stmts {
        b.compile_stmt(s);
    }
    (b.chunk, slots.names, slots.map)
}

fn stmts_contain_at_break(stmts: &[HirStmt]) -> bool {
    stmts.iter().any(|s| match &s.kind {
        HirStmtKind::AtBreak { .. } => true,
        HirStmtKind::TestSeam { body, .. } => stmts_contain_at_break(body),
        HirStmtKind::If {
            branches,
            else_body,
        } => {
            branches.iter().any(|(_, b)| stmts_contain_at_break(b))
                || stmts_contain_at_break(else_body)
        }
        HirStmtKind::Case {
            arms, others_body, ..
        } => {
            arms.iter().any(|(_, b)| stmts_contain_at_break(b))
                || stmts_contain_at_break(others_body)
        }
        HirStmtKind::Try {
            body,
            catches,
            cleanup,
        } => {
            stmts_contain_at_break(body)
                || catches.iter().any(|c| stmts_contain_at_break(&c.body))
                || stmts_contain_at_break(cleanup)
        }
        _ => false,
    })
}

fn can_lower_cond_or_switch(branches: &[(HirExpr, HirExpr)], else_expr: Option<&HirExpr>) -> bool {
    branches
        .iter()
        .all(|(_, r)| !needs_target_type_inference(r))
        && else_expr.is_none_or(|e| !needs_target_type_inference(e))
}

/// Rewrite unqualified struct field references inside `FOR wa IN lt WHERE ( field = ... )`
/// into `wa-field` when `lt`'s row `StructType` is statically known, allowing flat bytecode compilation.
fn rewrite_where_for_row(expr: &HirExpr, row_var: &str, row_st: &StructType) -> Option<HirExpr> {
    match expr {
        HirExpr::Literal(v) => Some(HirExpr::Literal(v.clone())),
        HirExpr::Var(name) => {
            if name.eq_ignore_ascii_case("TABLE_LINE") {
                Some(HirExpr::Var(row_var.to_string()))
            } else if row_st.field_index(name).is_some() {
                Some(HirExpr::Field {
                    base: Box::new(HirExpr::Var(row_var.to_string())),
                    field: name.to_ascii_uppercase(),
                })
            } else {
                Some(HirExpr::Var(name.clone()))
            }
        }
        HirExpr::Field { base, field } => Some(HirExpr::Field {
            base: Box::new(rewrite_where_for_row(base, row_var, row_st)?),
            field: field.clone(),
        }),
        HirExpr::Binary { op, lhs, rhs } => Some(HirExpr::Binary {
            op: *op,
            lhs: Box::new(rewrite_where_for_row(lhs, row_var, row_st)?),
            rhs: Box::new(rewrite_where_for_row(rhs, row_var, row_st)?),
        }),
        HirExpr::Unary { op, expr: inner } => Some(HirExpr::Unary {
            op: *op,
            expr: Box::new(rewrite_where_for_row(inner, row_var, row_st)?),
        }),
        HirExpr::IsInitial {
            expr: inner,
            negated,
        } => Some(HirExpr::IsInitial {
            expr: Box::new(rewrite_where_for_row(inner, row_var, row_st)?),
            negated: *negated,
        }),
        HirExpr::IsBound {
            expr: inner,
            negated,
        } => Some(HirExpr::IsBound {
            expr: Box::new(rewrite_where_for_row(inner, row_var, row_st)?),
            negated: *negated,
        }),
        HirExpr::Between {
            expr: inner,
            low,
            high,
            negated,
        } => Some(HirExpr::Between {
            expr: Box::new(rewrite_where_for_row(inner, row_var, row_st)?),
            low: Box::new(rewrite_where_for_row(low, row_var, row_st)?),
            high: Box::new(rewrite_where_for_row(high, row_var, row_st)?),
            negated: *negated,
        }),
        HirExpr::BuiltinCall { name, args } => {
            let mut new_args = Vec::with_capacity(args.len());
            for a in args {
                if a.target_place.is_some() {
                    return None;
                }
                new_args.push(abap_cloud_hir::HirCallArg {
                    name: a.name.clone(),
                    expr: rewrite_where_for_row(&a.expr, row_var, row_st)?,
                    target_place: None,
                });
            }
            Some(HirExpr::BuiltinCall {
                name: name.clone(),
                args: new_args,
            })
        }
        _ => None,
    }
}

fn needs_target_type_inference(expr: &HirExpr) -> bool {
    if let HirExpr::Let { body, .. } = expr {
        return needs_target_type_inference(body);
    }
    if let HirExpr::Cast { type_name, .. } = expr {
        return type_name == "#" || type_name.is_empty();
    }
    matches!(
        expr,
        HirExpr::ConstructorValue {
            type_name: None,
            ..
        } | HirExpr::ConstructorNew {
            type_name: None,
            ..
        } | HirExpr::ConstructorConv {
            type_name: None,
            ..
        } | HirExpr::ConstructorRef {
            type_name: None,
            ..
        } | HirExpr::ConstructorCorresponding {
            type_name: None,
            ..
        } | HirExpr::ConstructorCond {
            type_name: None,
            ..
        } | HirExpr::ConstructorSwitch {
            type_name: None,
            ..
        } | HirExpr::ConstructorReduce {
            type_name: None,
            ..
        } | HirExpr::ConstructorFilter {
            type_name: None,
            ..
        }
    )
}
