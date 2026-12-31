//! Additional Released SAP BTP ABAP Cloud Standard Library Classes:
//! - `CL_ABAP_TX` (RAP controlled-LUW phase markers: `SAVE`, `MODIFY`)
//! - `CL_ABAP_PARALLEL` / `IF_ABAP_PARALLEL` (deterministic sequential execution of `RUN` & `RUN_INST`)
//! - `CL_BCS_MAIL_MESSAGE`, `CL_BCS_MAIL_TEXTPART`, `CL_BCS_MAIL_BINARYPART`, `CL_BCS_MAIL_ADDRESS_RECEIVER`
//! - `CL_OSQL_TEST_ENVIRONMENT` / `IF_OSQL_TEST_ENVIRONMENT` & `CL_CDS_TEST_ENVIRONMENT` / `IF_CDS_TEST_ENVIRONMENT`
//!   (snapshot + isolate on `CREATE`, flexible `INSERT_TEST_DATA`, `CLEAR_DOUBLES`, lossless `DESTROY`)

use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

use abap_cloud_hir::{
    AssignOp, HirCallArg, HirExpr, HirPlace, ParamKind, SourceLoc, SqlSourceKind,
};
use abap_cloud_value::{
    AbapType, AbapValue, HeapId, ItabData, StructField, StructType, StructValue, TableKind,
    TableType,
};

use crate::stdlib_classes::abap_to_json_value;
use crate::vm::{Vm, VmSignal};

impl Vm<'_> {
    /// Dispatch hook called from `try_invoke_stdlib_class` for cloud stdlib classes in this module.
    pub(crate) fn try_invoke_cloud_stdlib(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Option<Result<AbapValue, VmSignal>> {
        let short_m = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match dyn_up {
            "CL_ABAP_TX" => Some(self.invoke_abap_tx(short_m, loc)),
            "CL_ABAP_PARALLEL" => {
                Some(self.invoke_abap_parallel(me_id, dyn_up, short_m, args, loc))
            }
            "CL_BCS_MAIL_MESSAGE" => Some(self.invoke_bcs_mail_message(me_id, short_m, args, loc)),
            "CL_BCS_MAIL_TEXTPART" | "IF_BCS_MAIL_BODYPART" => {
                Some(self.invoke_bcs_mail_textpart(me_id, short_m, args, loc))
            }
            "CL_BCS_MAIL_BINARYPART" => {
                Some(self.invoke_bcs_mail_binarypart(me_id, short_m, args, loc))
            }
            "CL_BCS_MAIL_ADDRESS_RECEIVER" | "IF_BCS_MAIL_RECEIVER" => {
                Some(self.invoke_bcs_mail_address_receiver(me_id, short_m, args, loc))
            }
            "CL_OSQL_TEST_ENVIRONMENT" | "IF_OSQL_TEST_ENVIRONMENT" => {
                Some(self.invoke_cloud_osql_test_env(me_id, short_m, args, loc))
            }
            "CL_CDS_TEST_ENVIRONMENT" | "IF_CDS_TEST_ENVIRONMENT" => {
                Some(self.invoke_cloud_cds_test_env(me_id, short_m, args, loc))
            }
            _ if self.is_subtype_of(dyn_up, "CL_ABAP_PARALLEL")
                && matches!(
                    short_m,
                    "RUN" | "RUN_INST" | "GET_NUM_TASKS" | "GET_PERCENTAGE"
                )
                && self.resolve_method(dyn_up, dyn_up, m_up).is_none() =>
            {
                Some(self.invoke_abap_parallel(me_id, dyn_up, short_m, args, loc))
            }
            _ => None,
        }
    }

    // =========================================================================
    // Local argument helpers (handles EXPORTING, IMPORTING, and CHANGING places)
    // =========================================================================

    fn eval_cloud_arg(&mut self, arg: &HirCallArg, loc: &SourceLoc) -> Result<AbapValue, VmSignal> {
        if let Some(tp) = &arg.target_place {
            self.read_place(tp, loc)
        } else {
            self.eval_expr(&arg.expr, None, loc)
        }
    }

    fn eval_cloud_named(
        &mut self,
        args: &[HirCallArg],
        names: &[&str],
        loc: &SourceLoc,
    ) -> Result<Option<AbapValue>, VmSignal> {
        for a in args {
            if let Some(n) = &a.name
                && names.iter().any(|k| n.eq_ignore_ascii_case(k))
            {
                return Ok(Some(self.eval_cloud_arg(a, loc)?));
            }
        }
        Ok(None)
    }

    fn eval_cloud_first_or_named(
        &mut self,
        args: &[HirCallArg],
        names: &[&str],
        loc: &SourceLoc,
    ) -> Result<Option<AbapValue>, VmSignal> {
        if let Some(v) = self.eval_cloud_named(args, names, loc)? {
            return Ok(Some(v));
        }
        if let Some(a) = args.iter().find(|a| a.name.is_none()) {
            return Ok(Some(self.eval_cloud_arg(a, loc)?));
        }
        Ok(None)
    }

    fn find_cloud_target_place<'a>(args: &'a [HirCallArg], names: &[&str]) -> Option<&'a HirPlace> {
        for a in args {
            if let (Some(n), Some(tp)) = (&a.name, &a.target_place)
                && names.iter().any(|k| n.eq_ignore_ascii_case(k))
            {
                return Some(tp);
            }
        }
        None
    }

    // =========================================================================
    // 1. CL_ABAP_TX
    // =========================================================================

    fn invoke_abap_tx(&mut self, method: &str, loc: &SourceLoc) -> Result<AbapValue, VmSignal> {
        match method {
            "SAVE" | "MODIFY" => Ok(AbapValue::Int4(0)),
            other => Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Unknown method `{other}` on `CL_ABAP_TX`"),
                loc,
            )),
        }
    }

    // =========================================================================
    // 2. CL_ABAP_PARALLEL
    // =========================================================================

    fn invoke_abap_parallel(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        method: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match method {
            "CONSTRUCTOR" => {
                if let Some(id) = me_id {
                    if let Some(v) = self.eval_cloud_named(args, &["P_NUM_TASKS"], loc)? {
                        self.set_stdlib_attr(id, "__NUM_TASKS", v);
                    }
                    if let Some(v) = self.eval_cloud_named(args, &["P_PERCENTAGE"], loc)? {
                        self.set_stdlib_attr(id, "__PERCENTAGE", v);
                    }
                    if let Some(v) = self.eval_cloud_named(args, &["P_TIMEOUT"], loc)? {
                        self.set_stdlib_attr(id, "__TIMEOUT", v);
                    }
                }
                Ok(AbapValue::Int4(0))
            }
            "GET_NUM_TASKS" => {
                let val = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__NUM_TASKS"))
                    .unwrap_or(AbapValue::Int4(1));
                Ok(val)
            }
            "GET_PERCENTAGE" => {
                let val = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__PERCENTAGE"))
                    .unwrap_or(AbapValue::Int4(100));
                Ok(val)
            }
            "RUN_INST" => self.exec_parallel_run_inst(args, loc),
            "RUN" => self.exec_parallel_run(me_id, dyn_up, args, loc),
            other => Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Unknown method `{other}` on `CL_ABAP_PARALLEL`"),
                loc,
            )),
        }
    }

    fn exec_parallel_run_inst(
        &mut self,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let in_val = self
            .eval_cloud_first_or_named(args, &["P_IN_TAB"], loc)?
            .unwrap_or_else(empty_any_table);
        let rows = match &in_val {
            AbapValue::Table(t) => t.rows.clone(),
            AbapValue::ObjRef { .. } => vec![in_val.clone()],
            _ => Vec::new(),
        };

        for row in &rows {
            let target_ref = match row {
                AbapValue::ObjRef {
                    class_name,
                    target: Some(obj_id),
                } => Some((class_name.clone(), *obj_id)),
                AbapValue::Struct(s) => s.fields.iter().find_map(|f| match f {
                    AbapValue::ObjRef {
                        class_name,
                        target: Some(obj_id),
                    } => Some((class_name.clone(), *obj_id)),
                    _ => None,
                }),
                _ => None,
            };

            if let Some((obj_cls, obj_id)) = target_ref {
                let do_method = if self.resolve_method(&obj_cls, &obj_cls, "DO").is_some() {
                    "DO"
                } else if self
                    .resolve_method(&obj_cls, &obj_cls, "IF_ABAP_PARALLEL~DO")
                    .is_some()
                {
                    "IF_ABAP_PARALLEL~DO"
                } else {
                    "DO"
                };
                let _ =
                    self.invoke_method(Some(obj_id), &obj_cls, &obj_cls, do_method, &[], loc)?;
            }
        }

        if let Some(in_place) = Self::find_cloud_target_place(args, &["P_IN_TAB"]).cloned() {
            self.write_place(&in_place, AssignOp::Assign, in_val.clone(), loc)?;
        }
        if let Some(out_place) = Self::find_cloud_target_place(args, &["P_OUT_TAB"]).cloned() {
            let out_table = self.build_parallel_out_table(&out_place, &rows, true, loc);
            self.write_place(&out_place, AssignOp::Assign, out_table, loc)?;
        }

        Ok(AbapValue::Int4(0))
    }

    fn exec_parallel_run(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let in_val = self
            .eval_cloud_first_or_named(args, &["P_IN_TAB"], loc)?
            .unwrap_or_else(empty_any_table);
        let in_rows = match &in_val {
            AbapValue::Table(t) => t.rows.clone(),
            other => vec![other.clone()],
        };

        let resolved_do = self
            .resolve_method(dyn_up, dyn_up, "DO")
            .or_else(|| self.resolve_method(dyn_up, dyn_up, "IF_ABAP_PARALLEL~DO"));

        // If `me` doesn't override `DO` and `p_in_tab` contains object references, treat as `RUN_INST`.
        let Some((def_cls, do_mname)) = resolved_do else {
            if in_rows
                .iter()
                .all(|r| matches!(r, AbapValue::ObjRef { .. }))
            {
                return self.exec_parallel_run_inst(args, loc);
            }
            return Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Method `DO` not implemented on `{dyn_up}` for `CL_ABAP_PARALLEL->RUN`"),
                loc,
            ));
        };

        let params: Vec<(String, ParamKind, AbapType)> = self
            .program
            .classes
            .get(&def_cls)
            .and_then(|c| c.methods.get(&do_mname))
            .map(|m| {
                m.sig
                    .params
                    .iter()
                    .map(|p| (p.name.clone(), p.kind, p.ty.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let has_returning = params.iter().any(|(_, k, _)| *k == ParamKind::Returning);
        let imp_param = params
            .iter()
            .find(|(_, k, _)| *k == ParamKind::Importing)
            .map(|(n, _, _)| n.clone());
        let exp_param = params
            .iter()
            .find(|(_, k, _)| *k == ParamKind::Exporting)
            .map(|(n, _, ty)| (n.clone(), ty.clone()));
        let chg_param = params
            .iter()
            .find(|(_, k, _)| *k == ParamKind::Changing)
            .map(|(n, _, ty)| (n.clone(), ty.clone()));

        let mut out_items = Vec::with_capacity(in_rows.len());

        for item in &in_rows {
            let mut host_locals = HashMap::new();
            let mut do_args = Vec::new();
            let mut read_out_local = false;

            if params.is_empty() {
                // `METHODS do REDEFINITION.` without repeated signature -> standard `P_IN` / `P_OUT`
                host_locals.insert(
                    "__PAR_OUT".into(),
                    AbapValue::initial_for(&item.abap_type()),
                );
                do_args.push(HirCallArg {
                    name: Some("P_IN".into()),
                    expr: HirExpr::Literal(item.clone()),
                    target_place: None,
                });
                do_args.push(HirCallArg {
                    name: Some("P_OUT".into()),
                    expr: HirExpr::Literal(AbapValue::Int4(0)),
                    target_place: Some(HirPlace::Ident {
                        name: "__PAR_OUT".into(),
                        inline_decl: false,
                        is_final: false,
                    }),
                });
                read_out_local = true;
            } else {
                if let Some(in_name) = &imp_param {
                    do_args.push(HirCallArg {
                        name: Some(in_name.clone()),
                        expr: HirExpr::Literal(item.clone()),
                        target_place: None,
                    });
                }
                if let Some((out_name, out_ty)) = &exp_param {
                    let rty = self.resolve_runtime_type(out_ty);
                    host_locals.insert("__PAR_OUT".into(), AbapValue::initial_for(&rty));
                    do_args.push(HirCallArg {
                        name: Some(out_name.clone()),
                        expr: HirExpr::Literal(AbapValue::Int4(0)),
                        target_place: Some(HirPlace::Ident {
                            name: "__PAR_OUT".into(),
                            inline_decl: false,
                            is_final: false,
                        }),
                    });
                    read_out_local = true;
                } else if let Some((chg_name, _)) = &chg_param {
                    host_locals.insert("__PAR_OUT".into(), item.clone());
                    do_args.push(HirCallArg {
                        name: Some(chg_name.clone()),
                        expr: HirExpr::Literal(AbapValue::Int4(0)),
                        target_place: Some(HirPlace::Ident {
                            name: "__PAR_OUT".into(),
                            inline_decl: false,
                            is_final: false,
                        }),
                    });
                    read_out_local = true;
                }
            }

            self.push_host_frame("CL_ABAP_PARALLEL=>RUN", host_locals, loc.clone());
            let call_res = self.invoke_method(me_id, dyn_up, dyn_up, &do_mname, &do_args, loc);
            let popped = self.frames.pop();
            let ret_val = call_res?;

            let out_item = if has_returning {
                ret_val
            } else if read_out_local {
                popped
                    .and_then(|f| f.get_local("__PAR_OUT").cloned())
                    .unwrap_or_else(|| item.clone())
            } else {
                ret_val
            };
            out_items.push(out_item);
        }

        if let Some(out_place) = Self::find_cloud_target_place(args, &["P_OUT_TAB"]).cloned() {
            let out_table = self.build_parallel_out_table(&out_place, &out_items, false, loc);
            self.write_place(&out_place, AssignOp::Assign, out_table, loc)?;
        } else if let Some(in_place) = Self::find_cloud_target_place(args, &["P_IN_TAB"]).cloned() {
            let out_table = self.build_parallel_out_table(&in_place, &out_items, false, loc);
            self.write_place(&in_place, AssignOp::Assign, out_table, loc)?;
        }

        Ok(AbapValue::Int4(0))
    }

    fn build_parallel_out_table(
        &mut self,
        target_place: &HirPlace,
        items: &[AbapValue],
        is_inst: bool,
        loc: &SourceLoc,
    ) -> AbapValue {
        if let Ok(AbapValue::Table(existing)) = self.read_place(target_place, loc) {
            let ty = Rc::clone(&existing.ty);
            let mut out_rows = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let row = match &ty.row_type {
                    AbapType::Struct(st) => {
                        let value_field = if is_inst { "INST" } else { "RESULT" };
                        let has_wrapper_field = st
                            .fields
                            .iter()
                            .any(|f| f.name.eq_ignore_ascii_case(value_field));
                        let already_matching_struct = matches!(item, AbapValue::Struct(s) if s.ty.fields.len() == st.fields.len() && s.ty.fields.iter().zip(&st.fields).all(|(a, b)| a.name.eq_ignore_ascii_case(&b.name)));
                        if has_wrapper_field && !already_matching_struct {
                            let mut sv =
                                match AbapValue::initial_for(&AbapType::Struct(Rc::clone(st))) {
                                    AbapValue::Struct(s) => *s,
                                    _ => unreachable!(),
                                };
                            for (sf, slot) in st.fields.iter().zip(&mut sv.fields) {
                                if sf.name.eq_ignore_ascii_case("INDEX") {
                                    *slot = AbapValue::Int4((idx + 1) as i32)
                                        .convert_to(&sf.ty)
                                        .unwrap_or(AbapValue::Int4((idx + 1) as i32));
                                } else if sf.name.eq_ignore_ascii_case(value_field) {
                                    *slot =
                                        item.convert_to(&sf.ty).unwrap_or_else(|_| item.clone());
                                }
                            }
                            AbapValue::Struct(Box::new(sv))
                        } else {
                            item.convert_to(&ty.row_type)
                                .unwrap_or_else(|_| item.clone())
                        }
                    }
                    AbapType::Any => item.clone(),
                    other => item.convert_to(other).unwrap_or_else(|_| item.clone()),
                };
                out_rows.push(row);
            }
            return AbapValue::Table(Rc::new(ItabData::from_rows(ty, out_rows)));
        }

        let row_type = items
            .first()
            .map(AbapValue::abap_type)
            .unwrap_or(AbapType::String);
        AbapValue::Table(Rc::new(ItabData::from_rows(
            Rc::new(TableType {
                kind: TableKind::Standard,
                row_type,
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            }),
            items.to_vec(),
        )))
    }

    // =========================================================================
    // 3. CL_BCS_MAIL_MESSAGE + TEXTPART / BINARYPART / ADDRESS_RECEIVER
    // =========================================================================

    fn invoke_bcs_mail_message(
        &mut self,
        me_id: Option<HeapId>,
        method: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match method {
            "CREATE_INSTANCE" => {
                let mut attrs = HashMap::new();
                attrs.insert("SENDER".into(), AbapValue::Str(Rc::from("")));
                attrs.insert("SUBJECT".into(), AbapValue::Str(Rc::from("")));
                attrs.insert(
                    "MAIN".into(),
                    AbapValue::ObjRef {
                        class_name: "CL_BCS_MAIL_TEXTPART".into(),
                        target: None,
                    },
                );
                attrs.insert("RECIPIENTS".into(), empty_string_table());
                attrs.insert("ATTACHMENTS".into(), empty_any_table());
                attrs.insert("SENT".into(), AbapValue::Bool(false));
                attrs.insert("STATUS".into(), AbapValue::Str(Rc::from("DRAFT")));
                attrs.insert("SENT_AT".into(), AbapValue::Str(Rc::from("")));
                let id = self.alloc_stdlib_object("CL_BCS_MAIL_MESSAGE", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_BCS_MAIL_MESSAGE".into(),
                    target: Some(id),
                })
            }
            "SET_SENDER" => {
                if let Some(id) = me_id
                    && let Some(val) =
                        self.eval_cloud_first_or_named(args, &["IV_ADDRESS", "IO_SENDER"], loc)?
                {
                    let addr = self.extract_mail_address(&val);
                    self.set_stdlib_attr(id, "SENDER", AbapValue::Str(Rc::from(addr)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: "CL_BCS_MAIL_MESSAGE".into(),
                    target: me_id,
                })
            }
            "GET_SENDER" => {
                let sender = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "SENDER"))
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                Ok(sender)
            }
            "ADD_RECIPIENT" => {
                if let Some(id) = me_id
                    && let Some(val) =
                        self.eval_cloud_first_or_named(args, &["IO_RECIPIENT", "IV_ADDRESS"], loc)?
                {
                    let addr = self.extract_mail_address(&val);
                    let mut tbl = match self.get_stdlib_attr(id, "RECIPIENTS") {
                        Some(AbapValue::Table(t)) => (*t).clone(),
                        _ => ItabData::new(Rc::new(TableType {
                            kind: TableKind::Standard,
                            row_type: AbapType::String,
                            key_fields: Vec::new(),
                            unique: false,
                            secondary_keys: Vec::new(),
                        })),
                    };
                    tbl.rows.push(AbapValue::Str(Rc::from(addr)));
                    self.set_stdlib_attr(id, "RECIPIENTS", AbapValue::Table(Rc::new(tbl)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: "CL_BCS_MAIL_MESSAGE".into(),
                    target: me_id,
                })
            }
            "GET_RECIPIENTS" => {
                let recs = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "RECIPIENTS"))
                    .unwrap_or_else(empty_string_table);
                Ok(recs)
            }
            "SET_SUBJECT" => {
                if let Some(id) = me_id
                    && let Some(val) = self.eval_cloud_first_or_named(args, &["IV_SUBJECT"], loc)?
                {
                    self.set_stdlib_attr(
                        id,
                        "SUBJECT",
                        AbapValue::Str(Rc::from(val.to_abap_string())),
                    );
                }
                Ok(AbapValue::ObjRef {
                    class_name: "CL_BCS_MAIL_MESSAGE".into(),
                    target: me_id,
                })
            }
            "GET_SUBJECT" => {
                let subj = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "SUBJECT"))
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                Ok(subj)
            }
            "SET_MAIN" => {
                if let Some(id) = me_id
                    && let Some(val) = self.eval_cloud_first_or_named(
                        args,
                        &["IO_BODY", "IO_MAIN", "IV_CONTENT"],
                        loc,
                    )?
                {
                    let main_val = match val {
                        AbapValue::ObjRef { .. } => val,
                        other => {
                            let mut attrs = HashMap::new();
                            attrs.insert(
                                "CONTENT".into(),
                                AbapValue::Str(Rc::from(other.to_abap_string())),
                            );
                            attrs.insert(
                                "CONTENT_TYPE".into(),
                                AbapValue::Str(Rc::from("text/plain")),
                            );
                            attrs.insert("FILENAME".into(), AbapValue::Str(Rc::from("")));
                            let part_id = self.alloc_stdlib_object("CL_BCS_MAIL_TEXTPART", attrs);
                            AbapValue::ObjRef {
                                class_name: "CL_BCS_MAIL_TEXTPART".into(),
                                target: Some(part_id),
                            }
                        }
                    };
                    self.set_stdlib_attr(id, "MAIN", main_val);
                }
                Ok(AbapValue::ObjRef {
                    class_name: "CL_BCS_MAIL_MESSAGE".into(),
                    target: me_id,
                })
            }
            "GET_MAIN" => {
                let main = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "MAIN"))
                    .unwrap_or(AbapValue::ObjRef {
                        class_name: "CL_BCS_MAIL_TEXTPART".into(),
                        target: None,
                    });
                Ok(main)
            }
            "ADD_ATTACHMENT" => {
                if let Some(id) = me_id
                    && let Some(val) =
                        self.eval_cloud_first_or_named(args, &["IO_ATTACHMENT"], loc)?
                {
                    let mut tbl = match self.get_stdlib_attr(id, "ATTACHMENTS") {
                        Some(AbapValue::Table(t)) => (*t).clone(),
                        _ => ItabData::new(Rc::new(TableType {
                            kind: TableKind::Standard,
                            row_type: AbapType::Any,
                            key_fields: Vec::new(),
                            unique: false,
                            secondary_keys: Vec::new(),
                        })),
                    };
                    tbl.rows.push(val);
                    self.set_stdlib_attr(id, "ATTACHMENTS", AbapValue::Table(Rc::new(tbl)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: "CL_BCS_MAIL_MESSAGE".into(),
                    target: me_id,
                })
            }
            "GET_ATTACHMENTS" => {
                let atts = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "ATTACHMENTS"))
                    .unwrap_or_else(empty_any_table);
                Ok(atts)
            }
            "SEND" | "SEND_ASYNC" => {
                let status_str = if method == "SEND_ASYNC" {
                    "QUEUED"
                } else {
                    "SENT"
                };
                if let Some(id) = me_id {
                    self.set_stdlib_attr(id, "SENT", AbapValue::Bool(true));
                    self.set_stdlib_attr(id, "STATUS", AbapValue::Str(Rc::from(status_str)));
                    let ts = format!("{} {}", self.sy.datum, self.sy.uzeit);
                    self.set_stdlib_attr(id, "SENT_AT", AbapValue::Str(Rc::from(ts)));

                    if let Some(ev_place) =
                        Self::find_cloud_target_place(args, &["EV_STATUS"]).cloned()
                    {
                        self.write_place(
                            &ev_place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(status_str)),
                            loc,
                        )?;
                    }
                    if let Some(et_place) =
                        Self::find_cloud_target_place(args, &["ET_STATUS", "ET_RECIPIENT_STATUS"])
                            .cloned()
                    {
                        let rec_st = Rc::new(StructType {
                            name: Some("TY_MAIL_STATUS".into()),
                            fields: vec![
                                StructField {
                                    name: "ADDRESS".into(),
                                    ty: AbapType::String,
                                },
                                StructField {
                                    name: "STATUS".into(),
                                    ty: AbapType::String,
                                },
                            ],
                        });
                        let recs = match self.get_stdlib_attr(id, "RECIPIENTS") {
                            Some(AbapValue::Table(t)) => t.rows.clone(),
                            _ => Vec::new(),
                        };
                        let rows = recs
                            .into_iter()
                            .map(|r| {
                                AbapValue::Struct(Box::new(StructValue {
                                    ty: Rc::clone(&rec_st),
                                    fields: vec![r, AbapValue::Str(Rc::from(status_str))],
                                }))
                            })
                            .collect();
                        let tbl = AbapValue::Table(Rc::new(ItabData::from_rows(
                            Rc::new(TableType {
                                kind: TableKind::Standard,
                                row_type: AbapType::Struct(rec_st),
                                key_fields: Vec::new(),
                                unique: false,
                                secondary_keys: Vec::new(),
                            }),
                            rows,
                        )));
                        self.write_place(&et_place, AssignOp::Assign, tbl, loc)?;
                    }
                }
                Ok(AbapValue::Str(Rc::from(status_str)))
            }
            "IS_SENT" => {
                let sent = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "SENT"))
                    .unwrap_or(AbapValue::Bool(false));
                Ok(sent)
            }
            "GET_STATUS" => {
                let st = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "STATUS"))
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("DRAFT")));
                Ok(st)
            }
            other => Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Unknown method `{other}` on `CL_BCS_MAIL_MESSAGE`"),
                loc,
            )),
        }
    }

    fn extract_mail_address(&self, val: &AbapValue) -> String {
        match val {
            AbapValue::ObjRef {
                target: Some(rec_id),
                ..
            } => self
                .get_stdlib_attr(*rec_id, "ADDRESS")
                .map_or_else(String::new, |v| v.to_abap_string()),
            other => other.to_abap_string(),
        }
    }

    fn invoke_bcs_mail_textpart(
        &mut self,
        me_id: Option<HeapId>,
        method: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match method {
            "CREATE_INSTANCE" => {
                let content = self
                    .eval_cloud_first_or_named(args, &["IV_CONTENT"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let content_type = self
                    .eval_cloud_named(args, &["IV_CONTENT_TYPE"], loc)?
                    .map_or_else(|| "text/plain".to_string(), |v| v.to_abap_string());
                let filename = self
                    .eval_cloud_named(args, &["IV_FILENAME"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let mut attrs = HashMap::new();
                attrs.insert("CONTENT".into(), AbapValue::Str(Rc::from(content)));
                attrs.insert(
                    "CONTENT_TYPE".into(),
                    AbapValue::Str(Rc::from(content_type)),
                );
                attrs.insert("FILENAME".into(), AbapValue::Str(Rc::from(filename)));
                let id = self.alloc_stdlib_object("CL_BCS_MAIL_TEXTPART", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_BCS_MAIL_TEXTPART".into(),
                    target: Some(id),
                })
            }
            "GET_CONTENT" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "CONTENT"))
                .unwrap_or_else(|| AbapValue::Str(Rc::from("")))),
            "GET_CONTENT_TYPE" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "CONTENT_TYPE"))
                .unwrap_or_else(|| AbapValue::Str(Rc::from("text/plain")))),
            "GET_FILENAME" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "FILENAME"))
                .unwrap_or_else(|| AbapValue::Str(Rc::from("")))),
            "SET_CONTENT" => {
                if let Some(id) = me_id
                    && let Some(v) = self.eval_cloud_first_or_named(args, &["IV_CONTENT"], loc)?
                {
                    self.set_stdlib_attr(
                        id,
                        "CONTENT",
                        AbapValue::Str(Rc::from(v.to_abap_string())),
                    );
                }
                Ok(AbapValue::Int4(0))
            }
            "SET_CONTENT_TYPE" => {
                if let Some(id) = me_id
                    && let Some(v) =
                        self.eval_cloud_first_or_named(args, &["IV_CONTENT_TYPE"], loc)?
                {
                    self.set_stdlib_attr(
                        id,
                        "CONTENT_TYPE",
                        AbapValue::Str(Rc::from(v.to_abap_string())),
                    );
                }
                Ok(AbapValue::Int4(0))
            }
            "SET_FILENAME" => {
                if let Some(id) = me_id
                    && let Some(v) = self.eval_cloud_first_or_named(args, &["IV_FILENAME"], loc)?
                {
                    self.set_stdlib_attr(
                        id,
                        "FILENAME",
                        AbapValue::Str(Rc::from(v.to_abap_string())),
                    );
                }
                Ok(AbapValue::Int4(0))
            }
            other => Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Unknown method `{other}` on `CL_BCS_MAIL_TEXTPART`"),
                loc,
            )),
        }
    }

    fn invoke_bcs_mail_binarypart(
        &mut self,
        me_id: Option<HeapId>,
        method: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match method {
            "CREATE_INSTANCE" => {
                let raw = self.eval_cloud_first_or_named(args, &["IV_CONTENT"], loc)?;
                let content_bytes = match raw {
                    Some(AbapValue::XString(b)) => b,
                    Some(other) => other.to_abap_string().into_bytes(),
                    None => Vec::new(),
                };
                let content_type = self
                    .eval_cloud_named(args, &["IV_CONTENT_TYPE"], loc)?
                    .map_or_else(
                        || "application/octet-stream".to_string(),
                        |v| v.to_abap_string(),
                    );
                let filename = self
                    .eval_cloud_named(args, &["IV_FILENAME"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let mut attrs = HashMap::new();
                attrs.insert("CONTENT".into(), AbapValue::XString(content_bytes));
                attrs.insert(
                    "CONTENT_TYPE".into(),
                    AbapValue::Str(Rc::from(content_type)),
                );
                attrs.insert("FILENAME".into(), AbapValue::Str(Rc::from(filename)));
                let id = self.alloc_stdlib_object("CL_BCS_MAIL_BINARYPART", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_BCS_MAIL_BINARYPART".into(),
                    target: Some(id),
                })
            }
            "GET_CONTENT" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "CONTENT"))
                .unwrap_or_else(|| AbapValue::XString(Vec::new()))),
            "GET_CONTENT_TYPE" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "CONTENT_TYPE"))
                .unwrap_or_else(|| AbapValue::Str(Rc::from("application/octet-stream")))),
            "GET_FILENAME" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "FILENAME"))
                .unwrap_or_else(|| AbapValue::Str(Rc::from("")))),
            "SET_CONTENT" => {
                if let Some(id) = me_id
                    && let Some(v) = self.eval_cloud_first_or_named(args, &["IV_CONTENT"], loc)?
                {
                    let b = match v {
                        AbapValue::XString(x) => x,
                        other => other.to_abap_string().into_bytes(),
                    };
                    self.set_stdlib_attr(id, "CONTENT", AbapValue::XString(b));
                }
                Ok(AbapValue::Int4(0))
            }
            "SET_CONTENT_TYPE" => {
                if let Some(id) = me_id
                    && let Some(v) =
                        self.eval_cloud_first_or_named(args, &["IV_CONTENT_TYPE"], loc)?
                {
                    self.set_stdlib_attr(
                        id,
                        "CONTENT_TYPE",
                        AbapValue::Str(Rc::from(v.to_abap_string())),
                    );
                }
                Ok(AbapValue::Int4(0))
            }
            "SET_FILENAME" => {
                if let Some(id) = me_id
                    && let Some(v) = self.eval_cloud_first_or_named(args, &["IV_FILENAME"], loc)?
                {
                    self.set_stdlib_attr(
                        id,
                        "FILENAME",
                        AbapValue::Str(Rc::from(v.to_abap_string())),
                    );
                }
                Ok(AbapValue::Int4(0))
            }
            other => Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Unknown method `{other}` on `CL_BCS_MAIL_BINARYPART`"),
                loc,
            )),
        }
    }

    fn invoke_bcs_mail_address_receiver(
        &mut self,
        me_id: Option<HeapId>,
        method: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match method {
            "CREATE_INSTANCE" => {
                let address = self
                    .eval_cloud_first_or_named(args, &["IV_ADDRESS"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let copy = self
                    .eval_cloud_named(args, &["IV_COPY"], loc)?
                    .map_or_else(|| "TO".to_string(), |v| v.to_abap_string());
                let mut attrs = HashMap::new();
                attrs.insert("ADDRESS".into(), AbapValue::Str(Rc::from(address)));
                attrs.insert("COPY".into(), AbapValue::Str(Rc::from(copy)));
                let id = self.alloc_stdlib_object("CL_BCS_MAIL_ADDRESS_RECEIVER", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_BCS_MAIL_ADDRESS_RECEIVER".into(),
                    target: Some(id),
                })
            }
            "GET_ADDRESS" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "ADDRESS"))
                .unwrap_or_else(|| AbapValue::Str(Rc::from("")))),
            "GET_COPY" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "COPY"))
                .unwrap_or_else(|| AbapValue::Str(Rc::from("TO")))),
            "SET_ADDRESS" => {
                if let Some(id) = me_id
                    && let Some(v) = self.eval_cloud_first_or_named(args, &["IV_ADDRESS"], loc)?
                {
                    self.set_stdlib_attr(
                        id,
                        "ADDRESS",
                        AbapValue::Str(Rc::from(v.to_abap_string())),
                    );
                }
                Ok(AbapValue::Int4(0))
            }
            "SET_COPY" => {
                if let Some(id) = me_id
                    && let Some(v) = self.eval_cloud_first_or_named(args, &["IV_COPY"], loc)?
                {
                    self.set_stdlib_attr(id, "COPY", AbapValue::Str(Rc::from(v.to_abap_string())));
                }
                Ok(AbapValue::Int4(0))
            }
            other => Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Unknown method `{other}` on `CL_BCS_MAIL_ADDRESS_RECEIVER`"),
                loc,
            )),
        }
    }

    // =========================================================================
    // 4. CL_OSQL_TEST_ENVIRONMENT & CL_CDS_TEST_ENVIRONMENT
    // =========================================================================

    fn collect_dep_table_names(val: &AbapValue, out: &mut Vec<String>) {
        match val {
            AbapValue::Table(deps) => {
                for row in &deps.rows {
                    let tname = row.to_abap_string().trim().to_ascii_uppercase();
                    if !tname.is_empty() && !out.contains(&tname) {
                        out.push(tname);
                    }
                }
            }
            other => {
                let tname = other.to_abap_string().trim().to_ascii_uppercase();
                if !tname.is_empty() && !out.contains(&tname) {
                    out.push(tname);
                }
            }
        }
    }

    fn resolve_cloud_cds_base_tables(&self, entity_raw: &str) -> Vec<String> {
        let root = entity_raw.trim().to_ascii_uppercase();
        if root.is_empty() {
            return Vec::new();
        }
        let mut tables = Vec::new();
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(root);

        while let Some(cur) = queue.pop_front() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            // Check BDEF persistent & draft tables
            for bdef in self.program.bdefs.values() {
                if let Some(eb) = bdef.find_entity(&cur) {
                    if let Some(pt) = &eb.persistent_table {
                        let pt_up = pt.to_ascii_uppercase();
                        if !tables.contains(&pt_up) {
                            tables.push(pt_up);
                        }
                    }
                    if let Some(dt) = &eb.draft_table {
                        let dt_up = dt.to_ascii_uppercase();
                        if !tables.contains(&dt_up) {
                            tables.push(dt_up);
                        }
                    }
                }
            }
            // Check CDS view FROM & JOIN sources recursively
            if let Some(cv) = self.program.cds_views.get(&cur) {
                if let SqlSourceKind::NamedEntity { name, .. } = &cv.query.from.kind {
                    let next = name.to_ascii_uppercase();
                    if self.db.get_table(&next).is_some() && !tables.contains(&next) {
                        tables.push(next.clone());
                    }
                    queue.push_back(next);
                }
                for join in &cv.query.joins {
                    if let SqlSourceKind::NamedEntity { name, .. } = &join.source.kind {
                        let next = name.to_ascii_uppercase();
                        if self.db.get_table(&next).is_some() && !tables.contains(&next) {
                            tables.push(next.clone());
                        }
                        queue.push_back(next);
                    }
                }
            } else if self.db.get_table(&cur).is_some() && !tables.contains(&cur) {
                tables.push(cur);
            }
        }
        tables
    }

    fn create_test_env_object(&mut self, class_name: &str, tracked_tables: &[String]) -> AbapValue {
        let mut backups = HashMap::new();
        let mut json_snapshot = serde_json::Map::new();

        for tname in tracked_tables {
            if let Some(store) = self.db.get_table_mut(tname) {
                let saved = store.rows.clone();
                let json_rows: Vec<serde_json::Value> = saved
                    .iter()
                    .map(|r| abap_to_json_value(&AbapValue::Struct(Box::new(r.clone())), "", false))
                    .collect();
                json_snapshot.insert(tname.clone(), serde_json::Value::Array(json_rows));
                backups.insert(tname.clone(), saved);
                // Isolate the doubled table so unit tests start clean!
                store.rows.clear();
            }
        }

        let snap_str = serde_json::Value::Object(json_snapshot).to_string();
        let mut attrs = HashMap::new();
        attrs.insert(
            "__TABLES".into(),
            AbapValue::Str(Rc::from(tracked_tables.join(","))),
        );
        attrs.insert("__SNAPSHOT".into(), AbapValue::Str(Rc::from(snap_str)));
        let id = self.alloc_stdlib_object(class_name, attrs);
        self.test_double_backups.insert(id, backups);
        AbapValue::ObjRef {
            class_name: class_name.to_string(),
            target: Some(id),
        }
    }

    fn tracked_tables_for_env(&self, env_id: Option<HeapId>) -> Vec<String> {
        env_id
            .and_then(|id| self.get_stdlib_attr(id, "__TABLES"))
            .map(|v| {
                v.to_abap_string()
                    .split(',')
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn clear_cloud_test_env_tables(&mut self, env_id: HeapId) {
        for t in self.tracked_tables_for_env(Some(env_id)) {
            if let Some(store) = self.db.get_table_mut(&t) {
                store.rows.clear();
            }
        }
    }

    fn restore_cloud_test_env_tables(&mut self, env_id: HeapId) {
        if let Some(backups) = self.test_double_backups.remove(&env_id) {
            for (tname, saved_rows) in backups {
                if let Some(store) = self.db.get_table_mut(&tname) {
                    store.rows = saved_rows;
                }
            }
        }
        self.set_stdlib_attr(env_id, "__SNAPSHOT", AbapValue::Str(Rc::from("")));
    }

    fn insert_cloud_test_env_rows(
        &mut self,
        env_id: Option<HeapId>,
        data: &AbapValue,
        explicit_table: Option<String>,
    ) {
        let (inferred_name, rows) = match data {
            AbapValue::Table(t) => {
                let mut name = match &t.ty.row_type {
                    AbapType::Struct(st) => st.name.clone().unwrap_or_default(),
                    _ => String::new(),
                };
                if name.is_empty()
                    && let Some(AbapValue::Struct(first)) = t.rows.first()
                {
                    name = first.ty.name.clone().unwrap_or_default();
                }
                (name.to_ascii_uppercase(), t.rows.clone())
            }
            AbapValue::Struct(s) => (
                s.ty.name.clone().unwrap_or_default().to_ascii_uppercase(),
                vec![AbapValue::Struct(s.clone())],
            ),
            _ => return,
        };

        let tracked = self.tracked_tables_for_env(env_id);

        // Determine target DB table:
        // 1. Explicit table name argument (if supplied)
        // 2. Row struct type name directly matching a DB table
        // 3. Row struct type name matching a CDS view whose base table is in DB
        // 4. Single doubled table on this environment
        // 5. Best field-name overlap across tracked tables
        let target_table = explicit_table
            .map(|t| t.trim().to_ascii_uppercase())
            .filter(|t| !t.is_empty() && self.db.get_table(t).is_some())
            .or_else(|| {
                (!inferred_name.is_empty() && self.db.get_table(&inferred_name).is_some())
                    .then(|| inferred_name.clone())
            })
            .or_else(|| {
                if !inferred_name.is_empty() && self.program.cds_views.contains_key(&inferred_name)
                {
                    self.resolve_cloud_cds_base_tables(&inferred_name)
                        .into_iter()
                        .find(|t| self.db.get_table(t).is_some())
                } else {
                    None
                }
            })
            .or_else(|| {
                if tracked.len() == 1 && self.db.get_table(&tracked[0]).is_some() {
                    Some(tracked[0].clone())
                } else {
                    None
                }
            })
            .or_else(|| {
                let sample = rows.iter().find_map(|r| match r {
                    AbapValue::Struct(s) => Some(s),
                    _ => None,
                })?;
                tracked
                    .iter()
                    .filter_map(|tname| {
                        let store = self.db.get_table(tname)?;
                        let hits = store
                            .schema
                            .row_type
                            .fields
                            .iter()
                            .filter(|sf| sample.get(&sf.name).is_some())
                            .count();
                        (hits > 0).then_some((hits, tname.clone()))
                    })
                    .max_by_key(|(hits, _)| *hits)
                    .map(|(_, t)| t)
            });

        let Some(table_name) = target_table else {
            return;
        };

        if let Some(store) = self.db.get_table_mut(&table_name) {
            let target_st = Rc::clone(&store.schema.row_type);
            for r in rows {
                if let AbapValue::Struct(src_s) = r {
                    let mut dst =
                        match AbapValue::initial_for(&AbapType::Struct(Rc::clone(&target_st))) {
                            AbapValue::Struct(s) => *s,
                            _ => unreachable!(),
                        };
                    for (sf, slot) in target_st.fields.iter().zip(&mut dst.fields) {
                        if let Some(sv) = src_s.get(&sf.name)
                            && let Ok(c) = sv.convert_to(&sf.ty)
                        {
                            *slot = c;
                        }
                    }
                    store.rows.push(dst);
                }
            }
        }
    }

    fn invoke_cloud_osql_test_env(
        &mut self,
        me_id: Option<HeapId>,
        method: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match method {
            "CREATE" => {
                let mut tracked_tables: Vec<String> = Vec::new();
                if let Some(deps) =
                    self.eval_cloud_first_or_named(args, &["I_DEPENDENCY_LIST"], loc)?
                {
                    Self::collect_dep_table_names(&deps, &mut tracked_tables);
                }
                Ok(self.create_test_env_object("IF_OSQL_TEST_ENVIRONMENT", &tracked_tables))
            }
            "CLEAR_DOUBLES" => {
                if let Some(id) = me_id {
                    self.clear_cloud_test_env_tables(id);
                }
                Ok(AbapValue::Int4(0))
            }
            "INSERT_TEST_DATA" => {
                let explicit = self
                    .eval_cloud_named(args, &["I_TABLE_NAME", "I_NAME"], loc)?
                    .map(|v| v.to_abap_string());
                if let Some(val) = self.eval_cloud_first_or_named(args, &["I_DATA"], loc)? {
                    self.insert_cloud_test_env_rows(me_id, &val, explicit);
                }
                Ok(AbapValue::Int4(0))
            }
            "DESTROY" => {
                if let Some(id) = me_id {
                    self.restore_cloud_test_env_tables(id);
                }
                Ok(AbapValue::Int4(0))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn invoke_cloud_cds_test_env(
        &mut self,
        me_id: Option<HeapId>,
        method: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match method {
            "CREATE" | "CREATE_FOR_MULTIPLE_CDS" => {
                let mut tracked_tables: Vec<String> = Vec::new();
                if let Some(deps) = self.eval_cloud_named(args, &["I_DEPENDENCY_LIST"], loc)? {
                    Self::collect_dep_table_names(&deps, &mut tracked_tables);
                }
                if tracked_tables.is_empty() {
                    if let Some(ent) =
                        self.eval_cloud_first_or_named(args, &["I_FOR_ENTITY"], loc)?
                    {
                        match ent {
                            AbapValue::Table(ents) => {
                                for row in &ents.rows {
                                    let ename = row
                                        .field("I_FOR_ENTITY")
                                        .map(AbapValue::to_abap_string)
                                        .unwrap_or_else(|| row.to_abap_string());
                                    for t in self.resolve_cloud_cds_base_tables(&ename) {
                                        if !tracked_tables.contains(&t) {
                                            tracked_tables.push(t);
                                        }
                                    }
                                }
                            }
                            other => {
                                let s = other.to_abap_string();
                                for t in self.resolve_cloud_cds_base_tables(&s) {
                                    if !tracked_tables.contains(&t) {
                                        tracked_tables.push(t);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(AbapValue::Table(ents)) =
                        self.eval_cloud_named(args, &["I_FOR_ENTITIES"], loc)?
                    {
                        for row in &ents.rows {
                            let ename = row
                                .field("I_FOR_ENTITY")
                                .map(AbapValue::to_abap_string)
                                .unwrap_or_else(|| row.to_abap_string());
                            for t in self.resolve_cloud_cds_base_tables(&ename) {
                                if !tracked_tables.contains(&t) {
                                    tracked_tables.push(t);
                                }
                            }
                        }
                    }
                }
                Ok(self.create_test_env_object("IF_CDS_TEST_ENVIRONMENT", &tracked_tables))
            }
            "CLEAR_DOUBLES" => {
                if let Some(id) = me_id {
                    self.clear_cloud_test_env_tables(id);
                }
                Ok(AbapValue::Int4(0))
            }
            "INSERT_TEST_DATA" => {
                let explicit = self
                    .eval_cloud_named(args, &["I_TABLE_NAME", "I_NAME"], loc)?
                    .map(|v| v.to_abap_string());
                if let Some(val) = self.eval_cloud_first_or_named(args, &["I_DATA"], loc)? {
                    self.insert_cloud_test_env_rows(me_id, &val, explicit);
                }
                Ok(AbapValue::Int4(0))
            }
            "DESTROY" => {
                if let Some(id) = me_id {
                    self.restore_cloud_test_env_tables(id);
                }
                Ok(AbapValue::Int4(0))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }
}

fn empty_string_table() -> AbapValue {
    AbapValue::Table(Rc::new(ItabData::new(Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::String,
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    }))))
}

fn empty_any_table() -> AbapValue {
    AbapValue::Table(Rc::new(ItabData::new(Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Any,
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    }))))
}

#[cfg(test)]
mod tests {
    use abap_cloud_hir::SourceFileInput;

    use crate::{ExecutionResult, VmConfig, run_sources};

    fn eval_files(files: &[(&str, &str)], run_unit_tests: bool) -> ExecutionResult {
        let inputs: Vec<SourceFileInput> = files
            .iter()
            .map(|(n, c)| SourceFileInput {
                name: (*n).into(),
                content: (*c).into(),
            })
            .collect();
        let (ws, res) = run_sources(&inputs, VmConfig::default(), run_unit_tests);
        assert!(
            !ws.has_errors(),
            "unexpected compile/cloud errors: {:?}",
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
    fn cl_abap_tx_save_and_modify_execute_cleanly() {
        let exec = eval_files(
            &[(
                "demo.abap",
                r#"
cl_abap_tx=>modify( ).
cl_abap_tx=>save( ).
out->write( 'TX_OK' ).
"#,
            )],
            false,
        );
        assert_eq!(exec.console.plain_text(), "TX_OK");
    }

    #[test]
    fn cl_abap_parallel_run_inst_changing_executes_tasks_deterministically() {
        let exec = eval_files(
            &[(
                "zcl_par_inst.clas.abap",
                r#"
CLASS lcl_square_task DEFINITION FINAL.
  PUBLIC SECTION.
    DATA mv_in  TYPE i.
    DATA mv_out TYPE i.
    METHODS constructor IMPORTING iv_in TYPE i.
    METHODS do.
ENDCLASS.

CLASS lcl_square_task IMPLEMENTATION.
  METHOD constructor.
    mv_in = iv_in.
  ENDMETHOD.
  METHOD do.
    mv_out = mv_in * mv_in.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_par_inst DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_par_inst IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lt_tasks TYPE STANDARD TABLE OF REF TO lcl_square_task WITH EMPTY KEY.
    APPEND NEW lcl_square_task( 3 ) TO lt_tasks.
    APPEND NEW lcl_square_task( 5 ) TO lt_tasks.
    APPEND NEW lcl_square_task( 7 ) TO lt_tasks.

    DATA(lo_par) = NEW cl_abap_parallel( p_percentage = 50 ).
    lo_par->run_inst( CHANGING p_in_tab = lt_tasks ).

    LOOP AT lt_tasks INTO DATA(lo_t).
      out->write( |{ lo_t->mv_in }->{ lo_t->mv_out }| ).
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#,
            )],
            false,
        );
        assert_eq!(exec.console.plain_text(), "3->9\n5->25\n7->49");
    }

    #[test]
    fn cl_abap_parallel_subclass_run_executes_do_exporting_and_returning() {
        let exec = eval_files(
            &[(
                "zcl_par_sub.clas.abap",
                r#"
CLASS lcl_double_worker DEFINITION INHERITING FROM cl_abap_parallel FINAL.
  PUBLIC SECTION.
    METHODS constructor.
    METHODS do
      IMPORTING p_in  TYPE i
      EXPORTING p_out TYPE i.
ENDCLASS.

CLASS lcl_double_worker IMPLEMENTATION.
  METHOD constructor.
    super->constructor( p_num_tasks = 4 ).
  ENDMETHOD.
  METHOD do.
    p_out = p_in * 10.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_upper_worker DEFINITION INHERITING FROM cl_abap_parallel FINAL.
  PUBLIC SECTION.
    METHODS do
      IMPORTING iv_text       TYPE string
      RETURNING VALUE(rv_out) TYPE string.
ENDCLASS.

CLASS lcl_upper_worker IMPLEMENTATION.
  METHOD do.
    rv_out = to_upper( iv_text ).
  ENDMETHOD.
ENDCLASS.

CLASS zcl_par_sub DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_par_sub IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lt_in  TYPE STANDARD TABLE OF i WITH EMPTY KEY.
    DATA lt_out TYPE STANDARD TABLE OF i WITH EMPTY KEY.
    lt_in = VALUE #( ( 2 ) ( 4 ) ( 6 ) ).

    DATA(lo_worker) = NEW lcl_double_worker( ).
    lo_worker->run(
      EXPORTING p_in_tab  = lt_in
      IMPORTING p_out_tab = lt_out ).

    out->write( |Tasks={ lo_worker->get_num_tasks( ) }| ).
    LOOP AT lt_out INTO DATA(lv_v).
      out->write( lv_v ).
    ENDLOOP.

    DATA lt_words TYPE STANDARD TABLE OF string WITH EMPTY KEY.
    lt_words = VALUE #( ( `abap` ) ( `cloud` ) ).
    DATA(lo_upper) = NEW lcl_upper_worker( ).
    lo_upper->run(
      EXPORTING p_in_tab  = lt_words
      IMPORTING p_out_tab = DATA(lt_upper) ).
    out->write( |{ lt_upper[ 1 ] }-{ lt_upper[ 2 ] }| ).
  ENDMETHOD.
ENDCLASS.
"#,
            )],
            false,
        );
        assert_eq!(exec.console.plain_text(), "Tasks=4\n20\n40\n60\nABAP-CLOUD");
    }

    #[test]
    fn cl_abap_parallel_run_inst_with_interface_and_out_tab() {
        let exec = eval_files(
            &[(
                "zcl_par_intf.clas.abap",
                r#"
INTERFACE lif_task.
  METHODS do.
ENDINTERFACE.

CLASS lcl_add_task DEFINITION FINAL.
  PUBLIC SECTION.
    INTERFACES if_abap_parallel.
    DATA mv_val TYPE i.
    METHODS constructor IMPORTING iv_val TYPE i.
ENDCLASS.

CLASS lcl_add_task IMPLEMENTATION.
  METHOD constructor.
    mv_val = iv_val.
  ENDMETHOD.
  METHOD if_abap_parallel~do.
    mv_val = mv_val + 100.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_par_intf DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_par_intf IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lt_in  TYPE STANDARD TABLE OF REF TO lcl_add_task WITH EMPTY KEY.
    DATA lt_out TYPE STANDARD TABLE OF REF TO lcl_add_task WITH EMPTY KEY.
    APPEND NEW lcl_add_task( 1 ) TO lt_in.
    APPEND NEW lcl_add_task( 2 ) TO lt_in.

    NEW cl_abap_parallel( )->run_inst(
      EXPORTING p_in_tab  = lt_in
      IMPORTING p_out_tab = lt_out ).

    out->write( |{ lt_out[ 1 ]->mv_val },{ lt_out[ 2 ]->mv_val }| ).
  ENDMETHOD.
ENDCLASS.
"#,
            )],
            false,
        );
        assert_eq!(exec.console.plain_text(), "101,102");
    }

    #[test]
    fn cl_bcs_mail_message_and_parts_full_lifecycle() {
        let exec = eval_files(
            &[(
                "zcl_mail_demo.clas.abap",
                r#"
CLASS zcl_mail_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_mail_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_mail) = cl_bcs_mail_message=>create_instance( ).
    lo_mail->set_sender( 'noreply@abap-cloud.local' ).

    FINAL(lo_rec1) = cl_bcs_mail_address_receiver=>create_instance( iv_address = 'alice@example.com' ).
    lo_mail->add_recipient( io_recipient = lo_rec1 ).
    lo_mail->add_recipient( iv_address = 'bob@example.com' ).

    lo_mail->set_subject( 'Flight Confirmation' ).

    FINAL(lo_body) = cl_bcs_mail_textpart=>create_instance(
      iv_content      = '<h1>Confirmed</h1>'
      iv_content_type = 'text/html' ).
    lo_mail->set_main( lo_body ).

    FINAL(lv_pdf) = cl_abap_conv_codepage=>create_out( )->convert( `PDFDATA` ).
    FINAL(lo_att) = cl_bcs_mail_binarypart=>create_instance(
      iv_content      = lv_pdf
      iv_content_type = 'application/pdf'
      iv_filename     = 'ticket.pdf' ).
    lo_mail->add_attachment( lo_att ).

    FINAL(lv_before) = lo_mail->is_sent( ).
    FINAL(lv_status) = lo_mail->send( ).
    FINAL(lv_after)  = lo_mail->is_sent( ).

    FINAL(lt_recs) = lo_mail->get_recipients( ).
    FINAL(lt_atts) = lo_mail->get_attachments( ).

    out->write( |Sender={ lo_mail->get_sender( ) }| ).
    out->write( |Subject={ lo_mail->get_subject( ) }| ).
    out->write( |Recs={ lines( lt_recs ) }:{ lt_recs[ 1 ] },{ lt_recs[ 2 ] }| ).
    out->write( |Main={ lo_mail->get_main( )->get_content_type( ) }:{ lo_mail->get_main( )->get_content( ) }| ).
    out->write( |Att={ lines( lt_atts ) }:{ lt_atts[ 1 ]->get_filename( ) }:{ lt_atts[ 1 ]->get_content_type( ) }| ).
    out->write( |Sent={ lv_before }->{ lv_after }:{ lv_status }| ).
  ENDMETHOD.
ENDCLASS.
"#,
            )],
            false,
        );
        let text = exec.console.plain_text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "Sender=noreply@abap-cloud.local");
        assert_eq!(lines[1], "Subject=Flight Confirmation");
        assert_eq!(lines[2], "Recs=2:alice@example.com,bob@example.com");
        assert_eq!(lines[3], "Main=text/html:<h1>Confirmed</h1>");
        assert_eq!(lines[4], "Att=1:ticket.pdf:application/pdf");
        assert_eq!(lines[5], "Sent=->X:SENT");
    }

    #[test]
    fn cl_osql_test_environment_isolates_inserts_clears_and_restores() {
        let exec = eval_files(
            &[(
                "zcl_osql_test.clas.abap",
                r#"
CLASS zcl_osql_test DEFINITION PUBLIC FINAL CREATE PUBLIC
  FOR TESTING DURATION SHORT RISK LEVEL HARMLESS.
  PRIVATE SECTION.
    METHODS test_isolation FOR TESTING.
ENDCLASS.

CLASS zcl_osql_test IMPLEMENTATION.
  METHOD test_isolation.
    SELECT COUNT( * ) FROM /dmo/carrier INTO @DATA(lv_before).
    cl_abap_unit_assert=>assert_equals( act = lv_before exp = 6 ).

    DATA lt_deps TYPE STANDARD TABLE OF string WITH EMPTY KEY.
    lt_deps = VALUE #( ( '/DMO/CARRIER' ) ).
    FINAL(lo_env) = cl_osql_test_environment=>create( i_dependency_list = lt_deps ).

    " Table is immediately isolated (empty) after CREATE
    SELECT COUNT( * ) FROM /dmo/carrier INTO @DATA(lv_isolated).
    cl_abap_unit_assert=>assert_equals( act = lv_isolated exp = 0 ).

    " Insert mock data using a local struct type (single doubled table fallback!)
    TYPES: BEGIN OF ty_mock_carrier,
             carrier_id    TYPE /dmo/carrier_id,
             name          TYPE /dmo/carrier_name,
             currency_code TYPE /dmo/currency_code,
           END OF ty_mock_carrier.
    DATA lt_mock TYPE STANDARD TABLE OF ty_mock_carrier WITH EMPTY KEY.
    lt_mock = VALUE #(
      ( carrier_id = 'ZZ' name = 'Test Air' currency_code = 'EUR' )
      ( carrier_id = 'YY' name = 'Mock Jet' currency_code = 'USD' ) ).
    lo_env->insert_test_data( i_data = lt_mock ).

    SELECT COUNT( * ) FROM /dmo/carrier INTO @DATA(lv_after_ins).
    cl_abap_unit_assert=>assert_equals( act = lv_after_ins exp = 2 ).

    SELECT SINGLE name FROM /dmo/carrier WHERE carrier_id = 'ZZ' INTO @DATA(lv_name).
    cl_abap_unit_assert=>assert_equals( act = lv_name exp = 'Test Air' ).

    " Clear doubles empties doubled table again
    lo_env->clear_doubles( ).
    SELECT COUNT( * ) FROM /dmo/carrier INTO @DATA(lv_after_clear).
    cl_abap_unit_assert=>assert_equals( act = lv_after_clear exp = 0 ).

    " Destroy restores the original 6 pre-seeded /DMO/CARRIER rows!
    lo_env->destroy( ).
    SELECT COUNT( * ) FROM /dmo/carrier INTO @DATA(lv_restored).
    cl_abap_unit_assert=>assert_equals( act = lv_restored exp = 6 ).
  ENDMETHOD.
ENDCLASS.
"#,
            )],
            true,
        );
        assert_eq!(exec.unit_tests.len(), 1);
        assert!(
            exec.unit_tests[0].passed,
            "unit test failed: {:?}",
            exec.unit_tests[0].failure_message
        );
    }

    #[test]
    fn cl_cds_test_environment_resolves_view_base_table_and_restores() {
        let exec = eval_files(
            &[
                (
                    "zi_test_carrier.ddls.asddls",
                    r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Test Carrier View'
define view entity ZI_TEST_CARRIER
  as select from /dmo/carrier
{
  key carrier_id    as CarrierId,
      name          as Name,
      currency_code as CurrencyCode
}
"#,
                ),
                (
                    "zcl_cds_test.clas.abap",
                    r#"
CLASS zcl_cds_test DEFINITION PUBLIC FINAL CREATE PUBLIC
  FOR TESTING DURATION SHORT RISK LEVEL HARMLESS.
  PRIVATE SECTION.
    METHODS test_cds_double FOR TESTING.
ENDCLASS.

CLASS zcl_cds_test IMPLEMENTATION.
  METHOD test_cds_double.
    SELECT COUNT( * ) FROM zi_test_carrier INTO @DATA(lv_orig).
    cl_abap_unit_assert=>assert_equals( act = lv_orig exp = 6 ).

    FINAL(lo_cds_env) = cl_cds_test_environment=>create( i_for_entity = 'ZI_TEST_CARRIER' ).

    SELECT COUNT( * ) FROM zi_test_carrier INTO @DATA(lv_empty).
    cl_abap_unit_assert=>assert_equals( act = lv_empty exp = 0 ).

    DATA lt_mock TYPE STANDARD TABLE OF /dmo/carrier WITH EMPTY KEY.
    lt_mock = VALUE #( ( carrier_id = 'TT' name = 'CDS Double Air' currency_code = 'CHF' ) ).
    lo_cds_env->insert_test_data( i_data = lt_mock ).

    SELECT SINGLE Name FROM zi_test_carrier WHERE CarrierId = 'TT' INTO @DATA(lv_name).
    cl_abap_unit_assert=>assert_equals( act = lv_name exp = 'CDS Double Air' ).

    lo_cds_env->destroy( ).
    SELECT COUNT( * ) FROM zi_test_carrier INTO @DATA(lv_restored).
    cl_abap_unit_assert=>assert_equals( act = lv_restored exp = 6 ).
  ENDMETHOD.
ENDCLASS.
"#,
                ),
            ],
            true,
        );
        assert_eq!(exec.unit_tests.len(), 1);
        assert!(
            exec.unit_tests[0].passed,
            "unit test failed: {:?}",
            exec.unit_tests[0].failure_message
        );
    }

    #[test]
    fn cl_cds_test_environment_supports_explicit_dependency_list_and_clear() {
        let exec = eval_files(
            &[
                (
                    "zi_flight_join.ddls.asddls",
                    r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Joined Flight View'
define view entity ZI_FLIGHT_JOIN
  as select from /dmo/flight as f
    inner join /dmo/carrier as c on f.carrier_id = c.carrier_id
{
  key f.carrier_id    as CarrierId,
  key f.connection_id as ConnectionId,
  key f.flight_date   as FlightDate,
      c.name          as CarrierName
}
"#,
                ),
                (
                    "zcl_cds_dep_test.clas.abap",
                    r#"
CLASS zcl_cds_dep_test DEFINITION PUBLIC FINAL CREATE PUBLIC
  FOR TESTING DURATION SHORT RISK LEVEL HARMLESS.
  PRIVATE SECTION.
    METHODS test_join_and_explicit_deps FOR TESTING.
ENDCLASS.

CLASS zcl_cds_dep_test IMPLEMENTATION.
  METHOD test_join_and_explicit_deps.
    SELECT COUNT( * ) FROM zi_flight_join INTO @DATA(lv_orig).
    cl_abap_unit_assert=>assert_equals( act = lv_orig exp = 10 ).

    " Auto-resolves BOTH /DMO/FLIGHT and joined /DMO/CARRIER!
    FINAL(lo_env) = cl_cds_test_environment=>create( i_for_entity = 'ZI_FLIGHT_JOIN' ).
    SELECT COUNT( * ) FROM /dmo/flight  INTO @DATA(lv_f0).
    SELECT COUNT( * ) FROM /dmo/carrier INTO @DATA(lv_c0).
    cl_abap_unit_assert=>assert_equals( act = lv_f0 exp = 0 ).
    cl_abap_unit_assert=>assert_equals( act = lv_c0 exp = 0 ).

    DATA lt_c TYPE STANDARD TABLE OF /dmo/carrier WITH EMPTY KEY.
    lt_c = VALUE #( ( carrier_id = 'XX' name = 'Join Air' currency_code = 'EUR' ) ).
    DATA lt_f TYPE STANDARD TABLE OF /dmo/flight WITH EMPTY KEY.
    lt_f = VALUE #( ( carrier_id = 'XX' connection_id = '0001' flight_date = '20270501' price = '100.00' currency_code = 'EUR' ) ).
    lo_env->insert_test_data( lt_c ).
    lo_env->insert_test_data( lt_f ).

    SELECT SINGLE CarrierName FROM zi_flight_join WHERE CarrierId = 'XX' INTO @DATA(lv_cname).
    cl_abap_unit_assert=>assert_equals( act = lv_cname exp = 'Join Air' ).

    lo_env->clear_doubles( ).
    SELECT COUNT( * ) FROM zi_flight_join INTO @DATA(lv_cleared).
    cl_abap_unit_assert=>assert_equals( act = lv_cleared exp = 0 ).

    lo_env->destroy( ).
    SELECT COUNT( * ) FROM zi_flight_join INTO @DATA(lv_back).
    cl_abap_unit_assert=>assert_equals( act = lv_back exp = 10 ).

    " Also test explicit i_dependency_list override
    DATA lt_explicit TYPE STANDARD TABLE OF string WITH EMPTY KEY.
    lt_explicit = VALUE #( ( '/DMO/CARRIER' ) ).
    FINAL(lo_env2) = cl_cds_test_environment=>create(
      i_for_entity      = 'ZI_FLIGHT_JOIN'
      i_dependency_list = lt_explicit ).
    SELECT COUNT( * ) FROM /dmo/carrier INTO @DATA(lv_c_empty).
    SELECT COUNT( * ) FROM /dmo/flight  INTO @DATA(lv_f_untouched).
    cl_abap_unit_assert=>assert_equals( act = lv_c_empty     exp = 0 ).
    cl_abap_unit_assert=>assert_equals( act = lv_f_untouched exp = 10 ).
    lo_env2->destroy( ).
    SELECT COUNT( * ) FROM /dmo/carrier INTO @DATA(lv_c_restored).
    cl_abap_unit_assert=>assert_equals( act = lv_c_restored exp = 6 ).
  ENDMETHOD.
ENDCLASS.
"#,
                ),
            ],
            true,
        );
        assert_eq!(exec.unit_tests.len(), 1);
        assert!(
            exec.unit_tests[0].passed,
            "unit test failed: {:?}",
            exec.unit_tests[0].failure_message
        );
    }

    #[test]
    fn cl_bcs_mail_binary_content_and_status_export() {
        let exec = eval_files(
            &[(
                "zcl_mail_extra.clas.abap",
                r#"
CLASS zcl_mail_extra DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_mail_extra IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_mail) = cl_bcs_mail_message=>create_instance( ).
    lo_mail->set_sender( 'bot@sap.example' )->set_subject( 'Report' ).
    lo_mail->add_recipient( 'u1@sap.example' )->add_recipient( 'u2@sap.example' ).

    FINAL(lv_raw) = cl_abap_conv_codepage=>create_out( )->convert( `CSV,1,2` ).
    FINAL(lo_bin) = cl_bcs_mail_binarypart=>create_instance(
      iv_content      = lv_raw
      iv_content_type = 'text/csv'
      iv_filename     = 'data.csv' ).
    lo_mail->add_attachment( lo_bin ).

    out->write( |Pre={ lo_mail->get_status( ) }| ).
    lo_mail->send( IMPORTING et_status = DATA(lt_st) ).
    out->write( |Post={ lo_mail->get_status( ) }/{ lines( lt_st ) }/{ lt_st[ 1 ]-address }:{ lt_st[ 1 ]-status }| ).

    FINAL(lt_atts) = lo_mail->get_attachments( ).
    FINAL(lv_back) = cl_abap_conv_codepage=>create_in( )->convert( lt_atts[ 1 ]->get_content( ) ).
    out->write( |Bin={ lv_back }| ).
  ENDMETHOD.
ENDCLASS.
"#,
            )],
            false,
        );
        let text = exec.console.plain_text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "Pre=DRAFT");
        assert_eq!(lines[1], "Post=SENT/2/u1@sap.example:SENT");
        assert_eq!(lines[2], "Bin=CSV,1,2");
    }
}
