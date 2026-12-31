//! Complete Pure-Rust `XCO_*` ABAP Cloud Standard Library Suite:
//! - `XCO_CP` (system `sy`, `current`, `string`, `strings`, `xstring`, `uuid`, `message`)
//! - `XCO_CP_STRING` (`decomposition`, `composition` for camelCase / PascalCase / underscore)
//! - `XCO_CP_DATE` & `XCO_CP_TIME` (`date`, `time`, `moment`, `unix_timestamp`, `interval`, `time_zone`, `format`)
//! - `XCO_CP_JSON` (`data->from_abap`, `from_string`, `builder`, `transformation->*`, `apply`, `get`, `write_to`)
//! - `XCO_CP_REGULAR_EXPRESSION` (`engine->pcre`, `posix`)
//! - `XCO_CP_CHARACTER` (`code_page->utf_8`, `utf_16le`, `utf_16be`)
//! - `XCO_CP_BINARY` (`encoding->base64`, `hex`)
//! - `XCO_CP_HASH` (`algorithm->sha256`, `sha1`, `sha512`, `md5`, `string->as`)
//! - `XCO_CP_LANGUAGE` (`language`, `format->iso_639`)
//! - `XCO_CP_ABAP`, `XCO_CP_ABAP_DICTIONARY`, `XCO_CP_CDS`, `XCO_CP_ABAP_REPOSITORY` (live workspace introspection)
//! - `XCO_CP_BAL` (in-memory Application Log)
//! - `XCO_CP_XLSX` (lightweight in-memory spreadsheet writer/reader round-trip)
//! - `XCO_CP_CALL_STACK` (live VM call-stack inspection)

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_hir::{AssignOp, HirCallArg, HirExpr, HirPlace, SourceLoc};
use abap_cloud_value::datetime::{abap_int_to_dats, dats_to_abap_int};
use abap_cloud_value::{
    AbapType, AbapValue, HeapId, ItabData, StructField, StructType, StructValue, TableKind,
    TableType,
};

use crate::stdlib::MiniRegex;
use crate::stdlib_classes::{
    abap_to_json_value, base64_decode, base64_encode, base64url_encode_nopad, encode_hex_upper,
    json_to_abap_value, sha1, sha256, sha512,
};
use crate::vm::{Vm, VmSignal};

impl<'p> Vm<'p> {
    /// Resolve static attributes on all `XCO_*` classes (e.g. `XCO_CP=>SY`,
    /// `XCO_CP_JSON=>TRANSFORMATION`, `XCO_CP_TIME=>FORMAT`, `XCO_CP_BINARY=>ENCODING`, etc.).
    pub(crate) fn try_get_xco_static_attr(
        &mut self,
        cls_up: &str,
        attr_up: &str,
    ) -> Option<AbapValue> {
        match (cls_up, attr_up) {
            ("XCO_CP", "SY") => Some(self.make_xco_obj("XCO_CP_SY", HashMap::new())),
            ("XCO_CP", "CURRENT") => Some(self.make_xco_obj("XCO_CP_CURRENT", HashMap::new())),
            ("XCO_CP_UUID", "FORMAT") => {
                let mut attrs = HashMap::new();
                for k in ["C32", "C36", "C36_LOWER", "C22", "X16"] {
                    attrs.insert(k.into(), AbapValue::Str(Rc::from(k)));
                }
                Some(self.make_xco_obj("XCO_CP_UUID_FORMAT", attrs))
            }
            ("XCO_CP_DATE", "FORMAT") | ("XCO_CP_TIME", "FORMAT") => {
                let mut attrs = HashMap::new();
                for k in ["ISO_8601_EXTENDED", "ISO_8601_BASIC", "ABAP"] {
                    attrs.insert(k.into(), AbapValue::Str(Rc::from(k)));
                }
                let cls = if cls_up == "XCO_CP_DATE" {
                    "XCO_CP_DATE_FORMAT"
                } else {
                    "XCO_CP_TIME_FORMAT"
                };
                Some(self.make_xco_obj(cls, attrs))
            }
            ("XCO_CP_TIME", "TIME_ZONE") => {
                let mut attrs = HashMap::new();
                attrs.insert("UTC".into(), AbapValue::Str(Rc::from("UTC")));
                attrs.insert(
                    "USER".into(),
                    AbapValue::Str(Rc::from(self.user_timezone.as_str())),
                );
                Some(self.make_xco_obj("XCO_CP_TIME_ZONE", attrs))
            }
            ("XCO_CP_STRING", "DECOMPOSITION") => {
                let mut attrs = HashMap::new();
                for k in ["PASCAL_CASE", "CAMEL_CASE", "UNDERSCORE"] {
                    attrs.insert(k.into(), AbapValue::Str(Rc::from(k)));
                }
                Some(self.make_xco_obj("XCO_CP_STRING_DECOMPOSITION", attrs))
            }
            ("XCO_CP_STRING", "COMPOSITION") => {
                let mut attrs = HashMap::new();
                for k in ["PASCAL_CASE", "CAMEL_CASE", "UNDERSCORE"] {
                    attrs.insert(k.into(), AbapValue::Str(Rc::from(k)));
                }
                Some(self.make_xco_obj("XCO_CP_STRING_COMPOSITION", attrs))
            }
            ("XCO_CP_JSON", "DATA") => {
                Some(self.make_xco_obj("XCO_CP_JSON_DATA_FACTORY", HashMap::new()))
            }
            ("XCO_CP_JSON", "TRANSFORMATION") => {
                let mut attrs = HashMap::new();
                for k in [
                    "UNDERSCORE_TO_CAMEL_CASE",
                    "CAMEL_CASE_TO_UNDERSCORE",
                    "PASCAL_CASE_TO_UNDERSCORE",
                    "UNDERSCORE_TO_PASCAL_CASE",
                    "BOOLEAN_TO_ABAP_BOOL",
                    "ABAP_BOOL_TO_BOOLEAN",
                ] {
                    attrs.insert(k.into(), AbapValue::Str(Rc::from(k)));
                }
                Some(self.make_xco_obj("XCO_CP_JSON_TRANSFORMATION", attrs))
            }
            ("XCO_CP_JSON", "NAME_TRANSFORMATIONS") => {
                let st = Rc::new(StructType {
                    name: Some("XCO_JSON_TRANSFORMS".into()),
                    fields: vec![
                        StructField {
                            name: "UNDERSCORE_TO_CAMEL_CASE".into(),
                            ty: AbapType::String,
                        },
                        StructField {
                            name: "CAMEL_CASE_TO_UNDERSCORE".into(),
                            ty: AbapType::String,
                        },
                        StructField {
                            name: "PASCAL_CASE_TO_UNDERSCORE".into(),
                            ty: AbapType::String,
                        },
                        StructField {
                            name: "UNDERSCORE_TO_PASCAL_CASE".into(),
                            ty: AbapType::String,
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![
                        AbapValue::Str(Rc::from("UNDERSCORE_TO_CAMEL_CASE")),
                        AbapValue::Str(Rc::from("CAMEL_CASE_TO_UNDERSCORE")),
                        AbapValue::Str(Rc::from("PASCAL_CASE_TO_UNDERSCORE")),
                        AbapValue::Str(Rc::from("UNDERSCORE_TO_PASCAL_CASE")),
                    ],
                })))
            }
            ("XCO_CP_REGULAR_EXPRESSION", "ENGINE") => {
                Some(self.make_xco_obj("XCO_CP_REGEX_ENGINE_FACTORY", HashMap::new()))
            }
            ("XCO_CP_CHARACTER", "CODE_PAGE") => {
                let mut attrs = HashMap::new();
                for k in ["UTF_8", "UTF_16LE", "UTF_16BE"] {
                    attrs.insert(k.into(), AbapValue::Str(Rc::from(k)));
                }
                Some(self.make_xco_obj("XCO_CP_CODE_PAGE", attrs))
            }
            ("XCO_CP_BINARY", "ENCODING") => {
                let mut attrs = HashMap::new();
                attrs.insert("BASE64".into(), AbapValue::Str(Rc::from("BASE64")));
                attrs.insert("HEX".into(), AbapValue::Str(Rc::from("HEX")));
                Some(self.make_xco_obj("XCO_CP_BINARY_ENCODING", attrs))
            }
            ("XCO_CP_HASH", "ALGORITHM") => {
                let mut attrs = HashMap::new();
                for k in ["SHA256", "SHA1", "SHA512", "MD5"] {
                    attrs.insert(k.into(), AbapValue::Str(Rc::from(k)));
                }
                Some(self.make_xco_obj("XCO_CP_HASH_ALGORITHM", attrs))
            }
            ("XCO_CP_LANGUAGE", "FORMAT") => {
                let mut attrs = HashMap::new();
                attrs.insert("ISO_639".into(), AbapValue::Str(Rc::from("ISO_639")));
                attrs.insert("ABAP".into(), AbapValue::Str(Rc::from("ABAP")));
                Some(self.make_xco_obj("XCO_CP_LANGUAGE_FORMAT", attrs))
            }
            ("XCO_CP_ABAP_REPOSITORY", "OBJECTS") => {
                let clas = self.make_xco_repo_kind("CLAS");
                let intf = self.make_xco_repo_kind("INTF");
                let ddls = self.make_xco_repo_kind("DDLS");
                let tabl = self.make_xco_repo_kind("TABL");
                let bdef = self.make_xco_repo_kind("BDEF");
                let srvd = self.make_xco_repo_kind("SRVD");
                let mut attrs = HashMap::new();
                attrs.insert("CLAS".into(), clas);
                attrs.insert("INTF".into(), intf);
                attrs.insert("DDLS".into(), ddls);
                attrs.insert("TABL".into(), tabl);
                attrs.insert("BDEF".into(), bdef);
                attrs.insert("SRVD".into(), srvd);
                Some(self.make_xco_obj("XCO_CP_ABAP_REPO_OBJECTS", attrs))
            }
            ("XCO_CP_BAL", "FOR") => Some(self.make_xco_obj("XCO_CP_BAL_FOR", HashMap::new())),
            ("XCO_CP_XLSX", "DOCUMENT") => {
                Some(self.make_xco_obj("XCO_CP_XLSX_DOC_FACTORY", HashMap::new()))
            }
            ("XCO_CP_XLSX_SELECTION", "PATTERN_BUILDER") => {
                Some(self.make_xco_obj("XCO_CP_XLSX_PATTERN_BUILDER", HashMap::new()))
            }
            _ => None,
        }
    }

    /// Dispatch method invocations on all `XCO_*` classes.
    pub(crate) fn try_invoke_xco(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Option<Result<AbapValue, VmSignal>> {
        if !dyn_up.starts_with("XCO_") {
            return None;
        }
        Some(self.invoke_xco_inner(me_id, dyn_up, m_up, args, loc))
    }

    fn make_xco_obj(&mut self, class_name: &str, attrs: HashMap<String, AbapValue>) -> AbapValue {
        let id = self.alloc_stdlib_object(class_name, attrs);
        AbapValue::ObjRef {
            class_name: class_name.into(),
            target: Some(id),
        }
    }

    fn make_xco_str(&mut self, s: String) -> AbapValue {
        let mut attrs = HashMap::new();
        attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(s)));
        self.make_xco_obj("XCO_CP_STRING", attrs)
    }

    fn make_xco_strings(&mut self, items: Vec<String>) -> AbapValue {
        let rows: Vec<AbapValue> = items
            .into_iter()
            .map(|s| AbapValue::Str(Rc::from(s)))
            .collect();
        let mut attrs = HashMap::new();
        attrs.insert(
            "VALUE".into(),
            AbapValue::Table(Rc::new(ItabData::from_rows(string_table_type(), rows))),
        );
        self.make_xco_obj("XCO_CP_STRINGS", attrs)
    }

    fn make_xco_date(&mut self, yyyymmdd: &str) -> AbapValue {
        let d = normalize_dats(yyyymmdd);
        let mut attrs = HashMap::new();
        attrs.insert("YEAR".into(), AbapValue::Str(Rc::from(&d[0..4])));
        attrs.insert("MONTH".into(), AbapValue::Str(Rc::from(&d[4..6])));
        attrs.insert("DAY".into(), AbapValue::Str(Rc::from(&d[6..8])));
        attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(d)));
        self.make_xco_obj("XCO_CP_DATE", attrs)
    }

    fn make_xco_time(&mut self, hhmmss: &str) -> AbapValue {
        let t = normalize_tims(hhmmss);
        let mut attrs = HashMap::new();
        attrs.insert("HOUR".into(), AbapValue::Str(Rc::from(&t[0..2])));
        attrs.insert("MINUTE".into(), AbapValue::Str(Rc::from(&t[2..4])));
        attrs.insert("SECOND".into(), AbapValue::Str(Rc::from(&t[4..6])));
        attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(t)));
        self.make_xco_obj("XCO_CP_TIME", attrs)
    }

    fn make_xco_moment(&mut self, yyyymmdd: &str, hhmmss: &str) -> AbapValue {
        let d = normalize_dats(yyyymmdd);
        let t = normalize_tims(hhmmss);
        let mut attrs = HashMap::new();
        attrs.insert("YEAR".into(), AbapValue::Str(Rc::from(&d[0..4])));
        attrs.insert("MONTH".into(), AbapValue::Str(Rc::from(&d[4..6])));
        attrs.insert("DAY".into(), AbapValue::Str(Rc::from(&d[6..8])));
        attrs.insert("HOUR".into(), AbapValue::Str(Rc::from(&t[0..2])));
        attrs.insert("MINUTE".into(), AbapValue::Str(Rc::from(&t[2..4])));
        attrs.insert("SECOND".into(), AbapValue::Str(Rc::from(&t[4..6])));
        attrs.insert("__DATE".into(), AbapValue::Str(Rc::from(d.as_str())));
        attrs.insert("__TIME".into(), AbapValue::Str(Rc::from(t.as_str())));
        attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(format!("{d}{t}"))));
        self.make_xco_obj("XCO_CP_MOMENT", attrs)
    }

    fn make_xco_repo_kind(&mut self, kind: &str) -> AbapValue {
        let mut all_attrs = HashMap::new();
        all_attrs.insert("__KIND".into(), AbapValue::Str(Rc::from(kind)));
        let all_obj = self.make_xco_obj("XCO_CP_ABAP_REPO_ALL", all_attrs);
        let mut kind_attrs = HashMap::new();
        kind_attrs.insert("__KIND".into(), AbapValue::Str(Rc::from(kind)));
        kind_attrs.insert("ALL".into(), all_obj);
        self.make_xco_obj("XCO_CP_ABAP_REPO_KIND", kind_attrs)
    }

    fn eval_xco_named_or_pos(
        &mut self,
        args: &[HirCallArg],
        names: &[&str],
        pos: usize,
        loc: &SourceLoc,
    ) -> Result<Option<AbapValue>, VmSignal> {
        for name in names {
            if let Some(a) = args.iter().find(|a| {
                a.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            }) {
                return self.eval_expr(&a.expr, None, loc).map(Some);
            }
        }
        if args.iter().all(|a| a.name.is_none())
            && let Some(a) = args.get(pos)
        {
            return self.eval_expr(&a.expr, None, loc).map(Some);
        }
        Ok(None)
    }

    fn invoke_xco_inner(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let cur_val = |vm: &Self, key: &str| -> String {
            me_id
                .and_then(|id| vm.get_stdlib_attr(id, key))
                .map_or_else(String::new, |v| v.to_abap_string())
        };

        match (dyn_up, m_up) {
            // ── 1. XCO_CP Entrypoints & System ───────────────────────────────
            ("XCO_CP", "STRING") => {
                let s = self
                    .eval_xco_named_or_pos(args, &["IV_VALUE", "VALUE"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(self.make_xco_str(s))
            }
            ("XCO_CP", "STRINGS") => {
                let items =
                    match self.eval_xco_named_or_pos(args, &["IT_VALUE", "VALUE"], 0, loc)? {
                        Some(AbapValue::Table(t)) => {
                            t.rows.iter().map(AbapValue::to_abap_string).collect()
                        }
                        Some(v) => vec![v.to_abap_string()],
                        None => Vec::new(),
                    };
                Ok(self.make_xco_strings(items))
            }
            ("XCO_CP", "XSTRING") => {
                let bytes =
                    match self.eval_xco_named_or_pos(args, &["IV_VALUE", "VALUE"], 0, loc)? {
                        Some(AbapValue::XString(b)) => b,
                        Some(v) => decode_hex_or_utf8(&v.to_abap_string()),
                        None => Vec::new(),
                    };
                let mut attrs = HashMap::new();
                attrs.insert("VALUE".into(), AbapValue::XString(bytes));
                Ok(self.make_xco_obj("XCO_CP_XSTRING", attrs))
            }
            ("XCO_CP", "UUID") => {
                let bytes = if let Some(v) =
                    self.eval_xco_named_or_pos(args, &["IV_VALUE", "VALUE"], 0, loc)?
                {
                    parse_uuid_bytes(&v, || self.next_deterministic_uuid_bytes())
                } else {
                    self.next_deterministic_uuid_bytes()
                };
                let c32 = encode_hex_upper(&bytes);
                let c36 = format_uuid_c36_upper(&bytes);
                let mut attrs = HashMap::new();
                attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(c32.as_str())));
                attrs.insert("__C32".into(), AbapValue::Str(Rc::from(c32)));
                attrs.insert("__C36".into(), AbapValue::Str(Rc::from(c36)));
                attrs.insert("__X16".into(), AbapValue::XString(bytes.to_vec()));
                Ok(self.make_xco_obj("XCO_CP_UUID", attrs))
            }
            ("XCO_CP", "MESSAGE") => {
                let (mut msgty, mut msgid, mut msgno, mut v1, mut v2, mut v3, mut v4) = (
                    "I".to_string(),
                    String::new(),
                    "000".to_string(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                );
                if let Some(AbapValue::Struct(sv)) =
                    self.eval_xco_named_or_pos(args, &["IS_MESSAGE", "VALUE"], 0, loc)?
                {
                    if let Some(v) = sv.get("MSGTY") {
                        msgty = v.to_abap_string();
                    }
                    if let Some(v) = sv.get("MSGID") {
                        msgid = v.to_abap_string();
                    }
                    if let Some(v) = sv.get("MSGNO") {
                        msgno = v.to_abap_string();
                    }
                    if let Some(v) = sv.get("MSGV1") {
                        v1 = v.to_abap_string();
                    }
                    if let Some(v) = sv.get("MSGV2") {
                        v2 = v.to_abap_string();
                    }
                    if let Some(v) = sv.get("MSGV3") {
                        v3 = v.to_abap_string();
                    }
                    if let Some(v) = sv.get("MSGV4") {
                        v4 = v.to_abap_string();
                    }
                }
                Ok(self.make_xco_message(&msgty, &msgid, &msgno, &v1, &v2, &v3, &v4))
            }
            ("XCO_CP_SY", "DATE") => {
                let d = self.sy.datum.clone();
                Ok(self.make_xco_date(&d))
            }
            ("XCO_CP_SY", "TIME") => {
                let t = self.sy.uzeit.clone();
                Ok(self.make_xco_time(&t))
            }
            ("XCO_CP_SY", "MOMENT") => {
                let d = self.sy.datum.clone();
                let t = self.sy.uzeit.clone();
                Ok(self.make_xco_moment(&d, &t))
            }
            ("XCO_CP_SY", "UNIX_TIMESTAMP") => {
                let secs = dats_tims_to_unix_secs(&self.sy.datum, &self.sy.uzeit);
                let mut attrs = HashMap::new();
                attrs.insert("VALUE".into(), AbapValue::Int8(secs));
                Ok(self.make_xco_obj("XCO_CP_UNIX_TIMESTAMP", attrs))
            }
            ("XCO_CP_SY", "USER") => {
                let mut attrs = HashMap::new();
                attrs.insert(
                    "NAME".into(),
                    AbapValue::Str(Rc::from(self.sy.uname.as_str())),
                );
                Ok(self.make_xco_obj("XCO_CP_USER", attrs))
            }
            ("XCO_CP_SY", "LANGUAGE") => Ok(self.make_xco_language(&self.sy.langu.clone())),
            ("XCO_CP_SY", "TENANT") | ("XCO_CP_CURRENT", "TENANT") => {
                let mut attrs = HashMap::new();
                attrs.insert(
                    "ID".into(),
                    AbapValue::Str(Rc::from(self.sy.mandt.as_str())),
                );
                attrs.insert(
                    "URL".into(),
                    AbapValue::Str(Rc::from("https://playground.abap.cloud.sap")),
                );
                Ok(self.make_xco_obj("XCO_CP_TENANT", attrs))
            }
            ("XCO_CP_TENANT", "GET_ID") => Ok(AbapValue::Str(Rc::from(cur_val(self, "ID")))),
            ("XCO_CP_TENANT", "GET_URL") => {
                let mut attrs = HashMap::new();
                attrs.insert(
                    "VALUE".into(),
                    AbapValue::Str(Rc::from(cur_val(self, "URL"))),
                );
                Ok(self.make_xco_obj("XCO_CP_TENANT_URL", attrs))
            }
            ("XCO_CP_TENANT_URL", "GET_HOST") => {
                Ok(AbapValue::Str(Rc::from("playground.abap.cloud.sap")))
            }

            // ── 2. XCO_CP_UUID ───────────────────────────────────────────────
            ("XCO_CP_UUID", "AS") => {
                let fmt = self
                    .eval_xco_named_or_pos(args, &["IO_FORMAT", "FORMAT"], 0, loc)?
                    .map_or_else(
                        || "C32".to_string(),
                        |v| v.to_abap_string().trim().to_ascii_uppercase(),
                    );
                let formatted = match fmt.as_str() {
                    "C36" => me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__C36"))
                        .unwrap_or_else(|| AbapValue::Str(Rc::from(""))),
                    "C36_LOWER" => {
                        let s = me_id
                            .and_then(|id| self.get_stdlib_attr(id, "__C36"))
                            .map_or_else(String::new, |v| v.to_abap_string().to_ascii_lowercase());
                        AbapValue::Str(Rc::from(s))
                    }
                    "X16" => me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__X16"))
                        .unwrap_or_else(|| AbapValue::XString(Vec::new())),
                    "C22" => {
                        let raw = match me_id.and_then(|id| self.get_stdlib_attr(id, "__X16")) {
                            Some(AbapValue::XString(b)) => b,
                            _ => Vec::new(),
                        };
                        AbapValue::Str(Rc::from(base64url_encode_nopad(&raw)))
                    }
                    _ => me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__C32"))
                        .unwrap_or_else(|| AbapValue::Str(Rc::from(""))),
                };
                let mut attrs = HashMap::new();
                attrs.insert("VALUE".into(), formatted);
                Ok(self.make_xco_obj("XCO_CP_STRING", attrs))
            }

            // ── 3. XCO_CP_STRING / XCO_CP_STRINGS / XCO_CP_XSTRING ───────────
            ("XCO_CP_STRING", "TO_UPPER_CASE") => {
                Ok(self.make_xco_str(cur_val(self, "VALUE").to_uppercase()))
            }
            ("XCO_CP_STRING", "TO_LOWER_CASE") => {
                Ok(self.make_xco_str(cur_val(self, "VALUE").to_lowercase()))
            }
            ("XCO_CP_STRING", "REVERSE") => {
                let s: String = cur_val(self, "VALUE").chars().rev().collect();
                Ok(self.make_xco_str(s))
            }
            ("XCO_CP_STRING", "PREPEND") => {
                let pref = self
                    .eval_xco_named_or_pos(args, &["IV_STRING", "IV_VALUE"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(self.make_xco_str(format!("{pref}{}", cur_val(self, "VALUE"))))
            }
            ("XCO_CP_STRING", "APPEND") => {
                let suf = self
                    .eval_xco_named_or_pos(args, &["IV_STRING", "IV_VALUE"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(self.make_xco_str(format!("{}{suf}", cur_val(self, "VALUE"))))
            }
            ("XCO_CP_STRING", "FROM") => {
                let off = self
                    .eval_xco_named_or_pos(args, &["IV_POSITION", "IV_OFFSET"], 0, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                let s: String = cur_val(self, "VALUE").chars().skip(off - 1).collect();
                Ok(self.make_xco_str(s))
            }
            ("XCO_CP_STRING", "TO") => {
                let len = self
                    .eval_xco_named_or_pos(args, &["IV_LENGTH", "IV_POSITION"], 0, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .max(0) as usize;
                let s: String = cur_val(self, "VALUE").chars().take(len).collect();
                Ok(self.make_xco_str(s))
            }
            ("XCO_CP_STRING", "SPLIT") => {
                let sep = self
                    .eval_xco_named_or_pos(args, &["IV_DELIMITER", "IV_VALUE"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let rows: Vec<AbapValue> = cur_val(self, "VALUE")
                    .split(&sep)
                    .map(|p| AbapValue::Str(Rc::from(p)))
                    .collect();
                Ok(AbapValue::Table(Rc::new(ItabData::from_rows(
                    string_table_type(),
                    rows,
                ))))
            }
            ("XCO_CP_STRING", "MATCHES") => {
                let pat = self
                    .eval_xco_named_or_pos(args, &["IV_REGULAR_EXPRESSION", "IV_PATTERN"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let text = cur_val(self, "VALUE");
                let ok = MiniRegex::compile(&pat, false)
                    .map(|re| re.is_full_match(&text))
                    .unwrap_or(false);
                Ok(AbapValue::Bool(ok))
            }
            ("XCO_CP_STRING", "GREP") => {
                let pat = self
                    .eval_xco_named_or_pos(args, &["IV_REGULAR_EXPRESSION", "IV_PATTERN"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let text = cur_val(self, "VALUE");
                let matched = MiniRegex::compile(&pat, false)
                    .ok()
                    .and_then(|re| re.find_at(&text, 0))
                    .map(|m| {
                        text.chars()
                            .skip(m.start_char)
                            .take(m.end_char.saturating_sub(m.start_char))
                            .collect::<String>()
                    })
                    .unwrap_or_default();
                Ok(self.make_xco_str(matched))
            }
            ("XCO_CP_STRING", "DECOMPOSE") => {
                let mode = self
                    .eval_xco_named_or_pos(args, &["IO_DECOMPOSITION", "MODE"], 0, loc)?
                    .map_or_else(
                        || "UNDERSCORE".to_string(),
                        |v| v.to_abap_string().to_ascii_uppercase(),
                    );
                let parts = decompose_identifier(&cur_val(self, "VALUE"), &mode);
                Ok(self.make_xco_strings(parts))
            }
            ("XCO_CP_STRING", "AS_XSTRING") | ("XCO_CP_STRING", "TO_XSTRING") => {
                let enc = self
                    .eval_xco_named_or_pos(
                        args,
                        &["IO_CODE_PAGE", "IO_ENCODING", "FORMAT"],
                        0,
                        loc,
                    )?
                    .map_or_else(
                        || "UTF_8".to_string(),
                        |v| v.to_abap_string().trim().to_ascii_uppercase(),
                    );
                let s = cur_val(self, "VALUE");
                let bytes = match enc.as_str() {
                    "BASE64" => base64_decode(&s).unwrap_or_default(),
                    "HEX" => decode_hex_strict(&s),
                    "UTF_16LE" => s.encode_utf16().flat_map(u16::to_le_bytes).collect(),
                    "UTF_16BE" => s.encode_utf16().flat_map(u16::to_be_bytes).collect(),
                    _ => s.into_bytes(),
                };
                let mut attrs = HashMap::new();
                attrs.insert("VALUE".into(), AbapValue::XString(bytes));
                Ok(self.make_xco_obj("XCO_CP_XSTRING", attrs))
            }
            ("XCO_CP_XSTRING", "AS_STRING") => {
                let enc = self
                    .eval_xco_named_or_pos(
                        args,
                        &["IO_CODE_PAGE", "IO_ENCODING", "FORMAT"],
                        0,
                        loc,
                    )?
                    .map_or_else(
                        || "UTF_8".to_string(),
                        |v| v.to_abap_string().trim().to_ascii_uppercase(),
                    );
                let raw = match me_id.and_then(|id| self.get_stdlib_attr(id, "VALUE")) {
                    Some(AbapValue::XString(b)) => b,
                    _ => Vec::new(),
                };
                let out = match enc.as_str() {
                    "BASE64" => base64_encode(&raw),
                    "HEX" => encode_hex_upper(&raw),
                    "UTF_16LE" => {
                        let u16s: Vec<u16> = raw
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_le_bytes(*c))
                            .collect();
                        String::from_utf16_lossy(&u16s)
                    }
                    "UTF_16BE" => {
                        let u16s: Vec<u16> = raw
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_be_bytes(*c))
                            .collect();
                        String::from_utf16_lossy(&u16s)
                    }
                    _ => String::from_utf8_lossy(&raw).into_owned(),
                };
                Ok(self.make_xco_str(out))
            }
            ("XCO_CP_STRINGS", "APPEND") => {
                let mut list = self.read_xco_strings(me_id);
                if let Some(v) =
                    self.eval_xco_named_or_pos(args, &["IV_STRING", "IV_VALUE"], 0, loc)?
                {
                    list.push(v.to_abap_string());
                }
                Ok(self.make_xco_strings(list))
            }
            ("XCO_CP_STRINGS", "PREPEND") => {
                let mut list = self.read_xco_strings(me_id);
                if let Some(v) =
                    self.eval_xco_named_or_pos(args, &["IV_STRING", "IV_VALUE"], 0, loc)?
                {
                    list.insert(0, v.to_abap_string());
                }
                Ok(self.make_xco_strings(list))
            }
            ("XCO_CP_STRINGS", "REVERSE") => {
                let mut list = self.read_xco_strings(me_id);
                list.reverse();
                Ok(self.make_xco_strings(list))
            }
            ("XCO_CP_STRINGS", "FROM") => {
                let off = self
                    .eval_xco_named_or_pos(args, &["IV_POSITION"], 0, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                let list: Vec<String> = self
                    .read_xco_strings(me_id)
                    .into_iter()
                    .skip(off - 1)
                    .collect();
                Ok(self.make_xco_strings(list))
            }
            ("XCO_CP_STRINGS", "TO") => {
                let len = self
                    .eval_xco_named_or_pos(args, &["IV_LENGTH", "IV_POSITION"], 0, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .max(0) as usize;
                let list: Vec<String> =
                    self.read_xco_strings(me_id).into_iter().take(len).collect();
                Ok(self.make_xco_strings(list))
            }
            ("XCO_CP_STRINGS", "JOIN") => {
                let sep = self
                    .eval_xco_named_or_pos(args, &["IV_DELIMITER", "IV_VALUE"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let joined = self.read_xco_strings(me_id).join(&sep);
                Ok(self.make_xco_str(joined))
            }
            ("XCO_CP_STRINGS", "GREP") => {
                let pat = self
                    .eval_xco_named_or_pos(args, &["IV_REGULAR_EXPRESSION", "IV_PATTERN"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let list = self.read_xco_strings(me_id);
                let filtered = if let Ok(re) = MiniRegex::compile(&pat, false) {
                    list.into_iter()
                        .filter(|s| re.find_at(s, 0).is_some())
                        .collect()
                } else {
                    Vec::new()
                };
                Ok(self.make_xco_strings(filtered))
            }
            ("XCO_CP_STRINGS", "COMPOSE") => {
                let mode = self
                    .eval_xco_named_or_pos(args, &["IO_COMPOSITION", "MODE"], 0, loc)?
                    .map_or_else(
                        || "UNDERSCORE".to_string(),
                        |v| v.to_abap_string().to_ascii_uppercase(),
                    );
                let composed = compose_identifier(&self.read_xco_strings(me_id), &mode);
                Ok(self.make_xco_str(composed))
            }

            // ── 4. XCO_CP_MESSAGE ────────────────────────────────────────────
            ("XCO_CP_MESSAGE", "GET_TEXT") | ("XCO_CP_MESSAGE", "GET_SHORT_TEXT") => {
                Ok(AbapValue::Str(Rc::from(cur_val(self, "__TEXT"))))
            }
            ("XCO_CP_MESSAGE", "OVERWRITE") => {
                let mut msgty = cur_val(self, "__MSGTY");
                let mut msgid = cur_val(self, "__MSGID");
                let mut msgno = cur_val(self, "__MSGNO");
                let mut v1 = cur_val(self, "__MSGV1");
                let mut v2 = cur_val(self, "__MSGV2");
                let mut v3 = cur_val(self, "__MSGV3");
                let mut v4 = cur_val(self, "__MSGV4");
                if let Some(v) = self.eval_xco_named_or_pos(args, &["IV_MSGTY"], 99, loc)? {
                    msgty = v.to_abap_string();
                }
                if let Some(v) = self.eval_xco_named_or_pos(args, &["IV_MSGID"], 99, loc)? {
                    msgid = v.to_abap_string();
                }
                if let Some(v) = self.eval_xco_named_or_pos(args, &["IV_MSGNO"], 99, loc)? {
                    msgno = v.to_abap_string();
                }
                if let Some(v) = self.eval_xco_named_or_pos(args, &["IV_MSGV1"], 99, loc)? {
                    v1 = v.to_abap_string();
                }
                if let Some(v) = self.eval_xco_named_or_pos(args, &["IV_MSGV2"], 99, loc)? {
                    v2 = v.to_abap_string();
                }
                if let Some(v) = self.eval_xco_named_or_pos(args, &["IV_MSGV3"], 99, loc)? {
                    v3 = v.to_abap_string();
                }
                if let Some(v) = self.eval_xco_named_or_pos(args, &["IV_MSGV4"], 99, loc)? {
                    v4 = v.to_abap_string();
                }
                Ok(self.make_xco_message(&msgty, &msgid, &msgno, &v1, &v2, &v3, &v4))
            }

            // ── 5. XCO_CP_TIME / XCO_CP_DATE / XCO_CP_MOMENT / INTERVAL ──────
            ("XCO_CP_TIME", "DATE") => {
                let y = self
                    .eval_xco_named_or_pos(args, &["IV_YEAR"], 0, loc)?
                    .map_or_else(|| self.sy.datum[0..4].to_string(), |v| v.to_abap_string());
                let m = self
                    .eval_xco_named_or_pos(args, &["IV_MONTH"], 1, loc)?
                    .map_or_else(|| self.sy.datum[4..6].to_string(), |v| v.to_abap_string());
                let d = self
                    .eval_xco_named_or_pos(args, &["IV_DAY"], 2, loc)?
                    .map_or_else(|| self.sy.datum[6..8].to_string(), |v| v.to_abap_string());
                let raw = format!(
                    "{:04}{:02}{:02}",
                    y.trim().parse::<i32>().unwrap_or(2026),
                    m.trim().parse::<u32>().unwrap_or(1),
                    d.trim().parse::<u32>().unwrap_or(1)
                );
                Ok(self.make_xco_date(&raw))
            }
            ("XCO_CP_TIME", "TIME") => {
                let h = self
                    .eval_xco_named_or_pos(args, &["IV_HOUR"], 0, loc)?
                    .map_or_else(|| "00".to_string(), |v| v.to_abap_string());
                let mi = self
                    .eval_xco_named_or_pos(args, &["IV_MINUTE"], 1, loc)?
                    .map_or_else(|| "00".to_string(), |v| v.to_abap_string());
                let s = self
                    .eval_xco_named_or_pos(args, &["IV_SECOND"], 2, loc)?
                    .map_or_else(|| "00".to_string(), |v| v.to_abap_string());
                let raw = format!(
                    "{:02}{:02}{:02}",
                    h.trim().parse::<u32>().unwrap_or(0),
                    mi.trim().parse::<u32>().unwrap_or(0),
                    s.trim().parse::<u32>().unwrap_or(0)
                );
                Ok(self.make_xco_time(&raw))
            }
            ("XCO_CP_TIME", "MOMENT") => {
                let y = self
                    .eval_xco_named_or_pos(args, &["IV_YEAR"], 0, loc)?
                    .map_or_else(|| self.sy.datum[0..4].to_string(), |v| v.to_abap_string());
                let mo = self
                    .eval_xco_named_or_pos(args, &["IV_MONTH"], 1, loc)?
                    .map_or_else(|| self.sy.datum[4..6].to_string(), |v| v.to_abap_string());
                let d = self
                    .eval_xco_named_or_pos(args, &["IV_DAY"], 2, loc)?
                    .map_or_else(|| self.sy.datum[6..8].to_string(), |v| v.to_abap_string());
                let h = self
                    .eval_xco_named_or_pos(args, &["IV_HOUR"], 3, loc)?
                    .map_or_else(|| "00".to_string(), |v| v.to_abap_string());
                let mi = self
                    .eval_xco_named_or_pos(args, &["IV_MINUTE"], 4, loc)?
                    .map_or_else(|| "00".to_string(), |v| v.to_abap_string());
                let s = self
                    .eval_xco_named_or_pos(args, &["IV_SECOND"], 5, loc)?
                    .map_or_else(|| "00".to_string(), |v| v.to_abap_string());
                let ds = format!(
                    "{:04}{:02}{:02}",
                    y.trim().parse::<i32>().unwrap_or(2026),
                    mo.trim().parse::<u32>().unwrap_or(1),
                    d.trim().parse::<u32>().unwrap_or(1)
                );
                let ts = format!(
                    "{:02}{:02}{:02}",
                    h.trim().parse::<u32>().unwrap_or(0),
                    mi.trim().parse::<u32>().unwrap_or(0),
                    s.trim().parse::<u32>().unwrap_or(0)
                );
                Ok(self.make_xco_moment(&ds, &ts))
            }
            ("XCO_CP_TIME", "UNIX_TIMESTAMP") => {
                let secs = self
                    .eval_xco_named_or_pos(args, &["IV_VALUE", "VALUE"], 0, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or_else(|| dats_tims_to_unix_secs(&self.sy.datum, &self.sy.uzeit));
                let mut attrs = HashMap::new();
                attrs.insert("VALUE".into(), AbapValue::Int8(secs));
                Ok(self.make_xco_obj("XCO_CP_UNIX_TIMESTAMP", attrs))
            }
            ("XCO_CP_TIME", "INTERVAL") => {
                let lo = self
                    .eval_xco_named_or_pos(args, &["IO_LOWER_BOUND", "IV_LOWER_BOUND"], 0, loc)?
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let hi = self
                    .eval_xco_named_or_pos(args, &["IO_UPPER_BOUND", "IV_UPPER_BOUND"], 1, loc)?
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let mut attrs = HashMap::new();
                attrs.insert("LOWER_BOUND".into(), lo);
                attrs.insert("UPPER_BOUND".into(), hi);
                Ok(self.make_xco_obj("XCO_CP_TIME_INTERVAL", attrs))
            }
            ("XCO_CP_TIME_INTERVAL", "CONTAINS") => {
                let probe = self
                    .eval_xco_named_or_pos(args, &["IO_VALUE", "IV_VALUE"], 0, loc)?
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let lo = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "LOWER_BOUND"))
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let hi = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "UPPER_BOUND"))
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let pv = self.extract_comparable_time_key(&probe);
                let lv = self.extract_comparable_time_key(&lo);
                let hv = self.extract_comparable_time_key(&hi);
                Ok(AbapValue::Bool(pv >= lv && pv <= hv))
            }
            ("XCO_CP_UNIX_TIMESTAMP", "GET_MOMENT") => {
                let secs = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "VALUE"))
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0);
                let (d, t) = unix_secs_to_dats_tims(secs);
                Ok(self.make_xco_moment(&d, &t))
            }
            ("XCO_CP_DATE", "AS") => {
                let fmt = self
                    .eval_xco_named_or_pos(args, &["IO_FORMAT", "FORMAT"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                let raw = normalize_dats(&cur_val(self, "VALUE"));
                let out = match fmt.as_str() {
                    "ISO_8601_BASIC" | "ABAP" => raw,
                    _ => format!("{}-{}-{}", &raw[0..4], &raw[4..6], &raw[6..8]),
                };
                Ok(AbapValue::Str(Rc::from(out)))
            }
            ("XCO_CP_DATE", "ADD") | ("XCO_CP_DATE", "SUBTRACT") => {
                let sign = if m_up == "SUBTRACT" { -1 } else { 1 };
                let dy = self
                    .eval_xco_named_or_pos(args, &["IV_YEAR"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let dm = self
                    .eval_xco_named_or_pos(args, &["IV_MONTH"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let dd = self
                    .eval_xco_named_or_pos(args, &["IV_DAY"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let next = shift_dats(&cur_val(self, "VALUE"), dy as i32, dm as i32, dd as i32);
                Ok(self.make_xco_date(&next))
            }
            ("XCO_CP_DATE", "OVERWRITE") => {
                let cur = normalize_dats(&cur_val(self, "VALUE"));
                let y = self
                    .eval_xco_named_or_pos(args, &["IV_YEAR"], 99, loc)?
                    .map_or_else(|| cur[0..4].to_string(), |v| v.to_abap_string());
                let m = self
                    .eval_xco_named_or_pos(args, &["IV_MONTH"], 99, loc)?
                    .map_or_else(|| cur[4..6].to_string(), |v| v.to_abap_string());
                let d = self
                    .eval_xco_named_or_pos(args, &["IV_DAY"], 99, loc)?
                    .map_or_else(|| cur[6..8].to_string(), |v| v.to_abap_string());
                let next = format!(
                    "{:04}{:02}{:02}",
                    y.trim().parse::<i32>().unwrap_or(2026),
                    m.trim().parse::<u32>().unwrap_or(1),
                    d.trim().parse::<u32>().unwrap_or(1)
                );
                Ok(self.make_xco_date(&next))
            }
            ("XCO_CP_TIME", "AS") => {
                let fmt = self
                    .eval_xco_named_or_pos(args, &["IO_FORMAT", "FORMAT"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                let raw = normalize_tims(&cur_val(self, "VALUE"));
                let out = match fmt.as_str() {
                    "ISO_8601_BASIC" | "ABAP" => raw,
                    _ => format!("{}:{}:{}", &raw[0..2], &raw[2..4], &raw[4..6]),
                };
                Ok(AbapValue::Str(Rc::from(out)))
            }
            ("XCO_CP_TIME", "ADD") | ("XCO_CP_TIME", "SUBTRACT") => {
                let sign = if m_up == "SUBTRACT" { -1 } else { 1 };
                let dh = self
                    .eval_xco_named_or_pos(args, &["IV_HOUR"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let dmi = self
                    .eval_xco_named_or_pos(args, &["IV_MINUTE"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let ds = self
                    .eval_xco_named_or_pos(args, &["IV_SECOND"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let next = shift_tims(&cur_val(self, "VALUE"), dh * 3600 + dmi * 60 + ds);
                Ok(self.make_xco_time(&next))
            }
            ("XCO_CP_TIME", "OVERWRITE") => {
                let cur = normalize_tims(&cur_val(self, "VALUE"));
                let h = self
                    .eval_xco_named_or_pos(args, &["IV_HOUR"], 99, loc)?
                    .map_or_else(|| cur[0..2].to_string(), |v| v.to_abap_string());
                let mi = self
                    .eval_xco_named_or_pos(args, &["IV_MINUTE"], 99, loc)?
                    .map_or_else(|| cur[2..4].to_string(), |v| v.to_abap_string());
                let s = self
                    .eval_xco_named_or_pos(args, &["IV_SECOND"], 99, loc)?
                    .map_or_else(|| cur[4..6].to_string(), |v| v.to_abap_string());
                let next = format!(
                    "{:02}{:02}{:02}",
                    h.trim().parse::<u32>().unwrap_or(0) % 24,
                    mi.trim().parse::<u32>().unwrap_or(0) % 60,
                    s.trim().parse::<u32>().unwrap_or(0) % 60
                );
                Ok(self.make_xco_time(&next))
            }
            ("XCO_CP_MOMENT", "GET_DATE") => {
                let d = cur_val(self, "__DATE");
                Ok(self.make_xco_date(&d))
            }
            ("XCO_CP_MOMENT", "GET_TIME") => {
                let t = cur_val(self, "__TIME");
                Ok(self.make_xco_time(&t))
            }
            ("XCO_CP_MOMENT", "GET_UNIX_TIMESTAMP") => {
                let secs =
                    dats_tims_to_unix_secs(&cur_val(self, "__DATE"), &cur_val(self, "__TIME"));
                let mut attrs = HashMap::new();
                attrs.insert("VALUE".into(), AbapValue::Int8(secs));
                Ok(self.make_xco_obj("XCO_CP_UNIX_TIMESTAMP", attrs))
            }
            ("XCO_CP_MOMENT", "AS") => {
                let fmt = self
                    .eval_xco_named_or_pos(args, &["IO_FORMAT", "FORMAT"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                let d = normalize_dats(&cur_val(self, "__DATE"));
                let t = normalize_tims(&cur_val(self, "__TIME"));
                let out = match fmt.as_str() {
                    "ISO_8601_BASIC" => format!("{d}T{t}"),
                    "ABAP" => format!("{d}{t}"),
                    _ => format!(
                        "{}-{}-{}T{}:{}:{}",
                        &d[0..4],
                        &d[4..6],
                        &d[6..8],
                        &t[0..2],
                        &t[2..4],
                        &t[4..6]
                    ),
                };
                Ok(AbapValue::Str(Rc::from(out)))
            }
            ("XCO_CP_MOMENT", "ADD") | ("XCO_CP_MOMENT", "SUBTRACT") => {
                let sign = if m_up == "SUBTRACT" { -1 } else { 1 };
                let dy = self
                    .eval_xco_named_or_pos(args, &["IV_YEAR"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let dm = self
                    .eval_xco_named_or_pos(args, &["IV_MONTH"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let dd = self
                    .eval_xco_named_or_pos(args, &["IV_DAY"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let dh = self
                    .eval_xco_named_or_pos(args, &["IV_HOUR"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let dmi = self
                    .eval_xco_named_or_pos(args, &["IV_MINUTE"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let ds = self
                    .eval_xco_named_or_pos(args, &["IV_SECOND"], 99, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    * sign;
                let base_d = shift_dats(&cur_val(self, "__DATE"), dy as i32, dm as i32, dd as i32);
                let total_secs = dats_tims_to_unix_secs(&base_d, &cur_val(self, "__TIME"))
                    + dh * 3600
                    + dmi * 60
                    + ds;
                let (nd, nt) = unix_secs_to_dats_tims(total_secs);
                Ok(self.make_xco_moment(&nd, &nt))
            }

            // ── 6. XCO_CP_JSON (Data, Fluent Builder, Transformations, Path) ─
            ("XCO_CP_JSON_DATA_FACTORY", "FROM_ABAP") => {
                let data = self
                    .eval_xco_named_or_pos(args, &["IA_DATA", "DATA"], 0, loc)?
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let mut attrs = HashMap::new();
                attrs.insert("__DATA".into(), data);
                attrs.insert("__TRANSFORMS".into(), AbapValue::Str(Rc::from("")));
                Ok(self.make_xco_obj("XCO_CP_JSON_BUILDER", attrs))
            }
            ("XCO_CP_JSON_DATA_FACTORY", "FROM_STRING") => {
                let s = self
                    .eval_xco_named_or_pos(args, &["IV_STRING", "VALUE"], 0, loc)?
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("{}")));
                let mut attrs = HashMap::new();
                attrs.insert("__JSON_STR".into(), s);
                attrs.insert("__TRANSFORMS".into(), AbapValue::Str(Rc::from("")));
                Ok(self.make_xco_obj("XCO_CP_JSON_BUILDER", attrs))
            }
            ("XCO_CP_JSON_DATA_FACTORY", "BUILDER") => {
                let mut attrs = HashMap::new();
                attrs.insert("__OPS".into(), AbapValue::Str(Rc::from("[]")));
                Ok(self.make_xco_obj("XCO_CP_JSON_DOCUMENT_BUILDER", attrs))
            }
            (
                "XCO_CP_JSON_DOCUMENT_BUILDER",
                "BEGIN_OBJECT" | "END_OBJECT" | "BEGIN_ARRAY" | "END_ARRAY" | "ADD_MEMBER"
                | "ADD_STRING" | "ADD_NUMBER" | "ADD_BOOLEAN" | "ADD_NULL",
            ) => {
                if let Some(id) = me_id {
                    let mut ops: Vec<serde_json::Value> =
                        serde_json::from_str(&cur_val(self, "__OPS")).unwrap_or_default();
                    let arg_v = args
                        .first()
                        .map(|a| self.eval_expr(&a.expr, None, loc))
                        .transpose()?;
                    let entry = match m_up {
                        "BEGIN_OBJECT" => serde_json::json!({ "op": "bo" }),
                        "END_OBJECT" => serde_json::json!({ "op": "eo" }),
                        "BEGIN_ARRAY" => serde_json::json!({ "op": "ba" }),
                        "END_ARRAY" => serde_json::json!({ "op": "ea" }),
                        "ADD_MEMBER" => serde_json::json!({
                            "op": "key",
                            "v": arg_v.map_or_else(String::new, |v| v.to_abap_string())
                        }),
                        "ADD_STRING" => serde_json::json!({
                            "op": "str",
                            "v": arg_v.map_or_else(String::new, |v| v.to_abap_string())
                        }),
                        "ADD_NUMBER" => {
                            let n = arg_v.as_ref().and_then(|v| v.to_f64().ok()).unwrap_or(0.0);
                            serde_json::json!({ "op": "num", "v": n })
                        }
                        "ADD_BOOLEAN" => {
                            let b = arg_v.as_ref().is_some_and(|v| !v.is_initial());
                            serde_json::json!({ "op": "bool", "v": b })
                        }
                        _ => serde_json::json!({ "op": "null" }),
                    };
                    ops.push(entry);
                    let encoded = serde_json::to_string(&ops).unwrap_or_else(|_| "[]".into());
                    self.set_stdlib_attr(id, "__OPS", AbapValue::Str(Rc::from(encoded)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_JSON_DOCUMENT_BUILDER".into(),
                    target: me_id,
                })
            }
            ("XCO_CP_JSON_DOCUMENT_BUILDER", "GET_DATA") => {
                let ops: Vec<serde_json::Value> =
                    serde_json::from_str(&cur_val(self, "__OPS")).unwrap_or_default();
                let built = build_json_from_ops(&ops);
                let json_s = serde_json::to_string(&built).unwrap_or_else(|_| "null".into());
                let mut attrs = HashMap::new();
                attrs.insert("__JSON_STR".into(), AbapValue::Str(Rc::from(json_s)));
                attrs.insert("__TRANSFORMS".into(), AbapValue::Str(Rc::from("")));
                Ok(self.make_xco_obj("XCO_CP_JSON_BUILDER", attrs))
            }
            ("XCO_CP_JSON_BUILDER", "APPLY") => {
                let mut tnames = Vec::new();
                if let Some(arg) = args.first() {
                    let v = self.eval_expr(&arg.expr, None, loc)?;
                    match v {
                        AbapValue::Table(t) => {
                            for r in &t.rows {
                                let s = r.to_abap_string().trim().to_ascii_uppercase();
                                if !s.is_empty() {
                                    tnames.push(s);
                                }
                            }
                        }
                        other => {
                            let s = other.to_abap_string().trim().to_ascii_uppercase();
                            if !s.is_empty() {
                                tnames.push(s);
                            }
                        }
                    }
                }
                if tnames.is_empty() {
                    tnames.push("UNDERSCORE_TO_CAMEL_CASE".into());
                }
                if let Some(id) = me_id {
                    let prev = cur_val(self, "__TRANSFORMS");
                    let merged = if prev.is_empty() {
                        tnames.join(",")
                    } else {
                        format!("{prev},{}", tnames.join(","))
                    };
                    self.set_stdlib_attr(id, "__TRANSFORMS", AbapValue::Str(Rc::from(merged)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_JSON_BUILDER".into(),
                    target: me_id,
                })
            }
            ("XCO_CP_JSON_BUILDER", "TO_STRING") => {
                let jv = self.materialize_xco_json(me_id);
                let out = serde_json::to_string(&jv).unwrap_or_else(|_| "null".into());
                Ok(AbapValue::Str(Rc::from(out)))
            }
            ("XCO_CP_JSON_BUILDER", "GET") | ("XCO_CP_JSON_BUILDER", "GET_MEMBER") => {
                let path = self
                    .eval_xco_named_or_pos(args, &["IV_PATH", "IV_NAME", "IV_MEMBER"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let jv = self.materialize_xco_json(me_id);
                let mut cur = &jv;
                for seg in path.split(['.', '/']).filter(|s| !s.is_empty()) {
                    if let Ok(idx) = seg.parse::<usize>()
                        && let Some(el) = cur.get(idx)
                    {
                        cur = el;
                    } else if let Some(el) = cur.get(seg) {
                        cur = el;
                    } else if let Some(obj) = cur.as_object()
                        && let Some((_, el)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(seg))
                    {
                        cur = el;
                    } else {
                        cur = &serde_json::Value::Null;
                        break;
                    }
                }
                let out = match cur {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Null => String::new(),
                    other => serde_json::to_string(other).unwrap_or_default(),
                };
                Ok(AbapValue::Str(Rc::from(out)))
            }
            ("XCO_CP_JSON_BUILDER", "GET_MEMBERS") => {
                let jv = self.materialize_xco_json(me_id);
                let rows: Vec<AbapValue> = jv
                    .as_object()
                    .map(|m| {
                        m.keys()
                            .map(|k| AbapValue::Str(Rc::from(k.as_str())))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(AbapValue::Table(Rc::new(ItabData::from_rows(
                    string_table_type(),
                    rows,
                ))))
            }
            ("XCO_CP_JSON_BUILDER", "WRITE_TO") => {
                let jv = self.materialize_xco_json(me_id);
                if let Some(first) = args.first() {
                    let target_var = match &first.expr {
                        HirExpr::Var(v) => Some(v.clone()),
                        HirExpr::ConstructorRef { expr: inner, .. }
                        | HirExpr::ConstructorConv { expr: inner, .. } => match inner.as_ref() {
                            HirExpr::Var(v) => Some(v.clone()),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(vname) = target_var {
                        let place = HirPlace::Ident {
                            name: vname,
                            inline_decl: false,
                            is_final: false,
                        };
                        let existing = self.read_place(&place, loc)?;
                        let populated = json_to_abap_value(&jv, &existing.abap_type());
                        self.write_place(&place, AssignOp::Assign, populated, loc)?;
                    }
                }
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_JSON_BUILDER".into(),
                    target: me_id,
                })
            }

            // ── 7. XCO_CP_REGULAR_EXPRESSION / HASH / LANGUAGE ───────────────
            ("XCO_CP_REGEX_ENGINE_FACTORY", "PCRE") => Ok(AbapValue::Str(Rc::from("PCRE"))),
            ("XCO_CP_REGEX_ENGINE_FACTORY", "POSIX") => Ok(AbapValue::Str(Rc::from("POSIX"))),
            ("XCO_CP_HASH", "STRING") => {
                let s = self
                    .eval_xco_named_or_pos(args, &["IV_VALUE", "VALUE"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let mut attrs = HashMap::new();
                attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(s)));
                Ok(self.make_xco_obj("XCO_CP_HASH_INPUT", attrs))
            }
            ("XCO_CP_HASH_INPUT", "AS") => {
                let algo = self
                    .eval_xco_named_or_pos(args, &["IO_ALGORITHM", "ALGORITHM"], 0, loc)?
                    .map_or_else(
                        || "SHA256".to_string(),
                        |v| v.to_abap_string().trim().to_ascii_uppercase(),
                    );
                let data = cur_val(self, "VALUE").into_bytes();
                let hex = match algo.as_str() {
                    "SHA1" => encode_hex_upper(&sha1(&data)),
                    "SHA512" => encode_hex_upper(&sha512(&data)),
                    "MD5" => encode_hex_upper(&md5(&data)),
                    _ => encode_hex_upper(&sha256(&data)),
                };
                Ok(AbapValue::Str(Rc::from(hex)))
            }
            ("XCO_CP_LANGUAGE", "LANGUAGE") => {
                let l = self
                    .eval_xco_named_or_pos(args, &["IV_VALUE", "VALUE"], 0, loc)?
                    .map_or_else(|| self.sy.langu.clone(), |v| v.to_abap_string());
                Ok(self.make_xco_language(&l))
            }
            ("XCO_CP_LANGUAGE_OBJ", "AS") => {
                let fmt = self
                    .eval_xco_named_or_pos(args, &["IO_FORMAT", "FORMAT"], 0, loc)?
                    .map_or_else(
                        || "ISO_639".to_string(),
                        |v| v.to_abap_string().trim().to_ascii_uppercase(),
                    );
                let raw = cur_val(self, "VALUE").trim().to_ascii_uppercase();
                let out = if fmt == "ABAP" {
                    raw
                } else {
                    abap_langu_to_iso639(&raw).to_string()
                };
                Ok(AbapValue::Str(Rc::from(out)))
            }

            // ── 8. XCO_CP_ABAP / ABAP_DICTIONARY / CDS / REPOSITORY ──────────
            ("XCO_CP_ABAP", "CLASS") => {
                let name = self
                    .eval_xco_named_or_pos(args, &["IV_NAME", "NAME"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                Ok(self.make_xco_abap_class(&name))
            }
            ("XCO_CP_ABAP", "INTERFACE") => {
                let name = self
                    .eval_xco_named_or_pos(args, &["IV_NAME", "NAME"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                Ok(self.make_xco_abap_interface(&name))
            }
            ("XCO_CP_ABAP_CLASS", "EXISTS") => {
                let name = cur_val(self, "NAME");
                Ok(AbapValue::Bool(self.program.classes.contains_key(&name)))
            }
            ("XCO_CP_ABAP_CLASS", "GET_NAME")
            | ("XCO_CP_ABAP_INTERFACE", "GET_NAME")
            | ("XCO_CP_DDIC_TABLE", "GET_NAME")
            | ("XCO_CP_DDIC_TYPE", "GET_NAME")
            | ("XCO_CP_CDS_ENTITY", "GET_NAME")
            | ("XCO_CP_CDS_BDEF", "GET_NAME")
            | ("XCO_CP_CDS_SRVD", "GET_NAME")
            | ("XCO_CP_META_ITEM", "GET_NAME") => {
                Ok(AbapValue::Str(Rc::from(cur_val(self, "NAME"))))
            }
            ("XCO_CP_ABAP_CLASS_DEF", "CONTENT") => {
                let name = cur_val(self, "NAME");
                let mut attrs = HashMap::new();
                attrs.insert("NAME".into(), AbapValue::Str(Rc::from(name)));
                Ok(self.make_xco_obj("XCO_CP_ABAP_CLASS_CONTENT", attrs))
            }
            ("XCO_CP_ABAP_CLASS_CONTENT", "GET") => {
                let name = cur_val(self, "NAME");
                let (sup, is_abs, intfs) = self
                    .program
                    .classes
                    .get(&name)
                    .map(|c| {
                        (
                            c.superclass.clone().unwrap_or_default(),
                            c.is_abstract,
                            c.interfaces.clone(),
                        )
                    })
                    .unwrap_or_default();
                let st = Rc::new(StructType {
                    name: Some("XCO_ABAP_CLASS_CONTENT".into()),
                    fields: vec![
                        StructField {
                            name: "SUPERCLASS".into(),
                            ty: AbapType::String,
                        },
                        StructField {
                            name: "IS_ABSTRACT".into(),
                            ty: AbapType::Bool,
                        },
                        StructField {
                            name: "INTERFACES".into(),
                            ty: AbapType::Table(string_table_type()),
                        },
                    ],
                });
                let intf_rows = intfs
                    .into_iter()
                    .map(|i| AbapValue::Str(Rc::from(i)))
                    .collect();
                Ok(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![
                        AbapValue::Str(Rc::from(sup)),
                        AbapValue::Bool(is_abs),
                        AbapValue::Table(Rc::new(ItabData::from_rows(
                            string_table_type(),
                            intf_rows,
                        ))),
                    ],
                })))
            }
            ("XCO_CP_ABAP_INTERFACE", "EXISTS") => {
                let name = cur_val(self, "NAME");
                Ok(AbapValue::Bool(self.program.interfaces.contains_key(&name)))
            }
            ("XCO_CP_META_LIST", "GET") => {
                let rows = match me_id.and_then(|id| self.get_stdlib_attr(id, "__ITEMS")) {
                    Some(v) => v,
                    None => AbapValue::Table(Rc::new(ItabData::new(string_table_type()))),
                };
                Ok(rows)
            }
            ("XCO_CP_ABAP_DICTIONARY", "DATABASE_TABLE") => {
                let name = self
                    .eval_xco_named_or_pos(args, &["IV_NAME", "NAME"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                Ok(self.make_xco_ddic_table(&name))
            }
            ("XCO_CP_DDIC_TABLE", "EXISTS") => {
                let name = cur_val(self, "NAME");
                Ok(AbapValue::Bool(self.db.get_table(&name).is_some()))
            }
            ("XCO_CP_DDIC_TABLE", "FIELD") => {
                let tname = cur_val(self, "NAME");
                let fname = self
                    .eval_xco_named_or_pos(args, &["IV_NAME", "NAME"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                let fty = self.db.get_table(&tname).and_then(|t| {
                    t.schema
                        .row_type
                        .fields
                        .iter()
                        .find(|f| f.name.eq_ignore_ascii_case(&fname))
                        .map(|f| f.ty.label())
                });
                let mut attrs = HashMap::new();
                attrs.insert("NAME".into(), AbapValue::Str(Rc::from(fname)));
                attrs.insert("__EXISTS".into(), AbapValue::Bool(fty.is_some()));
                attrs.insert(
                    "__TYPE".into(),
                    AbapValue::Str(Rc::from(fty.unwrap_or_default())),
                );
                Ok(self.make_xco_obj("XCO_CP_DDIC_FIELD", attrs))
            }
            ("XCO_CP_DDIC_FIELD", "EXISTS") => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "__EXISTS"))
                .unwrap_or(AbapValue::Bool(false))),
            ("XCO_CP_DDIC_FIELD", "GET_TYPE") => {
                Ok(AbapValue::Str(Rc::from(cur_val(self, "__TYPE"))))
            }
            ("XCO_CP_ABAP_DICTIONARY", "STRUCTURE" | "DATA_ELEMENT" | "DOMAIN") => {
                let name = self
                    .eval_xco_named_or_pos(args, &["IV_NAME", "NAME"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                let exists = self.program.global_types.contains_key(&name);
                let mut attrs = HashMap::new();
                attrs.insert("NAME".into(), AbapValue::Str(Rc::from(name)));
                attrs.insert("__EXISTS".into(), AbapValue::Bool(exists));
                Ok(self.make_xco_obj("XCO_CP_DDIC_TYPE", attrs))
            }
            ("XCO_CP_DDIC_TYPE", "EXISTS") => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "__EXISTS"))
                .unwrap_or(AbapValue::Bool(false))),
            ("XCO_CP_CDS", "VIEW_ENTITY") => {
                let name = self
                    .eval_xco_named_or_pos(args, &["IV_NAME", "NAME"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                Ok(self.make_xco_cds_view(&name))
            }
            ("XCO_CP_CDS_ENTITY", "EXISTS") => {
                let name = cur_val(self, "NAME");
                Ok(AbapValue::Bool(self.program.cds_views.contains_key(&name)))
            }
            ("XCO_CP_CDS", "BEHAVIOR_DEFINITION") => {
                let name = self
                    .eval_xco_named_or_pos(args, &["IV_NAME", "NAME"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                let exists = self.program.bdefs.contains_key(&name);
                let mut attrs = HashMap::new();
                attrs.insert("NAME".into(), AbapValue::Str(Rc::from(name)));
                attrs.insert("__EXISTS".into(), AbapValue::Bool(exists));
                Ok(self.make_xco_obj("XCO_CP_CDS_BDEF", attrs))
            }
            ("XCO_CP_CDS_BDEF", "EXISTS") => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "__EXISTS"))
                .unwrap_or(AbapValue::Bool(false))),
            ("XCO_CP_CDS", "SERVICE_DEFINITION") => {
                let name = self
                    .eval_xco_named_or_pos(args, &["IV_NAME", "NAME"], 0, loc)?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                let exists = self.program.services.contains_key(&name);
                let mut attrs = HashMap::new();
                attrs.insert("NAME".into(), AbapValue::Str(Rc::from(name)));
                attrs.insert("__EXISTS".into(), AbapValue::Bool(exists));
                Ok(self.make_xco_obj("XCO_CP_CDS_SRVD", attrs))
            }
            ("XCO_CP_CDS_SRVD", "EXISTS") => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "__EXISTS"))
                .unwrap_or(AbapValue::Bool(false))),
            ("XCO_CP_ABAP_REPO_ALL", "IN") => Ok(AbapValue::ObjRef {
                class_name: "XCO_CP_ABAP_REPO_ALL".into(),
                target: me_id,
            }),
            ("XCO_CP_ABAP_REPO_ALL", "GET") => {
                let kind = cur_val(self, "__KIND");
                let names: Vec<String> = match kind.as_str() {
                    "CLAS" => {
                        let mut v: Vec<String> = self
                            .program
                            .classes
                            .keys()
                            .filter(|k| !k.starts_with("__"))
                            .cloned()
                            .collect();
                        v.sort();
                        v
                    }
                    "INTF" => {
                        let mut v: Vec<String> = self.program.interfaces.keys().cloned().collect();
                        v.sort();
                        v
                    }
                    "DDLS" => {
                        let mut v: Vec<String> = self.program.cds_views.keys().cloned().collect();
                        v.sort();
                        v
                    }
                    "TABL" => {
                        let mut v: Vec<String> = self.db.tables.keys().cloned().collect();
                        v.sort();
                        v
                    }
                    "BDEF" => {
                        let mut v: Vec<String> = self.program.bdefs.keys().cloned().collect();
                        v.sort();
                        v
                    }
                    "SRVD" => {
                        let mut v: Vec<String> = self.program.services.keys().cloned().collect();
                        v.sort();
                        v
                    }
                    _ => Vec::new(),
                };
                Ok(self.make_meta_name_table(&names))
            }

            // ── 9. XCO_CP_BAL (Application Log) ──────────────────────────────
            ("XCO_CP_BAL_FOR", "DATABASE") => {
                let log_factory = self.make_xco_obj("XCO_CP_BAL_LOG_FACTORY", HashMap::new());
                let mut attrs = HashMap::new();
                attrs.insert("LOG".into(), log_factory);
                Ok(self.make_xco_obj("XCO_CP_BAL_DB", attrs))
            }
            ("XCO_CP_BAL_LOG_FACTORY", "CREATE") => {
                let handle = encode_hex_upper(&self.next_deterministic_uuid_bytes());
                let mut attrs = HashMap::new();
                attrs.insert("HANDLE".into(), AbapValue::Str(Rc::from(handle)));
                attrs.insert(
                    "__MSGS".into(),
                    AbapValue::Table(Rc::new(ItabData::new(string_table_type()))),
                );
                Ok(self.make_xco_obj("XCO_CP_BAL_LOG", attrs))
            }
            ("XCO_CP_BAL_LOG", "GET_HANDLE") => {
                Ok(AbapValue::Str(Rc::from(cur_val(self, "HANDLE"))))
            }
            ("XCO_CP_BAL_LOG", "ADD_FREE_TEXT") => {
                let text = self
                    .eval_xco_named_or_pos(args, &["IV_TEXT", "VALUE"], 0, loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let ty = self
                    .eval_xco_named_or_pos(args, &["IV_TYPE", "IV_MSGTY"], 1, loc)?
                    .map_or_else(|| "I".to_string(), |v| v.to_abap_string());
                let line = format!("[{ty}] {text}");
                if let Some(id) = me_id {
                    self.push_xco_table_string(id, "__MSGS", line);
                }
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_BAL_LOG".into(),
                    target: me_id,
                })
            }
            ("XCO_CP_BAL_LOG", "ADD_MESSAGE") => {
                let msg_v = self
                    .eval_xco_named_or_pos(args, &["IO_MESSAGE", "IS_MESSAGE"], 0, loc)?
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let line = match msg_v {
                    AbapValue::ObjRef {
                        target: Some(oid), ..
                    } => self
                        .get_stdlib_attr(oid, "__TEXT")
                        .map_or_else(String::new, |v| v.to_abap_string()),
                    other => other.to_abap_string(),
                };
                if let Some(id) = me_id {
                    self.push_xco_table_string(id, "__MSGS", line);
                }
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_BAL_LOG".into(),
                    target: me_id,
                })
            }
            ("XCO_CP_BAL_LOG", "GET_MESSAGES") => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "__MSGS"))
                .unwrap_or_else(|| AbapValue::Table(Rc::new(ItabData::new(string_table_type()))))),

            // ── 10. XCO_CP_XLSX (Lightweight In-Memory Spreadsheet) ──────────
            ("XCO_CP_XLSX_DOC_FACTORY", "EMPTY") => {
                let mut attrs = HashMap::new();
                attrs.insert("__ROWS_JSON".into(), AbapValue::Str(Rc::from("[]")));
                Ok(self.make_xco_obj("XCO_CP_XLSX_DOCUMENT", attrs))
            }
            ("XCO_CP_XLSX_DOC_FACTORY", "FOR_FILE_CONTENT") => {
                let raw = match self.eval_xco_named_or_pos(
                    args,
                    &["IV_FILE_CONTENT", "VALUE"],
                    0,
                    loc,
                )? {
                    Some(AbapValue::XString(b)) => b,
                    Some(v) => v.to_abap_string().into_bytes(),
                    None => Vec::new(),
                };
                let rows_json = String::from_utf8(raw).unwrap_or_else(|_| "[]".into());
                let mut attrs = HashMap::new();
                attrs.insert("__ROWS_JSON".into(), AbapValue::Str(Rc::from(rows_json)));
                Ok(self.make_xco_obj("XCO_CP_XLSX_DOCUMENT", attrs))
            }
            ("XCO_CP_XLSX_DOCUMENT", "WRITE_ACCESS") | ("XCO_CP_XLSX_DOCUMENT", "READ_ACCESS") => {
                let doc_id = me_id.unwrap_or(0);
                let mut attrs = HashMap::new();
                attrs.insert("__DOC_ID".into(), AbapValue::Int8(doc_id as i64));
                Ok(self.make_xco_obj("XCO_CP_XLSX_ACCESS", attrs))
            }
            ("XCO_CP_XLSX_ACCESS", "GET_WORKBOOK") => {
                let doc_id = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__DOC_ID"))
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0);
                let mut ws_fac_attrs = HashMap::new();
                ws_fac_attrs.insert("__DOC_ID".into(), AbapValue::Int8(doc_id));
                let ws_fac = self.make_xco_obj("XCO_CP_XLSX_WS_FACTORY", ws_fac_attrs);
                let mut attrs = HashMap::new();
                attrs.insert("WORKSHEET".into(), ws_fac);
                attrs.insert("__DOC_ID".into(), AbapValue::Int8(doc_id));
                Ok(self.make_xco_obj("XCO_CP_XLSX_WORKBOOK", attrs))
            }
            ("XCO_CP_XLSX_ACCESS", "GET_FILE_CONTENT")
            | ("XCO_CP_XLSX_DOCUMENT", "GET_FILE_CONTENT") => {
                let doc_id = if dyn_up == "XCO_CP_XLSX_DOCUMENT" {
                    me_id
                } else {
                    me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__DOC_ID"))
                        .and_then(|v| v.to_i64().ok())
                        .map(|n| n as HeapId)
                };
                let payload = doc_id
                    .and_then(|id| self.get_stdlib_attr(id, "__ROWS_JSON"))
                    .map_or_else(|| "[]".to_string(), |v| v.to_abap_string());
                Ok(AbapValue::XString(payload.into_bytes()))
            }
            ("XCO_CP_XLSX_WS_FACTORY", "AT_POSITION") | ("XCO_CP_XLSX_WS_FACTORY", "FOR_NAME") => {
                let doc_id = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__DOC_ID"))
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0);
                let mut attrs = HashMap::new();
                attrs.insert("__DOC_ID".into(), AbapValue::Int8(doc_id));
                Ok(self.make_xco_obj("XCO_CP_XLSX_WORKSHEET", attrs))
            }
            ("XCO_CP_XLSX_WORKSHEET", "SELECT") => {
                let doc_id = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__DOC_ID"))
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0);
                let mut attrs = HashMap::new();
                attrs.insert("__DOC_ID".into(), AbapValue::Int8(doc_id));
                Ok(self.make_xco_obj("XCO_CP_XLSX_SELECTION_OBJ", attrs))
            }
            ("XCO_CP_XLSX_SELECTION_OBJ", "ROW_STREAM") => {
                let doc_id = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__DOC_ID"))
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0);
                let mut op_attrs = HashMap::new();
                op_attrs.insert("__DOC_ID".into(), AbapValue::Int8(doc_id));
                let op_obj = self.make_xco_obj("XCO_CP_XLSX_ROW_OP_FACTORY", op_attrs);
                let mut attrs = HashMap::new();
                attrs.insert("OPERATION".into(), op_obj);
                attrs.insert("__DOC_ID".into(), AbapValue::Int8(doc_id));
                Ok(self.make_xco_obj("XCO_CP_XLSX_ROW_STREAM", attrs))
            }
            ("XCO_CP_XLSX_ROW_OP_FACTORY", "WRITE_FROM") => {
                let doc_id = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__DOC_ID"))
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0) as HeapId;
                if let Some(first) = args.first() {
                    let v = self.eval_expr(&first.expr, None, loc)?;
                    let resolved = self.deref_if_data_ref(v);
                    let jv = abap_to_json_value(&resolved, "", false);
                    let json_s = serde_json::to_string(&jv).unwrap_or_else(|_| "[]".into());
                    self.set_stdlib_attr(doc_id, "__ROWS_JSON", AbapValue::Str(Rc::from(json_s)));
                }
                let mut attrs = HashMap::new();
                attrs.insert("__DOC_ID".into(), AbapValue::Int8(doc_id as i64));
                Ok(self.make_xco_obj("XCO_CP_XLSX_ROW_OP", attrs))
            }
            ("XCO_CP_XLSX_ROW_OP_FACTORY", "WRITE_TO") => {
                let doc_id = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__DOC_ID"))
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0) as HeapId;
                let json_s = self
                    .get_stdlib_attr(doc_id, "__ROWS_JSON")
                    .map_or_else(|| "[]".to_string(), |v| v.to_abap_string());
                if let Some(first) = args.first() {
                    let target_var = match &first.expr {
                        HirExpr::Var(v) => Some(v.clone()),
                        HirExpr::ConstructorRef { expr: inner, .. } => match inner.as_ref() {
                            HirExpr::Var(v) => Some(v.clone()),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(vname) = target_var
                        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&json_s)
                    {
                        let place = HirPlace::Ident {
                            name: vname,
                            inline_decl: false,
                            is_final: false,
                        };
                        let existing = self.read_place(&place, loc)?;
                        let populated = json_to_abap_value(&parsed, &existing.abap_type());
                        self.write_place(&place, AssignOp::Assign, populated, loc)?;
                    }
                }
                let mut attrs = HashMap::new();
                attrs.insert("__DOC_ID".into(), AbapValue::Int8(doc_id as i64));
                Ok(self.make_xco_obj("XCO_CP_XLSX_ROW_OP", attrs))
            }
            ("XCO_CP_XLSX_ROW_OP", "SET_VALUE_TRANSFORMATION" | "EXECUTE")
            | ("XCO_CP_XLSX_PATTERN_BUILDER", "SIMPLE_FROM_TO" | "GET_PATTERN") => {
                Ok(AbapValue::ObjRef {
                    class_name: dyn_up.to_string(),
                    target: me_id,
                })
            }

            // ── 11. XCO_CP_CALL_STACK ────────────────────────────────────────
            ("XCO_CP_CALL_STACK", "CURRENT") => {
                let lines: Vec<String> = self
                    .frames
                    .iter()
                    .rev()
                    .map(|f| format!("{}=>{}", f.class_name, f.method_name))
                    .collect();
                Ok(self.make_xco_call_stack(lines))
            }
            ("XCO_CP_CALL_STACK_FROM", "POSITION") => {
                let pos = self
                    .eval_xco_named_or_pos(args, &["IV_POSITION"], 0, loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                let lines: Vec<String> = self
                    .read_xco_strings_attr(me_id, "__LINES")
                    .into_iter()
                    .skip(pos - 1)
                    .collect();
                Ok(self.make_xco_call_stack(lines))
            }
            ("XCO_CP_CALL_STACK_OBJ", "AS_TEXT") => {
                let text = self.read_xco_strings_attr(me_id, "__LINES").join("\n");
                Ok(AbapValue::Str(Rc::from(text)))
            }

            _ => Ok(AbapValue::ObjRef {
                class_name: dyn_up.to_string(),
                target: me_id,
            }),
        }
    }

    fn read_xco_strings(&self, me_id: Option<HeapId>) -> Vec<String> {
        self.read_xco_strings_attr(me_id, "VALUE")
    }

    fn read_xco_strings_attr(&self, me_id: Option<HeapId>, attr: &str) -> Vec<String> {
        match me_id.and_then(|id| self.get_stdlib_attr(id, attr)) {
            Some(AbapValue::Table(t)) => t.rows.iter().map(AbapValue::to_abap_string).collect(),
            _ => Vec::new(),
        }
    }

    fn push_xco_table_string(&mut self, id: HeapId, attr: &str, item: String) {
        let mut rows = match self.get_stdlib_attr(id, attr) {
            Some(AbapValue::Table(t)) => t.rows.clone(),
            _ => Vec::new(),
        };
        rows.push(AbapValue::Str(Rc::from(item)));
        self.set_stdlib_attr(
            id,
            attr,
            AbapValue::Table(Rc::new(ItabData::from_rows(string_table_type(), rows))),
        );
    }

    fn deref_if_data_ref(&self, v: AbapValue) -> AbapValue {
        if let AbapValue::DataRef {
            target: Some(did), ..
        } = &v
        {
            return self.read_data_ref(*did);
        }
        v
    }

    fn make_xco_language(&mut self, langu: &str) -> AbapValue {
        let mut attrs = HashMap::new();
        attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(langu)));
        self.make_xco_obj("XCO_CP_LANGUAGE_OBJ", attrs)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_xco_message(
        &mut self,
        msgty: &str,
        msgid: &str,
        msgno: &str,
        v1: &str,
        v2: &str,
        v3: &str,
        v4: &str,
    ) -> AbapValue {
        let text = self
            .resolve_t100_message(msgid, msgno, &[v1, v2, v3, v4])
            .unwrap_or_else(|| {
                let parts: Vec<&str> = [v1, v2, v3, v4]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect();
                if parts.is_empty() {
                    format!("{msgid} {msgno}")
                } else {
                    format!("{msgid} {msgno}: {}", parts.join(" "))
                }
            });
        let st = Rc::new(StructType {
            name: Some("SYMSG".into()),
            fields: vec![
                StructField {
                    name: "MSGTY".into(),
                    ty: AbapType::Char(1),
                },
                StructField {
                    name: "MSGID".into(),
                    ty: AbapType::Char(20),
                },
                StructField {
                    name: "MSGNO".into(),
                    ty: AbapType::Numc(3),
                },
                StructField {
                    name: "MSGV1".into(),
                    ty: AbapType::Char(50),
                },
                StructField {
                    name: "MSGV2".into(),
                    ty: AbapType::Char(50),
                },
                StructField {
                    name: "MSGV3".into(),
                    ty: AbapType::Char(50),
                },
                StructField {
                    name: "MSGV4".into(),
                    ty: AbapType::Char(50),
                },
            ],
        });
        let symsg = AbapValue::Struct(Box::new(StructValue {
            ty: st,
            fields: vec![
                AbapValue::Str(Rc::from(msgty)),
                AbapValue::Str(Rc::from(msgid)),
                AbapValue::Str(Rc::from(msgno)),
                AbapValue::Str(Rc::from(v1)),
                AbapValue::Str(Rc::from(v2)),
                AbapValue::Str(Rc::from(v3)),
                AbapValue::Str(Rc::from(v4)),
            ],
        }));
        let mut attrs = HashMap::new();
        attrs.insert("VALUE".into(), symsg);
        attrs.insert("__MSGTY".into(), AbapValue::Str(Rc::from(msgty)));
        attrs.insert("__MSGID".into(), AbapValue::Str(Rc::from(msgid)));
        attrs.insert("__MSGNO".into(), AbapValue::Str(Rc::from(msgno)));
        attrs.insert("__MSGV1".into(), AbapValue::Str(Rc::from(v1)));
        attrs.insert("__MSGV2".into(), AbapValue::Str(Rc::from(v2)));
        attrs.insert("__MSGV3".into(), AbapValue::Str(Rc::from(v3)));
        attrs.insert("__MSGV4".into(), AbapValue::Str(Rc::from(v4)));
        attrs.insert("__TEXT".into(), AbapValue::Str(Rc::from(text)));
        self.make_xco_obj("XCO_CP_MESSAGE", attrs)
    }

    fn make_xco_call_stack(&mut self, lines: Vec<String>) -> AbapValue {
        let rows: Vec<AbapValue> = lines
            .into_iter()
            .map(|l| AbapValue::Str(Rc::from(l)))
            .collect();
        let tab = AbapValue::Table(Rc::new(ItabData::from_rows(string_table_type(), rows)));
        let mut from_attrs = HashMap::new();
        from_attrs.insert("__LINES".into(), tab.clone());
        let from_obj = self.make_xco_obj("XCO_CP_CALL_STACK_FROM", from_attrs);
        let mut attrs = HashMap::new();
        attrs.insert("__LINES".into(), tab);
        attrs.insert("FROM".into(), from_obj);
        self.make_xco_obj("XCO_CP_CALL_STACK_OBJ", attrs)
    }

    fn make_meta_name_table(&mut self, names: &[String]) -> AbapValue {
        let rows: Vec<AbapValue> = names
            .iter()
            .map(|n| {
                let mut attrs = HashMap::new();
                attrs.insert("NAME".into(), AbapValue::Str(Rc::from(n.as_str())));
                self.make_xco_obj("XCO_CP_META_ITEM", attrs)
            })
            .collect();
        let tt = Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::ObjRef("XCO_CP_META_ITEM".into()),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        });
        AbapValue::Table(Rc::new(ItabData::from_rows(tt, rows)))
    }

    fn make_meta_list_holder(&mut self, names: &[String]) -> AbapValue {
        let items = self.make_meta_name_table(names);
        let mut all_attrs = HashMap::new();
        all_attrs.insert("__ITEMS".into(), items);
        let all_obj = self.make_xco_obj("XCO_CP_META_LIST", all_attrs);
        let mut holder = HashMap::new();
        holder.insert("ALL".into(), all_obj);
        self.make_xco_obj("XCO_CP_META_HOLDER", holder)
    }

    fn make_xco_abap_class(&mut self, name: &str) -> AbapValue {
        let (pub_m, pro_m, pri_m) = if let Some(cls) = self.program.classes.get(name) {
            let mut pu = Vec::new();
            let mut pr = Vec::new();
            let mut pv = Vec::new();
            for m in cls.methods.values() {
                match m.sig.visibility {
                    abap_cloud_hir::Visibility::Public => pu.push(m.sig.name.clone()),
                    abap_cloud_hir::Visibility::Protected => pr.push(m.sig.name.clone()),
                    abap_cloud_hir::Visibility::Private => pv.push(m.sig.name.clone()),
                }
            }
            pu.sort();
            pr.sort();
            pv.sort();
            (pu, pr, pv)
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        let pub_sec = {
            let methods = self.make_meta_list_holder(&pub_m);
            let mut a = HashMap::new();
            a.insert("METHODS".into(), methods);
            self.make_xco_obj("XCO_CP_ABAP_SECTION", a)
        };
        let pro_sec = {
            let methods = self.make_meta_list_holder(&pro_m);
            let mut a = HashMap::new();
            a.insert("METHODS".into(), methods);
            self.make_xco_obj("XCO_CP_ABAP_SECTION", a)
        };
        let pri_sec = {
            let methods = self.make_meta_list_holder(&pri_m);
            let mut a = HashMap::new();
            a.insert("METHODS".into(), methods);
            self.make_xco_obj("XCO_CP_ABAP_SECTION", a)
        };
        let sections = {
            let mut a = HashMap::new();
            a.insert("PUBLIC".into(), pub_sec);
            a.insert("PROTECTED".into(), pro_sec);
            a.insert("PRIVATE".into(), pri_sec);
            self.make_xco_obj("XCO_CP_ABAP_SECTIONS", a)
        };
        let def_obj = {
            let mut a = HashMap::new();
            a.insert("NAME".into(), AbapValue::Str(Rc::from(name)));
            a.insert("SECTION".into(), sections);
            self.make_xco_obj("XCO_CP_ABAP_CLASS_DEF", a)
        };
        let mut attrs = HashMap::new();
        attrs.insert("NAME".into(), AbapValue::Str(Rc::from(name)));
        attrs.insert("DEFINITION".into(), def_obj);
        self.make_xco_obj("XCO_CP_ABAP_CLASS", attrs)
    }

    fn make_xco_abap_interface(&mut self, name: &str) -> AbapValue {
        let mnames: Vec<String> = self
            .program
            .interfaces
            .get(name)
            .map(|i| i.methods.iter().map(|m| m.name.clone()).collect())
            .unwrap_or_default();
        let methods = self.make_meta_list_holder(&mnames);
        let mut attrs = HashMap::new();
        attrs.insert("NAME".into(), AbapValue::Str(Rc::from(name)));
        attrs.insert("METHODS".into(), methods);
        self.make_xco_obj("XCO_CP_ABAP_INTERFACE", attrs)
    }

    fn make_xco_ddic_table(&mut self, name: &str) -> AbapValue {
        let fnames: Vec<String> = self
            .db
            .get_table(name)
            .map(|t| {
                t.schema
                    .row_type
                    .fields
                    .iter()
                    .map(|f| f.name.clone())
                    .collect()
            })
            .unwrap_or_default();
        let fields = self.make_meta_list_holder(&fnames);
        let mut attrs = HashMap::new();
        attrs.insert("NAME".into(), AbapValue::Str(Rc::from(name)));
        attrs.insert("FIELDS".into(), fields);
        self.make_xco_obj("XCO_CP_DDIC_TABLE", attrs)
    }

    fn make_xco_cds_view(&mut self, name: &str) -> AbapValue {
        let fnames: Vec<String> = self
            .program
            .cds_views
            .get(name)
            .map(|v| v.row_type.fields.iter().map(|f| f.name.clone()).collect())
            .unwrap_or_default();
        let fields = self.make_meta_list_holder(&fnames);
        let mut attrs = HashMap::new();
        attrs.insert("NAME".into(), AbapValue::Str(Rc::from(name)));
        attrs.insert("FIELDS".into(), fields);
        self.make_xco_obj("XCO_CP_CDS_ENTITY", attrs)
    }

    fn materialize_xco_json(&self, me_id: Option<HeapId>) -> serde_json::Value {
        let Some(id) = me_id else {
            return serde_json::Value::Null;
        };
        let transforms_raw = self
            .get_stdlib_attr(id, "__TRANSFORMS")
            .map_or_else(String::new, |v| v.to_abap_string());
        let transforms: Vec<&str> = transforms_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        let mut jv = if let Some(raw_s) = self.get_stdlib_attr(id, "__JSON_STR") {
            serde_json::from_str::<serde_json::Value>(&raw_s.to_abap_string())
                .unwrap_or(serde_json::Value::Null)
        } else {
            let data = self
                .get_stdlib_attr(id, "__DATA")
                .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
            abap_to_json_value(&data, "", false)
        };

        for t in transforms {
            jv = apply_xco_json_transform(jv, t);
        }
        jv
    }

    fn extract_comparable_time_key(&self, v: &AbapValue) -> String {
        if let AbapValue::ObjRef {
            target: Some(id), ..
        } = v
            && let Some(val) = self.get_stdlib_attr(*id, "VALUE")
        {
            return val.to_abap_string();
        }
        v.to_abap_string()
    }
}

fn string_table_type() -> Rc<TableType> {
    Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::String,
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    })
}

fn normalize_dats(raw: &str) -> String {
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() >= 8 {
        digits[0..8].to_string()
    } else {
        format!("{digits:0<8}")
    }
}

fn normalize_tims(raw: &str) -> String {
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() >= 6 {
        digits[0..6].to_string()
    } else {
        format!("{digits:0<6}")
    }
}

fn dats_str_to_days(raw: &str) -> i64 {
    let norm = normalize_dats(raw);
    let arr: [u8; 8] = norm.as_bytes()[..8].try_into().unwrap_or(*b"00000000");
    dats_to_abap_int(&arr)
}

fn days_to_dats_str(days: i64) -> String {
    let arr = abap_int_to_dats(days);
    String::from_utf8_lossy(&arr).into_owned()
}

fn shift_dats(raw: &str, dy: i32, dm: i32, dd: i32) -> String {
    let d = normalize_dats(raw);
    let mut y = d[0..4].parse::<i32>().unwrap_or(2026) + dy;
    let mut m = d[4..6].parse::<i32>().unwrap_or(1) + dm;
    let day = d[6..8].parse::<i32>().unwrap_or(1);
    while m > 12 {
        m -= 12;
        y += 1;
    }
    while m < 1 {
        m += 12;
        y -= 1;
    }
    let max_d = days_in_month(y, m as u32) as i32;
    let clamped_day = day.clamp(1, max_d);
    let base = format!("{y:04}{m:02}{clamped_day:02}");
    let abap_int = dats_str_to_days(&base) + i64::from(dd);
    days_to_dats_str(abap_int)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn shift_tims(raw: &str, delta_secs: i64) -> String {
    let t = normalize_tims(raw);
    let h = t[0..2].parse::<i64>().unwrap_or(0);
    let m = t[2..4].parse::<i64>().unwrap_or(0);
    let s = t[4..6].parse::<i64>().unwrap_or(0);
    let total = (h * 3600 + m * 60 + s + delta_secs).rem_euclid(86_400);
    format!(
        "{:02}{:02}{:02}",
        total / 3600,
        (total % 3600) / 60,
        total % 60
    )
}

fn dats_tims_to_unix_secs(dats: &str, tims: &str) -> i64 {
    let epoch_days = dats_to_abap_int(b"19700101");
    let cur_days = dats_str_to_days(dats);
    let t = normalize_tims(tims);
    let h = t[0..2].parse::<i64>().unwrap_or(0);
    let m = t[2..4].parse::<i64>().unwrap_or(0);
    let s = t[4..6].parse::<i64>().unwrap_or(0);
    (cur_days - epoch_days) * 86_400 + h * 3600 + m * 60 + s
}

fn unix_secs_to_dats_tims(secs: i64) -> (String, String) {
    let epoch_days = dats_to_abap_int(b"19700101");
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let dats = days_to_dats_str(epoch_days + days);
    let tims = format!("{:02}{:02}{:02}", rem / 3600, (rem % 3600) / 60, rem % 60);
    (dats, tims)
}

fn decompose_identifier(s: &str, mode: &str) -> Vec<String> {
    match mode {
        "PASCAL_CASE" | "CAMEL_CASE" => {
            let mut parts = Vec::new();
            let mut cur = String::new();
            for ch in s.chars() {
                if ch.is_uppercase() && !cur.is_empty() {
                    parts.push(cur);
                    cur = String::new();
                }
                cur.push(ch);
            }
            if !cur.is_empty() {
                parts.push(cur);
            }
            parts
        }
        _ => s
            .split('_')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
    }
}

fn compose_identifier(parts: &[String], mode: &str) -> String {
    match mode {
        "PASCAL_CASE" => parts
            .iter()
            .map(|p| {
                let mut chars = p.chars();
                match chars.next() {
                    Some(c) => format!("{}{}", c.to_uppercase(), chars.as_str().to_lowercase()),
                    None => String::new(),
                }
            })
            .collect(),
        "CAMEL_CASE" => parts
            .iter()
            .enumerate()
            .map(|(i, p)| {
                if i == 0 {
                    p.to_lowercase()
                } else {
                    let mut chars = p.chars();
                    match chars.next() {
                        Some(c) => {
                            format!("{}{}", c.to_uppercase(), chars.as_str().to_lowercase())
                        }
                        None => String::new(),
                    }
                }
            })
            .collect(),
        _ => parts.join("_"),
    }
}

fn transform_json_key(key: &str, transform: &str) -> String {
    match transform {
        "UNDERSCORE_TO_CAMEL_CASE" | "X" => {
            let parts = decompose_identifier(key, "UNDERSCORE");
            compose_identifier(&parts, "CAMEL_CASE")
        }
        "UNDERSCORE_TO_PASCAL_CASE" => {
            let parts = decompose_identifier(key, "UNDERSCORE");
            compose_identifier(&parts, "PASCAL_CASE")
        }
        "CAMEL_CASE_TO_UNDERSCORE" | "PASCAL_CASE_TO_UNDERSCORE" | "U" => {
            let parts = decompose_identifier(key, "CAMEL_CASE");
            parts
                .into_iter()
                .map(|p| p.to_ascii_uppercase())
                .collect::<Vec<_>>()
                .join("_")
        }
        _ => key.to_string(),
    }
}

fn apply_xco_json_transform(jv: serde_json::Value, transform: &str) -> serde_json::Value {
    match jv {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let nk = transform_json_key(&k, transform);
                out.insert(nk, apply_xco_json_transform(v, transform));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.into_iter()
                .map(|v| apply_xco_json_transform(v, transform))
                .collect(),
        ),
        serde_json::Value::Bool(b) if transform == "BOOLEAN_TO_ABAP_BOOL" => {
            serde_json::Value::String(if b { "X".into() } else { String::new() })
        }
        serde_json::Value::String(s) if transform == "ABAP_BOOL_TO_BOOLEAN" => {
            if s.eq_ignore_ascii_case("X") {
                serde_json::Value::Bool(true)
            } else if s.is_empty() {
                serde_json::Value::Bool(false)
            } else {
                serde_json::Value::String(s)
            }
        }
        other => other,
    }
}

fn build_json_from_ops(ops: &[serde_json::Value]) -> serde_json::Value {
    enum Container {
        Obj(serde_json::Map<String, serde_json::Value>, Option<String>),
        Arr(Vec<serde_json::Value>),
    }
    let mut stack: Vec<Container> = Vec::new();
    let mut root: Option<serde_json::Value> = None;

    let push_val = |stack: &mut Vec<Container>,
                    root: &mut Option<serde_json::Value>,
                    val: serde_json::Value| {
        if let Some(top) = stack.last_mut() {
            match top {
                Container::Obj(map, pending_key) => {
                    let k = pending_key.take().unwrap_or_else(|| "value".into());
                    map.insert(k, val);
                }
                Container::Arr(arr) => arr.push(val),
            }
        } else {
            *root = Some(val);
        }
    };

    for op in ops {
        match op
            .get("op")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
        {
            "bo" => stack.push(Container::Obj(serde_json::Map::new(), None)),
            "eo" => {
                if let Some(Container::Obj(map, _)) = stack.pop() {
                    push_val(&mut stack, &mut root, serde_json::Value::Object(map));
                }
            }
            "ba" => stack.push(Container::Arr(Vec::new())),
            "ea" => {
                if let Some(Container::Arr(arr)) = stack.pop() {
                    push_val(&mut stack, &mut root, serde_json::Value::Array(arr));
                }
            }
            "key" => {
                if let Some(Container::Obj(_, pending)) = stack.last_mut() {
                    *pending = op
                        .get("v")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string);
                }
            }
            "str" => {
                let s = op
                    .get("v")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                push_val(&mut stack, &mut root, serde_json::Value::String(s));
            }
            "num" => {
                let n = op
                    .get("v")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0);
                let val = if n.fract() == 0.0 && n >= i64::MIN as f64 && n <= i64::MAX as f64 {
                    serde_json::Value::Number(serde_json::Number::from(n as i64))
                } else {
                    serde_json::Number::from_f64(n)
                        .map(serde_json::Value::Number)
                        .unwrap_or(serde_json::Value::Null)
                };
                push_val(&mut stack, &mut root, val);
            }
            "bool" => {
                let b = op
                    .get("v")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                push_val(&mut stack, &mut root, serde_json::Value::Bool(b));
            }
            "null" => push_val(&mut stack, &mut root, serde_json::Value::Null),
            _ => {}
        }
    }

    while let Some(c) = stack.pop() {
        let v = match c {
            Container::Obj(m, _) => serde_json::Value::Object(m),
            Container::Arr(a) => serde_json::Value::Array(a),
        };
        push_val(&mut stack, &mut root, v);
    }
    root.unwrap_or(serde_json::Value::Null)
}

fn decode_hex_strict(s: &str) -> Vec<u8> {
    let hex: String = s.chars().filter(char::is_ascii_hexdigit).collect();
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if let Ok(byte) = u8::from_str_radix(&hex[i..i + 2], 16) {
            out.push(byte);
        }
        i += 2;
    }
    out
}

fn decode_hex_or_utf8(s: &str) -> Vec<u8> {
    let t = s.trim();
    if !t.is_empty() && t.len().is_multiple_of(2) && t.chars().all(|c| c.is_ascii_hexdigit()) {
        decode_hex_strict(t)
    } else {
        s.as_bytes().to_vec()
    }
}

fn parse_uuid_bytes(v: &AbapValue, fallback: impl FnOnce() -> [u8; 16]) -> [u8; 16] {
    match v {
        AbapValue::XString(b) if b.len() >= 16 => {
            let mut out = [0u8; 16];
            out.copy_from_slice(&b[..16]);
            out
        }
        _ => {
            let decoded = decode_hex_strict(&v.to_abap_string());
            if decoded.len() >= 16 {
                let mut out = [0u8; 16];
                out.copy_from_slice(&decoded[..16]);
                out
            } else {
                fallback()
            }
        }
    }
}

fn format_uuid_c36_upper(b: &[u8; 16]) -> String {
    let h = encode_hex_upper(b).to_ascii_lowercase();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn abap_langu_to_iso639(l: &str) -> &'static str {
    match l {
        "E" | "EN" => "EN",
        "D" | "DE" => "DE",
        "F" | "FR" => "FR",
        "S" | "ES" => "ES",
        "I" | "IT" => "IT",
        "P" | "PT" => "PT",
        "J" | "JA" => "JA",
        "1" | "ZH" => "ZH",
        "3" | "KO" => "KO",
        _ => "EN",
    }
}

/// Pure-Rust RFC 1321 MD5 for `XCO_CP_HASH=>ALGORITHM->MD5`.
fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (
        0x6745_2301u32,
        0xefcd_ab89u32,
        0x98ba_dcfeu32,
        0x1032_5476u32,
    );

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*w);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use abap_cloud_hir::{SourceFileInput, lower_workspace};

    use crate::{Vm, VmConfig, compile_workspace};

    fn run_abap(files: &[SourceFileInput]) -> String {
        let ws = lower_workspace(files);
        assert!(!ws.has_errors(), "HIR errors: {:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let res = vm.execute(false);
        assert!(
            res.runtime_error.is_none(),
            "VM runtime error: {:?}",
            res.runtime_error
        );
        res.console.plain_text()
    }

    #[test]
    fn xco_string_strings_binary_hash_regex_and_language_suite() {
        let out = run_abap(&[SourceFileInput {
            name: "zcl_xco_str.clas.abap".into(),
            content: r#"
CLASS zcl_xco_str DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_xco_str IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_parts) = xco_cp=>string( `my_cloud_service` )->decompose( xco_cp_string=>decomposition->underscore ).
    FINAL(lv_pascal) = lo_parts->compose( xco_cp_string=>composition->pascal_case )->value.
    FINAL(lv_camel)  = lo_parts->compose( xco_cp_string=>composition->camel_case )->value.
    FINAL(lv_joined) = xco_cp=>strings( VALUE #( ( `a` ) ( `b` ) ( `c` ) ) )->reverse( )->join( `-` )->value.

    FINAL(lv_match) = xco_cp=>string( `ABAP2026` )->matches(
      iv_regular_expression = `^[A-Z]+\d{4}$`
      io_engine             = xco_cp_regular_expression=>engine->pcre( ) ).
    FINAL(lv_grep) = xco_cp=>string( `order-42-ok` )->grep( `\d+` )->value.

    FINAL(lv_x)   = xco_cp=>string( `SAP` )->as_xstring( xco_cp_character=>code_page->utf_8 )->value.
    FINAL(lv_b64) = xco_cp=>xstring( lv_x )->as_string( xco_cp_binary=>encoding->base64 )->value.
    FINAL(lv_dec) = xco_cp=>string( lv_b64 )->as_xstring( xco_cp_binary=>encoding->base64 )->as_string( xco_cp_character=>code_page->utf_8 )->value.

    FINAL(lv_sha) = xco_cp_hash=>string( `abc` )->as( xco_cp_hash=>algorithm->sha256 ).
    FINAL(lv_md5) = xco_cp_hash=>string( `abc` )->as( xco_cp_hash=>algorithm->md5 ).
    FINAL(lv_iso) = xco_cp_language=>language( `D` )->as( xco_cp_language=>format->iso_639 ).

    out->write( |{ lv_pascal }\|{ lv_camel }\|{ lv_joined }\|{ lv_match }\|{ lv_grep }\|{ lv_b64 }\|{ lv_dec }\|{ lv_iso }\|{ substring( val = lv_sha len = 8 ) }\|{ substring( val = lv_md5 len = 8 ) }| ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        assert_eq!(
            out.trim(),
            "MyCloudService|myCloudService|c-b-a|X|42|U0FQ|SAP|DE|BA7816BF|90015098"
        );
    }

    #[test]
    fn xco_time_date_moment_unix_timestamp_and_interval_suite() {
        let out = run_abap(&[SourceFileInput {
            name: "zcl_xco_time.clas.abap".into(),
            content: r#"
CLASS zcl_xco_time DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_xco_time IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_d1) = xco_cp_time=>date( iv_year = `2026` iv_month = `01` iv_day = `31` ).
    FINAL(lo_d2) = lo_d1->add( iv_month = 1 ).
    FINAL(lv_d2_iso) = lo_d2->as( xco_cp_time=>format->iso_8601_extended ).

    FINAL(lo_t1) = xco_cp_time=>time( iv_hour = `23` iv_minute = `50` iv_second = `00` )->add( iv_minute = 20 ).
    FINAL(lv_t1_iso) = lo_t1->as( xco_cp_time=>format->iso_8601_extended ).

    FINAL(lo_m) = xco_cp_time=>moment(
      iv_year = `2026` iv_month = `06` iv_day = `15`
      iv_hour = `12` iv_minute = `00` iv_second = `00` )->add( iv_hour = 2 ).
    FINAL(lv_m_iso) = lo_m->as( xco_cp_time=>format->iso_8601_extended ).
    FINAL(lv_ts) = lo_m->get_unix_timestamp( )->value.
    FINAL(lv_rt) = xco_cp_time=>unix_timestamp( lv_ts )->get_moment( xco_cp_time=>time_zone->utc )->as( xco_cp_time=>format->iso_8601_extended ).

    FINAL(lo_iv) = xco_cp_time=>interval(
      iv_lower_bound = xco_cp_time=>date( iv_year = `2026` iv_month = `01` iv_day = `01` )
      iv_upper_bound = xco_cp_time=>date( iv_year = `2026` iv_month = `12` iv_day = `31` ) ).
    FINAL(lv_in) = lo_iv->contains( lo_d2 ).

    out->write( |{ lv_d2_iso }\|{ lv_t1_iso }\|{ lv_m_iso }\|{ xsdbool( lv_m_iso = lv_rt ) }\|{ lv_in }| ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        assert_eq!(out.trim(), "2026-02-28|00:10:00|2026-06-15T14:00:00|X|X");
    }

    #[test]
    fn xco_json_builder_transforms_path_and_message_bal_xlsx_callstack() {
        let out = run_abap(&[SourceFileInput {
            name: "zcl_xco_full.clas.abap".into(),
            content: r#"
CLASS zcl_xco_full DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_xco_full IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. XCO_CP_JSON fluent builder + member lookup
    FINAL(lo_b) = xco_cp_json=>data->builder( ).
    lo_b->begin_object(
      )->add_member( `carrier` )->add_string( `LH`
      )->add_member( `seats` )->add_number( 180
      )->add_member( `active` )->add_boolean( abap_true
      )->end_object( ).
    FINAL(lo_jdata) = lo_b->get_data( ).
    FINAL(lv_carr) = lo_jdata->get( `carrier` ).
    FINAL(lv_jstr) = lo_jdata->to_string( ).

    " 2. XCO_CP_JSON underscore_to_camel_case + abap_bool_to_boolean
    TYPES: BEGIN OF ty_s,
             flight_code TYPE string,
             is_open     TYPE abap_bool,
           END OF ty_s.
    DATA(ls_s) = VALUE ty_s( flight_code = 'LH400' is_open = abap_true ).
    FINAL(lv_camel_json) = xco_cp_json=>data->from_abap( ls_s )->apply(
      VALUE #(
        ( xco_cp_json=>transformation->underscore_to_camel_case )
        ( xco_cp_json=>transformation->abap_bool_to_boolean )
      ) )->to_string( ).

    " 3. XCO_CP_BAL application log
    FINAL(lo_log) = xco_cp_bal=>for->database( )->log->create( ).
    lo_log->add_free_text( iv_text = `Flight processed` iv_type = `S` ).
    FINAL(lt_msgs) = lo_log->get_messages( ).

    " 4. XCO_CP_XLSX round-trip
    TYPES: BEGIN OF ty_row,
             code TYPE string,
             qty  TYPE i,
           END OF ty_row.
    DATA lt_in TYPE STANDARD TABLE OF ty_row WITH EMPTY KEY.
    lt_in = VALUE #( ( code = 'A1' qty = 5 ) ( code = 'B2' qty = 9 ) ).
    FINAL(lo_w) = xco_cp_xlsx=>document->empty( )->write_access( ).
    lo_w->get_workbook( )->worksheet->at_position( 1 )->select( `A1:B2` )->row_stream( )->operation->write_from( REF #( lt_in ) )->execute( ).
    FINAL(lv_xlsx) = lo_w->get_file_content( ).

    DATA lt_out TYPE STANDARD TABLE OF ty_row WITH EMPTY KEY.
    FINAL(lo_r) = xco_cp_xlsx=>document->for_file_content( lv_xlsx )->read_access( ).
    lo_r->get_workbook( )->worksheet->at_position( 1 )->select( `A1:B2` )->row_stream( )->operation->write_to( REF #( lt_out ) )->execute( ).

    " 5. XCO_CP_CALL_STACK
    FINAL(lv_stack) = xco_cp_call_stack=>current( )->as_text( ).

    out->write( |{ lv_carr }\|{ xsdbool( lv_jstr CS `"seats":180` ) }\|{ xsdbool( lv_camel_json CS `"flightCode":"LH400"` AND lv_camel_json CS `"isOpen":true` ) }\|{ lines( lt_msgs ) }\|{ lines( lt_out ) }:{ lt_out[ 2 ]-qty }\|{ xsdbool( lv_stack CS `ZCL_XCO_FULL` ) }| ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        assert_eq!(out.trim(), "LH|X|X|1|2:9|X");
    }

    #[test]
    fn xco_abap_dictionary_cds_and_repository_introspection() {
        let out = run_abap(&[
            SourceFileInput {
                name: "zi_xco_flight.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_XCO_FLIGHT
  as select from /dmo/carrier
{
  key carrier_id as CarrierId,
      name       as Name
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_xco_meta.clas.abap".into(),
                content: r#"
CLASS zcl_xco_meta DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    METHODS helper RETURNING VALUE(rv_ok) TYPE abap_bool.
ENDCLASS.
CLASS zcl_xco_meta IMPLEMENTATION.
  METHOD helper.
    rv_ok = abap_true.
  ENDMETHOD.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_cls) = xco_cp_abap=>class( `ZCL_XCO_META` ).
    FINAL(lv_cls_ok) = lo_cls->exists( ).
    FINAL(lt_pub) = lo_cls->definition->section->public->methods->all->get( ).

    FINAL(lo_tab) = xco_cp_abap_dictionary=>database_table( `/DMO/CARRIER` ).
    FINAL(lv_tab_ok) = lo_tab->exists( ).
    FINAL(lv_fld_ok) = lo_tab->field( `CARRIER_ID` )->exists( ).

    FINAL(lo_cds) = xco_cp_cds=>view_entity( `ZI_XCO_FLIGHT` ).
    FINAL(lv_cds_ok) = lo_cds->exists( ).
    FINAL(lt_cds_flds) = lo_cds->fields->all->get( ).

    FINAL(lt_repo_cls) = xco_cp_abap_repository=>objects->clas->all->get( ).

    out->write( |{ lv_cls_ok }\|{ xsdbool( lines( lt_pub ) >= 1 ) }\|{ lv_tab_ok }\|{ lv_fld_ok }\|{ lv_cds_ok }\|{ lines( lt_cds_flds ) }\|{ xsdbool( lines( lt_repo_cls ) >= 1 ) }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ]);
        assert_eq!(out.trim(), "X|X|X|X|X|2|X");
    }
}
