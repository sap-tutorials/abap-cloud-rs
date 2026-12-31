//! Released SAP BTP ABAP Cloud Standard Library Classes:
//! - `/UI2/CL_JSON` & `XCO_CP_JSON` (JSON serialize / deserialize with camelCase & typed mapping)
//! - `CL_SYSTEM_UUID` (`create_uuid_c36_static`, `create_uuid_c32_static`, `create_uuid_x16_static`)
//! - `CL_ABAP_TYPEDESCR` / `CL_ABAP_STRUCTDESCR` / `CL_ABAP_TABLEDESCR` / `CL_ABAP_ELEMDESCR` (RTTI)
//! - `CL_ABAP_REGEX` & `CL_ABAP_MATCHER` (PCRE regular expression objects)
//! - `CL_ABAP_RANDOM_INT` (seeded deterministic bounded integer PRNG)
//! - `CL_ABAP_CONV_CODEPAGE` (`create_in` / `create_out` UTF-8 <-> `xstring`)
//! - `CL_ABAP_CHAR_UTILITIES`, `CL_ABAP_CONTEXT_INFO`, `CL_ABAP_TSTMP`

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_hir::{AssignOp, HirCallArg, HirExpr, HirPlace, SourceLoc};
use abap_cloud_value::{
    AbapType, AbapValue, HeapId, ItabData, PackedDecimal, StructField, StructType, StructValue,
    TableKind, TableType,
};

use crate::stdlib::{MiniRegex, format_utclong_epoch_secs, parse_utclong_epoch_secs};
use crate::vm::{Vm, VmSignal};

/// Built-in superclass chain for RTTI (`CL_ABAP_*DESCR`) so `CAST cl_abap_structdescr( ... )` works!
#[must_use]
pub fn std_rtti_superclass(cls_upper: &str) -> Option<&'static str> {
    match cls_upper {
        "CL_ABAP_ELEMDESCR" | "CL_ABAP_REFDESCR" => Some("CL_ABAP_DATADESCR"),
        "CL_ABAP_STRUCTDESCR" | "CL_ABAP_TABLEDESCR" => Some("CL_ABAP_COMPLEXDESCR"),
        "CL_ABAP_COMPLEXDESCR" => Some("CL_ABAP_DATADESCR"),
        "CL_ABAP_DATADESCR" => Some("CL_ABAP_TYPEDESCR"),
        "CL_ABAP_CLASSDESCR" | "CL_ABAP_INTFDESCR" => Some("CL_ABAP_OBJECTDESCR"),
        "CL_ABAP_OBJECTDESCR" => Some("CL_ABAP_TYPEDESCR"),
        _ => None,
    }
}

impl Vm<'_> {
    /// Resolve built-in static class constants (`/ui2/cl_json=>pretty_mode`, `cl_abap_char_utilities=>newline`, `xco_cp_json=>data`).
    pub(crate) fn try_eval_stdlib_static_member(
        &mut self,
        class_name: &str,
        member: &str,
    ) -> Option<AbapValue> {
        let cls = class_name.to_ascii_uppercase();
        let mem = member.to_ascii_uppercase();

        match (cls.as_str(), mem.as_str()) {
            ("/UI2/CL_JSON", "PRETTY_MODE") => {
                let st = Rc::new(StructType {
                    name: Some("PRETTY_NAME_MODE".into()),
                    fields: vec![
                        StructField {
                            name: "NONE".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "LOW_CASE".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "CAMEL_CASE".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "EXTENDED".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "USER".into(),
                            ty: AbapType::Char(1),
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![
                        AbapValue::Char {
                            value: String::new(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "L".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "X".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "Y".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "U".into(),
                            len: 1,
                        },
                    ],
                })))
            }
            ("CL_ABAP_CHAR_UTILITIES", "NEWLINE") => Some(AbapValue::Str(Rc::from("\n"))),
            ("CL_ABAP_CHAR_UTILITIES", "CR_LF") => Some(AbapValue::Str(Rc::from("\r\n"))),
            ("CL_ABAP_CHAR_UTILITIES", "HORIZONTAL_TAB") => Some(AbapValue::Str(Rc::from("\t"))),
            ("CL_ABAP_CHAR_UTILITIES", "FORM_FEED") => Some(AbapValue::Str(Rc::from("\x0c"))),
            ("CL_ABAP_CHAR_UTILITIES", "BACKSPACE") => Some(AbapValue::Str(Rc::from("\x08"))),
            // `CL_ABAP_MATH=>ROUND_*` & numeric limits
            ("CL_ABAP_MATH", "ROUND_UP") => Some(AbapValue::Int4(0)),
            ("CL_ABAP_MATH", "ROUND_HALF_UP") => Some(AbapValue::Int4(1)),
            ("CL_ABAP_MATH", "ROUND_HALF_EVEN") => Some(AbapValue::Int4(2)),
            ("CL_ABAP_MATH", "ROUND_HALF_DOWN") => Some(AbapValue::Int4(3)),
            ("CL_ABAP_MATH", "ROUND_DOWN") => Some(AbapValue::Int4(4)),
            ("CL_ABAP_MATH", "ROUND_CEILING") => Some(AbapValue::Int4(5)),
            ("CL_ABAP_MATH", "ROUND_FLOOR") => Some(AbapValue::Int4(6)),
            ("CL_ABAP_MATH", "MAX_INT4") => Some(AbapValue::Int4(i32::MAX)),
            ("CL_ABAP_MATH", "MIN_INT4") => Some(AbapValue::Int4(i32::MIN)),
            ("CL_ABAP_MATH", "MAX_DECFLOAT16") => abap_cloud_value::DecFloat::parse_str(
                "9.999999999999999E+384",
                abap_cloud_value::DecFloatKind::DecFloat16,
            )
            .ok()
            .map(AbapValue::DecFloat),
            ("CL_ABAP_MATH", "MAX_DECFLOAT34") => abap_cloud_value::DecFloat::parse_str(
                "9.999999999999999999999999999999999E+6144",
                abap_cloud_value::DecFloatKind::DecFloat34,
            )
            .ok()
            .map(AbapValue::DecFloat),
            // `CL_ABAP_FORMAT=>E_*` escaping format constants
            ("CL_ABAP_FORMAT", "E_XML_TEXT") => Some(AbapValue::Int4(0)),
            ("CL_ABAP_FORMAT", "E_XML_ATTR") => Some(AbapValue::Int4(1)),
            ("CL_ABAP_FORMAT", "E_HTML_TEXT") => Some(AbapValue::Int4(4)),
            ("CL_ABAP_FORMAT", "E_HTML_ATTR") => Some(AbapValue::Int4(5)),
            ("CL_ABAP_FORMAT", "E_URL") => Some(AbapValue::Int4(12)),
            ("CL_ABAP_FORMAT", "E_JSON_STRING") => Some(AbapValue::Int4(24)),
            ("CL_ABAP_FORMAT", "E_REGEX_EQ") => Some(AbapValue::Int4(32)),
            // `XCO_CP=>SY` fluent system helper
            ("XCO_CP", "SY") => {
                let id = self.alloc_stdlib_object("XCO_CP_SY", HashMap::new());
                Some(AbapValue::ObjRef {
                    class_name: "XCO_CP_SY".into(),
                    target: Some(id),
                })
            }
            ("XCO_CP_JSON", "DATA") => {
                let id = self.alloc_stdlib_object("XCO_CP_JSON_DATA_FACTORY", HashMap::new());
                Some(AbapValue::ObjRef {
                    class_name: "XCO_CP_JSON_DATA_FACTORY".into(),
                    target: Some(id),
                })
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
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![AbapValue::Str(Rc::from("X")), AbapValue::Str(Rc::from("U"))],
                })))
            }
            ("IF_ABAP_BEHV", "COP") => {
                let st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_COP".into()),
                    fields: vec![
                        StructField {
                            name: "CREATE".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "UPDATE".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "DELETE".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "RECREATE".into(),
                            ty: AbapType::Char(1),
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![
                        AbapValue::Char {
                            value: "C".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "U".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "D".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "R".into(),
                            len: 1,
                        },
                    ],
                })))
            }
            ("IF_ABAP_BEHV", "MK") => {
                let st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_MK".into()),
                    fields: vec![
                        StructField {
                            name: "ON".into(),
                            ty: AbapType::Numc(2),
                        },
                        StructField {
                            name: "OFF".into(),
                            ty: AbapType::Numc(2),
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![
                        AbapValue::Numc {
                            digits: "01".into(),
                            len: 2,
                        },
                        AbapValue::Numc {
                            digits: "00".into(),
                            len: 2,
                        },
                    ],
                })))
            }
            ("IF_ABAP_BEHV", "FC") => {
                let op_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_FC_O".into()),
                    fields: vec![
                        StructField {
                            name: "ENABLED".into(),
                            ty: AbapType::Numc(2),
                        },
                        StructField {
                            name: "DISABLED".into(),
                            ty: AbapType::Numc(2),
                        },
                    ],
                });
                let fld_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_FC_F".into()),
                    fields: vec![
                        StructField {
                            name: "UNRESTRICTED".into(),
                            ty: AbapType::Numc(2),
                        },
                        StructField {
                            name: "READ_ONLY".into(),
                            ty: AbapType::Numc(2),
                        },
                        StructField {
                            name: "MANDATORY".into(),
                            ty: AbapType::Numc(2),
                        },
                    ],
                });
                let fc_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_FC".into()),
                    fields: vec![
                        StructField {
                            name: "O".into(),
                            ty: AbapType::Struct(Rc::clone(&op_st)),
                        },
                        StructField {
                            name: "F".into(),
                            ty: AbapType::Struct(Rc::clone(&fld_st)),
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: fc_st,
                    fields: vec![
                        AbapValue::Struct(Box::new(StructValue {
                            ty: op_st,
                            fields: vec![
                                AbapValue::Numc {
                                    digits: "00".into(),
                                    len: 2,
                                },
                                AbapValue::Numc {
                                    digits: "01".into(),
                                    len: 2,
                                },
                            ],
                        })),
                        AbapValue::Struct(Box::new(StructValue {
                            ty: fld_st,
                            fields: vec![
                                AbapValue::Numc {
                                    digits: "00".into(),
                                    len: 2,
                                },
                                AbapValue::Numc {
                                    digits: "01".into(),
                                    len: 2,
                                },
                                AbapValue::Numc {
                                    digits: "02".into(),
                                    len: 2,
                                },
                            ],
                        })),
                    ],
                })))
            }
            ("IF_ABAP_BEHV_MESSAGE", "SEVERITY") => {
                let sev_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_MESSAGE_SEVERITY".into()),
                    fields: vec![
                        StructField {
                            name: "ERROR".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "WARNING".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "INFORMATION".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "SUCCESS".into(),
                            ty: AbapType::Char(1),
                        },
                        StructField {
                            name: "NONE".into(),
                            ty: AbapType::Char(1),
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: sev_st,
                    fields: vec![
                        AbapValue::Char {
                            value: "E".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "W".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "I".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: "S".into(),
                            len: 1,
                        },
                        AbapValue::Char {
                            value: " ".into(),
                            len: 1,
                        },
                    ],
                })))
            }
            ("/DMO/CM_FLIGHT_MESSAGES", textid) => Some(AbapValue::Str(Rc::from(textid))),
            ("IF_WEB_HTTP_CLIENT", mem_s) => Self::try_eval_http_client_static_member(mem_s),
            _ => None,
        }
    }

    /// Dispatch built-in ABAP Cloud standard library class methods.
    /// Returns `Some(Result<AbapValue, VmSignal>)` if `dyn_up` is a handled built-in class.
    pub(crate) fn try_invoke_stdlib_class(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Option<Result<AbapValue, VmSignal>> {
        match dyn_up {
            "CL_ABAP_CONTEXT_INFO" => Some(self.invoke_context_info(m_up)),
            "/UI2/CL_JSON" => Some(self.invoke_ui2_json(m_up, args, loc)),
            "XCO_CP_JSON_DATA_FACTORY" | "XCO_CP_JSON_BUILDER" => {
                Some(self.invoke_xco_json(me_id, dyn_up, m_up, args, loc))
            }
            "CL_SYSTEM_UUID" => Some(Ok(self.invoke_system_uuid(m_up))),
            "CL_ABAP_TYPEDESCR"
            | "CL_ABAP_DATADESCR"
            | "CL_ABAP_COMPLEXDESCR"
            | "CL_ABAP_ELEMDESCR"
            | "CL_ABAP_STRUCTDESCR"
            | "CL_ABAP_TABLEDESCR"
            | "CL_ABAP_CLASSDESCR"
            | "CL_ABAP_REFDESCR" => Some(self.invoke_rtti_descr(me_id, dyn_up, m_up, args, loc)),
            "CL_ABAP_REGEX" | "CL_ABAP_MATCHER" => {
                Some(self.invoke_regex_or_matcher(me_id, dyn_up, m_up, args, loc))
            }
            "CL_ABAP_RANDOM_INT" => Some(self.invoke_random_int(me_id, m_up, args, loc)),
            "CL_ABAP_CONV_CODEPAGE" | "CL_ABAP_CONV_IN" | "CL_ABAP_CONV_OUT" => {
                Some(self.invoke_conv_codepage(dyn_up, m_up, args, loc))
            }
            "CL_CSV_WRITER" | "CL_CSV_FACTORY" | "IF_CSV_WRITER" => {
                Some(self.invoke_csv_writer(me_id, dyn_up, m_up, args, loc))
            }
            "CL_ABAP_TSTMP" => Some(self.invoke_tstmp(m_up, args, loc)),
            "IF_WEB_HTTP_REQUEST" => Some(self.invoke_http_request(me_id, m_up, args, loc)),
            "IF_WEB_HTTP_RESPONSE" => Some(self.invoke_http_response(me_id, m_up, args, loc)),
            "CL_HTTP_DESTINATION_PROVIDER" => {
                Some(self.invoke_http_destination_provider(m_up, args, loc))
            }
            "CL_WEB_HTTP_CLIENT_MANAGER" => Some(self.invoke_http_client_manager(m_up, args, loc)),
            "IF_WEB_HTTP_CLIENT" => Some(self.invoke_http_client(me_id, m_up, args, loc)),
            "CL_CDS_TEST_ENVIRONMENT" | "IF_CDS_TEST_ENVIRONMENT" => {
                Some(self.invoke_cds_test_env(me_id, m_up, args, loc))
            }
            "CL_OSQL_TEST_ENVIRONMENT" | "IF_OSQL_TEST_ENVIRONMENT" => {
                Some(self.invoke_osql_test_env(me_id, m_up, args, loc))
            }
            "CL_NUMBERRANGE_RUNTIME" => Some(self.invoke_number_range_runtime(m_up, args, loc)),
            "XCO_CP" | "XCO_CP_SY" | "XCO_CP_STRING" | "XCO_CP_DATE" => {
                Some(self.invoke_xco_cp(me_id, dyn_up, m_up, args, loc))
            }
            "CL_ABAP_STRING_UTILITIES" => Some(self.invoke_string_utilities(m_up, args, loc)),
            "IF_RAP_QUERY_REQUEST" => Some(self.invoke_rap_query_request(me_id, m_up)),
            "IF_RAP_QUERY_RESPONSE" => Some(self.invoke_rap_query_response(me_id, m_up, args, loc)),
            "IF_RAP_QUERY_PAGING" => Some(self.invoke_rap_query_paging(me_id, m_up)),
            "IF_RAP_QUERY_FILTER" => Some(self.invoke_rap_query_filter(m_up)),
            _ => None,
        }
    }

    fn invoke_rap_query_request(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
    ) -> Result<AbapValue, VmSignal> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match method {
            "GET_PAGING" => {
                let mut attrs = HashMap::new();
                let page_size = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__PAGE_SIZE"))
                    .unwrap_or(AbapValue::Int8(1000));
                let offset = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__OFFSET"))
                    .unwrap_or(AbapValue::Int8(0));
                attrs.insert("__PAGE_SIZE".into(), page_size);
                attrs.insert("__OFFSET".into(), offset);
                let pid = self.alloc_stdlib_object("IF_RAP_QUERY_PAGING", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "IF_RAP_QUERY_PAGING".into(),
                    target: Some(pid),
                })
            }
            "GET_FILTER" => {
                let fid = self.alloc_stdlib_object("IF_RAP_QUERY_FILTER", HashMap::new());
                Ok(AbapValue::ObjRef {
                    class_name: "IF_RAP_QUERY_FILTER".into(),
                    target: Some(fid),
                })
            }
            "IS_DATA_REQUESTED" | "IS_TOTAL_NUMB_OF_REC_REQUESTED" => Ok(AbapValue::Bool(true)),
            "GET_ENTITY_ID" => {
                let ent = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__ENTITY"))
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                Ok(ent)
            }
            "GET_PARAMETERS" => {
                if let Some(id) = me_id
                    && let Some(p) = self.get_stdlib_attr(id, "__PARAMS")
                {
                    return Ok(p);
                }
                let st = Rc::new(StructType {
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
                let tt = Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: AbapType::Struct(st),
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                });
                Ok(AbapValue::Table(Rc::new(ItabData::new(tt))))
            }
            "GET_SEARCH_EXPRESSION" => Ok(AbapValue::Str(Rc::from(""))),
            _ => {
                let tt = Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: AbapType::String,
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                });
                Ok(AbapValue::Table(Rc::new(ItabData::new(tt))))
            }
        }
    }

    fn invoke_rap_query_paging(
        &self,
        me_id: Option<HeapId>,
        m_up: &str,
    ) -> Result<AbapValue, VmSignal> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match method {
            "GET_PAGE_SIZE" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "__PAGE_SIZE"))
                .unwrap_or(AbapValue::Int8(1000))),
            "GET_OFFSET" => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "__OFFSET"))
                .unwrap_or(AbapValue::Int8(0))),
            _ => Ok(AbapValue::Int8(0)),
        }
    }

    fn invoke_rap_query_filter(&self, m_up: &str) -> Result<AbapValue, VmSignal> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match method {
            "GET_AS_SQL_STRING" => Ok(AbapValue::Str(Rc::from(""))),
            _ => {
                let tt = Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: AbapType::String,
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                });
                Ok(AbapValue::Table(Rc::new(ItabData::new(tt))))
            }
        }
    }

    fn invoke_rap_query_response(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match method {
            "SET_DATA" => {
                if let Some(id) = me_id
                    && let Some(val) = self.eval_first_or_named(args, &["IT_DATA"], loc)?
                {
                    self.set_stdlib_attr(id, "__DATA", val);
                }
                Ok(AbapValue::Int4(0))
            }
            "SET_TOTAL_NUMBER_OF_RECORDS" => {
                if let Some(id) = me_id
                    && let Some(val) =
                        self.eval_first_or_named(args, &["IV_TOTAL_NUMBER_OF_RECORDS"], loc)?
                {
                    self.set_stdlib_attr(id, "__TOTAL_COUNT", val);
                }
                Ok(AbapValue::Int4(0))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn invoke_context_info(&self, m_up: &str) -> Result<AbapValue, VmSignal> {
        Ok(match m_up {
            "GET_SYSTEM_DATE" => self.sy.get_field("DATUM"),
            "GET_SYSTEM_TIME" => self.sy.get_field("UZEIT"),
            "GET_USER_TECHNICAL_NAME" | "GET_USER_FORMATTED_NAME" => {
                AbapValue::Str(Rc::from(self.sy.uname.as_str()))
            }
            "GET_USER_TIME_ZONE" => AbapValue::Str(Rc::from("UTC")),
            "GET_USER_LANGUAGE_ABAP_FORMAT" => self.sy.get_field("LANGU"),
            "GET_USER_LANGUAGE_ISO_FORMAT" => AbapValue::Str(Rc::from("EN")),
            "GET_SYSTEM_URL" => AbapValue::Str(Rc::from(self.system_url.as_str())),
            _ => AbapValue::Str(Rc::from("")),
        })
    }

    // ─── 1. `/UI2/CL_JSON` & `XCO_CP_JSON` ────────────────────────────────────

    fn invoke_ui2_json(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "SERIALIZE" => {
                let mut data_val = AbapValue::Str(Rc::from(""));
                let mut pretty_mode = String::new();
                let mut compress = false;

                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    match a.name.as_deref() {
                        Some("DATA") | None => data_val = v,
                        Some("PRETTY_NAME") => {
                            pretty_mode = v.to_abap_string().trim().to_ascii_uppercase()
                        }
                        Some("COMPRESS") => {
                            compress =
                                matches!(v, AbapValue::Bool(true)) || v.to_abap_string() == "X";
                        }
                        _ => {}
                    }
                }

                let json_val = abap_to_json_value(&data_val, &pretty_mode, compress);
                let serialized = serde_json::to_string(&json_val).unwrap_or_else(|_| "null".into());
                Ok(AbapValue::Str(Rc::from(serialized)))
            }
            "DESERIALIZE" => {
                let mut json_str = String::new();
                let mut target_place: Option<HirPlace> = None;

                for a in args {
                    if let Some(tp) = &a.target_place {
                        if a.name.as_deref().is_none_or(|n| n == "DATA") {
                            target_place = Some(tp.clone());
                        }
                        continue;
                    }
                    match a.name.as_deref() {
                        Some("JSON") | None => {
                            json_str = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                        }
                        Some("DATA") => {
                            if let HirExpr::Var(vname) = &a.expr {
                                target_place = Some(HirPlace::Ident {
                                    name: vname.clone(),
                                    inline_decl: false,
                                    is_final: false,
                                });
                            }
                        }
                        _ => {}
                    }
                }

                let Some(place) = target_place else {
                    return Ok(AbapValue::Int4(0));
                };
                if json_str.trim().is_empty() {
                    return Ok(AbapValue::Int4(0));
                }
                let parsed: serde_json::Value = serde_json::from_str(&json_str).map_err(|err| {
                    self.raise_system_exception(
                        "CX_SY_CONVERSION_ERROR",
                        format!("Invalid JSON in /ui2/cl_json=>deserialize: {err}"),
                        loc,
                    )
                })?;

                let existing = self.read_place(&place, loc)?;
                let target_ty = existing.abap_type();
                let populated = json_to_abap_value(&parsed, &target_ty);
                self.write_place(&place, AssignOp::Assign, populated, loc)?;
                Ok(AbapValue::Int4(0))
            }
            _ => Ok(AbapValue::Str(Rc::from(""))),
        }
    }

    fn invoke_xco_json(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match (dyn_up, m_up) {
            ("XCO_CP_JSON_DATA_FACTORY", "FROM_ABAP") => {
                let data = if let Some(first) = args.first() {
                    self.eval_expr(&first.expr, None, loc)?
                } else {
                    AbapValue::Str(Rc::from(""))
                };
                let mut attrs = HashMap::new();
                attrs.insert("__DATA".into(), data);
                attrs.insert("__MODE".into(), AbapValue::Str(Rc::from("")));
                let id = self.alloc_stdlib_object("XCO_CP_JSON_BUILDER", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_JSON_BUILDER".into(),
                    target: Some(id),
                })
            }
            ("XCO_CP_JSON_DATA_FACTORY", "FROM_STRING") => {
                let s = if let Some(first) = args.first() {
                    self.eval_expr(&first.expr, None, loc)?
                } else {
                    AbapValue::Str(Rc::from("{}"))
                };
                let mut attrs = HashMap::new();
                attrs.insert("__JSON_STR".into(), s);
                let id = self.alloc_stdlib_object("XCO_CP_JSON_BUILDER", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_JSON_BUILDER".into(),
                    target: Some(id),
                })
            }
            ("XCO_CP_JSON_BUILDER", "APPLY") => {
                // Fluent transformation e.g. `->apply( VALUE #( ( xco_cp_json=>... ) ) )` -> enable camelCase!
                if let Some(id) = me_id {
                    self.set_stdlib_attr(id, "__MODE", AbapValue::Str(Rc::from("X")));
                }
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_JSON_BUILDER".into(),
                    target: me_id,
                })
            }
            ("XCO_CP_JSON_BUILDER", "TO_STRING") => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Str(Rc::from("null")));
                };
                if let Some(raw_s) = self.get_stdlib_attr(id, "__JSON_STR") {
                    return Ok(raw_s);
                }
                let data = self
                    .get_stdlib_attr(id, "__DATA")
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let mode = self
                    .get_stdlib_attr(id, "__MODE")
                    .map_or_else(String::new, |v| v.to_abap_string());
                let jv = abap_to_json_value(&data, &mode, false);
                let out = serde_json::to_string(&jv).unwrap_or_else(|_| "null".into());
                Ok(AbapValue::Str(Rc::from(out)))
            }
            ("XCO_CP_JSON_BUILDER", "WRITE_TO") => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                let json_s = self
                    .get_stdlib_attr(id, "__JSON_STR")
                    .map_or_else(String::new, |v| v.to_abap_string());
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
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_JSON_BUILDER".into(),
                    target: me_id,
                })
            }
            _ => Ok(AbapValue::ObjRef {
                class_name: dyn_up.to_string(),
                target: me_id,
            }),
        }
    }

    // ─── 2. `CL_SYSTEM_UUID` (Deterministic UUID v4) ──────────────────────────

    fn invoke_system_uuid(&mut self, m_up: &str) -> AbapValue {
        let bytes = self.next_deterministic_uuid_bytes();
        match m_up {
            "CREATE_UUID_X16_STATIC" => AbapValue::XString(bytes.to_vec()),
            "CREATE_UUID_C32_STATIC" => {
                let mut hex = String::with_capacity(32);
                for b in bytes {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{b:02X}");
                }
                AbapValue::Char {
                    value: hex,
                    len: 32,
                }
            }
            _ => {
                // Default `CREATE_UUID_C36_STATIC` (`8-4-4-4-12` lowercase RFC 4122 UUID v4)
                let s = format!(
                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    bytes[0],
                    bytes[1],
                    bytes[2],
                    bytes[3],
                    bytes[4],
                    bytes[5],
                    bytes[6],
                    bytes[7],
                    bytes[8],
                    bytes[9],
                    bytes[10],
                    bytes[11],
                    bytes[12],
                    bytes[13],
                    bytes[14],
                    bytes[15]
                );
                AbapValue::Char { value: s, len: 36 }
            }
        }
    }

    // ─── 3. `CL_ABAP_TYPEDESCR` / `CL_ABAP_STRUCTDESCR` / `CL_ABAP_TABLEDESCR` ─

    fn invoke_rtti_descr(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "CREATE" if dyn_up == "CL_ABAP_TABLEDESCR" => {
                let mut line_ty = AbapType::String;
                let mut kind = TableKind::Standard;
                let mut unique = false;
                for a in args {
                    let pname = a.name.as_deref().unwrap_or("P_LINE_TYPE");
                    if pname == "P_LINE_TYPE" {
                        if let AbapValue::ObjRef {
                            target: Some(id), ..
                        } = self.eval_expr(&a.expr, None, loc)?
                            && let Some(t) = self.rtti_types.get(&id)
                        {
                            line_ty = t.clone();
                        }
                    } else if pname == "P_TABLE_KIND" {
                        let k = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                        if k.eq_ignore_ascii_case("O") || k.eq_ignore_ascii_case("SORTED") {
                            kind = TableKind::Sorted;
                        } else if k.eq_ignore_ascii_case("H") || k.eq_ignore_ascii_case("HASHED") {
                            kind = TableKind::Hashed;
                        }
                    } else if pname == "P_UNIQUE" {
                        unique = self
                            .eval_expr(&a.expr, None, loc)?
                            .to_abap_string()
                            .eq_ignore_ascii_case("X");
                    }
                }
                let tab_ty = AbapType::Table(Rc::new(TableType {
                    kind,
                    row_type: line_ty,
                    key_fields: Vec::new(),
                    unique,
                    secondary_keys: Vec::new(),
                }));
                Ok(self.alloc_rtti_for_type(&tab_ty))
            }
            "DESCRIBE_BY_DATA" => {
                let val = if let Some(first) = args.first() {
                    self.eval_expr(&first.expr, None, loc)?
                } else {
                    AbapValue::Str(Rc::from(""))
                };
                Ok(self.alloc_rtti_for_type(&val.abap_type()))
            }
            "DESCRIBE_BY_NAME" => {
                let raw_name = if let Some(first) = args.first() {
                    self.eval_expr(&first.expr, None, loc)?.to_abap_string()
                } else {
                    String::new()
                };
                let up_name = raw_name.trim().to_ascii_uppercase();
                let resolved_ty = self.resolve_named_type_for_rtti(&up_name).ok_or_else(|| {
                    self.raise_system_exception(
                        "TYPE_NOT_FOUND",
                        format!("RTTI type `{up_name}` not found"),
                        loc,
                    )
                })?;
                Ok(self.alloc_rtti_for_type(&resolved_ty))
            }
            "GET_RELATIVE_NAME" => {
                let abs = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "ABSOLUTE_NAME"))
                    .map_or_else(String::new, |v| v.to_abap_string());
                let rel = abs.rsplit_once('=').map_or(abs.as_str(), |(_, r)| r);
                Ok(AbapValue::Str(Rc::from(rel)))
            }
            "GET_COMPONENTS" => {
                let comps = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "COMPONENTS"))
                    .unwrap_or_else(|| {
                        AbapValue::Table(Rc::new(ItabData::new(rtti_component_table_type())))
                    });
                Ok(comps)
            }
            "GET_TABLE_LINE_TYPE" | "GET_STRUCT_LINE_TYPE" => {
                if let Some(id) = me_id
                    && let Some(line_ref) = self.get_stdlib_attr(id, "__LINE_DESCR")
                {
                    return Ok(line_ref);
                }
                Ok(self.alloc_rtti_for_type(&AbapType::String))
            }
            _ => Ok(AbapValue::ObjRef {
                class_name: dyn_up.to_string(),
                target: me_id,
            }),
        }
    }

    fn resolve_named_type_for_rtti(&self, up_name: &str) -> Option<AbapType> {
        if let Some(f) = self.frames.last()
            && let Some(cls) = self.program.classes.get(&f.class_name)
            && let Some(t) = cls.types.get(up_name)
        {
            return Some(t.clone());
        }
        if let Some(t) = self.program.global_types.get(up_name) {
            return Some(t.clone());
        }
        if self.program.classes.contains_key(up_name) {
            return Some(AbapType::ObjRef(up_name.to_string()));
        }
        abap_cloud_hir::types_lower::builtin_type_by_name(up_name)
    }

    fn alloc_rtti_for_type(&mut self, ty: &AbapType) -> AbapValue {
        let mut attrs = HashMap::new();
        let (descr_cls, kind, type_kind, length, decimals, abs_name) = match ty {
            AbapType::Int1 => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "b",
                1,
                0,
                "\\TYPE=INT1".to_string(),
            ),
            AbapType::Int2 => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "s",
                2,
                0,
                "\\TYPE=INT2".to_string(),
            ),
            AbapType::Int4 => ("CL_ABAP_ELEMDESCR", "E", "I", 4, 0, "\\TYPE=I".to_string()),
            AbapType::Int8 => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "8",
                8,
                0,
                "\\TYPE=INT8".to_string(),
            ),
            AbapType::Float => ("CL_ABAP_ELEMDESCR", "E", "F", 8, 0, "\\TYPE=F".to_string()),
            AbapType::DecFloat16 => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "a",
                8,
                0,
                "\\TYPE=DECFLOAT16".to_string(),
            ),
            AbapType::DecFloat34 => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "e",
                16,
                0,
                "\\TYPE=DECFLOAT34".to_string(),
            ),
            AbapType::Packed { len, decimals } => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "P",
                *len as i32,
                *decimals as i32,
                "\\TYPE=P".to_string(),
            ),
            AbapType::String | AbapType::Any => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "g",
                0,
                0,
                "\\TYPE=STRING".to_string(),
            ),
            AbapType::XString => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "y",
                0,
                0,
                "\\TYPE=XSTRING".to_string(),
            ),
            AbapType::Hex(n) => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "X",
                *n as i32,
                0,
                "\\TYPE=X".to_string(),
            ),
            AbapType::Char(n) => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "C",
                *n as i32,
                0,
                format!("\\TYPE=C({n})"),
            ),
            AbapType::Numc(n) => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "N",
                *n as i32,
                0,
                format!("\\TYPE=N({n})"),
            ),
            AbapType::Date => ("CL_ABAP_ELEMDESCR", "E", "D", 8, 0, "\\TYPE=D".to_string()),
            AbapType::Time => ("CL_ABAP_ELEMDESCR", "E", "T", 6, 0, "\\TYPE=T".to_string()),
            AbapType::Bool => (
                "CL_ABAP_ELEMDESCR",
                "E",
                "C",
                1,
                0,
                "\\TYPE=ABAP_BOOL".to_string(),
            ),
            AbapType::Struct(st) | AbapType::PolymorphicStruct(st) => {
                let comp_tt = rtti_component_table_type();
                let AbapType::Struct(comp_row_st) = &comp_tt.row_type else {
                    unreachable!();
                };
                let mut itab = ItabData::new(Rc::clone(&comp_tt));
                for f in &st.fields {
                    let (tk, flen, fdec) = elem_type_kind_len_dec(&f.ty);
                    itab.rows.push(AbapValue::Struct(Box::new(StructValue {
                        ty: Rc::clone(comp_row_st),
                        fields: vec![
                            AbapValue::Str(Rc::from(f.name.as_str())),
                            AbapValue::Char {
                                value: tk.into(),
                                len: 1,
                            },
                            AbapValue::Int4(flen),
                            AbapValue::Int4(fdec),
                        ],
                    })));
                }
                attrs.insert("COMPONENTS".into(), AbapValue::Table(Rc::new(itab)));
                let sname = st.name.as_deref().unwrap_or("STRUCT");
                (
                    "CL_ABAP_STRUCTDESCR",
                    "S",
                    "u",
                    st.fields.len() as i32,
                    0,
                    format!("\\TYPE={sname}"),
                )
            }
            AbapType::Table(tt) => {
                let line_descr = self.alloc_rtti_for_type(&tt.row_type);
                attrs.insert("__LINE_DESCR".into(), line_descr);
                let tkind = match tt.kind {
                    TableKind::Standard => "S",
                    TableKind::Sorted => "O",
                    TableKind::Hashed => "H",
                };
                attrs.insert(
                    "TABLE_KIND".into(),
                    AbapValue::Char {
                        value: tkind.into(),
                        len: 1,
                    },
                );
                (
                    "CL_ABAP_TABLEDESCR",
                    "T",
                    "h",
                    0,
                    0,
                    "\\TYPE=ITAB".to_string(),
                )
            }
            AbapType::ObjRef(cname) => (
                "CL_ABAP_REFDESCR",
                "R",
                "r",
                8,
                0,
                format!("\\CLASS={cname}"),
            ),
            AbapType::DataRef(_) => (
                "CL_ABAP_REFDESCR",
                "R",
                "l",
                8,
                0,
                "\\TYPE=DATA".to_string(),
            ),
            AbapType::NamedDataType(n) => {
                ("CL_ABAP_STRUCTDESCR", "S", "u", 0, 0, format!("\\TYPE={n}"))
            }
        };

        attrs.insert(
            "KIND".into(),
            AbapValue::Char {
                value: kind.into(),
                len: 1,
            },
        );
        attrs.insert(
            "TYPE_KIND".into(),
            AbapValue::Char {
                value: type_kind.into(),
                len: 1,
            },
        );
        attrs.insert("LENGTH".into(), AbapValue::Int4(length));
        attrs.insert("DECIMALS".into(), AbapValue::Int4(decimals));
        attrs.insert("ABSOLUTE_NAME".into(), AbapValue::Str(Rc::from(abs_name)));

        let id = self.alloc_stdlib_object(descr_cls, attrs);
        self.rtti_types.insert(id, ty.clone());
        AbapValue::ObjRef {
            class_name: descr_cls.into(),
            target: Some(id),
        }
    }

    // ─── 3b. `XCO_CP` (`STRING` & `SY`) and `CL_ABAP_STRING_UTILITIES` ────────

    fn invoke_xco_cp(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let make_xco_str = |vm: &mut Self, s: String| {
            let mut attrs = HashMap::new();
            attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(s)));
            let id = vm.alloc_stdlib_object("XCO_CP_STRING", attrs);
            AbapValue::ObjRef {
                class_name: "XCO_CP_STRING".into(),
                target: Some(id),
            }
        };
        let cur_str = |vm: &Self| -> String {
            me_id
                .and_then(|id| vm.get_stdlib_attr(id, "VALUE"))
                .map_or_else(String::new, |v| v.to_abap_string())
        };

        match (dyn_up, m_up) {
            ("XCO_CP", "STRING") => {
                let s = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(make_xco_str(self, s))
            }
            ("XCO_CP_SY", "DATE") => {
                let mut attrs = HashMap::new();
                let d = self.sy.datum.clone();
                attrs.insert(
                    "YEAR".into(),
                    AbapValue::Str(Rc::from(&d[0..4.min(d.len())])),
                );
                attrs.insert(
                    "MONTH".into(),
                    AbapValue::Str(Rc::from(&d[4.min(d.len())..6.min(d.len())])),
                );
                attrs.insert(
                    "DAY".into(),
                    AbapValue::Str(Rc::from(&d[6.min(d.len())..8.min(d.len())])),
                );
                attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(d)));
                let id = self.alloc_stdlib_object("XCO_CP_DATE", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_DATE".into(),
                    target: Some(id),
                })
            }
            ("XCO_CP_SY", "TIME") => Ok(AbapValue::Str(Rc::from(self.sy.uzeit.clone()))),
            ("XCO_CP_DATE", "AS") => {
                let raw = cur_str(self);
                let iso = if raw.len() >= 8 {
                    format!("{}-{}-{}", &raw[0..4], &raw[4..6], &raw[6..8])
                } else {
                    raw
                };
                Ok(AbapValue::Str(Rc::from(iso)))
            }
            ("XCO_CP_STRING", "TO_UPPER_CASE") => {
                let s = cur_str(self).to_uppercase();
                Ok(make_xco_str(self, s))
            }
            ("XCO_CP_STRING", "TO_LOWER_CASE") => {
                let s = cur_str(self).to_lowercase();
                Ok(make_xco_str(self, s))
            }
            ("XCO_CP_STRING", "REVERSE") => {
                let s: String = cur_str(self).chars().rev().collect();
                Ok(make_xco_str(self, s))
            }
            ("XCO_CP_STRING", "PREPEND") => {
                let pref = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let s = format!("{pref}{}", cur_str(self));
                Ok(make_xco_str(self, s))
            }
            ("XCO_CP_STRING", "APPEND") => {
                let suf = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let s = format!("{}{suf}", cur_str(self));
                Ok(make_xco_str(self, s))
            }
            ("XCO_CP_STRING", "FROM") => {
                let off = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                let s: String = cur_str(self).chars().skip(off - 1).collect();
                Ok(make_xco_str(self, s))
            }
            ("XCO_CP_STRING", "TO") => {
                let len = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .max(0) as usize;
                let s: String = cur_str(self).chars().take(len).collect();
                Ok(make_xco_str(self, s))
            }
            ("XCO_CP_STRING", "SPLIT") => {
                let sep = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let rows: Vec<AbapValue> = cur_str(self)
                    .split(&sep)
                    .map(|p| AbapValue::Str(Rc::from(p)))
                    .collect();
                let tt = Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: AbapType::String,
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                });
                Ok(AbapValue::Table(Rc::new(ItabData::from_rows(tt, rows))))
            }
            _ => Ok(AbapValue::Str(Rc::from(cur_str(self)))),
        }
    }

    fn invoke_string_utilities(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "DEL_TRAILING_BLANKS" => {
                for a in args {
                    if let Some(tp) = &a.target_place {
                        let cur = self.read_place(tp, loc)?.to_abap_string();
                        let trimmed = cur.trim_end_matches(' ').to_string();
                        self.write_place(
                            tp,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(trimmed)),
                            loc,
                        )?;
                    }
                }
                Ok(AbapValue::Int4(0))
            }
            "C2STR_PRESERVING_TRAILING_POS" => {
                let mut src_s = String::new();
                let mut dst_place = None;
                for a in args {
                    if let Some(tp) = &a.target_place {
                        dst_place = Some(tp.clone());
                    } else if a
                        .name
                        .as_deref()
                        .is_none_or(|n| n.eq_ignore_ascii_case("SOURCE"))
                    {
                        let v = self.eval_expr(&a.expr, None, loc)?;
                        src_s = match v {
                            AbapValue::Char { value, len } => {
                                let mut s = value;
                                while s.chars().count() < len {
                                    s.push(' ');
                                }
                                s
                            }
                            other => other.to_abap_string(),
                        };
                    }
                }
                if let Some(dp) = dst_place {
                    self.write_place(&dp, AssignOp::Assign, AbapValue::Str(Rc::from(src_s)), loc)?;
                }
                Ok(AbapValue::Int4(0))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    // ─── 4. `CL_ABAP_REGEX` & `CL_ABAP_MATCHER` ───────────────────────────────

    fn invoke_regex_or_matcher(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match (dyn_up, m_up) {
            ("CL_ABAP_REGEX", "CREATE_PCRE") => {
                let mut pattern = String::new();
                let mut ignore_case = false;
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    match a.name.as_deref() {
                        Some("PATTERN") | None => pattern = v.to_abap_string(),
                        Some("IGNORE_CASE") => {
                            ignore_case =
                                matches!(v, AbapValue::Bool(true)) || v.to_abap_string() == "X";
                        }
                        _ => {}
                    }
                }
                let _ = MiniRegex::compile(&pattern, ignore_case)
                    .map_err(|msg| self.raise_system_exception("CX_SY_INVALID_REGEX", msg, loc))?;
                let mut attrs = HashMap::new();
                attrs.insert("PATTERN".into(), AbapValue::Str(Rc::from(pattern)));
                attrs.insert("IGNORE_CASE".into(), AbapValue::Bool(ignore_case));
                let id = self.alloc_stdlib_object("CL_ABAP_REGEX", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_ABAP_REGEX".into(),
                    target: Some(id),
                })
            }
            ("CL_ABAP_REGEX", "CREATE_MATCHER") => {
                let Some(rid) = me_id else {
                    return Err(self.raise_system_exception(
                        "CX_SY_REF_IS_INITIAL",
                        "create_matcher on unbound regex",
                        loc,
                    ));
                };
                let pat = self
                    .get_stdlib_attr(rid, "PATTERN")
                    .map_or_else(String::new, |v| v.to_abap_string());
                let ic = matches!(
                    self.get_stdlib_attr(rid, "IGNORE_CASE"),
                    Some(AbapValue::Bool(true))
                );
                let mut text = String::new();
                for a in args {
                    if a.name.as_deref().is_none_or(|n| n == "TEXT") {
                        text = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                let mut attrs = HashMap::new();
                attrs.insert("PATTERN".into(), AbapValue::Str(Rc::from(pat)));
                attrs.insert("IGNORE_CASE".into(), AbapValue::Bool(ic));
                attrs.insert("TEXT".into(), AbapValue::Str(Rc::from(text)));
                attrs.insert("__CURSOR".into(), AbapValue::Int4(0));
                attrs.insert("__OFFSET".into(), AbapValue::Int4(-1));
                attrs.insert("__LENGTH".into(), AbapValue::Int4(0));
                let mid = self.alloc_stdlib_object("CL_ABAP_MATCHER", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_ABAP_MATCHER".into(),
                    target: Some(mid),
                })
            }
            ("CL_ABAP_MATCHER", "MATCH") => {
                let Some(mid) = me_id else {
                    return Ok(AbapValue::Bool(false));
                };
                let (re, text) = self.read_matcher_re_and_text(mid, loc)?;
                let ok = re.is_full_match(&text);
                if ok {
                    let chars: Vec<char> = text.chars().collect();
                    if let Some(m) = re.find_at(&text, 0) {
                        self.store_matcher_groups(mid, &chars, &m);
                    }
                }
                Ok(AbapValue::Bool(ok))
            }
            ("CL_ABAP_MATCHER", "FIND_NEXT") => {
                let Some(mid) = me_id else {
                    return Ok(AbapValue::Bool(false));
                };
                let (re, text) = self.read_matcher_re_and_text(mid, loc)?;
                let cursor = self
                    .get_stdlib_attr(mid, "__CURSOR")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .max(0) as usize;
                let chars: Vec<char> = text.chars().collect();
                if let Some(m) = re.find_at(&text, cursor) {
                    let next_c = if m.end_char == m.start_char {
                        m.end_char + 1
                    } else {
                        m.end_char
                    };
                    self.set_stdlib_attr(mid, "__CURSOR", AbapValue::Int4(next_c as i32));
                    self.set_stdlib_attr(mid, "__OFFSET", AbapValue::Int4(m.start_char as i32));
                    self.set_stdlib_attr(
                        mid,
                        "__LENGTH",
                        AbapValue::Int4((m.end_char - m.start_char) as i32),
                    );
                    self.store_matcher_groups(mid, &chars, &m);
                    Ok(AbapValue::Bool(true))
                } else {
                    Ok(AbapValue::Bool(false))
                }
            }
            ("CL_ABAP_MATCHER", "GET_SUBMATCH") => {
                let Some(mid) = me_id else {
                    return Ok(AbapValue::Str(Rc::from("")));
                };
                let mut idx = 1i64;
                for a in args {
                    if a.name.as_deref().is_none_or(|n| n == "INDEX") {
                        idx = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(1);
                    }
                }
                let val = self
                    .get_stdlib_attr(mid, &format!("__SUB_{idx}"))
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                Ok(val)
            }
            ("CL_ABAP_MATCHER", "GET_OFFSET") => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "__OFFSET"))
                .unwrap_or(AbapValue::Int4(0))),
            ("CL_ABAP_MATCHER", "GET_LENGTH") => Ok(me_id
                .and_then(|id| self.get_stdlib_attr(id, "__LENGTH"))
                .unwrap_or(AbapValue::Int4(0))),
            ("CL_ABAP_MATCHER", "REPLACE_ALL") => {
                let Some(mid) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                let (re, text) = self.read_matcher_re_and_text(mid, loc)?;
                let mut newtext = String::new();
                for a in args {
                    if a.name.as_deref().is_none_or(|n| n == "NEWTEXT") {
                        newtext = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                let cnt = re.find_all(&text).len() as i32;
                let replaced = re.replace(&text, &newtext, 0);
                self.set_stdlib_attr(mid, "TEXT", AbapValue::Str(Rc::from(replaced)));
                Ok(AbapValue::Int4(cnt))
            }
            _ => Ok(AbapValue::Str(Rc::from(""))),
        }
    }

    fn read_matcher_re_and_text(
        &mut self,
        mid: HeapId,
        loc: &SourceLoc,
    ) -> Result<(MiniRegex, String), VmSignal> {
        let pat = self
            .get_stdlib_attr(mid, "PATTERN")
            .map_or_else(String::new, |v| v.to_abap_string());
        let ic = matches!(
            self.get_stdlib_attr(mid, "IGNORE_CASE"),
            Some(AbapValue::Bool(true))
        );
        let text = self
            .get_stdlib_attr(mid, "TEXT")
            .map_or_else(String::new, |v| v.to_abap_string());
        let re = MiniRegex::compile(&pat, ic)
            .map_err(|msg| self.raise_system_exception("CX_SY_INVALID_REGEX", msg, loc))?;
        Ok((re, text))
    }

    fn store_matcher_groups(&mut self, mid: HeapId, chars: &[char], m: &crate::stdlib::RegexMatch) {
        let whole: String = chars[m.start_char..m.end_char].iter().collect();
        self.set_stdlib_attr(mid, "__SUB_0", AbapValue::Str(Rc::from(whole)));
        for (i, g) in m.groups.iter().enumerate() {
            let sub_s: String = match g {
                Some((gs, ge)) => chars[*gs..*ge].iter().collect(),
                None => String::new(),
            };
            self.set_stdlib_attr(
                mid,
                &format!("__SUB_{}", i + 1),
                AbapValue::Str(Rc::from(sub_s)),
            );
        }
    }

    // ─── 5. `CL_ABAP_RANDOM_INT` ──────────────────────────────────────────────

    fn invoke_random_int(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "CREATE" => {
                let mut seed = 1_337_i64;
                let mut min_v = 0_i64;
                let mut max_v = 100_i64;
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(0);
                    match a.name.as_deref() {
                        Some("SEED") => seed = v,
                        Some("MIN") => min_v = v,
                        Some("MAX") => max_v = v,
                        _ => {}
                    }
                }
                let state = (seed as u64).wrapping_add(0x9E37_79B9_7F4A_7C15) | 1;
                let mut attrs = HashMap::new();
                attrs.insert("__STATE".into(), AbapValue::Int8(state as i64));
                attrs.insert("__MIN".into(), AbapValue::Int8(min_v));
                attrs.insert("__MAX".into(), AbapValue::Int8(max_v.max(min_v)));
                let id = self.alloc_stdlib_object("CL_ABAP_RANDOM_INT", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_ABAP_RANDOM_INT".into(),
                    target: Some(id),
                })
            }
            "GET_NEXT" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                let mut s = self
                    .get_stdlib_attr(id, "__STATE")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1) as u64;
                let min_v = self
                    .get_stdlib_attr(id, "__MIN")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0);
                let max_v = self
                    .get_stdlib_attr(id, "__MAX")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(100);
                // xorshift64*
                s ^= s >> 12;
                s ^= s << 25;
                s ^= s >> 27;
                let out_u = s.wrapping_mul(0x2545_F491_4F6C_DD1D);
                self.set_stdlib_attr(id, "__STATE", AbapValue::Int8(s as i64));
                let span = (max_v - min_v).unsigned_abs().saturating_add(1);
                let res = min_v + (out_u % span) as i64;
                Ok(AbapValue::Int4(res as i32))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    // ─── 6. `CL_ABAP_CONV_CODEPAGE` & `CL_ABAP_TSTMP` ─────────────────────────

    fn invoke_conv_codepage(
        &mut self,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match (dyn_up, m_up) {
            ("CL_ABAP_CONV_CODEPAGE", "CREATE_OUT") => {
                let id = self.alloc_stdlib_object("CL_ABAP_CONV_OUT", HashMap::new());
                Ok(AbapValue::ObjRef {
                    class_name: "CL_ABAP_CONV_OUT".into(),
                    target: Some(id),
                })
            }
            ("CL_ABAP_CONV_CODEPAGE", "CREATE_IN") => {
                let id = self.alloc_stdlib_object("CL_ABAP_CONV_IN", HashMap::new());
                Ok(AbapValue::ObjRef {
                    class_name: "CL_ABAP_CONV_IN".into(),
                    target: Some(id),
                })
            }
            ("CL_ABAP_CONV_OUT", "CONVERT") => {
                let mut src = String::new();
                for a in args {
                    if a.name.as_deref().is_none_or(|n| n == "SOURCE") {
                        src = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                Ok(AbapValue::XString(src.into_bytes()))
            }
            ("CL_ABAP_CONV_IN", "CONVERT") => {
                let mut bytes = Vec::new();
                for a in args {
                    if a.name.as_deref().is_none_or(|n| n == "SOURCE") {
                        let v = self.eval_expr(&a.expr, None, loc)?;
                        if let AbapValue::XString(b) = v {
                            bytes = b;
                        } else if let Ok(AbapValue::XString(b)) = v.convert_to(&AbapType::XString) {
                            bytes = b;
                        }
                    }
                }
                let decoded = String::from_utf8_lossy(&bytes).into_owned();
                Ok(AbapValue::Str(Rc::from(decoded)))
            }
            _ => Ok(AbapValue::Str(Rc::from(""))),
        }
    }

    fn invoke_tstmp(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "ADD" => {
                let mut tstmp = String::new();
                let mut secs = 0.0_f64;
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    match a.name.as_deref() {
                        Some("TSTMP") => tstmp = v.to_abap_string(),
                        Some("SECS") => secs = v.to_f64().unwrap_or(0.0),
                        _ => {}
                    }
                }
                let next = format_utclong_epoch_secs(parse_utclong_epoch_secs(&tstmp) + secs);
                // Return compact 14-digit ABAP `timestamp` (`YYYYMMDDHHMMSS`) if input had no hyphens!
                if !tstmp.contains('-') {
                    let digits: String =
                        next.chars().filter(char::is_ascii_digit).take(14).collect();
                    return Ok(AbapValue::Str(Rc::from(digits)));
                }
                Ok(AbapValue::Str(Rc::from(next)))
            }
            "SUBTRACT" => {
                let mut t1 = String::new();
                let mut t2 = String::new();
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    match a.name.as_deref() {
                        Some("TSTMP1") => t1 = v,
                        Some("TSTMP2") => t2 = v,
                        _ => {}
                    }
                }
                let diff = parse_utclong_epoch_secs(&t1) - parse_utclong_epoch_secs(&t2);
                Ok(AbapValue::Int8(diff.round() as i64))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    // ─── 7. `CL_CSV_WRITER` / `CL_CSV_FACTORY` / `IF_CSV_WRITER` (2611 / 2027) ─

    fn invoke_csv_writer(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "NEW" | "CREATE" | "CREATE_WRITER" => {
                let mut sep = String::from(",");
                let mut delim = String::from("\"");
                let mut header = true;
                let mut line_break = String::from("\n");
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    match a.name.as_deref() {
                        Some("SEPARATOR" | "FIELD_SEPARATOR" | "SEP") => sep = v.to_abap_string(),
                        Some("DELIMITER" | "QUOTE" | "ENCLOSURE") => delim = v.to_abap_string(),
                        Some("HEADER" | "WITH_HEADER") => {
                            header =
                                matches!(v, AbapValue::Bool(true)) || v.to_abap_string() == "X";
                        }
                        Some("LINE_BREAK" | "END_OF_LINE") => line_break = v.to_abap_string(),
                        _ => {}
                    }
                }
                let mut attrs = HashMap::new();
                attrs.insert("__SEP".into(), AbapValue::Str(Rc::from(sep)));
                attrs.insert("__DELIM".into(), AbapValue::Str(Rc::from(delim)));
                attrs.insert("__HEADER".into(), AbapValue::Bool(header));
                attrs.insert("__EOL".into(), AbapValue::Str(Rc::from(line_break)));
                attrs.insert("__BUF".into(), AbapValue::Str(Rc::from("")));
                let id = self.alloc_stdlib_object("CL_CSV_WRITER", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_CSV_WRITER".into(),
                    target: Some(id),
                })
            }
            "WRITE" if me_id.is_none() => {
                // Static one-shot convenience `cl_csv_writer=>write( data = itab [separator = ';'] [header = abap_true] )`
                let mut data = AbapValue::Str(Rc::from(""));
                let mut sep = String::from(",");
                let mut delim = String::from("\"");
                let mut header = true;
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    match a.name.as_deref() {
                        Some("DATA" | "ITAB" | "TABLE") | None => data = v,
                        Some("SEPARATOR" | "FIELD_SEPARATOR" | "SEP") => sep = v.to_abap_string(),
                        Some("DELIMITER" | "QUOTE") => delim = v.to_abap_string(),
                        Some("HEADER" | "WITH_HEADER") => {
                            header =
                                matches!(v, AbapValue::Bool(true)) || v.to_abap_string() == "X";
                        }
                        _ => {}
                    }
                }
                let csv = render_abap_value_as_csv(&data, &sep, &delim, header, "\n");
                Ok(AbapValue::Str(Rc::from(csv)))
            }
            "SET_SEPARATOR" | "SET_FIELD_SEPARATOR" => {
                if let (Some(id), Some(first)) = (me_id, args.first()) {
                    let s = self.eval_expr(&first.expr, None, loc)?.to_abap_string();
                    self.set_stdlib_attr(id, "__SEP", AbapValue::Str(Rc::from(s)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: dyn_up.to_string(),
                    target: me_id,
                })
            }
            "SET_DELIMITER" | "SET_ENCLOSURE" => {
                if let (Some(id), Some(first)) = (me_id, args.first()) {
                    let s = self.eval_expr(&first.expr, None, loc)?.to_abap_string();
                    self.set_stdlib_attr(id, "__DELIM", AbapValue::Str(Rc::from(s)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: dyn_up.to_string(),
                    target: me_id,
                })
            }
            "SET_HEADER" | "SET_WITH_HEADER" => {
                if let (Some(id), Some(first)) = (me_id, args.first()) {
                    let v = self.eval_expr(&first.expr, None, loc)?;
                    let h = matches!(v, AbapValue::Bool(true)) || v.to_abap_string() == "X";
                    self.set_stdlib_attr(id, "__HEADER", AbapValue::Bool(h));
                }
                Ok(AbapValue::ObjRef {
                    class_name: dyn_up.to_string(),
                    target: me_id,
                })
            }
            "SET_LINE_BREAK" | "SET_END_OF_LINE" => {
                if let (Some(id), Some(first)) = (me_id, args.first()) {
                    let s = self.eval_expr(&first.expr, None, loc)?.to_abap_string();
                    self.set_stdlib_attr(id, "__EOL", AbapValue::Str(Rc::from(s)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: dyn_up.to_string(),
                    target: me_id,
                })
            }
            "WRITE_TABLE" | "WRITE_DATA" | "WRITE_STRUCTURE" | "WRITE" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Str(Rc::from("")));
                };
                let mut data = AbapValue::Str(Rc::from(""));
                for a in args {
                    if a.name.as_deref().is_none_or(|n| {
                        matches!(n, "DATA" | "ITAB" | "TABLE" | "STRUCTURE" | "ROW")
                    }) {
                        data = self.eval_expr(&a.expr, None, loc)?;
                    }
                }
                let sep = self
                    .get_stdlib_attr(id, "__SEP")
                    .map_or_else(|| ",".into(), |v| v.to_abap_string());
                let delim = self
                    .get_stdlib_attr(id, "__DELIM")
                    .map_or_else(|| "\"".into(), |v| v.to_abap_string());
                let header = matches!(
                    self.get_stdlib_attr(id, "__HEADER"),
                    Some(AbapValue::Bool(true))
                );
                let eol = self
                    .get_stdlib_attr(id, "__EOL")
                    .map_or_else(|| "\n".into(), |v| v.to_abap_string());
                let existing = self
                    .get_stdlib_attr(id, "__BUF")
                    .map_or_else(String::new, |v| v.to_abap_string());
                let emit_hdr = header && existing.is_empty();
                let chunk = render_abap_value_as_csv(&data, &sep, &delim, emit_hdr, &eol);
                let next_buf = if existing.is_empty() {
                    chunk
                } else {
                    format!("{existing}{eol}{chunk}")
                };
                self.set_stdlib_attr(id, "__BUF", AbapValue::Str(Rc::from(next_buf)));
                Ok(AbapValue::ObjRef {
                    class_name: dyn_up.to_string(),
                    target: me_id,
                })
            }
            "GET_CSV" | "TO_STRING" | "GET_STRING" => {
                let buf = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__BUF"))
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(AbapValue::Str(Rc::from(buf)))
            }
            "GET_XSTRING" => {
                let buf = me_id
                    .and_then(|id| self.get_stdlib_attr(id, "__BUF"))
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(AbapValue::XString(buf.into_bytes()))
            }
            _ => Ok(AbapValue::ObjRef {
                class_name: dyn_up.to_string(),
                target: me_id,
            }),
        }
    }

    // ─── 9. RAP100 Flight Messages, Test Doubles & Number Ranges ──────────────

    fn eval_named_arg(
        &mut self,
        args: &[HirCallArg],
        names: &[&str],
        loc: &SourceLoc,
    ) -> Result<Option<AbapValue>, VmSignal> {
        for a in args {
            if let Some(n) = &a.name
                && names.iter().any(|cand| n.eq_ignore_ascii_case(cand))
            {
                return Ok(Some(self.eval_expr(&a.expr, None, loc)?));
            }
        }
        Ok(None)
    }

    fn eval_first_or_named(
        &mut self,
        args: &[HirCallArg],
        names: &[&str],
        loc: &SourceLoc,
    ) -> Result<Option<AbapValue>, VmSignal> {
        if let Some(v) = self.eval_named_arg(args, names, loc)? {
            return Ok(Some(v));
        }
        if let Some(first) = args.first() {
            return Ok(Some(self.eval_expr(&first.expr, None, loc)?));
        }
        Ok(None)
    }

    pub(crate) fn construct_dmo_flight_message(
        &mut self,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let textid = self
            .eval_named_arg(args, &["TEXTID"], loc)?
            .map_or_else(String::new, |v| v.to_abap_string().to_ascii_uppercase());
        let customer_id = self
            .eval_named_arg(args, &["CUSTOMER_ID"], loc)?
            .map_or_else(String::new, |v| v.to_abap_string().trim().to_string());
        let agency_id = self
            .eval_named_arg(args, &["AGENCY_ID"], loc)?
            .map_or_else(String::new, |v| v.to_abap_string().trim().to_string());
        let begin_date = self
            .eval_named_arg(args, &["BEGIN_DATE"], loc)?
            .map_or_else(String::new, |v| v.to_abap_string().trim().to_string());
        let end_date = self
            .eval_named_arg(args, &["END_DATE"], loc)?
            .map_or_else(String::new, |v| v.to_abap_string().trim().to_string());

        let msg = match textid.as_str() {
            "ENTER_CUSTOMER_ID" => "Enter a customer ID.".to_string(),
            "CUSTOMER_UNKOWN" | "CUSTOMER_UNKNOWN" => format!("Customer {customer_id} unknown."),
            "ENTER_AGENCY_ID" => "Enter an agency ID.".to_string(),
            "AGENCY_UNKOWN" | "AGENCY_UNKNOWN" => format!("Agency {agency_id} unknown."),
            "ENTER_BEGIN_DATE" => "Enter a begin date.".to_string(),
            "ENTER_END_DATE" => "Enter an end date.".to_string(),
            "BEGIN_DATE_ON_OR_BEF_SYSDATE" => {
                format!("Begin date {begin_date} must be on or after system date.")
            }
            "BEGIN_DATE_BEF_END_DATE" => {
                format!("Begin date {begin_date} must be before end date {end_date}.")
            }
            "DISCOUNT_INVALID" => "Discount percentage must be between 1 and 100.".to_string(),
            "STATUS_INVALID" => "Overall status value is invalid.".to_string(),
            "UNAUTHORIZED" => "Not authorized to perform this operation.".to_string(),
            other if !other.is_empty() => format!("/DMO/CM_FLIGHT_MESSAGES: {other}"),
            _ => "Flight validation error.".to_string(),
        };
        Ok(AbapValue::Str(Rc::from(msg)))
    }

    fn resolve_cds_entity_base_tables(&self, entity_raw: &str) -> Vec<String> {
        let up = entity_raw.trim().to_ascii_uppercase();
        let mut tables = Vec::new();
        // Check BDEF persistent & draft tables
        for bdef in self.program.bdefs.values() {
            if let Some(eb) = bdef.find_entity(&up) {
                if let Some(pt) = &eb.persistent_table {
                    tables.push(pt.to_ascii_uppercase());
                }
                if let Some(dt) = &eb.draft_table {
                    tables.push(dt.to_ascii_uppercase());
                }
            }
        }
        // Check CDS view FROM source (recursive through projection)
        let mut cur = up.clone();
        for _ in 0..4 {
            if let Some(cv) = self.program.cds_views.get(&cur)
                && let abap_cloud_hir::SqlSourceKind::NamedEntity { name, .. } = &cv.query.from.kind
            {
                let next = name.to_ascii_uppercase();
                if self.db.get_table(&next).is_some() && !tables.contains(&next) {
                    tables.push(next.clone());
                }
                cur = next;
            } else {
                break;
            }
        }
        if tables.is_empty() && self.db.get_table(&up).is_some() {
            tables.push(up);
        }
        tables
    }

    fn invoke_cds_test_env(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "CREATE" | "CREATE_FOR_MULTIPLE_CDS" => {
                let mut tracked_tables: Vec<String> = Vec::new();
                if let Some(ent) = self.eval_named_arg(args, &["I_FOR_ENTITY"], loc)? {
                    let s = ent.to_abap_string();
                    tracked_tables.extend(self.resolve_cds_entity_base_tables(&s));
                }
                if let Some(AbapValue::Table(ents)) =
                    self.eval_named_arg(args, &["I_FOR_ENTITIES"], loc)?
                {
                    for row in &ents.rows {
                        let ename = row
                            .field("I_FOR_ENTITY")
                            .map(AbapValue::to_abap_string)
                            .unwrap_or_else(|| row.to_abap_string());
                        for t in self.resolve_cds_entity_base_tables(&ename) {
                            if !tracked_tables.contains(&t) {
                                tracked_tables.push(t);
                            }
                        }
                    }
                }
                let mut backups = HashMap::new();
                for tname in &tracked_tables {
                    if let Some(store) = self.db.get_table(tname) {
                        backups.insert(tname.clone(), store.rows.clone());
                    }
                }
                let mut attrs = HashMap::new();
                attrs.insert(
                    "__TABLES".into(),
                    AbapValue::Str(Rc::from(tracked_tables.join(","))),
                );
                let id = self.alloc_stdlib_object("IF_CDS_TEST_ENVIRONMENT", attrs);
                self.test_double_backups.insert(id, backups);
                Ok(AbapValue::ObjRef {
                    class_name: "IF_CDS_TEST_ENVIRONMENT".into(),
                    target: Some(id),
                })
            }
            "CLEAR_DOUBLES" => {
                if let Some(id) = me_id {
                    self.clear_test_double_tables(id);
                }
                Ok(AbapValue::Int4(0))
            }
            "INSERT_TEST_DATA" => {
                if let Some(val) = self.eval_first_or_named(args, &["I_DATA"], loc)? {
                    self.insert_test_double_rows(&val, loc)?;
                }
                Ok(AbapValue::Int4(0))
            }
            "DESTROY" => {
                if let Some(id) = me_id {
                    self.restore_test_double_tables(id);
                }
                Ok(AbapValue::Int4(0))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn invoke_osql_test_env(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "CREATE" => {
                let mut tracked_tables: Vec<String> = Vec::new();
                if let Some(AbapValue::Table(deps)) =
                    self.eval_first_or_named(args, &["I_DEPENDENCY_LIST"], loc)?
                {
                    for row in &deps.rows {
                        let tname = row.to_abap_string().trim().to_ascii_uppercase();
                        if !tname.is_empty() && !tracked_tables.contains(&tname) {
                            tracked_tables.push(tname);
                        }
                    }
                }
                let mut backups = HashMap::new();
                for tname in &tracked_tables {
                    if let Some(store) = self.db.get_table(tname) {
                        backups.insert(tname.clone(), store.rows.clone());
                    }
                }
                let mut attrs = HashMap::new();
                attrs.insert(
                    "__TABLES".into(),
                    AbapValue::Str(Rc::from(tracked_tables.join(","))),
                );
                let id = self.alloc_stdlib_object("IF_OSQL_TEST_ENVIRONMENT", attrs);
                self.test_double_backups.insert(id, backups);
                Ok(AbapValue::ObjRef {
                    class_name: "IF_OSQL_TEST_ENVIRONMENT".into(),
                    target: Some(id),
                })
            }
            "CLEAR_DOUBLES" => {
                if let Some(id) = me_id {
                    self.clear_test_double_tables(id);
                }
                Ok(AbapValue::Int4(0))
            }
            "INSERT_TEST_DATA" => {
                if let Some(val) = self.eval_first_or_named(args, &["I_DATA"], loc)? {
                    self.insert_test_double_rows(&val, loc)?;
                }
                Ok(AbapValue::Int4(0))
            }
            "DESTROY" => {
                if let Some(id) = me_id {
                    self.restore_test_double_tables(id);
                }
                Ok(AbapValue::Int4(0))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn clear_test_double_tables(&mut self, env_id: HeapId) {
        let tables_csv = self
            .get_stdlib_attr(env_id, "__TABLES")
            .map_or_else(String::new, |v| v.to_abap_string());
        for raw in tables_csv.split(',') {
            let t = raw.trim().to_ascii_uppercase();
            if !t.is_empty()
                && let Some(store) = self.db.get_table_mut(&t)
            {
                store.rows.clear();
            }
        }
    }

    fn restore_test_double_tables(&mut self, env_id: HeapId) {
        if let Some(backups) = self.test_double_backups.remove(&env_id) {
            for (tname, saved_rows) in backups {
                if let Some(store) = self.db.get_table_mut(&tname) {
                    store.rows = saved_rows;
                }
            }
        }
    }

    fn insert_test_double_rows(
        &mut self,
        data: &AbapValue,
        _loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let (table_name, rows) = match data {
            AbapValue::Table(t) => {
                let name = match &t.ty.row_type {
                    AbapType::Struct(st) => st.name.clone().unwrap_or_default(),
                    _ => String::new(),
                };
                (name.to_ascii_uppercase(), t.rows.clone())
            }
            AbapValue::Struct(s) => (
                s.ty.name.clone().unwrap_or_default().to_ascii_uppercase(),
                vec![AbapValue::Struct(s.clone())],
            ),
            _ => return Ok(()),
        };
        if table_name.is_empty() {
            return Ok(());
        }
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
        Ok(())
    }

    fn invoke_number_range_runtime(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        if m_up == "NUMBER_GET" {
            let obj = self
                .eval_named_arg(args, &["OBJECT"], loc)?
                .map_or_else(|| "DEFAULT".to_string(), |v| v.to_abap_string());
            let qty = self
                .eval_named_arg(args, &["QUANTITY"], loc)?
                .and_then(|v| v.to_i64().ok())
                .unwrap_or(1)
                .max(1);
            let counter = self.number_range_counters.entry(obj).or_insert(100);
            *counter += qty;
            let last_num = *counter;

            for a in args {
                if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                    match aname.as_str() {
                        "NUMBER" => {
                            self.write_place(
                                place,
                                abap_cloud_hir::AssignOp::Assign,
                                AbapValue::Int8(last_num),
                                loc,
                            )?;
                        }
                        "RETURNCODE" => {
                            self.write_place(
                                place,
                                abap_cloud_hir::AssignOp::Assign,
                                AbapValue::Str(Rc::from("")),
                                loc,
                            )?;
                        }
                        "RETURNED_QUANTITY" => {
                            self.write_place(
                                place,
                                abap_cloud_hir::AssignOp::Assign,
                                AbapValue::Int8(qty),
                                loc,
                            )?;
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(AbapValue::Int4(0))
    }

    // ─── 8. `CALL TRANSFORMATION id` with `OPTIONS name_handling` (2611/2027) ─

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_call_transformation(
        &mut self,
        trafo_name: &str,
        options: &[(String, HirExpr)],
        source_raw: Option<&HirExpr>,
        sources: &[(String, HirExpr)],
        result_is_json: bool,
        result_raw: Option<&HirPlace>,
        results: &[(String, HirPlace)],
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        if !trafo_name.eq_ignore_ascii_case("ID") {
            return Err(self.raise_system_exception(
                "CX_INVALID_TRANSFORMATION",
                format!("Only canonical `ID` transformation is built-in (got `{trafo_name}`)"),
                loc,
            ));
        }

        let mut name_handling = String::from("default");
        let mut suppress_initial = false;
        let mut clear_all = false;

        for (opt_k, opt_expr) in options {
            let v = self.eval_expr(opt_expr, None, loc)?.to_abap_string();
            let v_low = v.trim().to_ascii_lowercase();
            match opt_k.as_str() {
                "NAME_HANDLING" | "CAMEL_CASE" => {
                    if opt_k == "CAMEL_CASE" && (v == "X" || v_low == "true" || v_low == "on") {
                        name_handling = "lower_camel_case".into();
                    } else if matches!(
                        v_low.as_str(),
                        "default"
                            | "lower_case"
                            | "lower_camel_case"
                            | "upper_camel_case"
                            | "camel_case"
                    ) {
                        name_handling = if v_low == "camel_case" {
                            "lower_camel_case".into()
                        } else {
                            v_low
                        };
                    } else {
                        return Err(self.raise_system_exception(
                            "CX_SY_TRANS_OPTION_ERROR",
                            format!("Invalid CALL TRANSFORMATION name_handling option `{v}`"),
                            loc,
                        ));
                    }
                }
                "INITIAL_COMPONENTS" => {
                    suppress_initial = v_low == "suppress";
                }
                "CLEAR" => {
                    clear_all = v_low == "all";
                }
                _ => {}
            }
        }

        // Mode A: Serialization (`SOURCE k1 = v1 ... RESULT JSON|XML dst`)
        if let Some(dst_place) = result_raw {
            if result_is_json {
                let mut root_obj = serde_json::Map::new();
                for (src_name, src_expr) in sources {
                    let sv = self.eval_expr(src_expr, None, loc)?;
                    let mapped_root = transform_trafo_identifier(src_name, &name_handling);
                    let jv = abap_to_trafo_json(&sv, &name_handling, suppress_initial);
                    root_obj.insert(mapped_root, jv);
                }
                let out_s =
                    serde_json::to_string(&serde_json::Value::Object(root_obj)).unwrap_or_default();
                self.write_place(
                    dst_place,
                    AssignOp::Assign,
                    AbapValue::Str(Rc::from(out_s)),
                    loc,
                )?;
            } else {
                // Lightweight asXML representation honoring `name_handling`!
                let mut xml = String::from(
                    "<asx:abap xmlns:asx=\"http://www.sap.com/abapxml\" version=\"1.0\"><asx:values>",
                );
                for (src_name, src_expr) in sources {
                    let sv = self.eval_expr(src_expr, None, loc)?;
                    let tag = transform_trafo_identifier(src_name, &name_handling);
                    xml.push_str(&abap_to_trafo_xml(
                        &tag,
                        &sv,
                        &name_handling,
                        suppress_initial,
                    ));
                }
                xml.push_str("</asx:values></asx:abap>");
                self.write_place(
                    dst_place,
                    AssignOp::Assign,
                    AbapValue::Str(Rc::from(xml)),
                    loc,
                )?;
            }
            return Ok(());
        }

        // Mode B: Deserialization (`SOURCE JSON|XML raw_in RESULT k1 = dst1 ...`)
        if let Some(raw_e) = source_raw {
            let raw_in = self.eval_expr(raw_e, None, loc)?.to_abap_string();
            let parsed: serde_json::Value = serde_json::from_str(&raw_in).map_err(|e| {
                self.raise_system_exception(
                    "CX_ST_FORMAT_ERROR",
                    format!("Invalid JSON in CALL TRANSFORMATION: {e}"),
                    loc,
                )
            })?;
            if let serde_json::Value::Object(root_map) = &parsed {
                for (res_name, res_place) in results {
                    let mut existing = self.read_place(res_place, loc)?;
                    if clear_all {
                        existing.clear();
                    }
                    let target_ty = existing.abap_type();
                    let expected_root = transform_trafo_identifier(res_name, &name_handling);
                    let norm_res = normalize_field_match_key(res_name);
                    if let Some((_, sub_jv)) = root_map.iter().find(|(k, _)| {
                        *k == &expected_root || normalize_field_match_key(k) == norm_res
                    }) {
                        let populated = json_to_abap_value(sub_jv, &target_ty);
                        self.write_place(res_place, AssignOp::Assign, populated, loc)?;
                    } else if clear_all {
                        self.write_place(res_place, AssignOp::Assign, existing, loc)?;
                    }
                }
            }
        }

        Ok(())
    }
}

// ─── JSON <-> `AbapValue` Conversion Helpers ──────────────────────────────────

fn decimal_fits_f64_losslessly(s: &str) -> bool {
    let unsigned = s.trim().trim_start_matches(['+', '-']);
    let (int_part, frac_part) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let int_trimmed = int_part.trim_start_matches('0');
    let frac_trimmed = frac_part.trim_end_matches('0');
    let sig_digits = if int_trimmed.is_empty() {
        frac_trimmed.trim_start_matches('0').len()
    } else {
        int_trimmed.len() + frac_trimmed.len()
    };
    sig_digits <= 15
}

pub(crate) fn abap_to_json_value(
    val: &AbapValue,
    pretty_mode: &str,
    compress: bool,
) -> serde_json::Value {
    match val {
        AbapValue::Int4(n) => serde_json::Value::Number((*n).into()),
        AbapValue::Int8(n) => serde_json::Value::Number((*n).into()),
        AbapValue::Float(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        AbapValue::DecFloat(d) => {
            let s = d.to_string();
            if decimal_fits_f64_losslessly(&s) {
                s.parse::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64)
                    .map_or(serde_json::Value::String(s), serde_json::Value::Number)
            } else {
                serde_json::Value::String(s)
            }
        }
        AbapValue::Packed(p) => {
            let s = p.to_string();
            if decimal_fits_f64_losslessly(&s) {
                s.parse::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64)
                    .map_or(serde_json::Value::String(s), serde_json::Value::Number)
            } else {
                serde_json::Value::String(s)
            }
        }
        AbapValue::Bool(b) => serde_json::Value::Bool(*b),
        AbapValue::Date(d) => {
            let ds = std::str::from_utf8(d).unwrap_or("00000000");
            if ds == "00000000" {
                serde_json::Value::String(String::new())
            } else {
                serde_json::Value::String(format!("{}-{}-{}", &ds[0..4], &ds[4..6], &ds[6..8]))
            }
        }
        AbapValue::Time(t) => {
            let ts = std::str::from_utf8(t).unwrap_or("000000");
            serde_json::Value::String(format!("{}:{}:{}", &ts[0..2], &ts[2..4], &ts[4..6]))
        }
        AbapValue::Struct(s) => {
            let mut map = serde_json::Map::new();
            for (sf, fv) in s.ty.fields.iter().zip(&s.fields) {
                if compress && fv.is_initial() {
                    continue;
                }
                let key = format_json_key(&sf.name, pretty_mode);
                map.insert(key, abap_to_json_value(fv, pretty_mode, compress));
            }
            serde_json::Value::Object(map)
        }
        AbapValue::Table(t) => serde_json::Value::Array(
            t.rows
                .iter()
                .map(|r| abap_to_json_value(r, pretty_mode, compress))
                .collect(),
        ),
        AbapValue::XString(bytes) => {
            if bytes.starts_with(b"data:")
                && let Ok(s) = std::str::from_utf8(bytes)
            {
                return serde_json::Value::String(s.to_string());
            }
            serde_json::Value::String(val.to_abap_string())
        }
        other => serde_json::Value::String(other.to_abap_string()),
    }
}

pub(crate) fn format_json_key(abap_name: &str, mode: &str) -> String {
    match mode {
        "X" | "Y" => {
            // `CAMEL_CASE`: `TRAVEL_ID` -> `travelId`
            let mut out = String::with_capacity(abap_name.len());
            let mut cap_next = false;
            for ch in abap_name.chars() {
                if ch == '_' {
                    cap_next = true;
                } else if out.is_empty() {
                    out.extend(ch.to_lowercase());
                    cap_next = false;
                } else if cap_next {
                    out.extend(ch.to_uppercase());
                    cap_next = false;
                } else {
                    out.extend(ch.to_lowercase());
                }
            }
            out
        }
        "L" => abap_name.to_ascii_lowercase(),
        _ => abap_name.to_ascii_uppercase(),
    }
}

fn normalize_field_match_key(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub(crate) fn json_to_abap_value(jv: &serde_json::Value, target_ty: &AbapType) -> AbapValue {
    match target_ty {
        AbapType::Struct(st) => {
            let mut out = match AbapValue::initial_for(target_ty) {
                AbapValue::Struct(s) => *s,
                _ => unreachable!(),
            };
            if let serde_json::Value::Object(obj) = jv {
                for (sf, slot) in st.fields.iter().zip(&mut out.fields) {
                    let norm_sf = normalize_field_match_key(&sf.name);
                    if let Some((_, matched_jv)) = obj
                        .iter()
                        .find(|(k, _)| normalize_field_match_key(k) == norm_sf)
                    {
                        *slot = json_to_abap_value(matched_jv, &sf.ty);
                    }
                }
            }
            AbapValue::Struct(Box::new(out))
        }
        AbapType::Table(tt) => {
            let mut itab = ItabData::new(Rc::clone(tt));
            if let serde_json::Value::Array(arr) = jv {
                for item in arr {
                    let row = json_to_abap_value(item, &tt.row_type);
                    let _ = itab.append(row);
                }
            }
            AbapValue::Table(Rc::new(itab))
        }
        AbapType::Bool => match jv {
            serde_json::Value::Bool(b) => AbapValue::Bool(*b),
            serde_json::Value::String(s) => {
                AbapValue::Bool(s == "X" || s.eq_ignore_ascii_case("true"))
            }
            _ => AbapValue::Bool(false),
        },
        AbapType::Date => {
            if let serde_json::Value::String(s) = jv {
                let digits: String = s.chars().filter(char::is_ascii_digit).collect();
                AbapValue::Str(Rc::from(digits))
                    .convert_to(&AbapType::Date)
                    .unwrap_or_else(|_| AbapValue::initial_for(&AbapType::Date))
            } else {
                AbapValue::initial_for(&AbapType::Date)
            }
        }
        AbapType::Time => {
            if let serde_json::Value::String(s) = jv {
                let digits: String = s.chars().filter(char::is_ascii_digit).collect();
                AbapValue::Str(Rc::from(digits))
                    .convert_to(&AbapType::Time)
                    .unwrap_or_else(|_| AbapValue::initial_for(&AbapType::Time))
            } else {
                AbapValue::initial_for(&AbapType::Time)
            }
        }
        AbapType::XString => {
            if let serde_json::Value::String(s) = jv {
                if s.starts_with("data:") {
                    return AbapValue::XString(s.as_bytes().to_vec());
                }
                AbapValue::Str(Rc::from(s.as_str()))
                    .convert_to(&AbapType::XString)
                    .unwrap_or_else(|_| AbapValue::XString(Vec::new()))
            } else {
                AbapValue::XString(Vec::new())
            }
        }
        AbapType::DecFloat16 | AbapType::DecFloat34 => {
            let kind = if matches!(target_ty, AbapType::DecFloat16) {
                abap_cloud_value::DecFloatKind::DecFloat16
            } else {
                abap_cloud_value::DecFloatKind::DecFloat34
            };
            let raw_s = match jv {
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::String(s) => s.clone(),
                _ => "0".into(),
            };
            abap_cloud_value::DecFloat::parse_str(&raw_s, kind)
                .map_or_else(|_| AbapValue::initial_for(target_ty), AbapValue::DecFloat)
        }
        AbapType::Packed { len, decimals } => {
            let raw_s = match jv {
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::String(s) => s.clone(),
                _ => "0".into(),
            };
            PackedDecimal::parse_str(&raw_s, *len, *decimals)
                .map_or_else(|_| AbapValue::initial_for(target_ty), AbapValue::Packed)
        }
        _ => {
            let raw = match jv {
                serde_json::Value::Null => AbapValue::initial_for(target_ty),
                serde_json::Value::Bool(b) => AbapValue::Bool(*b),
                serde_json::Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        AbapValue::Int8(i)
                    } else {
                        AbapValue::Float(n.as_f64().unwrap_or(0.0))
                    }
                }
                serde_json::Value::String(s) => AbapValue::Str(Rc::from(s.as_str())),
                other => AbapValue::Str(Rc::from(other.to_string())),
            };
            raw.convert_to(target_ty)
                .unwrap_or_else(|_| AbapValue::initial_for(target_ty))
        }
    }
}

fn rtti_component_table_type() -> Rc<TableType> {
    let row_st = Rc::new(StructType {
        name: Some("ABAP_COMPONENTDESCR".into()),
        fields: vec![
            StructField {
                name: "NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "TYPE_KIND".into(),
                ty: AbapType::Char(1),
            },
            StructField {
                name: "LENGTH".into(),
                ty: AbapType::Int4,
            },
            StructField {
                name: "DECIMALS".into(),
                ty: AbapType::Int4,
            },
        ],
    });
    Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(row_st),
        key_fields: vec!["NAME".into()],
        unique: false,
        secondary_keys: Vec::new(),
    })
}

fn elem_type_kind_len_dec(ty: &AbapType) -> (&'static str, i32, i32) {
    match ty {
        AbapType::Int1 => ("b", 1, 0),
        AbapType::Int2 => ("s", 2, 0),
        AbapType::Int4 => ("I", 4, 0),
        AbapType::Int8 => ("8", 8, 0),
        AbapType::Float => ("F", 8, 0),
        AbapType::DecFloat16 => ("a", 8, 0),
        AbapType::DecFloat34 => ("e", 16, 0),
        AbapType::Packed { len, decimals } => ("P", *len as i32, *decimals as i32),
        AbapType::Char(n) => ("C", *n as i32, 0),
        AbapType::Numc(n) => ("N", *n as i32, 0),
        AbapType::Date => ("D", 8, 0),
        AbapType::Time => ("T", 6, 0),
        AbapType::Bool => ("C", 1, 0),
        AbapType::XString => ("y", 0, 0),
        AbapType::Hex(n) => ("X", *n as i32, 0),
        AbapType::Struct(_) | AbapType::PolymorphicStruct(_) | AbapType::NamedDataType(_) => {
            ("u", 0, 0)
        }
        AbapType::Table(_) => ("h", 0, 0),
        AbapType::ObjRef(_) => ("r", 8, 0),
        AbapType::DataRef(_) => ("l", 8, 0),
        AbapType::String | AbapType::Any => ("g", 0, 0),
    }
}

// ─── RFC 4180 CSV & `CALL TRANSFORMATION id` Name-Handling Helpers ────────────

fn escape_csv_cell(raw: &str, sep: &str, delim: &str) -> String {
    let needs_quote = (!sep.is_empty() && raw.contains(sep))
        || (!delim.is_empty() && raw.contains(delim))
        || raw.contains('\n')
        || raw.contains('\r');
    if needs_quote && !delim.is_empty() {
        let escaped = raw.replace(delim, &format!("{delim}{delim}"));
        format!("{delim}{escaped}{delim}")
    } else {
        raw.to_string()
    }
}

fn render_abap_value_as_csv(
    val: &AbapValue,
    sep: &str,
    delim: &str,
    with_header: bool,
    eol: &str,
) -> String {
    match val {
        AbapValue::Table(t) => {
            let mut lines = Vec::with_capacity(t.rows.len() + 1);
            if with_header {
                if let AbapType::Struct(st) = &t.ty.row_type {
                    let hdr: Vec<String> = st
                        .fields
                        .iter()
                        .map(|f| escape_csv_cell(&f.name.to_ascii_lowercase(), sep, delim))
                        .collect();
                    lines.push(hdr.join(sep));
                } else {
                    lines.push("value".into());
                }
            }
            for r in &t.rows {
                match r {
                    AbapValue::Struct(s) => {
                        let cells: Vec<String> = s
                            .fields
                            .iter()
                            .map(|fv| escape_csv_cell(&fv.to_abap_string(), sep, delim))
                            .collect();
                        lines.push(cells.join(sep));
                    }
                    scalar => lines.push(escape_csv_cell(&scalar.to_abap_string(), sep, delim)),
                }
            }
            lines.join(eol)
        }
        AbapValue::Struct(s) => {
            let mut lines = Vec::with_capacity(2);
            if with_header {
                let hdr: Vec<String> =
                    s.ty.fields
                        .iter()
                        .map(|f| escape_csv_cell(&f.name.to_ascii_lowercase(), sep, delim))
                        .collect();
                lines.push(hdr.join(sep));
            }
            let cells: Vec<String> = s
                .fields
                .iter()
                .map(|fv| escape_csv_cell(&fv.to_abap_string(), sep, delim))
                .collect();
            lines.push(cells.join(sep));
            lines.join(eol)
        }
        other => escape_csv_cell(&other.to_abap_string(), sep, delim),
    }
}

/// Official SAP Kernel 9.20+ / 2611 `CALL TRANSFORMATION id OPTIONS name_handling = ...` rule:
/// - `default` -> `UPPER_CASE`
/// - `lower_case` -> `lower_case`
/// - `lower_camel_case` / `upper_camel_case`:
///   - Preserves leading & trailing underscores.
///   - If only underscores exist (`___` or `_`), drops one underscore (`__` or `""`).
///   - Double underscores `__` inside the body collapse to `_`; single `_` uppercases the next char!
fn transform_trafo_identifier(raw: &str, mode: &str) -> String {
    match mode {
        "lower_case" => raw.to_ascii_lowercase(),
        "lower_camel_case" | "upper_camel_case" => {
            let upper_first = mode == "upper_camel_case";
            let chars: Vec<char> = raw.chars().collect();
            if chars.iter().all(|&c| c == '_') {
                return "_".repeat(chars.len().saturating_sub(1));
            }
            let lead = chars.iter().take_while(|&&c| c == '_').count();
            let trail = chars.iter().rev().take_while(|&&c| c == '_').count();
            let mid = &chars[lead..chars.len().saturating_sub(trail)];

            let mut out = "_".repeat(lead);
            let mut idx = 0;
            let mut first_alpha = true;
            let mut cap_next = false;
            while idx < mid.len() {
                if mid[idx] == '_' {
                    if mid.get(idx + 1) == Some(&'_') {
                        out.push('_');
                        idx += 2;
                        cap_next = false;
                    } else {
                        cap_next = true;
                        idx += 1;
                    }
                } else {
                    let ch = mid[idx];
                    if first_alpha {
                        first_alpha = false;
                        if upper_first {
                            out.extend(ch.to_uppercase());
                        } else {
                            out.extend(ch.to_lowercase());
                        }
                        cap_next = false;
                    } else if cap_next {
                        out.extend(ch.to_uppercase());
                        cap_next = false;
                    } else {
                        out.extend(ch.to_lowercase());
                    }
                    idx += 1;
                }
            }
            out.push_str(&"_".repeat(trail));
            out
        }
        _ => raw.to_ascii_uppercase(),
    }
}

fn abap_to_trafo_json(
    val: &AbapValue,
    name_handling: &str,
    suppress_initial: bool,
) -> serde_json::Value {
    match val {
        AbapValue::Struct(s) => {
            let mut map = serde_json::Map::new();
            for (sf, fv) in s.ty.fields.iter().zip(&s.fields) {
                if suppress_initial && fv.is_initial() {
                    continue;
                }
                let k = transform_trafo_identifier(&sf.name, name_handling);
                map.insert(k, abap_to_trafo_json(fv, name_handling, suppress_initial));
            }
            serde_json::Value::Object(map)
        }
        AbapValue::Table(t) => serde_json::Value::Array(
            t.rows
                .iter()
                .map(|r| abap_to_trafo_json(r, name_handling, suppress_initial))
                .collect(),
        ),
        other => abap_to_json_value(other, "", suppress_initial),
    }
}

fn abap_to_trafo_xml(
    tag: &str,
    val: &AbapValue,
    name_handling: &str,
    suppress_initial: bool,
) -> String {
    match val {
        AbapValue::Struct(s) => {
            let mut inner = String::new();
            for (sf, fv) in s.ty.fields.iter().zip(&s.fields) {
                if suppress_initial && fv.is_initial() {
                    continue;
                }
                let ftag = transform_trafo_identifier(&sf.name, name_handling);
                inner.push_str(&abap_to_trafo_xml(
                    &ftag,
                    fv,
                    name_handling,
                    suppress_initial,
                ));
            }
            if tag.is_empty() {
                inner
            } else {
                format!("<{tag}>{inner}</{tag}>")
            }
        }
        AbapValue::Table(t) => {
            let mut inner = String::new();
            for r in &t.rows {
                inner.push_str(&abap_to_trafo_xml(
                    "item",
                    r,
                    name_handling,
                    suppress_initial,
                ));
            }
            if tag.is_empty() {
                inner
            } else {
                format!("<{tag}>{inner}</{tag}>")
            }
        }
        other => {
            let esc = other
                .to_abap_string()
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            if tag.is_empty() {
                esc
            } else {
                format!("<{tag}>{esc}</{tag}>")
            }
        }
    }
}
