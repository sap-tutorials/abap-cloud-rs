//! Released SAP BTP ABAP Cloud Standard Library Classes:
//! - `/UI2/CL_JSON` & `XCO_CP_JSON` (JSON serialize / deserialize with camelCase & typed mapping)
//! - `CL_SYSTEM_UUID` (`create_uuid_c36_static`, `create_uuid_c32_static`, `create_uuid_x16_static`)
//! - `CL_ABAP_TYPEDESCR` / `CL_ABAP_STRUCTDESCR` / `CL_ABAP_TABLEDESCR` / `CL_ABAP_ELEMDESCR` (RTTI)
//! - `CL_ABAP_REGEX` & `CL_ABAP_MATCHER` (PCRE regular expression objects)
//! - `CL_ABAP_RANDOM_INT` (seeded deterministic bounded integer PRNG)
//! - `CL_ABAP_CONV_CODEPAGE` (`create_in` / `create_out` UTF-8 <-> `xstring`)
//! - `CL_ABAP_CHAR_UTILITIES`, `CL_ABAP_CONTEXT_INFO`, `CL_ABAP_TSTMP`

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::rc::Rc;

use abap_cloud_hir::{
    AssignOp, HirCallArg, HirExpr, HirMethodSig, HirPlace, ParamKind, RapHandlerKind, SourceLoc,
};
use abap_cloud_value::{
    AbapType, AbapValue, DecFloat, DecFloatKind, HeapId, ItabData, PackedDecimal, StructField,
    StructType, StructValue, TableKind, TableType,
};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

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

#[derive(Debug, Clone)]
pub(crate) enum CallCountExpectation {
    Exact(usize),
    AtLeast(usize),
}

#[derive(Debug, Clone)]
pub(crate) struct TestDoublePendingConfig {
    pub returning: Option<AbapValue>,
    pub set_params: HashMap<String, AbapValue>,
    pub raising: Option<AbapValue>,
    pub ignored_params: HashSet<String>,
    pub ignore_all_params: bool,
    pub expectation: Option<CallCountExpectation>,
}

#[derive(Debug, Clone)]
pub(crate) struct TestDoubleStubRule {
    pub method_name: String,
    pub match_args: Vec<(String, AbapValue)>,
    pub ignore_all_params: bool,
    pub ignored_params: HashSet<String>,
    pub returning: Option<AbapValue>,
    pub set_params: HashMap<String, AbapValue>,
    pub raising: Option<AbapValue>,
    pub expectation: Option<CallCountExpectation>,
    pub actual_calls: usize,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TestDoubleState {
    pub interface_name: String,
    pub pending_config: Option<TestDoublePendingConfig>,
    pub rules: Vec<TestDoubleStubRule>,
}

#[derive(Debug, Clone)]
pub(crate) enum SxmlChild {
    Elem(SxmlElem),
    Text(String),
}

#[derive(Debug, Clone)]
pub(crate) struct SxmlElem {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<SxmlChild>,
}

#[derive(Debug, Clone)]
pub(crate) struct SxmlWriterState {
    /// `0` = `IF_SXML=>CO_XT_XML10`, `4` = `IF_SXML=>CO_XT_JSON`
    pub format: i32,
    pub stack: Vec<SxmlElem>,
    pub roots: Vec<SxmlElem>,
}

#[derive(Debug, Clone)]
pub(crate) enum SxmlToken {
    ElementOpen {
        name: String,
        attrs: Vec<(String, String)>,
    },
    ElementClose {
        name: String,
    },
    Value {
        value: String,
    },
    Final,
}

#[derive(Debug, Clone)]
pub(crate) struct SxmlReaderState {
    pub tokens: Vec<SxmlToken>,
    /// `None` before the first `NEXT_NODE( )`, `Some(idx)` afterwards.
    pub pos: Option<usize>,
    /// Attribute cursor for `NEXT_ATTRIBUTE( )` on an `ElementOpen` token.
    pub attr_pos: Option<usize>,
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
            // `CL_ABAP_OBJECTDESCR` dynamic PARAMETER-TABLE binding kinds
            ("CL_ABAP_OBJECTDESCR" | "CL_ABAP_CLASSDESCR" | "CL_ABAP_INTFDESCR", "EXPORTING") => {
                Some(AbapValue::Char {
                    value: "E".into(),
                    len: 1,
                })
            }
            ("CL_ABAP_OBJECTDESCR" | "CL_ABAP_CLASSDESCR" | "CL_ABAP_INTFDESCR", "IMPORTING") => {
                Some(AbapValue::Char {
                    value: "I".into(),
                    len: 1,
                })
            }
            ("CL_ABAP_OBJECTDESCR" | "CL_ABAP_CLASSDESCR" | "CL_ABAP_INTFDESCR", "CHANGING") => {
                Some(AbapValue::Char {
                    value: "C".into(),
                    len: 1,
                })
            }
            ("CL_ABAP_OBJECTDESCR" | "CL_ABAP_CLASSDESCR" | "CL_ABAP_INTFDESCR", "RECEIVING") => {
                Some(AbapValue::Char {
                    value: "R".into(),
                    len: 1,
                })
            }
            // `XCO_CP=>SY` fluent system helper
            ("XCO_CP", "SY") => {
                let id = self.alloc_stdlib_object("XCO_CP_SY", HashMap::new());
                Some(AbapValue::ObjRef {
                    class_name: "XCO_CP_SY".into(),
                    target: Some(id),
                })
            }
            ("XCO_CP_UUID", "FORMAT") => {
                let mut attrs = HashMap::new();
                attrs.insert("C32".into(), AbapValue::Str(Rc::from("C32")));
                attrs.insert("C36".into(), AbapValue::Str(Rc::from("C36")));
                attrs.insert("C22".into(), AbapValue::Str(Rc::from("C22")));
                attrs.insert("X16".into(), AbapValue::Str(Rc::from("X16")));
                let id = self.alloc_stdlib_object("XCO_CP_UUID_FORMAT", attrs);
                Some(AbapValue::ObjRef {
                    class_name: "XCO_CP_UUID_FORMAT".into(),
                    target: Some(id),
                })
            }
            ("XCO_CP_DATE", "FORMAT") => {
                let mut attrs = HashMap::new();
                attrs.insert(
                    "ISO_8601_EXTENDED".into(),
                    AbapValue::Str(Rc::from("ISO_8601_EXTENDED")),
                );
                attrs.insert(
                    "ISO_8601_BASIC".into(),
                    AbapValue::Str(Rc::from("ISO_8601_BASIC")),
                );
                let id = self.alloc_stdlib_object("XCO_CP_DATE_FORMAT", attrs);
                Some(AbapValue::ObjRef {
                    class_name: "XCO_CP_DATE_FORMAT".into(),
                    target: Some(id),
                })
            }
            ("XCO_CP_TIME", "FORMAT") => {
                let mut attrs = HashMap::new();
                attrs.insert(
                    "ISO_8601_EXTENDED".into(),
                    AbapValue::Str(Rc::from("ISO_8601_EXTENDED")),
                );
                attrs.insert(
                    "ISO_8601_BASIC".into(),
                    AbapValue::Str(Rc::from("ISO_8601_BASIC")),
                );
                let id = self.alloc_stdlib_object("XCO_CP_TIME_FORMAT", attrs);
                Some(AbapValue::ObjRef {
                    class_name: "XCO_CP_TIME_FORMAT".into(),
                    target: Some(id),
                })
            }
            // `CL_ABAP_CORRESPONDING=>MAPPING_*` constants
            ("CL_ABAP_CORRESPONDING", "MAPPING_DEFAULT") => Some(AbapValue::Int4(0)),
            ("CL_ABAP_CORRESPONDING", "MAPPING_COMPONENT") => Some(AbapValue::Int4(1)),
            ("CL_ABAP_CORRESPONDING", "MAPPING_EXCEPT_COMPONENT") => Some(AbapValue::Int4(2)),
            ("CL_ABAP_CORRESPONDING", "MAPPING_EXCEPT_ALL") => Some(AbapValue::Int4(3)),
            ("CL_ABAP_CORRESPONDING", "MAPPING_DISCARDING_DUPLICATES") => Some(AbapValue::Int4(4)),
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
            ("IF_ABAP_BEHV", "AUTH") => {
                let st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_AUTH".into()),
                    fields: vec![
                        StructField {
                            name: "ALLOWED".into(),
                            ty: AbapType::Numc(2),
                        },
                        StructField {
                            name: "UNAUTHORIZED".into(),
                            ty: AbapType::Numc(2),
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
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
                })))
            }
            ("IF_ABAP_BEHV", "OP") => {
                let m_names = ["CREATE", "CREATE_BA", "UPDATE", "DELETE", "ACTION"];
                let m_vals = ["C", "CBA", "U", "D", "A"];
                let m_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_OP_M".into()),
                    fields: m_names
                        .iter()
                        .map(|n| StructField {
                            name: (*n).into(),
                            ty: AbapType::String,
                        })
                        .collect(),
                });
                let m_val = AbapValue::Struct(Box::new(StructValue {
                    ty: Rc::clone(&m_st),
                    fields: m_vals
                        .iter()
                        .map(|v| AbapValue::Str(Rc::from(*v)))
                        .collect(),
                }));

                let r_names = ["READ", "READ_BA", "EVALUATE"];
                let r_vals = ["R", "RBA", "EVALUATE"];
                let r_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_OP_R".into()),
                    fields: r_names
                        .iter()
                        .map(|n| StructField {
                            name: (*n).into(),
                            ty: AbapType::String,
                        })
                        .collect(),
                });
                let r_val = AbapValue::Struct(Box::new(StructValue {
                    ty: Rc::clone(&r_st),
                    fields: r_vals
                        .iter()
                        .map(|v| AbapValue::Str(Rc::from(*v)))
                        .collect(),
                }));

                let op_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_OP".into()),
                    fields: vec![
                        StructField {
                            name: "M".into(),
                            ty: AbapType::Struct(m_st),
                        },
                        StructField {
                            name: "R".into(),
                            ty: AbapType::Struct(r_st),
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: op_st,
                    fields: vec![m_val, r_val],
                })))
            }
            ("IF_ABAP_BEHV", "CAUSE") => {
                let names = [
                    "UNSPECIFIC",
                    "NOT_FOUND",
                    "UNAUTHORIZED",
                    "LOCKED",
                    "CONFLICT",
                    "FAIL",
                    "DISABLED",
                    "DEPENDENCY",
                    "UNSUPPORTED",
                ];
                let st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_CAUSE".into()),
                    fields: names
                        .iter()
                        .map(|n| StructField {
                            name: (*n).into(),
                            ty: AbapType::String,
                        })
                        .collect(),
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: names.iter().map(|n| AbapValue::Str(Rc::from(*n))).collect(),
                })))
            }
            ("IF_ABAP_BEHV", "PERM") => {
                let op_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_PERM_O".into()),
                    fields: vec![
                        StructField {
                            name: "ENABLED".into(),
                            ty: AbapType::Numc(2),
                        },
                        StructField {
                            name: "DISABLED".into(),
                            ty: AbapType::Numc(2),
                        },
                        StructField {
                            name: "UNAUTHORIZED".into(),
                            ty: AbapType::Numc(2),
                        },
                    ],
                });
                let fld_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_PERM_F".into()),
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
                let perm_st = Rc::new(StructType {
                    name: Some("IF_ABAP_BEHV_PERM".into()),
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
                    ty: perm_st,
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
                                AbapValue::Numc {
                                    digits: "02".into(),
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
            ("IF_AUNIT_CONSTANTS", "QUIT") => {
                let st = Rc::new(StructType {
                    name: Some("TY_QUIT".into()),
                    fields: vec![
                        StructField {
                            name: "NO".into(),
                            ty: AbapType::Int4,
                        },
                        StructField {
                            name: "METHOD".into(),
                            ty: AbapType::Int4,
                        },
                        StructField {
                            name: "CLASS".into(),
                            ty: AbapType::Int4,
                        },
                        StructField {
                            name: "TEST".into(),
                            ty: AbapType::Int4,
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![
                        AbapValue::Int4(0),
                        AbapValue::Int4(1),
                        AbapValue::Int4(2),
                        AbapValue::Int4(3),
                    ],
                })))
            }
            ("IF_AUNIT_CONSTANTS", "SEVERITY") => {
                let st = Rc::new(StructType {
                    name: Some("TY_SEVERITY".into()),
                    fields: vec![
                        StructField {
                            name: "TOLERABLE".into(),
                            ty: AbapType::Int4,
                        },
                        StructField {
                            name: "CRITICAL".into(),
                            ty: AbapType::Int4,
                        },
                        StructField {
                            name: "FATAL".into(),
                            ty: AbapType::Int4,
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![AbapValue::Int4(0), AbapValue::Int4(1), AbapValue::Int4(2)],
                })))
            }
            ("IF_AUNIT_CONSTANTS", "YES") => Some(AbapValue::Bool(true)),
            ("IF_AUNIT_CONSTANTS", "NO") => Some(AbapValue::Bool(false)),
            // `CL_ABAP_TYPEDESCR` constants (inherited by all `CL_ABAP_*DESCR` subclasses)
            (
                "CL_ABAP_TYPEDESCR"
                | "CL_ABAP_DATADESCR"
                | "CL_ABAP_COMPLEXDESCR"
                | "CL_ABAP_ELEMDESCR"
                | "CL_ABAP_STRUCTDESCR"
                | "CL_ABAP_TABLEDESCR"
                | "CL_ABAP_REFDESCR"
                | "CL_ABAP_OBJECTDESCR"
                | "CL_ABAP_CLASSDESCR"
                | "CL_ABAP_INTFDESCR",
                _,
            ) if let Some(ch) = match mem.as_str() {
                "KIND_ELEM" => Some("E"),
                "KIND_STRUCT" => Some("S"),
                "KIND_TABLE" => Some("T"),
                "KIND_CLASS" => Some("C"),
                "KIND_INTF" => Some("I"),
                "KIND_REF" => Some("R"),
                "TYPEKIND_INT" => Some("I"),
                "TYPEKIND_INT8" => Some("8"),
                "TYPEKIND_INT1" => Some("b"),
                "TYPEKIND_INT2" => Some("s"),
                "TYPEKIND_PACKED" => Some("P"),
                "TYPEKIND_FLOAT" => Some("F"),
                "TYPEKIND_DECFLOAT16" => Some("a"),
                "TYPEKIND_DECFLOAT34" => Some("e"),
                "TYPEKIND_CHAR" => Some("C"),
                "TYPEKIND_NUM" => Some("N"),
                "TYPEKIND_STRING" => Some("g"),
                "TYPEKIND_XSTRING" => Some("y"),
                "TYPEKIND_HEX" => Some("X"),
                "TYPEKIND_DATE" => Some("D"),
                "TYPEKIND_TIME" => Some("T"),
                "TYPEKIND_STRUCT1" => Some("u"),
                "TYPEKIND_STRUCT2" => Some("v"),
                "TYPEKIND_TABLE" => Some("h"),
                "TYPEKIND_OREF" => Some("r"),
                "TYPEKIND_DREF" => Some("l"),
                "TYPEKIND_UTCLONG" => Some("p"),
                "TYPEKIND_ANY" => Some("~"),
                _ => None,
            } =>
            {
                Some(AbapValue::Char {
                    value: ch.into(),
                    len: 1,
                })
            }
            // `CL_ABAP_TABLEDESCR` table-kind & key-definition constants
            ("CL_ABAP_TABLEDESCR", _)
                if let Some(ch) = match mem.as_str() {
                    "TABLEKIND_STD" => Some("S"),
                    "TABLEKIND_SORTED" => Some("O"),
                    "TABLEKIND_HASHED" => Some("H"),
                    "TABLEKIND_INDEX" => Some("I"),
                    "TABLEKIND_ANY" => Some("A"),
                    "KEYDEFKIND_DEFAULT" => Some("D"),
                    "KEYDEFKIND_USER" => Some("U"),
                    "KEYDEFKIND_EMPTY" => Some("E"),
                    "KEYDEFKIND_TABLELINE" => Some("L"),
                    _ => None,
                } =>
            {
                Some(AbapValue::Char {
                    value: ch.into(),
                    len: 1,
                })
            }
            // `IF_SXML` format constants (also inherited via `IF_SXML_WRITER` / `IF_SXML_READER` / `CL_SXML_STRING_*`)
            (
                "IF_SXML"
                | "IF_SXML_WRITER"
                | "IF_SXML_READER"
                | "CL_SXML_STRING_WRITER"
                | "CL_SXML_STRING_READER",
                "CO_XT_XML10",
            ) => Some(AbapValue::Int4(0)),
            (
                "IF_SXML"
                | "IF_SXML_WRITER"
                | "IF_SXML_READER"
                | "CL_SXML_STRING_WRITER"
                | "CL_SXML_STRING_READER",
                "CO_XT_JSON",
            ) => Some(AbapValue::Int4(4)),
            // `IF_SXML_NODE` node-type constants
            ("IF_SXML_NODE", "CO_NT_INITIAL") => Some(AbapValue::Int4(0)),
            ("IF_SXML_NODE", "CO_NT_ELEMENT_OPEN") => Some(AbapValue::Int4(1)),
            ("IF_SXML_NODE", "CO_NT_ELEMENT_CLOSE") => Some(AbapValue::Int4(2)),
            ("IF_SXML_NODE", "CO_NT_ATTRIBUTE") => Some(AbapValue::Int4(3)),
            ("IF_SXML_NODE", "CO_NT_VALUE") => Some(AbapValue::Int4(4)),
            ("IF_SXML_NODE", "CO_NT_FINAL") => Some(AbapValue::Int4(5)),
            // `CL_ABAP_BEHV_AUX=>PHASE` helper structure
            ("CL_ABAP_BEHV_AUX", "PHASE") => {
                let st = Rc::new(StructType {
                    name: Some("TY_PHASE".into()),
                    fields: vec![
                        StructField {
                            name: "INTERACTION".into(),
                            ty: AbapType::String,
                        },
                        StructField {
                            name: "SAVE".into(),
                            ty: AbapType::String,
                        },
                    ],
                });
                Some(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![
                        AbapValue::Str(Rc::from("INTERACTION")),
                        AbapValue::Str(Rc::from("SAVE")),
                    ],
                })))
            }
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
        if let Some(res) = self.try_invoke_cloud_stdlib(me_id, dyn_up, m_up, args, loc) {
            return Some(res);
        }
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
            "CL_ABAP_TESTDOUBLE" => Some(self.invoke_abap_testdouble(m_up, args, loc)),
            "IF_ABAP_TESTDOUBLE_CONFIG" | "IF_ABAP_TESTDOUBLE_MATCHER" => {
                Some(self.invoke_abap_testdouble_config(me_id, m_up, args, loc))
            }
            _ if dyn_up.starts_with("__TESTDOUBLE_") => {
                Some(self.invoke_testdouble_mock_call(me_id, dyn_up, m_up, args, loc))
            }
            "CL_NUMBERRANGE_RUNTIME" => Some(self.invoke_number_range_runtime(m_up, args, loc)),
            "XCO_CP" | "XCO_CP_SY" | "XCO_CP_STRING" | "XCO_CP_DATE" | "XCO_CP_TIME"
            | "XCO_CP_UUID" => Some(self.invoke_xco_cp(me_id, dyn_up, m_up, args, loc)),
            "CL_ABAP_STRING_UTILITIES" => Some(self.invoke_string_utilities(m_up, args, loc)),
            "IF_RAP_QUERY_REQUEST" => Some(self.invoke_rap_query_request(me_id, m_up)),
            "IF_RAP_QUERY_RESPONSE" => Some(self.invoke_rap_query_response(me_id, m_up, args, loc)),
            "IF_RAP_QUERY_PAGING" => Some(self.invoke_rap_query_paging(me_id, m_up)),
            "IF_RAP_QUERY_FILTER" => Some(self.invoke_rap_query_filter(m_up)),
            "CL_WEB_HTTP_UTILITY" => Some(self.invoke_web_http_utility(m_up, args, loc)),
            "CL_ABAP_MESSAGE_DIGEST" => Some(self.invoke_message_digest(m_up, args, loc)),
            "CL_ABAP_HMAC" => Some(self.invoke_hmac(m_up, args, loc)),
            "CL_ABAP_ZIP" => Some(self.invoke_zip(me_id, m_up, args, loc)),
            "CL_ABAP_CORRESPONDING" => Some(self.invoke_corresponding(me_id, m_up, args, loc)),
            "CL_SXML_STRING_WRITER" | "IF_SXML_WRITER" => {
                Some(self.invoke_sxml_writer(me_id, m_up, args, loc))
            }
            "CL_SXML_STRING_READER" | "IF_SXML_READER" => {
                Some(self.invoke_sxml_reader(me_id, m_up, args, loc))
            }
            "CL_ABAP_GZIP" => Some(self.invoke_gzip(m_up, args, loc)),
            "CL_ABAP_RUNTIME" | "IF_ABAP_RUNTIME" => Some(self.invoke_runtime(me_id, m_up)),
            "CL_ABAP_EXCEPTIONAL_VALUES" => Some(self.invoke_exceptional_values(m_up, args, loc)),
            "CL_ABAP_RANDOM_FLOAT" | "CL_ABAP_RANDOM_PACKED" | "CL_ABAP_RANDOM_DECFLOAT34" => {
                Some(self.invoke_random_numeric(me_id, dyn_up, m_up, args, loc))
            }
            "CL_ABAP_DATFM" => Some(self.invoke_datfm(m_up, args, loc)),
            "CL_ABAP_TIMEFM" => Some(self.invoke_timefm(m_up, args, loc)),
            "CL_ABAP_BEHV_AUX" => Some(self.invoke_behv_aux(m_up, args, loc)),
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
            other => Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Unknown method `{other}` on `/UI2/CL_JSON`"),
                loc,
            )),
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
            // `CL_ABAP_ELEMDESCR=>GET_*` dynamic elementary type factories
            "GET_C" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                let len = self
                    .eval_first_or_named(args, &["P_LENGTH"], loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                Ok(self.alloc_rtti_for_type(&AbapType::Char(len)))
            }
            "GET_N" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                let len = self
                    .eval_first_or_named(args, &["P_LENGTH"], loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                Ok(self.alloc_rtti_for_type(&AbapType::Numc(len)))
            }
            "GET_X" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                let len = self
                    .eval_first_or_named(args, &["P_LENGTH"], loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                Ok(self.alloc_rtti_for_type(&AbapType::Hex(len)))
            }
            "GET_P" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                let len = self
                    .eval_named_arg(args, &["P_LENGTH"], loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(8)
                    .clamp(1, 16) as u8;
                let decimals = self
                    .eval_named_arg(args, &["P_DECIMALS"], loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0)
                    .clamp(0, 14) as u8;
                Ok(self.alloc_rtti_for_type(&AbapType::Packed { len, decimals }))
            }
            "GET_I" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::Int4))
            }
            "GET_INT8" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::Int8))
            }
            "GET_INT1" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::Int1))
            }
            "GET_INT2" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::Int2))
            }
            "GET_F" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::Float))
            }
            "GET_D" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::Date))
            }
            "GET_T" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::Time))
            }
            "GET_STRING" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::String))
            }
            "GET_XSTRING" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::XString))
            }
            "GET_DECFLOAT16" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::DecFloat16))
            }
            "GET_DECFLOAT34" if dyn_up == "CL_ABAP_ELEMDESCR" => {
                Ok(self.alloc_rtti_for_type(&AbapType::DecFloat34))
            }
            // `CL_ABAP_STRUCTDESCR=>CREATE( p_components = lt_comp )`
            "CREATE" if dyn_up == "CL_ABAP_STRUCTDESCR" => {
                let mut fields = Vec::new();
                if let Some(AbapValue::Table(comp_tab)) =
                    self.eval_first_or_named(args, &["P_COMPONENTS"], loc)?
                {
                    for row in &comp_tab.rows {
                        let fname = row
                            .field("NAME")
                            .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                            .unwrap_or_default();
                        if fname.is_empty() {
                            continue;
                        }
                        let fty = match row.field("TYPE") {
                            Some(AbapValue::ObjRef {
                                target: Some(tid), ..
                            }) => self
                                .rtti_types
                                .get(tid)
                                .cloned()
                                .unwrap_or(AbapType::String),
                            _ => AbapType::String,
                        };
                        fields.push(StructField {
                            name: fname,
                            ty: fty,
                        });
                    }
                }
                let st_ty = AbapType::Struct(Rc::new(StructType {
                    name: Some("DYNAMIC_STRUCT".into()),
                    fields,
                }));
                Ok(self.alloc_rtti_for_type(&st_ty))
            }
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
                let ty = if let Some(first) = args.first() {
                    self.resolve_expr_declared_type(&first.expr, loc)?
                } else {
                    AbapType::String
                };
                Ok(self.alloc_rtti_for_type(&ty))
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
                if let Some(id) = me_id
                    && let Some(AbapType::Struct(st) | AbapType::PolymorphicStruct(st)) =
                        self.rtti_types.get(&id).cloned()
                {
                    let row_st = Rc::new(StructType {
                        name: Some("ABAP_COMPONENTDESCR".into()),
                        fields: vec![
                            StructField {
                                name: "NAME".into(),
                                ty: AbapType::String,
                            },
                            StructField {
                                name: "TYPE".into(),
                                ty: AbapType::ObjRef("CL_ABAP_DATADESCR".into()),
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
                    let tt = Rc::new(TableType {
                        kind: TableKind::Standard,
                        row_type: AbapType::Struct(Rc::clone(&row_st)),
                        key_fields: vec!["NAME".into()],
                        unique: false,
                        secondary_keys: Vec::new(),
                    });
                    let mut itab = ItabData::new(tt);
                    for f in &st.fields {
                        let type_ref = self.alloc_rtti_for_type(&f.ty);
                        let (tk, flen, fdec) = elem_type_kind_len_dec(&f.ty);
                        itab.rows.push(AbapValue::Struct(Box::new(StructValue {
                            ty: Rc::clone(&row_st),
                            fields: vec![
                                AbapValue::Str(Rc::from(f.name.as_str())),
                                type_ref,
                                AbapValue::Char {
                                    value: tk.into(),
                                    len: 1,
                                },
                                AbapValue::Int4(flen),
                                AbapValue::Int4(fdec),
                            ],
                        })));
                    }
                    return Ok(AbapValue::Table(Rc::new(itab)));
                }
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
            AbapType::Generic(gk) => {
                use abap_cloud_value::types::GenericKind;
                let (descr_cls, kind, tk) = match gk {
                    GenericKind::AnyTable
                    | GenericKind::IndexTable
                    | GenericKind::StandardTable
                    | GenericKind::SortedTable
                    | GenericKind::HashedTable => ("CL_ABAP_TABLEDESCR", "T", "h"),
                    GenericKind::Numeric => ("CL_ABAP_ELEMDESCR", "E", "N"),
                    GenericKind::Clike | GenericKind::CSequence => ("CL_ABAP_ELEMDESCR", "E", "C"),
                    GenericKind::XSequence => ("CL_ABAP_ELEMDESCR", "E", "X"),
                    GenericKind::Simple => ("CL_ABAP_ELEMDESCR", "E", "g"),
                    GenericKind::Any | GenericKind::Data => ("CL_ABAP_DATADESCR", "E", "g"),
                };
                (
                    descr_cls,
                    kind,
                    tk,
                    0,
                    0,
                    format!("\\TYPE={}", gk.label().to_ascii_uppercase()),
                )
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
            ("XCO_CP", "UUID") => {
                let bytes = if let Some(v) = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                {
                    parse_uuid_bytes_or_default(&v, || self.next_deterministic_uuid_bytes())
                } else {
                    self.next_deterministic_uuid_bytes()
                };
                let c32 = encode_hex_upper(&bytes);
                let c36 = format_uuid_c36(&bytes);
                let mut attrs = HashMap::new();
                attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(c32.as_str())));
                attrs.insert("__C32".into(), AbapValue::Str(Rc::from(c32)));
                attrs.insert("__C36".into(), AbapValue::Str(Rc::from(c36)));
                attrs.insert("__X16".into(), AbapValue::XString(bytes.to_vec()));
                let id = self.alloc_stdlib_object("XCO_CP_UUID", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_UUID".into(),
                    target: Some(id),
                })
            }
            ("XCO_CP_UUID", "AS") => {
                let fmt = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                    .map_or_else(
                        || "C32".to_string(),
                        |v| v.to_abap_string().trim().to_ascii_uppercase(),
                    );
                let formatted_val = match fmt.as_str() {
                    "C36" => me_id
                        .and_then(|id| self.get_stdlib_attr(id, "__C36"))
                        .unwrap_or_else(|| AbapValue::Str(Rc::from(""))),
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
                attrs.insert("VALUE".into(), formatted_val);
                let id = self.alloc_stdlib_object("XCO_CP_STRING", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_STRING".into(),
                    target: Some(id),
                })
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
            ("XCO_CP_SY", "TIME") => {
                let mut attrs = HashMap::new();
                let t = self.sy.uzeit.clone();
                attrs.insert(
                    "HOUR".into(),
                    AbapValue::Str(Rc::from(&t[0..2.min(t.len())])),
                );
                attrs.insert(
                    "MINUTE".into(),
                    AbapValue::Str(Rc::from(&t[2.min(t.len())..4.min(t.len())])),
                );
                attrs.insert(
                    "SECOND".into(),
                    AbapValue::Str(Rc::from(&t[4.min(t.len())..6.min(t.len())])),
                );
                attrs.insert("VALUE".into(), AbapValue::Str(Rc::from(t)));
                let id = self.alloc_stdlib_object("XCO_CP_TIME", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "XCO_CP_TIME".into(),
                    target: Some(id),
                })
            }
            ("XCO_CP_DATE", "AS") => {
                let fmt = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                let raw = cur_str(self);
                let out = if fmt == "ISO_8601_BASIC" {
                    raw
                } else if raw.len() >= 8 {
                    format!("{}-{}-{}", &raw[0..4], &raw[4..6], &raw[6..8])
                } else {
                    raw
                };
                Ok(AbapValue::Str(Rc::from(out)))
            }
            ("XCO_CP_TIME", "AS") => {
                let fmt = args
                    .first()
                    .map(|a| self.eval_expr(&a.expr, None, loc))
                    .transpose()?
                    .map_or_else(String::new, |v| {
                        v.to_abap_string().trim().to_ascii_uppercase()
                    });
                let raw = cur_str(self);
                let out = if fmt == "ISO_8601_BASIC" {
                    raw
                } else if raw.len() >= 6 {
                    format!("{}:{}:{}", &raw[0..2], &raw[2..4], &raw[4..6])
                } else {
                    raw
                };
                Ok(AbapValue::Str(Rc::from(out)))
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

    fn invoke_abap_testdouble(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match method {
            "CREATE" => {
                let raw_name = self
                    .eval_first_or_named(args, &["OBJECT_NAME"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let intf = raw_name.trim().to_ascii_uppercase();
                let mock_cls = format!("__TESTDOUBLE_{intf}");
                let id = self.alloc_stdlib_object(&mock_cls, HashMap::new());
                self.test_doubles.insert(
                    id,
                    TestDoubleState {
                        interface_name: intf,
                        pending_config: None,
                        rules: Vec::new(),
                    },
                );
                Ok(AbapValue::ObjRef {
                    class_name: mock_cls,
                    target: Some(id),
                })
            }
            "CONFIGURE_CALL" => {
                let dbl_val = self.eval_first_or_named(args, &["DOUBLE"], loc)?;
                let Some(AbapValue::ObjRef {
                    target: Some(target_id),
                    ..
                }) = dbl_val
                else {
                    return Err(self.raise_system_exception(
                        "CX_SY_REF_IS_INITIAL",
                        "CL_ABAP_TESTDOUBLE=>CONFIGURE_CALL requires a bound test double reference",
                        loc,
                    ));
                };
                if let Some(state) = self.test_doubles.get_mut(&target_id) {
                    state.pending_config = Some(TestDoublePendingConfig {
                        returning: None,
                        set_params: HashMap::new(),
                        raising: None,
                        ignored_params: HashSet::new(),
                        ignore_all_params: false,
                        expectation: None,
                    });
                }
                let mut attrs = HashMap::new();
                attrs.insert("__TARGET_OBJ_ID".into(), AbapValue::Int8(target_id as i64));
                let cfg_id = self.alloc_stdlib_object("IF_ABAP_TESTDOUBLE_CONFIG", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "IF_ABAP_TESTDOUBLE_CONFIG".into(),
                    target: Some(cfg_id),
                })
            }
            "VERIFY_EXPECTATIONS" => {
                let dbl_val = self.eval_first_or_named(args, &["DOUBLE"], loc)?;
                let Some(AbapValue::ObjRef {
                    target: Some(target_id),
                    ..
                }) = dbl_val
                else {
                    return Err(self.raise_system_exception(
                        "CX_SY_REF_IS_INITIAL",
                        "CL_ABAP_TESTDOUBLE=>VERIFY_EXPECTATIONS requires a bound test double reference",
                        loc,
                    ));
                };
                let failure = self.test_doubles.get(&target_id).and_then(|state| {
                    for rule in &state.rules {
                        if let Some(exp) = &rule.expectation {
                            match exp {
                                CallCountExpectation::Exact(n) if rule.actual_calls != *n => {
                                    return Some((
                                        format!(
                                            "Test double `{}` method `{}` expected {} call(s), but was called {} time(s)",
                                            state.interface_name,
                                            rule.method_name,
                                            n,
                                            rule.actual_calls
                                        ),
                                        Some(n.to_string()),
                                        Some(rule.actual_calls.to_string()),
                                    ));
                                }
                                CallCountExpectation::AtLeast(n) if rule.actual_calls < *n => {
                                    return Some((
                                        format!(
                                            "Test double `{}` method `{}` expected at least {} call(s), but was called {} time(s)",
                                            state.interface_name,
                                            rule.method_name,
                                            n,
                                            rule.actual_calls
                                        ),
                                        Some(format!(">= {n}")),
                                        Some(rule.actual_calls.to_string()),
                                    ));
                                }
                                _ => {}
                            }
                        }
                    }
                    None
                });
                if let Some((msg, expected, actual)) = failure {
                    return Err(self.raise_unit_assert_failed(msg, expected, actual, loc));
                }
                Ok(AbapValue::Bool(false))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn invoke_abap_testdouble_config(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        let target_id = me_id
            .and_then(|id| self.get_stdlib_attr(id, "__TARGET_OBJ_ID"))
            .and_then(|v| v.to_i64().ok())
            .map(|n| n as HeapId);

        let mut evaled_named: HashMap<String, AbapValue> = HashMap::new();
        let mut positional: Vec<AbapValue> = Vec::new();
        for a in args {
            let v = self.eval_expr(&a.expr, None, loc)?;
            if let Some(n) = &a.name {
                evaled_named.insert(n.to_ascii_uppercase(), v);
            } else {
                positional.push(v);
            }
        }

        if let Some(tid) = target_id
            && let Some(state) = self.test_doubles.get_mut(&tid)
            && let Some(pending) = state.pending_config.as_mut()
        {
            match method {
                "RETURNING" => {
                    if let Some(val) = evaled_named
                        .get("VALUE")
                        .or_else(|| positional.first())
                        .cloned()
                    {
                        pending.returning = Some(val);
                    }
                }
                "SET_PARAMETER" => {
                    let pname = evaled_named
                        .get("NAME")
                        .or_else(|| positional.first())
                        .map(|v| v.to_abap_string().trim().to_ascii_uppercase());
                    let pval = evaled_named
                        .get("VALUE")
                        .or_else(|| positional.get(1))
                        .cloned();
                    if let (Some(n), Some(v)) = (pname, pval)
                        && !n.is_empty()
                    {
                        pending.set_params.insert(n, v);
                    }
                }
                "RAISING_EXCEPTION" | "RAISING" => {
                    if let Some(exc) = evaled_named
                        .get("EXCEPTION")
                        .or_else(|| positional.first())
                        .cloned()
                    {
                        pending.raising = Some(exc);
                    }
                }
                "IGNORE_PARAMETER" => {
                    if let Some(pname) = evaled_named
                        .get("NAME")
                        .or_else(|| positional.first())
                        .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                        && !pname.is_empty()
                    {
                        pending.ignored_params.insert(pname);
                    }
                }
                "IGNORE_ALL_PARAMETERS" => {
                    pending.ignore_all_params = true;
                }
                "IS_CALLED_TIMES" => {
                    let n = evaled_named
                        .get("TIMES")
                        .or_else(|| positional.first())
                        .and_then(|v| v.to_i64().ok())
                        .unwrap_or(1)
                        .max(0) as usize;
                    pending.expectation = Some(CallCountExpectation::Exact(n));
                }
                "IS_CALLED_ONCE" => {
                    pending.expectation = Some(CallCountExpectation::Exact(1));
                }
                "IS_NEVER_CALLED" => {
                    pending.expectation = Some(CallCountExpectation::Exact(0));
                }
                "IS_CALLED_AT_LEAST_TIMES" => {
                    let n = evaled_named
                        .get("TIMES")
                        .or_else(|| positional.first())
                        .and_then(|v| v.to_i64().ok())
                        .unwrap_or(1)
                        .max(0) as usize;
                    pending.expectation = Some(CallCountExpectation::AtLeast(n));
                }
                "AND_EXPECT" | "TIMES" | "SET_MATCHER" => {}
                _ => {}
            }
        }

        Ok(AbapValue::ObjRef {
            class_name: "IF_ABAP_TESTDOUBLE_CONFIG".into(),
            target: me_id,
        })
    }

    fn find_testdouble_method_sig(
        &self,
        target_name: &str,
        norm_method: &str,
    ) -> Option<HirMethodSig> {
        if let Some(intf) = self.program.interfaces.get(target_name)
            && let Some(msig) = intf.methods.iter().find(|m| {
                let tail = m.name.rsplit_once('~').map_or(m.name.as_str(), |(_, t)| t);
                tail.eq_ignore_ascii_case(norm_method)
            })
        {
            return Some(msig.clone());
        }
        if let Some(cls) = self.program.classes.get(target_name) {
            if let Some(cm) = cls.methods.get(norm_method) {
                return Some(cm.sig.clone());
            }
            for cm in cls.methods.values() {
                let tail = cm
                    .sig
                    .name
                    .rsplit_once('~')
                    .map_or(cm.sig.name.as_str(), |(_, t)| t);
                if tail.eq_ignore_ascii_case(norm_method) {
                    return Some(cm.sig.clone());
                }
            }
        }
        None
    }

    fn invoke_testdouble_mock_call(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let Some(obj_id) = me_id else {
            return Ok(AbapValue::Int4(0));
        };
        let norm_method = m_up
            .rsplit_once('~')
            .map_or(m_up, |(_, tail)| tail)
            .to_ascii_uppercase();
        let target_name = self
            .test_doubles
            .get(&obj_id)
            .map(|s| s.interface_name.clone())
            .unwrap_or_else(|| {
                dyn_up
                    .strip_prefix("__TESTDOUBLE_")
                    .unwrap_or(dyn_up)
                    .to_string()
            });
        let msig = self.find_testdouble_method_sig(&target_name, &norm_method);
        let importing_names: Vec<String> = msig
            .as_ref()
            .map(|s| {
                s.params
                    .iter()
                    .filter(|p| p.kind == ParamKind::Importing)
                    .map(|p| p.name.clone())
                    .collect()
            })
            .unwrap_or_default();
        let returning_param = msig
            .as_ref()
            .and_then(|s| s.params.iter().find(|p| p.kind == ParamKind::Returning))
            .cloned();

        // Evaluate input arguments (those without a writeback `target_place`).
        let mut input_args: Vec<(String, AbapValue)> = Vec::new();
        let mut pos_idx = 0usize;
        for a in args {
            if a.target_place.is_some() {
                continue;
            }
            let val = self.eval_expr(&a.expr, None, loc)?;
            let key = if let Some(n) = &a.name {
                n.to_ascii_uppercase()
            } else {
                let k = importing_names
                    .get(pos_idx)
                    .cloned()
                    .unwrap_or_else(|| format!("__POS_{pos_idx}"));
                pos_idx += 1;
                k
            };
            input_args.push((key, val));
        }

        // Mode 1: Consume pending configuration if `CONFIGURE_CALL( lo_dbl )` was just called.
        let pending_opt = self
            .test_doubles
            .get_mut(&obj_id)
            .and_then(|s| s.pending_config.take());
        if let Some(pending) = pending_opt {
            let match_args: Vec<(String, AbapValue)> = if pending.ignore_all_params {
                Vec::new()
            } else {
                input_args
                    .into_iter()
                    .filter(|(k, _)| !pending.ignored_params.contains(k))
                    .collect()
            };
            if let Some(state) = self.test_doubles.get_mut(&obj_id) {
                state.rules.push(TestDoubleStubRule {
                    method_name: norm_method,
                    match_args,
                    ignore_all_params: pending.ignore_all_params,
                    ignored_params: pending.ignored_params,
                    returning: pending.returning,
                    set_params: pending.set_params,
                    raising: pending.raising,
                    expectation: pending.expectation,
                    actual_calls: 0,
                });
            }
            // Ensure any inline-declared dummy output vars in the config call are initialized.
            for a in args {
                if let Some(HirPlace::Ident {
                    inline_decl: true, ..
                }) = &a.target_place
                {
                    let pty = a
                        .name
                        .as_deref()
                        .and_then(|an| {
                            msig.as_ref().and_then(|s| {
                                s.params
                                    .iter()
                                    .find(|p| p.name.eq_ignore_ascii_case(an))
                                    .map(|p| p.ty.clone())
                            })
                        })
                        .unwrap_or(AbapType::String);
                    let init_v = AbapValue::initial_for(&pty);
                    let _ = self.write_place(
                        a.target_place.as_ref().unwrap(),
                        AssignOp::Assign,
                        init_v,
                        loc,
                    );
                }
            }
            let init_ret = returning_param
                .as_ref()
                .map_or(AbapValue::Int4(0), |p| AbapValue::initial_for(&p.ty));
            return Ok(init_ret);
        }

        // Mode 2: Execute matching stub rule (last matching rule wins).
        let matched = self.test_doubles.get_mut(&obj_id).and_then(|state| {
            for rule in state.rules.iter_mut().rev() {
                if rule.method_name != norm_method {
                    continue;
                }
                let args_ok = if rule.ignore_all_params {
                    true
                } else {
                    let expected_ok = rule.match_args.iter().all(|(ek, ev)| {
                        input_args.iter().any(|(ak, av)| ak == ek && av.abap_eq(ev))
                    });
                    let no_extra_unmatched = if rule.match_args.is_empty() {
                        input_args
                            .iter()
                            .all(|(ak, _)| rule.ignored_params.contains(ak))
                    } else {
                        true
                    };
                    expected_ok && no_extra_unmatched
                };
                if args_ok {
                    rule.actual_calls += 1;
                    return Some((
                        rule.returning.clone(),
                        rule.set_params.clone(),
                        rule.raising.clone(),
                    ));
                }
            }
            None
        });

        let Some((returning, set_params, raising)) = matched else {
            let init_ret = returning_param
                .as_ref()
                .map_or(AbapValue::Int4(0), |p| AbapValue::initial_for(&p.ty));
            return Ok(init_ret);
        };

        // Write EXPORTING / CHANGING output parameters configured via `SET_PARAMETER`.
        for a in args {
            if let (Some(place), Some(aname)) = (&a.target_place, &a.name) {
                let up = aname.to_ascii_uppercase();
                if let Some(raw_val) = set_params.get(&up) {
                    let coerced = msig
                        .as_ref()
                        .and_then(|s| s.params.iter().find(|p| p.name == up))
                        .and_then(|p| raw_val.convert_to(&p.ty).ok())
                        .unwrap_or_else(|| raw_val.clone());
                    self.write_place(place, AssignOp::Assign, coerced, loc)?;
                }
            }
        }

        // Raise configured exception if any.
        if let Some(exc_val) = raising {
            return Err(self.raise_exception_value(&exc_val, loc));
        }

        // Compute return value and also write to explicit `RECEIVING` target place if provided.
        let ret_val = match (&returning, &returning_param) {
            (Some(v), Some(rp)) => v.convert_to(&rp.ty).unwrap_or_else(|_| v.clone()),
            (Some(v), None) => v.clone(),
            (None, Some(rp)) => AbapValue::initial_for(&rp.ty),
            (None, None) => AbapValue::Int4(0),
        };
        if let Some(rp) = &returning_param {
            for a in args {
                if let (Some(place), Some(aname)) = (&a.target_place, &a.name)
                    && aname.eq_ignore_ascii_case(&rp.name)
                {
                    self.write_place(place, AssignOp::Assign, ret_val.clone(), loc)?;
                }
            }
        }
        Ok(ret_val)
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

    // ─── 10. `CL_WEB_HTTP_UTILITY` (Base64 / URL / HTML / JS) ────────────────

    fn invoke_web_http_utility(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "ENCODE_BASE64" => {
                let s = self
                    .eval_first_or_named(args, &["UNENCODED"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(AbapValue::Str(Rc::from(base64_encode(s.as_bytes()))))
            }
            "DECODE_BASE64" => {
                let s = self
                    .eval_first_or_named(args, &["ENCODED"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let bytes = base64_decode(&s).map_err(|msg| {
                    self.raise_system_exception("CX_SY_CONVERSION_ERROR", msg, loc)
                })?;
                let decoded = String::from_utf8_lossy(&bytes).into_owned();
                Ok(AbapValue::Str(Rc::from(decoded)))
            }
            "ENCODE_X_BASE64" => {
                let bytes = match self.eval_first_or_named(args, &["UNENCODED"], loc)? {
                    Some(v) => value_to_raw_bytes(&v),
                    None => Vec::new(),
                };
                Ok(AbapValue::Str(Rc::from(base64_encode(&bytes))))
            }
            "DECODE_X_BASE64" => {
                let s = self
                    .eval_first_or_named(args, &["ENCODED"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let bytes = base64_decode(&s).map_err(|msg| {
                    self.raise_system_exception("CX_SY_CONVERSION_ERROR", msg, loc)
                })?;
                Ok(AbapValue::XString(bytes))
            }
            "ESCAPE_URL" => {
                let s = self
                    .eval_first_or_named(args, &["UNESCAPED"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(AbapValue::Str(Rc::from(url_escape(&s))))
            }
            "UNESCAPE_URL" => {
                let s = self
                    .eval_first_or_named(args, &["ESCAPED"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(AbapValue::Str(Rc::from(url_unescape(&s))))
            }
            "ESCAPE_HTML" => {
                let s = self
                    .eval_first_or_named(args, &["INPUT", "UNESCAPED"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(AbapValue::Str(Rc::from(html_escape(&s))))
            }
            "ESCAPE_JAVASCRIPT" => {
                let s = self
                    .eval_first_or_named(args, &["INPUT", "UNESCAPED"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(AbapValue::Str(Rc::from(js_escape(&s))))
            }
            _ => Ok(AbapValue::Str(Rc::from(""))),
        }
    }

    // ─── 11. `CL_ABAP_MESSAGE_DIGEST` & `CL_ABAP_HMAC` ───────────────────────

    fn invoke_message_digest(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let is_raw = match m_up {
            "CALCULATE_HASH_FOR_CHAR" => false,
            "CALCULATE_HASH_FOR_RAW" => true,
            _ => return Ok(AbapValue::Str(Rc::from(""))),
        };
        let mut algorithm = String::from("SHA1");
        let mut data_bytes = Vec::new();
        let mut length_limit: Option<usize> = None;

        for a in args {
            if a.target_place.is_some() {
                continue;
            }
            match a.name.as_deref() {
                Some("IF_ALGORITHM") => {
                    algorithm = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                }
                Some("IF_DATA") => {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    data_bytes = if is_raw {
                        value_to_raw_bytes(&v)
                    } else {
                        v.to_abap_string().into_bytes()
                    };
                }
                Some("IF_LENGTH") => {
                    let n = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(0);
                    if n > 0 {
                        length_limit = Some(n as usize);
                    }
                }
                _ => {}
            }
        }
        if let Some(lim) = length_limit {
            data_bytes.truncate(lim);
        }

        let digest = compute_hash(&algorithm, &data_bytes)
            .map_err(|msg| self.raise_system_exception("CX_ABAP_MESSAGE_DIGEST", msg, loc))?;
        let hex = encode_hex_upper(&digest);
        let b64 = base64_encode(&digest);
        let b64url = base64url_encode_nopad(&digest);

        for a in args {
            if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                match aname.as_str() {
                    "EF_HASHSTRING" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(hex.as_str())),
                            loc,
                        )?;
                    }
                    "EF_HASHXSTRING" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::XString(digest.clone()),
                            loc,
                        )?;
                    }
                    "EF_HASHB64STRING" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(b64.as_str())),
                            loc,
                        )?;
                    }
                    "EF_HASHB64URLSTRING" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(b64url.as_str())),
                            loc,
                        )?;
                    }
                    _ => {}
                }
            }
        }
        Ok(AbapValue::Str(Rc::from(hex)))
    }

    fn invoke_hmac(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let is_raw = match m_up {
            "CALCULATE_HMAC_FOR_CHAR" => false,
            "CALCULATE_HMAC_FOR_RAW" => true,
            _ => return Ok(AbapValue::Str(Rc::from(""))),
        };
        let mut algorithm = String::from("SHA1");
        let mut key_bytes = Vec::new();
        let mut data_bytes = Vec::new();
        let mut length_limit: Option<usize> = None;

        for a in args {
            if a.target_place.is_some() {
                continue;
            }
            match a.name.as_deref() {
                Some("IF_ALGORITHM") => {
                    algorithm = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                }
                Some("IF_KEY") => {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    key_bytes = match v {
                        AbapValue::XString(b) => b,
                        other => other.to_abap_string().into_bytes(),
                    };
                }
                Some("IF_DATA") => {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    data_bytes = if is_raw {
                        value_to_raw_bytes(&v)
                    } else {
                        v.to_abap_string().into_bytes()
                    };
                }
                Some("IF_LENGTH") => {
                    let n = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(0);
                    if n > 0 {
                        length_limit = Some(n as usize);
                    }
                }
                _ => {}
            }
        }
        if let Some(lim) = length_limit {
            data_bytes.truncate(lim);
        }

        let mac = compute_hmac(&algorithm, &key_bytes, &data_bytes)
            .map_err(|msg| self.raise_system_exception("CX_ABAP_MESSAGE_DIGEST", msg, loc))?;
        let hex = encode_hex_upper(&mac);
        let b64 = base64_encode(&mac);
        let b64url = base64url_encode_nopad(&mac);

        for a in args {
            if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                match aname.as_str() {
                    "EF_HMACSTRING" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(hex.as_str())),
                            loc,
                        )?;
                    }
                    "EF_HMACXSTRING" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::XString(mac.clone()),
                            loc,
                        )?;
                    }
                    "EF_HMACB64STRING" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(b64.as_str())),
                            loc,
                        )?;
                    }
                    "EF_HMACB64URLSTRING" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(b64url.as_str())),
                            loc,
                        )?;
                    }
                    _ => {}
                }
            }
        }
        Ok(AbapValue::Str(Rc::from(hex)))
    }

    // ─── 12. `CL_ABAP_ZIP` (Pure-Rust Stored PKZIP) ──────────────────────────

    fn invoke_zip(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let Some(id) = me_id else {
            return Ok(AbapValue::Int4(0));
        };
        match m_up {
            "ADD" => {
                let mut name = String::new();
                let mut content = Vec::new();
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    match a.name.as_deref() {
                        Some("NAME") => {
                            name = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                        }
                        Some("CONTENT") => {
                            let v = self.eval_expr(&a.expr, None, loc)?;
                            content = value_to_raw_bytes(&v);
                        }
                        _ => {}
                    }
                }
                let mut entries = self.read_zip_entries(id);
                if let Some(existing) = entries.iter_mut().find(|(n, _)| n == &name) {
                    existing.1 = content;
                } else {
                    entries.push((name, content));
                }
                self.write_zip_entries(id, entries);
                self.sy.subrc = 0;
                Ok(AbapValue::Int4(0))
            }
            "DELETE" => {
                let name = self
                    .eval_first_or_named(args, &["NAME"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let mut entries = self.read_zip_entries(id);
                let before = entries.len();
                entries.retain(|(n, _)| n != &name);
                self.sy.subrc = if entries.len() < before { 0 } else { 4 };
                self.write_zip_entries(id, entries);
                Ok(AbapValue::Int4(0))
            }
            "SAVE" => {
                let entries = self.read_zip_entries(id);
                let archive = build_pkzip(&entries);
                self.sy.subrc = 0;
                Ok(AbapValue::XString(archive))
            }
            "LOAD" => {
                let raw_zip = match self.eval_first_or_named(args, &["ZIP"], loc)? {
                    Some(v) => value_to_raw_bytes(&v),
                    None => Vec::new(),
                };
                match parse_pkzip(&raw_zip) {
                    Ok(entries) => {
                        self.write_zip_entries(id, entries);
                        self.sy.subrc = 0;
                    }
                    Err(_) => {
                        self.sy.subrc = 4;
                    }
                }
                Ok(AbapValue::Int4(0))
            }
            "GET" => {
                let mut name = String::new();
                let mut content_place: Option<HirPlace> = None;
                for a in args {
                    if let Some(tp) = &a.target_place {
                        if a.name.as_deref().is_none_or(|n| n == "CONTENT") {
                            content_place = Some(tp.clone());
                        }
                        continue;
                    }
                    if a.name.as_deref().is_none_or(|n| n == "NAME") {
                        name = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                let entries = self.read_zip_entries(id);
                if let Some((_, data)) = entries.into_iter().find(|(n, _)| n == &name) {
                    self.sy.subrc = 0;
                    if let Some(place) = content_place {
                        self.write_place(
                            &place,
                            AssignOp::Assign,
                            AbapValue::XString(data.clone()),
                            loc,
                        )?;
                    }
                    Ok(AbapValue::XString(data))
                } else {
                    self.sy.subrc = 4;
                    if let Some(place) = content_place {
                        self.write_place(
                            &place,
                            AssignOp::Assign,
                            AbapValue::XString(Vec::new()),
                            loc,
                        )?;
                    }
                    Ok(AbapValue::XString(Vec::new()))
                }
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn read_zip_entries(&self, id: HeapId) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let Some(AbapValue::Table(files_tab)) = self.get_stdlib_attr(id, "FILES") else {
            return out;
        };
        for row in &files_tab.rows {
            if let Some(name) = row.field("NAME").map(AbapValue::to_abap_string) {
                let data = match self.get_stdlib_attr(id, &format!("__ZIP_DATA:{name}")) {
                    Some(AbapValue::XString(b)) => b,
                    _ => Vec::new(),
                };
                out.push((name, data));
            }
        }
        out
    }

    fn write_zip_entries(&mut self, id: HeapId, entries: Vec<(String, Vec<u8>)>) {
        self.retain_stdlib_attrs(id, |k, _| !k.starts_with("__ZIP_DATA:"));
        let tt = zip_files_table_type();
        let AbapType::Struct(row_st) = &tt.row_type else {
            unreachable!();
        };
        let mut itab = ItabData::new(Rc::clone(&tt));
        let cur_date = self.sy.get_field("DATUM");
        let cur_time = self.sy.get_field("UZEIT");
        for (name, data) in entries {
            let sz = data.len() as i32;
            self.set_stdlib_attr(id, &format!("__ZIP_DATA:{name}"), AbapValue::XString(data));
            itab.rows.push(AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(row_st),
                fields: vec![
                    AbapValue::Str(Rc::from(name)),
                    cur_date.clone(),
                    cur_time.clone(),
                    AbapValue::Int4(sz),
                ],
            })));
        }
        self.set_stdlib_attr(id, "FILES", AbapValue::Table(Rc::new(itab)));
    }

    // ─── 13. `CL_ABAP_CORRESPONDING` (Dynamic Field Mapping) ─────────────────

    fn invoke_corresponding(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "CREATE" | "CREATE_WITH_VALUE" => {
                let mut mapping_val = AbapValue::Int4(0);
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    if a.name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case("MAPPING"))
                    {
                        mapping_val = self.eval_expr(&a.expr, None, loc)?;
                    }
                }
                let mut attrs = HashMap::new();
                attrs.insert("__MAPPING".into(), mapping_val);
                let id = self.alloc_stdlib_object("CL_ABAP_CORRESPONDING", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_ABAP_CORRESPONDING".into(),
                    target: Some(id),
                })
            }
            "EXECUTE" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                let mut src_val = AbapValue::Int4(0);
                let mut dst_place: Option<HirPlace> = None;
                for a in args {
                    if let Some(tp) = &a.target_place {
                        if a.name.as_deref().is_none_or(|n| n == "DESTINATION") {
                            dst_place = Some(tp.clone());
                        }
                        continue;
                    }
                    match a.name.as_deref() {
                        Some("SOURCE") | None => {
                            src_val = self.eval_expr(&a.expr, None, loc)?;
                        }
                        Some("DESTINATION") => {
                            if let HirExpr::Var(vname) = &a.expr {
                                dst_place = Some(HirPlace::Ident {
                                    name: vname.clone(),
                                    inline_decl: false,
                                    is_final: false,
                                });
                            }
                        }
                        _ => {}
                    }
                }
                let Some(place) = dst_place else {
                    return Ok(AbapValue::Int4(0));
                };
                let existing_dst = self.read_place(&place, loc)?;
                let mapping_rules =
                    parse_corresponding_mapping(self.get_stdlib_attr(id, "__MAPPING").as_ref());
                let result = apply_dynamic_corresponding(&src_val, &existing_dst, &mapping_rules);
                self.write_place(&place, AssignOp::Assign, result, loc)?;
                Ok(AbapValue::Int4(0))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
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

    // ─── 13. C1 Stdlib Helpers & Classes (sXML, GZIP, Runtime, Exceptional, Random, DatFm/TimeFm, BehvAux) ─

    fn resolve_expr_declared_type(
        &mut self,
        expr: &HirExpr,
        loc: &SourceLoc,
    ) -> Result<AbapType, VmSignal> {
        match expr {
            HirExpr::Var(name) => {
                let up = name.to_ascii_uppercase();
                if let Some(frame) = self.frames.last() {
                    if let Some(&slot) = frame.slot_map.get(&up)
                        && let Some(Some(ty)) = frame.slot_types.get(slot as usize)
                    {
                        return Ok(ty.clone());
                    }
                    if let Some(ty) = frame.field_symbol_types.get(&up) {
                        return Ok(ty.clone());
                    }
                }
            }
            HirExpr::Field { base, field } => {
                let bv = self.eval_expr(base, None, loc)?;
                if let AbapValue::Struct(sv) = &bv
                    && let Some(idx) = sv.ty.field_index(field)
                {
                    return Ok(sv.ty.fields[idx].ty.clone());
                }
            }
            HirExpr::ConstructorConv {
                type_spec: Some(ty),
                ..
            }
            | HirExpr::ConstructorExact {
                type_spec: Some(ty),
                ..
            }
            | HirExpr::ConstructorValue {
                type_spec: Some(ty),
                ..
            } => {
                let resolved = self.resolve_runtime_type(ty);
                if resolved != AbapType::Any {
                    return Ok(resolved);
                }
            }
            _ => {}
        }
        Ok(self.eval_expr(expr, None, loc)?.abap_type())
    }

    fn invoke_sxml_writer(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match method {
            "CREATE" => {
                let fmt = self
                    .eval_first_or_named(args, &["TYPE"], loc)?
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0) as i32;
                let id = self.alloc_stdlib_object("CL_SXML_STRING_WRITER", HashMap::new());
                self.sxml_writers.insert(
                    id,
                    SxmlWriterState {
                        format: fmt,
                        stack: Vec::new(),
                        roots: Vec::new(),
                    },
                );
                Ok(AbapValue::ObjRef {
                    class_name: "CL_SXML_STRING_WRITER".into(),
                    target: Some(id),
                })
            }
            "OPEN_ELEMENT" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                let name = self
                    .eval_first_or_named(args, &["NAME"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let prefix = self
                    .eval_named_arg(args, &["PREFIX"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let nsuri = self
                    .eval_named_arg(args, &["NSURI"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let full_name = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}:{name}")
                };
                let mut attrs = Vec::new();
                if !nsuri.is_empty() {
                    let xmlns_key = if prefix.is_empty() {
                        "xmlns".to_string()
                    } else {
                        format!("xmlns:{prefix}")
                    };
                    attrs.push((xmlns_key, nsuri));
                }
                if let Some(st) = self.sxml_writers.get_mut(&id) {
                    st.stack.push(SxmlElem {
                        name: full_name,
                        attrs,
                        children: Vec::new(),
                    });
                }
                Ok(AbapValue::Int4(0))
            }
            "WRITE_ATTRIBUTE" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                let mut attr_name = String::new();
                let mut attr_val = String::new();
                let mut positional = Vec::new();
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    let v = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    match a.name.as_deref() {
                        Some("NAME") => attr_name = v,
                        Some("VALUE") => attr_val = v,
                        None => positional.push(v),
                        _ => {}
                    }
                }
                if attr_name.is_empty() && !positional.is_empty() {
                    attr_name = positional[0].clone();
                    if positional.len() > 1 {
                        attr_val = positional[1].clone();
                    }
                }
                if let Some(st) = self.sxml_writers.get_mut(&id)
                    && let Some(top) = st.stack.last_mut()
                {
                    top.attrs.push((attr_name, attr_val));
                }
                Ok(AbapValue::Int4(0))
            }
            "WRITE_VALUE" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                let val = self
                    .eval_first_or_named(args, &["VALUE"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                if let Some(st) = self.sxml_writers.get_mut(&id)
                    && let Some(top) = st.stack.last_mut()
                {
                    top.children.push(SxmlChild::Text(val));
                }
                Ok(AbapValue::Int4(0))
            }
            "CLOSE_ELEMENT" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                if let Some(st) = self.sxml_writers.get_mut(&id)
                    && let Some(done) = st.stack.pop()
                {
                    if let Some(parent) = st.stack.last_mut() {
                        parent.children.push(SxmlChild::Elem(done));
                    } else {
                        st.roots.push(done);
                    }
                }
                Ok(AbapValue::Int4(0))
            }
            "GET_OUTPUT" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::XString(Vec::new()));
                };
                let Some(st) = self.sxml_writers.get(&id).cloned() else {
                    return Ok(AbapValue::XString(Vec::new()));
                };
                let mut roots = st.roots;
                let mut stack = st.stack;
                while let Some(done) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(SxmlChild::Elem(done));
                    } else {
                        roots.push(done);
                    }
                }
                let rendered = if st.format == 4 {
                    sxml_render_json(&roots)
                } else {
                    sxml_render_xml(&roots)
                };
                Ok(AbapValue::XString(rendered.into_bytes()))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn update_sxml_reader_attrs(&mut self, id: HeapId, node_type: i32, name: &str, value: &str) {
        let nt_v = AbapValue::Int4(node_type);
        let name_v = AbapValue::Str(Rc::from(name));
        let val_v = AbapValue::Str(Rc::from(value));
        self.set_stdlib_attr(id, "NODE_TYPE", nt_v.clone());
        self.set_stdlib_attr(id, "NAME", name_v.clone());
        self.set_stdlib_attr(id, "VALUE", val_v.clone());
        self.set_stdlib_attr(id, "IF_SXML_READER~NODE_TYPE", nt_v);
        self.set_stdlib_attr(id, "IF_SXML_READER~NAME", name_v);
        self.set_stdlib_attr(id, "IF_SXML_READER~VALUE", val_v);
    }

    fn invoke_sxml_reader(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match method {
            "CREATE" => {
                let raw_val = self
                    .eval_first_or_named(args, &["INPUT"], loc)?
                    .unwrap_or_else(|| AbapValue::XString(Vec::new()));
                let text = match raw_val {
                    AbapValue::XString(b) => String::from_utf8_lossy(&b).into_owned(),
                    other => other.to_abap_string(),
                };
                let tokens = sxml_parse_input_to_tokens(&text)
                    .map_err(|msg| self.raise_system_exception("CX_SXML_PARSE_ERROR", msg, loc))?;
                let id = self.alloc_stdlib_object("CL_SXML_STRING_READER", HashMap::new());
                self.update_sxml_reader_attrs(id, 0, "", "");
                self.sxml_readers.insert(
                    id,
                    SxmlReaderState {
                        tokens,
                        pos: None,
                        attr_pos: None,
                    },
                );
                Ok(AbapValue::ObjRef {
                    class_name: "CL_SXML_STRING_READER".into(),
                    target: Some(id),
                })
            }
            "NEXT_NODE" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                let next_info = if let Some(st) = self.sxml_readers.get_mut(&id) {
                    let next_idx = match st.pos {
                        None => 0,
                        Some(i) => (i + 1).min(st.tokens.len().saturating_sub(1)),
                    };
                    st.pos = Some(next_idx);
                    st.attr_pos = None;
                    st.tokens.get(next_idx).cloned()
                } else {
                    None
                };
                match next_info {
                    Some(SxmlToken::ElementOpen { name, .. }) => {
                        self.update_sxml_reader_attrs(id, 1, &name, "");
                    }
                    Some(SxmlToken::ElementClose { name }) => {
                        self.update_sxml_reader_attrs(id, 2, &name, "");
                    }
                    Some(SxmlToken::Value { value }) => {
                        self.update_sxml_reader_attrs(id, 4, "", &value);
                    }
                    Some(SxmlToken::Final) | None => {
                        self.update_sxml_reader_attrs(id, 5, "", "");
                    }
                }
                Ok(AbapValue::Int4(0))
            }
            "NEXT_ATTRIBUTE" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Int4(0));
                };
                let attr_info = if let Some(st) = self.sxml_readers.get_mut(&id) {
                    if let Some(idx) = st.pos
                        && let Some(SxmlToken::ElementOpen { name, attrs }) = st.tokens.get(idx)
                    {
                        let next_a = match st.attr_pos {
                            None => 0,
                            Some(a) => a + 1,
                        };
                        if next_a < attrs.len() {
                            st.attr_pos = Some(next_a);
                            let (an, av) = attrs[next_a].clone();
                            Some((3, an, av))
                        } else {
                            st.attr_pos = Some(attrs.len());
                            Some((1, name.clone(), String::new()))
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((nt, n, v)) = attr_info {
                    self.update_sxml_reader_attrs(id, nt, &n, &v);
                }
                Ok(AbapValue::Int4(0))
            }
            "GET_ATTRIBUTE_VALUE" => {
                let Some(id) = me_id else {
                    return Ok(AbapValue::Str(Rc::from("")));
                };
                let target_name = self
                    .eval_first_or_named(args, &["NAME"], loc)?
                    .map_or_else(String::new, |v| v.to_abap_string());
                let found = self.sxml_readers.get(&id).and_then(|st| {
                    let idx = st.pos?;
                    let SxmlToken::ElementOpen { attrs, .. } = st.tokens.get(idx)? else {
                        return None;
                    };
                    attrs
                        .iter()
                        .find(|(k, _)| k == &target_name)
                        .or_else(|| {
                            attrs
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case(&target_name))
                        })
                        .map(|(_, v)| v.clone())
                });
                Ok(AbapValue::Str(Rc::from(found.unwrap_or_default())))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn invoke_gzip(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "COMPRESS_BINARY" => {
                let mut raw_in = Vec::new();
                let mut raw_in_len: Option<usize> = None;
                let mut level = 6u32;
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    match a.name.as_deref() {
                        Some("RAW_IN") | None => {
                            let v = self.eval_expr(&a.expr, None, loc)?;
                            raw_in = value_to_raw_bytes(&v);
                        }
                        Some("RAW_IN_LEN") => {
                            let n = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(-1);
                            if n >= 0 {
                                raw_in_len = Some(n as usize);
                            }
                        }
                        Some("COMPRESS_LEVEL") => {
                            let l = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(6);
                            level = l.clamp(0, 9) as u32;
                        }
                        _ => {}
                    }
                }
                if let Some(lim) = raw_in_len {
                    raw_in.truncate(lim);
                }
                let mut encoder = GzEncoder::new(Vec::new(), Compression::new(level));
                encoder.write_all(&raw_in).map_err(|e| {
                    self.raise_system_exception(
                        "CX_SY_COMPRESSION_ERROR",
                        format!("CL_ABAP_GZIP=>COMPRESS_BINARY failed: {e}"),
                        loc,
                    )
                })?;
                let compressed = encoder.finish().map_err(|e| {
                    self.raise_system_exception(
                        "CX_SY_COMPRESSION_ERROR",
                        format!("CL_ABAP_GZIP=>COMPRESS_BINARY finish failed: {e}"),
                        loc,
                    )
                })?;
                let out_len = compressed.len() as i32;
                for a in args {
                    if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                        match aname.as_str() {
                            "GZIP_OUT" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::XString(compressed.clone()),
                                    loc,
                                )?;
                            }
                            "GZIP_OUT_LEN" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::Int4(out_len),
                                    loc,
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
                Ok(AbapValue::XString(compressed))
            }
            "DECOMPRESS_BINARY" => {
                let mut gzip_in = Vec::new();
                let mut gzip_in_len: Option<usize> = None;
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    match a.name.as_deref() {
                        Some("GZIP_IN") | None => {
                            let v = self.eval_expr(&a.expr, None, loc)?;
                            gzip_in = value_to_raw_bytes(&v);
                        }
                        Some("GZIP_IN_LEN") => {
                            let n = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(-1);
                            if n >= 0 {
                                gzip_in_len = Some(n as usize);
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(lim) = gzip_in_len {
                    gzip_in.truncate(lim);
                }
                let mut decoder = GzDecoder::new(gzip_in.as_slice());
                let mut decompressed = Vec::new();
                decoder.read_to_end(&mut decompressed).map_err(|e| {
                    self.raise_system_exception(
                        "CX_SY_COMPRESSION_ERROR",
                        format!("CL_ABAP_GZIP=>DECOMPRESS_BINARY failed: {e}"),
                        loc,
                    )
                })?;
                let out_len = decompressed.len() as i32;
                for a in args {
                    if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                        match aname.as_str() {
                            "RAW_OUT" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::XString(decompressed.clone()),
                                    loc,
                                )?;
                            }
                            "RAW_OUT_LEN" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::Int4(out_len),
                                    loc,
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
                Ok(AbapValue::XString(decompressed))
            }
            "COMPRESS_TEXT" => {
                let mut text_in = String::new();
                let mut text_in_len: Option<usize> = None;
                let mut level = 6u32;
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    match a.name.as_deref() {
                        Some("TEXT_IN") | None => {
                            text_in = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                        }
                        Some("TEXT_IN_LEN") => {
                            let n = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(-1);
                            if n >= 0 {
                                text_in_len = Some(n as usize);
                            }
                        }
                        Some("COMPRESS_LEVEL") => {
                            let l = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(6);
                            level = l.clamp(0, 9) as u32;
                        }
                        _ => {}
                    }
                }
                let sliced: String = match text_in_len {
                    Some(lim) => text_in.chars().take(lim).collect(),
                    None => text_in,
                };
                let mut encoder = GzEncoder::new(Vec::new(), Compression::new(level));
                encoder.write_all(sliced.as_bytes()).map_err(|e| {
                    self.raise_system_exception(
                        "CX_SY_COMPRESSION_ERROR",
                        format!("CL_ABAP_GZIP=>COMPRESS_TEXT failed: {e}"),
                        loc,
                    )
                })?;
                let compressed = encoder.finish().map_err(|e| {
                    self.raise_system_exception(
                        "CX_SY_COMPRESSION_ERROR",
                        format!("CL_ABAP_GZIP=>COMPRESS_TEXT finish failed: {e}"),
                        loc,
                    )
                })?;
                let out_len = compressed.len() as i32;
                for a in args {
                    if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                        match aname.as_str() {
                            "GZIP_OUT" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::XString(compressed.clone()),
                                    loc,
                                )?;
                            }
                            "GZIP_OUT_LEN" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::Int4(out_len),
                                    loc,
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
                Ok(AbapValue::XString(compressed))
            }
            "DECOMPRESS_TEXT" => {
                let mut gzip_in = Vec::new();
                let mut gzip_in_len: Option<usize> = None;
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    match a.name.as_deref() {
                        Some("GZIP_IN") | None => {
                            let v = self.eval_expr(&a.expr, None, loc)?;
                            gzip_in = value_to_raw_bytes(&v);
                        }
                        Some("GZIP_IN_LEN") => {
                            let n = self.eval_expr(&a.expr, None, loc)?.to_i64().unwrap_or(-1);
                            if n >= 0 {
                                gzip_in_len = Some(n as usize);
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(lim) = gzip_in_len {
                    gzip_in.truncate(lim);
                }
                let mut decoder = GzDecoder::new(gzip_in.as_slice());
                let mut decompressed = Vec::new();
                decoder.read_to_end(&mut decompressed).map_err(|e| {
                    self.raise_system_exception(
                        "CX_SY_COMPRESSION_ERROR",
                        format!("CL_ABAP_GZIP=>DECOMPRESS_TEXT failed: {e}"),
                        loc,
                    )
                })?;
                let text = String::from_utf8_lossy(&decompressed).into_owned();
                let char_len = text.chars().count() as i32;
                for a in args {
                    if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                        match aname.as_str() {
                            "TEXT_OUT" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::Str(Rc::from(text.as_str())),
                                    loc,
                                )?;
                            }
                            "TEXT_OUT_LEN" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::Int4(char_len),
                                    loc,
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
                Ok(AbapValue::Str(Rc::from(text)))
            }
            _ => Ok(AbapValue::XString(Vec::new())),
        }
    }

    fn current_monotonic_us(&mut self) -> u64 {
        self.runtime_ticks = self.runtime_ticks.saturating_add(1);
        let fuel_used = self.config.max_fuel.saturating_sub(self.fuel_left);
        fuel_used
            .saturating_mul(10)
            .saturating_add(self.runtime_ticks)
    }

    fn invoke_runtime(&mut self, me_id: Option<HeapId>, m_up: &str) -> Result<AbapValue, VmSignal> {
        let method = m_up.rsplit_once('~').map_or(m_up, |(_, tail)| tail);
        match method {
            "CREATE_HR_TIMER" | "CREATE_LR_TIMER" => {
                let start_us = self.current_monotonic_us();
                let mut attrs = HashMap::new();
                attrs.insert("__START_US".into(), AbapValue::Int8(start_us as i64));
                let id = self.alloc_stdlib_object("CL_ABAP_RUNTIME", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "CL_ABAP_RUNTIME".into(),
                    target: Some(id),
                })
            }
            "GET_RUNTIME" => {
                let now_us = self.current_monotonic_us();
                let elapsed = if let Some(id) = me_id
                    && let Some(AbapValue::Int8(start)) = self.get_stdlib_attr(id, "__START_US")
                {
                    now_us.saturating_sub(start.max(0) as u64)
                } else {
                    now_us
                };
                Ok(AbapValue::Int4((elapsed % (i32::MAX as u64)) as i32))
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn invoke_exceptional_values(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let is_max = match m_up {
            "GET_MAX_VALUE" => true,
            "GET_MIN_VALUE" => false,
            _ => {
                return Ok(AbapValue::DataRef {
                    target_type: AbapType::Any,
                    target: None,
                });
            }
        };
        let target_arg = args
            .iter()
            .find(|a| a.target_place.is_none() && a.name.as_deref() == Some("IN"))
            .or_else(|| args.iter().find(|a| a.target_place.is_none()));
        let Some(arg) = target_arg else {
            return Ok(AbapValue::DataRef {
                target_type: AbapType::Any,
                target: None,
            });
        };
        let ty = self.resolve_expr_declared_type(&arg.expr, loc)?;
        let val_opt: Option<AbapValue> = match &ty {
            AbapType::Int1 => Some(AbapValue::Int4(if is_max { 255 } else { 0 })),
            AbapType::Int2 => Some(AbapValue::Int4(if is_max {
                i32::from(i16::MAX)
            } else {
                i32::from(i16::MIN)
            })),
            AbapType::Int4 => Some(AbapValue::Int4(if is_max { i32::MAX } else { i32::MIN })),
            AbapType::Int8 => Some(AbapValue::Int8(if is_max { i64::MAX } else { i64::MIN })),
            AbapType::Float => Some(AbapValue::Float(if is_max { f64::MAX } else { -f64::MAX })),
            AbapType::DecFloat16 => DecFloat::parse_str(
                if is_max {
                    "9.999999999999999E+384"
                } else {
                    "-9.999999999999999E+384"
                },
                DecFloatKind::DecFloat16,
            )
            .ok()
            .map(AbapValue::DecFloat),
            AbapType::DecFloat34 => DecFloat::parse_str(
                if is_max {
                    "9.999999999999999999999999999999999E+6144"
                } else {
                    "-9.999999999999999999999999999999999E+6144"
                },
                DecFloatKind::DecFloat34,
            )
            .ok()
            .map(AbapValue::DecFloat),
            AbapType::Packed { len, decimals } => {
                let max_digits = u32::from((*len).clamp(1, 16)) * 2 - 1;
                let max_raw = 10_i128.pow(max_digits) - 1;
                let raw = if is_max { max_raw } else { -max_raw };
                Some(AbapValue::Packed(PackedDecimal {
                    raw,
                    len: *len,
                    decimals: *decimals,
                }))
            }
            AbapType::Date => Some(AbapValue::Date(if is_max {
                *b"99991231"
            } else {
                *b"00010101"
            })),
            AbapType::Time => Some(AbapValue::Time(if is_max {
                *b"235959"
            } else {
                *b"000000"
            })),
            _ => None,
        };
        match val_opt {
            Some(v) => Ok(self.alloc_data_ref(ty, v)),
            None => Ok(AbapValue::DataRef {
                target_type: ty,
                target: None,
            }),
        }
    }

    fn invoke_random_numeric(
        &mut self,
        me_id: Option<HeapId>,
        dyn_up: &str,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "CREATE" => {
                let mut seed = 1_337_i64;
                let mut min_val: Option<AbapValue> = None;
                let mut max_val: Option<AbapValue> = None;
                let mut explicit_dec: Option<u8> = None;
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    match a.name.as_deref() {
                        Some("SEED") => seed = v.to_i64().unwrap_or(1_337),
                        Some("MIN") => min_val = Some(v),
                        Some("MAX") => max_val = Some(v),
                        Some("DECIMALS") => {
                            explicit_dec = Some(v.to_i64().unwrap_or(0).clamp(0, 14) as u8);
                        }
                        _ => {}
                    }
                }
                let state = (seed as u64).wrapping_add(0x9E37_79B9_7F4A_7C15) | 1;
                let mut attrs = HashMap::new();
                attrs.insert("__STATE".into(), AbapValue::Int8(state as i64));
                if dyn_up == "CL_ABAP_RANDOM_PACKED" {
                    let (min_raw, min_dec, min_len) = min_val
                        .as_ref()
                        .map_or((0_i128, 0_u8, 8_u8), extract_packed_bound);
                    let (max_raw, max_dec, max_len) = max_val
                        .as_ref()
                        .map_or((100_i128, 0_u8, 8_u8), extract_packed_bound);
                    let decimals = explicit_dec.unwrap_or_else(|| min_dec.max(max_dec));
                    let len = min_len.max(max_len).clamp(8, 16);
                    let min_scaled = rescale_i128_pow10(min_raw, min_dec, decimals);
                    let max_scaled = rescale_i128_pow10(max_raw, max_dec, decimals).max(min_scaled);
                    attrs.insert(
                        "__MIN_RAW".into(),
                        AbapValue::Str(Rc::from(min_scaled.to_string())),
                    );
                    attrs.insert(
                        "__MAX_RAW".into(),
                        AbapValue::Str(Rc::from(max_scaled.to_string())),
                    );
                    attrs.insert("__DEC".into(), AbapValue::Int4(i32::from(decimals)));
                    attrs.insert("__LEN".into(), AbapValue::Int4(i32::from(len)));
                }
                let id = self.alloc_stdlib_object(dyn_up, attrs);
                Ok(AbapValue::ObjRef {
                    class_name: dyn_up.to_string(),
                    target: Some(id),
                })
            }
            "GET_NEXT" => {
                let Some(id) = me_id else {
                    return Ok(match dyn_up {
                        "CL_ABAP_RANDOM_FLOAT" => AbapValue::Float(0.0),
                        "CL_ABAP_RANDOM_PACKED" => AbapValue::Packed(PackedDecimal::zero(8, 0)),
                        _ => AbapValue::DecFloat(DecFloat::zero(DecFloatKind::DecFloat34)),
                    });
                };
                let mut s = self
                    .get_stdlib_attr(id, "__STATE")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1) as u64;
                let out_u = next_xorshift64_star(&mut s);
                self.set_stdlib_attr(id, "__STATE", AbapValue::Int8(s as i64));

                match dyn_up {
                    "CL_ABAP_RANDOM_FLOAT" => {
                        let u01 = ((out_u >> 11) as f64) * (1.0 / ((1_u64 << 53) as f64));
                        Ok(AbapValue::Float(u01))
                    }
                    "CL_ABAP_RANDOM_PACKED" => {
                        let min_raw: i128 = self
                            .get_stdlib_attr(id, "__MIN_RAW")
                            .and_then(|v| v.to_abap_string().parse().ok())
                            .unwrap_or(0);
                        let max_raw: i128 = self
                            .get_stdlib_attr(id, "__MAX_RAW")
                            .and_then(|v| v.to_abap_string().parse().ok())
                            .unwrap_or(100);
                        let decimals = self
                            .get_stdlib_attr(id, "__DEC")
                            .and_then(|v| v.to_i64().ok())
                            .unwrap_or(0)
                            .clamp(0, 14) as u8;
                        let len = self
                            .get_stdlib_attr(id, "__LEN")
                            .and_then(|v| v.to_i64().ok())
                            .unwrap_or(8)
                            .clamp(1, 16) as u8;
                        let span = max_raw
                            .saturating_sub(min_raw)
                            .unsigned_abs()
                            .saturating_add(1);
                        let offset = (u128::from(out_u) % span) as i128;
                        let raw = min_raw.saturating_add(offset);
                        let packed = PackedDecimal::from_scaled(raw, len, decimals)
                            .unwrap_or(PackedDecimal::zero(len, decimals));
                        Ok(AbapValue::Packed(packed))
                    }
                    "CL_ABAP_RANDOM_DECFLOAT34" => {
                        let frac = u128::from(out_u % 1_000_000_000_000_000_000_u64);
                        let df = DecFloat::from_parts(false, frac, -18, DecFloatKind::DecFloat34)
                            .unwrap_or(DecFloat::zero(DecFloatKind::DecFloat34));
                        Ok(AbapValue::DecFloat(df))
                    }
                    _ => Ok(AbapValue::Int4(0)),
                }
            }
            _ => Ok(AbapValue::Int4(0)),
        }
    }

    fn invoke_datfm(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "CONV_DATE_INT_TO_EXT" => {
                let mut datint = String::new();
                let mut datfm = String::from("1");
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    let v = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    match a.name.as_deref() {
                        Some("IM_DATINT") | None => datint = v.trim().to_string(),
                        Some("IM_DATFM") => {
                            let t = v.trim();
                            if !t.is_empty() {
                                datfm = t.to_string();
                            }
                        }
                        _ => {}
                    }
                }
                let ext = if datint.is_empty() || datint == "00000000" {
                    String::new()
                } else {
                    if datint.len() != 8 || !datint.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(self.raise_system_exception(
                            "CX_ABAP_DATFM_INVALID_DATE",
                            format!("Invalid internal date `{datint}`"),
                            loc,
                        ));
                    }
                    let yyyy = &datint[0..4];
                    let mm = &datint[4..6];
                    let dd = &datint[6..8];
                    match datfm.as_str() {
                        "1" => format!("{dd}.{mm}.{yyyy}"),
                        "2" => format!("{mm}/{dd}/{yyyy}"),
                        "3" => format!("{mm}-{dd}-{yyyy}"),
                        "4" => format!("{yyyy}.{mm}.{dd}"),
                        "5" => format!("{yyyy}/{mm}/{dd}"),
                        "6" => format!("{yyyy}-{mm}-{dd}"),
                        _ => {
                            return Err(self.raise_system_exception(
                                "CX_ABAP_DATFM_FORMAT_UNKNOWN",
                                format!("Unsupported date format `{datfm}`"),
                                loc,
                            ));
                        }
                    }
                };
                for a in args {
                    if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                        match aname.as_str() {
                            "EX_DATEXT" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::Str(Rc::from(ext.as_str())),
                                    loc,
                                )?;
                            }
                            "EX_DATFMUSED" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::Char {
                                        value: datfm.clone(),
                                        len: 1,
                                    },
                                    loc,
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
                Ok(AbapValue::Str(Rc::from(ext)))
            }
            "CONV_DATE_EXT_TO_INT" => {
                let mut datext = String::new();
                let mut datfm: Option<String> = None;
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    let v = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    match a.name.as_deref() {
                        Some("IM_DATEXT") | None => datext = v.trim().to_string(),
                        Some("IM_DATFM") => {
                            let t = v.trim();
                            if !t.is_empty() {
                                datfm = Some(t.to_string());
                            }
                        }
                        _ => {}
                    }
                }
                let (dats, used_fm) = if datext.is_empty() {
                    (*b"00000000", datfm.unwrap_or_else(|| "1".into()))
                } else {
                    parse_datfm_date(&datext, datfm.as_deref()).map_err(|msg| {
                        self.raise_system_exception("CX_ABAP_DATFM_INVALID_DATE", msg, loc)
                    })?
                };
                for a in args {
                    if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                        match aname.as_str() {
                            "EX_DATINT" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::Date(dats),
                                    loc,
                                )?;
                            }
                            "EX_DATFMUSED" => {
                                self.write_place(
                                    place,
                                    AssignOp::Assign,
                                    AbapValue::Char {
                                        value: used_fm.clone(),
                                        len: 1,
                                    },
                                    loc,
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
                Ok(AbapValue::Date(dats))
            }
            _ => Ok(AbapValue::Str(Rc::from(""))),
        }
    }

    fn invoke_timefm(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "CONV_TIME_INT_TO_EXT" => {
                let mut time_int = String::from("000000");
                let mut is_24 = true;
                let mut without_seconds = false;
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    match a.name.as_deref() {
                        Some("TIME_INT") | None => time_int = v.to_abap_string().trim().to_string(),
                        Some("IS_24_ALLOWED") => {
                            is_24 = match &v {
                                AbapValue::Bool(b) => *b,
                                other => other.to_abap_string().eq_ignore_ascii_case("X"),
                            };
                        }
                        Some("WITHOUT_SECONDS") => {
                            without_seconds = match &v {
                                AbapValue::Bool(b) => *b,
                                other => other.to_abap_string().eq_ignore_ascii_case("X"),
                            };
                        }
                        _ => {}
                    }
                }
                if time_int.len() != 6 || !time_int.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(self.raise_system_exception(
                        "CX_ABAP_TIMEFM_INVALID",
                        format!("Invalid internal time `{time_int}`"),
                        loc,
                    ));
                }
                let h: u32 = time_int[0..2].parse().unwrap_or(0);
                let m: u32 = time_int[2..4].parse().unwrap_or(0);
                let s: u32 = time_int[4..6].parse().unwrap_or(0);
                if h > 23 || m > 59 || s > 59 {
                    return Err(self.raise_system_exception(
                        "CX_ABAP_TIMEFM_INVALID",
                        format!("Out-of-range internal time `{time_int}`"),
                        loc,
                    ));
                }
                let ext = if is_24 {
                    if without_seconds {
                        format!("{h:02}:{m:02}")
                    } else {
                        format!("{h:02}:{m:02}:{s:02}")
                    }
                } else {
                    let (h12, mer) = match h {
                        0 => (12, "AM"),
                        1..=11 => (h, "AM"),
                        12 => (12, "PM"),
                        _ => (h - 12, "PM"),
                    };
                    if without_seconds {
                        format!("{h12:02}:{m:02} {mer}")
                    } else {
                        format!("{h12:02}:{m:02}:{s:02} {mer}")
                    }
                };
                for a in args {
                    if let (Some(aname), Some(place)) = (&a.name, &a.target_place)
                        && aname == "TIME_EXT"
                    {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(ext.as_str())),
                            loc,
                        )?;
                    }
                }
                Ok(AbapValue::Str(Rc::from(ext)))
            }
            "CONV_TIME_EXT_TO_INT" => {
                let mut time_ext = String::new();
                for a in args {
                    if a.target_place.is_some() {
                        continue;
                    }
                    if matches!(a.name.as_deref(), Some("TIME_EXT") | None) {
                        time_ext = self
                            .eval_expr(&a.expr, None, loc)?
                            .to_abap_string()
                            .trim()
                            .to_string();
                    }
                }
                let tims = parse_timefm_ext(&time_ext).map_err(|msg| {
                    self.raise_system_exception("CX_ABAP_TIMEFM_INVALID", msg, loc)
                })?;
                for a in args {
                    if let (Some(aname), Some(place)) = (&a.name, &a.target_place)
                        && aname == "TIME_INT"
                    {
                        self.write_place(place, AssignOp::Assign, AbapValue::Time(tims), loc)?;
                    }
                }
                Ok(AbapValue::Time(tims))
            }
            _ => Ok(AbapValue::Str(Rc::from(""))),
        }
    }

    fn resolve_rap_entity_canonical_name(
        &self,
        raw_entity: &str,
        pool_for: Option<&str>,
    ) -> String {
        let up = raw_entity.to_ascii_uppercase();
        if let Some(pool) = pool_for
            && let Some(bdef) = self.program.bdefs.get(pool)
        {
            for eb in &bdef.entities {
                if eb.entity_name.eq_ignore_ascii_case(&up) || eb.alias.eq_ignore_ascii_case(&up) {
                    return eb.entity_name.clone();
                }
            }
        }
        for bdef in self.program.bdefs.values() {
            for eb in &bdef.entities {
                if eb.entity_name.eq_ignore_ascii_case(&up) || eb.alias.eq_ignore_ascii_case(&up) {
                    return eb.entity_name.clone();
                }
            }
        }
        up
    }

    fn invoke_behv_aux(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        if m_up != "GET_CURRENT_HANDLER_INFO" {
            return Ok(AbapValue::Int4(0));
        }
        let mut is_local = false;
        let mut phase = String::new();
        let mut entity = String::new();

        for frame in self.frames.iter().rev() {
            let Some(cls) = self.program.classes.get(&frame.class_name) else {
                continue;
            };
            if let Some(cm) = cls.methods.get(&frame.method_name)
                && let Some(handler) = &cm.sig.rap_handler
            {
                is_local = true;
                let (raw_ent, ph) = match handler {
                    RapHandlerKind::Determination {
                        entity, on_save, ..
                    } => (
                        entity.as_str(),
                        if *on_save { "SAVE" } else { "INTERACTION" },
                    ),
                    RapHandlerKind::Validation { entity, .. } => (entity.as_str(), "SAVE"),
                    RapHandlerKind::Create { entity }
                    | RapHandlerKind::Update { entity }
                    | RapHandlerKind::Delete { entity }
                    | RapHandlerKind::CreateByAssoc { entity, .. }
                    | RapHandlerKind::Read { entity }
                    | RapHandlerKind::ReadByAssoc { entity, .. }
                    | RapHandlerKind::Lock { entity }
                    | RapHandlerKind::Action { entity, .. }
                    | RapHandlerKind::Function { entity, .. }
                    | RapHandlerKind::Numbering { entity }
                    | RapHandlerKind::GlobalFeatures { entity }
                    | RapHandlerKind::InstanceFeatures { entity }
                    | RapHandlerKind::GlobalAuthorization { entity }
                    | RapHandlerKind::InstanceAuthorization { entity }
                    | RapHandlerKind::Precheck { entity, .. }
                    | RapHandlerKind::Augment { entity, .. } => (entity.as_str(), "INTERACTION"),
                };
                phase = ph.to_string();
                entity = self
                    .resolve_rap_entity_canonical_name(raw_ent, cls.behavior_pool_for.as_deref());
                break;
            }
            if matches!(
                cls.superclass.as_deref(),
                Some("CL_ABAP_BEHAVIOR_SAVER" | "CL_ABAP_BEHAVIOR_SAVER_FAILED")
            ) {
                is_local = true;
                phase = "SAVE".to_string();
                if let Some(pool) = cls.behavior_pool_for.as_deref() {
                    entity = self
                        .program
                        .bdefs
                        .get(pool)
                        .map_or_else(|| pool.to_string(), |b| b.root_entity.clone());
                } else if let Some(bdef) = self.program.bdefs.values().next() {
                    entity = bdef.root_entity.clone();
                }
                break;
            }
        }

        for a in args {
            if let (Some(aname), Some(place)) = (&a.name, &a.target_place) {
                match aname.as_str() {
                    "LOCAL" => {
                        self.write_place(place, AssignOp::Assign, AbapValue::Bool(is_local), loc)?;
                    }
                    "PHASE" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(phase.as_str())),
                            loc,
                        )?;
                    }
                    "ENTITY" => {
                        self.write_place(
                            place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(entity.as_str())),
                            loc,
                        )?;
                    }
                    _ => {}
                }
            }
        }
        Ok(AbapValue::Bool(is_local))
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
        AbapType::Generic(gk) => {
            use abap_cloud_value::types::GenericKind;
            match gk {
                GenericKind::AnyTable
                | GenericKind::IndexTable
                | GenericKind::StandardTable
                | GenericKind::SortedTable
                | GenericKind::HashedTable => ("h", 0, 0),
                GenericKind::Numeric => ("N", 0, 0),
                GenericKind::XSequence => ("y", 0, 0),
                _ => ("g", 0, 0),
            }
        }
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

// ─── Pure-Rust Encoding, Crypto (SHA-1/256/512 + HMAC), PKZIP, and Mapping Helpers ──

fn value_to_raw_bytes(v: &AbapValue) -> Vec<u8> {
    match v {
        AbapValue::XString(b) => b.clone(),
        other => other.to_abap_string().into_bytes(),
    }
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

fn format_uuid_c36(bytes: &[u8; 16]) -> String {
    format!(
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
    )
}

fn parse_uuid_bytes_or_default<F: FnOnce() -> [u8; 16]>(v: &AbapValue, fallback: F) -> [u8; 16] {
    if let AbapValue::XString(b) = v
        && b.len() == 16
    {
        let mut out = [0u8; 16];
        out.copy_from_slice(b);
        return out;
    }
    let hex_only: String = v
        .to_abap_string()
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect();
    if hex_only.len() == 32 {
        let mut out = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            if let Ok(byte) = u8::from_str_radix(&hex_only[i * 2..i * 2 + 2], 16) {
                out[i] = byte;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            return out;
        }
    }
    fallback()
}

// ── RFC 4648 Base64 & Base64URL ──────────────────────────────────────────────

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64_encode_with(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[((triple >> 18) & 0x3F) as usize] as char);
        out.push(alphabet[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(alphabet[((triple >> 6) & 0x3F) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[(triple & 0x3F) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    base64_encode_with(input, B64_STD, true)
}

fn base64url_encode_nopad(input: &[u8]) -> String {
    base64_encode_with(input, B64_URL, false)
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("Invalid Base64 character `{}`", b as char)),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let t = (u32::from(vals[i]) << 18)
            | (u32::from(vals[i + 1]) << 12)
            | (u32::from(vals[i + 2]) << 6)
            | u32::from(vals[i + 3]);
        out.push(((t >> 16) & 0xFF) as u8);
        out.push(((t >> 8) & 0xFF) as u8);
        out.push((t & 0xFF) as u8);
        i += 4;
    }
    let rem = vals.len() - i;
    if rem == 2 {
        let t = (u32::from(vals[i]) << 18) | (u32::from(vals[i + 1]) << 12);
        out.push(((t >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let t = (u32::from(vals[i]) << 18)
            | (u32::from(vals[i + 1]) << 12)
            | (u32::from(vals[i + 2]) << 6);
        out.push(((t >> 16) & 0xFF) as u8);
        out.push(((t >> 8) & 0xFF) as u8);
    } else if rem == 1 {
        return Err("Invalid Base64 input length".into());
    }
    Ok(out)
}

// ── URL / HTML / JavaScript Escaping ─────────────────────────────────────────

fn url_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn url_unescape(s: &str) -> String {
    let raw = s.as_bytes();
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2]))
        {
            bytes.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        bytes.push(raw[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn js_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

// ── FIPS 180-4 SHA-1 / SHA-256 / SHA-512 & RFC 2104 HMAC ─────────────────────

#[derive(Clone, Copy)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlg {
    fn parse(raw: &str) -> Result<Self, String> {
        let norm: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        match norm.as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(format!(
                "Unsupported hash algorithm `{raw}` (supported: SHA1, SHA256, SHA512)"
            )),
        }
    }

    const fn block_size(self) -> usize {
        match self {
            Self::Sha1 | Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => sha1(data).to_vec(),
            Self::Sha256 => sha256(data).to_vec(),
            Self::Sha512 => sha512(data).to_vec(),
        }
    }
}

fn compute_hash(algorithm: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    Ok(HashAlg::parse(algorithm)?.digest(data))
}

fn compute_hmac(algorithm: &str, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let alg = HashAlg::parse(algorithm)?;
    let block_len = alg.block_size();
    let mut k_block = vec![0u8; block_len];
    if key.len() > block_len {
        let hk = alg.digest(key);
        k_block[..hk.len()].copy_from_slice(&hk);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(block_len + data.len());
    let mut outer = Vec::with_capacity(block_len + 64);
    for &b in &k_block {
        inner.push(b ^ 0x36);
        outer.push(b ^ 0x5C);
    }
    inner.extend_from_slice(data);
    let inner_hash = alg.digest(&inner);
    outer.extend_from_slice(&inner_hash);
    Ok(alg.digest(&outer))
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a_2f98_d728_ae22,
        0x7137_4491_23ef_65cd,
        0xb5c0_fbcf_ec4d_3b2f,
        0xe9b5_dba5_8189_dbbc,
        0x3956_c25b_f348_b538,
        0x59f1_11f1_b605_d019,
        0x923f_82a4_af19_4f9b,
        0xab1c_5ed5_da6d_8118,
        0xd807_aa98_a303_0242,
        0x1283_5b01_4570_6fbe,
        0x2431_85be_4ee4_b28c,
        0x550c_7dc3_d5ff_b4e2,
        0x72be_5d74_f27b_896f,
        0x80de_b1fe_3b16_96b1,
        0x9bdc_06a7_25c7_1235,
        0xc19b_f174_cf69_2694,
        0xe49b_69c1_9ef1_4ad2,
        0xefbe_4786_384f_25e3,
        0x0fc1_9dc6_8b8c_d5b5,
        0x240c_a1cc_77ac_9c65,
        0x2de9_2c6f_592b_0275,
        0x4a74_84aa_6ea6_e483,
        0x5cb0_a9dc_bd41_fbd4,
        0x76f9_88da_8311_53b5,
        0x983e_5152_ee66_dfab,
        0xa831_c66d_2db4_3210,
        0xb003_27c8_98fb_213f,
        0xbf59_7fc7_beef_0ee4,
        0xc6e0_0bf3_3da8_8fc2,
        0xd5a7_9147_930a_a725,
        0x06ca_6351_e003_826f,
        0x1429_2967_0a0e_6e70,
        0x27b7_0a85_46d2_2ffc,
        0x2e1b_2138_5c26_c926,
        0x4d2c_6dfc_5ac4_2aed,
        0x5338_0d13_9d95_b3df,
        0x650a_7354_8baf_63de,
        0x766a_0abb_3c77_b2a8,
        0x81c2_c92e_47ed_aee6,
        0x9272_2c85_1482_353b,
        0xa2bf_e8a1_4cf1_0364,
        0xa81a_664b_bc42_3001,
        0xc24b_8b70_d0f8_9791,
        0xc76c_51a3_0654_be30,
        0xd192_e819_d6ef_5218,
        0xd699_0624_5565_a910,
        0xf40e_3585_5771_202a,
        0x106a_a070_32bb_d1b8,
        0x19a4_c116_b8d2_d0c8,
        0x1e37_6c08_5141_ab53,
        0x2748_774c_df8e_eb99,
        0x34b0_bcb5_e19b_48a8,
        0x391c_0cb3_c5c9_5a63,
        0x4ed8_aa4a_e341_8acb,
        0x5b9c_ca4f_7763_e373,
        0x682e_6ff3_d6b2_b8a3,
        0x748f_82ee_5def_b2fc,
        0x78a5_636f_4317_2f60,
        0x84c8_7814_a1f0_ab72,
        0x8cc7_0208_1a64_39ec,
        0x90be_fffa_2363_1e28,
        0xa450_6ceb_de82_bde9,
        0xbef9_a3f7_b2c6_7915,
        0xc671_78f2_e372_532b,
        0xca27_3ece_ea26_619c,
        0xd186_b8c7_21c0_c207,
        0xeada_7dd6_cde0_eb1e,
        0xf57d_4f7f_ee6e_d178,
        0x06f0_67aa_7217_6fba,
        0x0a63_7dc5_a2c8_98a6,
        0x113f_9804_bef9_0dae,
        0x1b71_0b35_131c_471b,
        0x28db_77f5_2304_7d84,
        0x32ca_ab7b_40c7_2493,
        0x3c9e_be0a_15c9_bebc,
        0x431d_67c4_9c10_0d4c,
        0x4cc5_d4be_cb3e_42b6,
        0x597f_299c_fc65_7e2a,
        0x5fcb_6fab_3ad6_faec,
        0x6c44_198c_4a47_5817,
    ];
    let mut h: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];
    let bit_len = (data.len() as u128).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 144);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 128) != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u64; 80];
    for chunk in msg.as_chunks::<128>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 8;
            *word = u64::from_be_bytes([
                chunk[j],
                chunk[j + 1],
                chunk[j + 2],
                chunk[j + 3],
                chunk[j + 4],
                chunk[j + 5],
                chunk[j + 6],
                chunk[j + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ── Pure-Rust Stored PKZIP Builder / Parser + IEEE CRC-32 (`CL_ABAP_ZIP`) ────

fn zip_files_table_type() -> Rc<TableType> {
    let row_st = Rc::new(StructType {
        name: Some("T_FILE".into()),
        fields: vec![
            StructField {
                name: "NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "DATE".into(),
                ty: AbapType::Date,
            },
            StructField {
                name: "TIME".into(),
                ty: AbapType::Time,
            },
            StructField {
                name: "SIZE".into(),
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

pub(crate) fn empty_zip_files_table() -> AbapValue {
    AbapValue::Table(Rc::new(ItabData::new(zip_files_table_type())))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn build_pkzip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data) in entries {
        let local_offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len().min(u16::MAX as usize) as u16;

        // Local File Header (`PK\x03\x04`)
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&0u16.to_le_bytes()); // compression method: 0 (stored)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes()); // compressed size
        out.extend_from_slice(&size.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&name_bytes[..name_len as usize]);
        out.extend_from_slice(data);

        // Central Directory Header (`PK\x01\x02`)
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // compression: stored
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(&name_bytes[..name_len as usize]);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&central);

    // End of Central Directory Record (`PK\x05\x06`)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| "Unexpected EOF reading ZIP u16".to_string())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| "Unexpected EOF reading ZIP u32".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn parse_pkzip(buf: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if buf.len() < 22 {
        return Err("ZIP archive too short".into());
    }
    // Locate End of Central Directory (`PK\x05\x06`) scanning backwards
    let search_start = buf.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for i in (search_start..=buf.len() - 22).rev() {
        if read_u32_le(buf, i)? == 0x0605_4b50 {
            eocd_pos = Some(i);
            break;
        }
    }
    let eocd = eocd_pos.ok_or_else(|| "Missing ZIP End-of-Central-Directory record".to_string())?;
    let entry_count = read_u16_le(buf, eocd + 10)? as usize;
    let cd_offset = read_u32_le(buf, eocd + 16)? as usize;

    let mut entries = Vec::with_capacity(entry_count);
    let mut pos = cd_offset;
    for _ in 0..entry_count {
        if read_u32_le(buf, pos)? != 0x0201_4b50 {
            return Err("Invalid ZIP Central Directory signature".into());
        }
        let method = read_u16_le(buf, pos + 10)?;
        if method != 0 {
            return Err(format!("Unsupported ZIP compression method `{method}`"));
        }
        let expected_crc = read_u32_le(buf, pos + 16)?;
        let comp_size = read_u32_le(buf, pos + 20)? as usize;
        let name_len = read_u16_le(buf, pos + 28)? as usize;
        let extra_len = read_u16_le(buf, pos + 30)? as usize;
        let comment_len = read_u16_le(buf, pos + 32)? as usize;
        let local_off = read_u32_le(buf, pos + 42)? as usize;

        let name_slice = buf
            .get(pos + 46..pos + 46 + name_len)
            .ok_or_else(|| "Truncated ZIP filename".to_string())?;
        let name = String::from_utf8_lossy(name_slice).into_owned();

        // Read payload from Local File Header (`PK\x03\x04`)
        if read_u32_le(buf, local_off)? != 0x0403_4b50 {
            return Err("Invalid ZIP Local File Header signature".into());
        }
        let l_name_len = read_u16_le(buf, local_off + 26)? as usize;
        let l_extra_len = read_u16_le(buf, local_off + 28)? as usize;
        let data_start = local_off + 30 + l_name_len + l_extra_len;
        let data_slice = buf
            .get(data_start..data_start + comp_size)
            .ok_or_else(|| "Truncated ZIP entry payload".to_string())?;
        if crc32_ieee(data_slice) != expected_crc {
            return Err(format!("ZIP CRC-32 mismatch for `{name}`"));
        }
        entries.push((name, data_slice.to_vec()));
        pos += 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

// ── `CL_ABAP_CORRESPONDING` Dynamic Mapping Helpers ──────────────────────────

struct DynamicMappingRules {
    /// Maps `DSTNAME` (uppercase) -> `SRCNAME` (uppercase)
    dst_to_src: HashMap<String, String>,
    /// Source fields explicitly remapped to a different destination field
    remapped_srcs: std::collections::HashSet<String>,
    /// Excluded component names (uppercase)
    except_fields: std::collections::HashSet<String>,
    except_all: bool,
}

fn parse_corresponding_mapping(val: Option<&AbapValue>) -> DynamicMappingRules {
    let mut rules = DynamicMappingRules {
        dst_to_src: HashMap::new(),
        remapped_srcs: std::collections::HashSet::new(),
        except_fields: std::collections::HashSet::new(),
        except_all: false,
    };
    let Some(AbapValue::Table(tab)) = val else {
        return rules;
    };
    for row in &tab.rows {
        let kind = row.field("KIND").and_then(|v| v.to_i64().ok()).unwrap_or(0);
        let src = row
            .field("SRCNAME")
            .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
            .unwrap_or_default();
        let dst = row
            .field("DSTNAME")
            .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
            .unwrap_or_default();
        match kind {
            3 => rules.except_all = true, // MAPPING_EXCEPT_ALL
            2 => {
                // MAPPING_EXCEPT_COMPONENT
                if !src.is_empty() {
                    rules.except_fields.insert(src);
                }
                if !dst.is_empty() {
                    rules.except_fields.insert(dst);
                }
            }
            1 | 0 if !src.is_empty() && !dst.is_empty() => {
                if src != dst {
                    rules.remapped_srcs.insert(src.clone());
                }
                rules.dst_to_src.insert(dst, src);
            }
            _ => {}
        }
    }
    rules
}

fn apply_dynamic_corresponding_struct(
    src: &StructValue,
    dst_existing: &StructValue,
    rules: &DynamicMappingRules,
) -> StructValue {
    let mut out = dst_existing.clone();
    for (df, slot) in out.ty.fields.iter().zip(&mut out.fields) {
        let dst_up = df.name.to_ascii_uppercase();
        let src_field_name = if let Some(explicit_src) = rules.dst_to_src.get(&dst_up) {
            Some(explicit_src.as_str())
        } else if !rules.except_all
            && !rules.except_fields.contains(&dst_up)
            && !rules.remapped_srcs.contains(&dst_up)
        {
            Some(dst_up.as_str())
        } else {
            None
        };
        if let Some(sf_name) = src_field_name
            && let Some(sv) = src.get(sf_name)
        {
            let converted = match (sv, &df.ty) {
                (AbapValue::Struct(ss), AbapType::Struct(_)) => {
                    let cur_sub = match slot {
                        AbapValue::Struct(ds) => ds.as_ref().clone(),
                        _ => match AbapValue::initial_for(&df.ty) {
                            AbapValue::Struct(ds) => *ds,
                            _ => continue,
                        },
                    };
                    AbapValue::Struct(Box::new(apply_dynamic_corresponding_struct(
                        ss, &cur_sub, rules,
                    )))
                }
                _ => sv
                    .convert_to(&df.ty)
                    .unwrap_or_else(|_| AbapValue::initial_for(&df.ty)),
            };
            *slot = converted;
        }
    }
    out
}

fn apply_dynamic_corresponding(
    src: &AbapValue,
    dst_existing: &AbapValue,
    rules: &DynamicMappingRules,
) -> AbapValue {
    match (src, dst_existing) {
        (AbapValue::Struct(ss), AbapValue::Struct(ds)) => {
            AbapValue::Struct(Box::new(apply_dynamic_corresponding_struct(ss, ds, rules)))
        }
        (AbapValue::Table(st), AbapValue::Table(dt)) => {
            let mut out_tab = ItabData::new(Rc::clone(&dt.ty));
            let row_init = AbapValue::initial_for(&dt.ty.row_type);
            for srow in &st.rows {
                let mapped_row = apply_dynamic_corresponding(srow, &row_init, rules);
                let _ = out_tab.append(mapped_row);
            }
            AbapValue::Table(Rc::new(out_tab))
        }
        _ => src
            .convert_to(&dst_existing.abap_type())
            .unwrap_or_else(|_| dst_existing.clone()),
    }
}

// ─── sXML Writer / Reader Helpers ────────────────────────────────────────────

fn sxml_escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

fn sxml_escape_xml_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn sxml_render_xml_elem(elem: &SxmlElem, out: &mut String) {
    out.push('<');
    out.push_str(&elem.name);
    for (k, v) in &elem.attrs {
        out.push(' ');
        out.push_str(k);
        out.push_str("=\"");
        out.push_str(&sxml_escape_xml_attr(v));
        out.push('"');
    }
    if elem.children.is_empty() {
        out.push_str("/>");
    } else {
        out.push('>');
        for ch in &elem.children {
            match ch {
                SxmlChild::Elem(sub) => sxml_render_xml_elem(sub, out),
                SxmlChild::Text(txt) => out.push_str(&sxml_escape_xml_text(txt)),
            }
        }
        out.push_str("</");
        out.push_str(&elem.name);
        out.push('>');
    }
}

fn sxml_render_xml(roots: &[SxmlElem]) -> String {
    let mut out = String::new();
    for r in roots {
        sxml_render_xml_elem(r, &mut out);
    }
    out
}

fn sxml_elem_text(elem: &SxmlElem) -> String {
    let mut s = String::new();
    for ch in &elem.children {
        if let SxmlChild::Text(t) = ch {
            s.push_str(t);
        }
    }
    s
}

fn sxml_is_json_xml_tag(name: &str) -> bool {
    matches!(name, "object" | "array" | "str" | "num" | "bool" | "null")
}

fn sxml_elem_to_json(elem: &SxmlElem) -> serde_json::Value {
    match elem.name.as_str() {
        "object" => {
            let mut map = serde_json::Map::new();
            for ch in &elem.children {
                if let SxmlChild::Elem(sub) = ch {
                    let key = sub
                        .attrs
                        .iter()
                        .find(|(k, _)| k == "name")
                        .map_or_else(|| sub.name.clone(), |(_, v)| v.clone());
                    map.insert(key, sxml_elem_to_json(sub));
                }
            }
            serde_json::Value::Object(map)
        }
        "array" => {
            let mut items = Vec::new();
            for ch in &elem.children {
                if let SxmlChild::Elem(sub) = ch {
                    items.push(sxml_elem_to_json(sub));
                }
            }
            serde_json::Value::Array(items)
        }
        "str" => serde_json::Value::String(sxml_elem_text(elem)),
        "num" => {
            let txt = sxml_elem_text(elem);
            let trimmed = txt.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                serde_json::Value::Number(serde_json::Number::from(i))
            } else if let Ok(f) = trimmed.parse::<f64>()
                && let Some(n) = serde_json::Number::from_f64(f)
            {
                serde_json::Value::Number(n)
            } else {
                serde_json::Value::String(txt)
            }
        }
        "bool" => {
            let txt = sxml_elem_text(elem);
            let trimmed = txt.trim();
            let b = trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("x")
                || trimmed == "1";
            serde_json::Value::Bool(b)
        }
        "null" => serde_json::Value::Null,
        _ => {
            // Generic element nesting -> JSON object or scalar string
            let has_child_elems = elem
                .children
                .iter()
                .any(|c| matches!(c, SxmlChild::Elem(_)));
            let non_name_attrs: Vec<&(String, String)> =
                elem.attrs.iter().filter(|(k, _)| k != "name").collect();
            if !has_child_elems && non_name_attrs.is_empty() {
                return serde_json::Value::String(sxml_elem_text(elem));
            }
            let mut map = serde_json::Map::new();
            for (k, v) in non_name_attrs {
                map.insert(k.clone(), serde_json::Value::String(v.clone()));
            }
            for ch in &elem.children {
                if let SxmlChild::Elem(sub) = ch {
                    let key = sub
                        .attrs
                        .iter()
                        .find(|(k, _)| k == "name")
                        .map_or_else(|| sub.name.clone(), |(_, v)| v.clone());
                    let val = sxml_elem_to_json(sub);
                    if let Some(existing) = map.get_mut(&key) {
                        if let serde_json::Value::Array(arr) = existing {
                            arr.push(val);
                        } else {
                            let prev = existing.take();
                            *existing = serde_json::Value::Array(vec![prev, val]);
                        }
                    } else {
                        map.insert(key, val);
                    }
                }
            }
            let txt = sxml_elem_text(elem);
            if !txt.trim().is_empty() && !map.contains_key("#text") {
                map.insert("#text".into(), serde_json::Value::String(txt));
            }
            serde_json::Value::Object(map)
        }
    }
}

fn sxml_render_json(roots: &[SxmlElem]) -> String {
    if roots.is_empty() {
        return String::new();
    }
    let val = if roots.len() == 1 {
        let r = &roots[0];
        if sxml_is_json_xml_tag(&r.name) {
            sxml_elem_to_json(r)
        } else {
            let mut map = serde_json::Map::new();
            map.insert(r.name.clone(), sxml_elem_to_json(r));
            serde_json::Value::Object(map)
        }
    } else {
        let mut map = serde_json::Map::new();
        for r in roots {
            map.insert(r.name.clone(), sxml_elem_to_json(r));
        }
        serde_json::Value::Object(map)
    };
    serde_json::to_string(&val).unwrap_or_default()
}

fn sxml_parse_input_to_tokens(raw: &str) -> Result<Vec<SxmlToken>, String> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(vec![SxmlToken::Final]);
    }
    let mut tokens = Vec::new();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let jv: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| format!("Invalid sXML JSON input: {e}"))?;
        sxml_json_to_tokens(&jv, None, &mut tokens);
    } else {
        sxml_parse_xml_tokens(trimmed, &mut tokens)?;
    }
    tokens.push(SxmlToken::Final);
    Ok(tokens)
}

fn sxml_json_to_tokens(val: &serde_json::Value, prop_name: Option<&str>, out: &mut Vec<SxmlToken>) {
    let attrs: Vec<(String, String)> = prop_name
        .map(|k| vec![("name".to_string(), k.to_string())])
        .unwrap_or_default();
    match val {
        serde_json::Value::Object(map) => {
            out.push(SxmlToken::ElementOpen {
                name: "object".into(),
                attrs,
            });
            for (k, v) in map {
                sxml_json_to_tokens(v, Some(k), out);
            }
            out.push(SxmlToken::ElementClose {
                name: "object".into(),
            });
        }
        serde_json::Value::Array(arr) => {
            out.push(SxmlToken::ElementOpen {
                name: "array".into(),
                attrs,
            });
            for item in arr {
                sxml_json_to_tokens(item, None, out);
            }
            out.push(SxmlToken::ElementClose {
                name: "array".into(),
            });
        }
        serde_json::Value::String(s) => {
            out.push(SxmlToken::ElementOpen {
                name: "str".into(),
                attrs,
            });
            out.push(SxmlToken::Value { value: s.clone() });
            out.push(SxmlToken::ElementClose { name: "str".into() });
        }
        serde_json::Value::Number(n) => {
            out.push(SxmlToken::ElementOpen {
                name: "num".into(),
                attrs,
            });
            out.push(SxmlToken::Value {
                value: n.to_string(),
            });
            out.push(SxmlToken::ElementClose { name: "num".into() });
        }
        serde_json::Value::Bool(b) => {
            out.push(SxmlToken::ElementOpen {
                name: "bool".into(),
                attrs,
            });
            out.push(SxmlToken::Value {
                value: if *b { "true" } else { "false" }.into(),
            });
            out.push(SxmlToken::ElementClose {
                name: "bool".into(),
            });
        }
        serde_json::Value::Null => {
            out.push(SxmlToken::ElementOpen {
                name: "null".into(),
                attrs,
            });
            out.push(SxmlToken::ElementClose {
                name: "null".into(),
            });
        }
    }
}

fn sxml_unescape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi_rel) = s[i..].find(';')
        {
            let entity = &s[i + 1..i + semi_rel];
            let decoded: Option<char> = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i += semi_rel + 1;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn sxml_parse_xml_tokens(xml: &str, out: &mut Vec<SxmlToken>) -> Result<(), String> {
    let bytes = xml.as_bytes();
    let n = bytes.len();
    let mut i = 0;

    while i < n {
        if bytes[i] == b'<' {
            // Comment `<!-- ... -->`
            if xml[i..].starts_with("<!--") {
                let end = xml[i + 4..]
                    .find("-->")
                    .ok_or_else(|| "Unterminated XML comment".to_string())?;
                i += 4 + end + 3;
                continue;
            }
            // CDATA `<![CDATA[ ... ]]>`
            if xml[i..].starts_with("<![CDATA[") {
                let end = xml[i + 9..]
                    .find("]]>")
                    .ok_or_else(|| "Unterminated XML CDATA".to_string())?;
                let cdata = &xml[i + 9..i + 9 + end];
                out.push(SxmlToken::Value {
                    value: cdata.to_string(),
                });
                i += 9 + end + 3;
                continue;
            }
            // Processing instruction `<?...?>`
            if xml[i..].starts_with("<?") {
                let end = xml[i + 2..]
                    .find("?>")
                    .ok_or_else(|| "Unterminated XML processing instruction".to_string())?;
                i += 2 + end + 2;
                continue;
            }
            // DOCTYPE / declaration `<!...>`
            if xml[i..].starts_with("<!") {
                let end = xml[i + 2..]
                    .find('>')
                    .ok_or_else(|| "Unterminated XML declaration".to_string())?;
                i += 2 + end + 1;
                continue;
            }
            // Closing tag `</name>`
            if xml[i..].starts_with("</") {
                let end = xml[i + 2..]
                    .find('>')
                    .ok_or_else(|| "Unterminated XML closing tag".to_string())?;
                let name = xml[i + 2..i + 2 + end].trim().to_string();
                out.push(SxmlToken::ElementClose { name });
                i += 2 + end + 1;
                continue;
            }
            // Opening / self-closing tag `<name attr="val" ...>`
            i += 1;
            let name_start = i;
            while i < n && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/' {
                i += 1;
            }
            let tag_name = xml[name_start..i].to_string();
            if tag_name.is_empty() {
                return Err("Empty XML tag name".into());
            }
            let mut attrs = Vec::new();
            let mut self_closing = false;
            loop {
                while i < n && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= n {
                    return Err(format!("Unterminated XML tag `<{tag_name}`"));
                }
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'>' {
                    self_closing = true;
                    i += 2;
                    break;
                }
                if bytes[i] == b'>' {
                    i += 1;
                    break;
                }
                // Parse attribute name
                let a_start = i;
                while i < n
                    && !bytes[i].is_ascii_whitespace()
                    && bytes[i] != b'='
                    && bytes[i] != b'>'
                    && bytes[i] != b'/'
                {
                    i += 1;
                }
                let attr_name = xml[a_start..i].to_string();
                while i < n && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                let mut attr_val = String::new();
                if i < n && bytes[i] == b'=' {
                    i += 1;
                    while i < n && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if i < n && (bytes[i] == b'"' || bytes[i] == b'\'') {
                        let quote = bytes[i];
                        i += 1;
                        let v_start = i;
                        while i < n && bytes[i] != quote {
                            i += 1;
                        }
                        if i >= n {
                            return Err(format!("Unterminated XML attribute `{attr_name}`"));
                        }
                        attr_val = sxml_unescape_xml(&xml[v_start..i]);
                        i += 1;
                    }
                }
                if !attr_name.is_empty() {
                    attrs.push((attr_name, attr_val));
                }
            }
            out.push(SxmlToken::ElementOpen {
                name: tag_name.clone(),
                attrs,
            });
            if self_closing {
                out.push(SxmlToken::ElementClose { name: tag_name });
            }
        } else {
            let t_start = i;
            while i < n && bytes[i] != b'<' {
                i += 1;
            }
            let slice = &xml[t_start..i];
            if !slice.trim().is_empty() {
                out.push(SxmlToken::Value {
                    value: sxml_unescape_xml(slice),
                });
            }
        }
    }
    Ok(())
}

// ─── PRNG & Packed Bound Helpers ─────────────────────────────────────────────

fn next_xorshift64_star(s: &mut u64) -> u64 {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    s.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn extract_packed_bound(val: &AbapValue) -> (i128, u8, u8) {
    match val {
        AbapValue::Packed(p) => (p.raw, p.decimals, p.len),
        AbapValue::Int4(n) => (i128::from(*n), 0, 8),
        AbapValue::Int8(n) => (i128::from(*n), 0, 16),
        _ => {
            let s = val.to_abap_string();
            let trimmed = s.trim();
            let dec = trimmed
                .split_once('.')
                .map_or(0, |(_, f)| f.trim_end_matches('-').len().min(14) as u8);
            if let Ok(p) = PackedDecimal::parse_str(trimmed, 16, dec) {
                (p.raw, p.decimals, p.len)
            } else {
                (0, 0, 8)
            }
        }
    }
}

fn rescale_i128_pow10(val: i128, from_dec: u8, to_dec: u8) -> i128 {
    if to_dec >= from_dec {
        let diff = u32::from(to_dec - from_dec);
        val.saturating_mul(10_i128.pow(diff))
    } else {
        let diff = u32::from(from_dec - to_dec);
        val / 10_i128.pow(diff)
    }
}

// ─── `CL_ABAP_DATFM` & `CL_ABAP_TIMEFM` Helpers ──────────────────────────────

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_datfm_date(raw: &str, explicit_fm: Option<&str>) -> Result<([u8; 8], String), String> {
    let s = raw.trim();
    let fm = match explicit_fm {
        Some(f) => f.to_string(),
        None => {
            if s.contains('.') {
                let first_len = s.split('.').next().map_or(0, str::len);
                if first_len == 4 { "4" } else { "1" }.to_string()
            } else if s.contains('/') {
                let first_len = s.split('/').next().map_or(0, str::len);
                if first_len == 4 { "5" } else { "2" }.to_string()
            } else if s.contains('-') {
                let first_len = s.split('-').next().map_or(0, str::len);
                if first_len == 4 { "6" } else { "3" }.to_string()
            } else {
                return Err(format!("Cannot detect date format for `{s}`"));
            }
        }
    };

    let sep = match fm.as_str() {
        "1" | "4" => '.',
        "2" | "5" => '/',
        "3" | "6" => '-',
        _ => return Err(format!("Unsupported date format `{fm}`")),
    };
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() != 3 {
        return Err(format!("Invalid external date `{s}` for format `{fm}`"));
    }
    let (y_s, m_s, d_s) = match fm.as_str() {
        "1" => (parts[2], parts[1], parts[0]),
        "2" | "3" => (parts[2], parts[0], parts[1]),
        "4" | "5" | "6" => (parts[0], parts[1], parts[2]),
        _ => unreachable!(),
    };
    let y: u32 = y_s
        .parse()
        .map_err(|_| format!("Invalid year `{y_s}` in date `{s}`"))?;
    let m: u32 = m_s
        .parse()
        .map_err(|_| format!("Invalid month `{m_s}` in date `{s}`"))?;
    let d: u32 = d_s
        .parse()
        .map_err(|_| format!("Invalid day `{d_s}` in date `{s}`"))?;
    let max_d = days_in_month(y, m);
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || d == 0 || d > max_d {
        return Err(format!("Out-of-range calendar date `{s}`"));
    }
    let formatted = format!("{y:04}{m:02}{d:02}");
    let mut out = *b"00000000";
    out.copy_from_slice(formatted.as_bytes());
    Ok((out, fm))
}

fn parse_timefm_ext(raw: &str) -> Result<[u8; 6], String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(*b"000000");
    }
    let upper = s.to_ascii_uppercase();
    let (meridiem, core) = if let Some(rest) = upper.strip_suffix("AM") {
        (Some(false), rest.trim())
    } else if let Some(rest) = upper.strip_suffix("PM") {
        (Some(true), rest.trim())
    } else {
        (None, upper.as_str())
    };
    let parts: Vec<&str> = core.split(':').collect();
    if parts.len() != 2 && parts.len() != 3 {
        return Err(format!("Invalid external time `{raw}`"));
    }
    let mut h: u32 = parts[0]
        .parse()
        .map_err(|_| format!("Invalid hour in `{raw}`"))?;
    let m: u32 = parts[1]
        .parse()
        .map_err(|_| format!("Invalid minute in `{raw}`"))?;
    let sec: u32 = if parts.len() == 3 {
        parts[2]
            .parse()
            .map_err(|_| format!("Invalid second in `{raw}`"))?
    } else {
        0
    };
    if let Some(is_pm) = meridiem {
        if h > 12 {
            return Err(format!("Invalid 12-hour value `{h}` in `{raw}`"));
        }
        h = match (is_pm, h) {
            (false, 12) => 0,
            (false, v) => v,
            (true, 12) => 12,
            (true, v) => v + 12,
        };
    }
    if h > 23 || m > 59 || sec > 59 {
        return Err(format!("Out-of-range time `{raw}`"));
    }
    let formatted = format!("{h:02}{m:02}{sec:02}");
    let mut out = *b"000000";
    out.copy_from_slice(formatted.as_bytes());
    Ok(out)
}
