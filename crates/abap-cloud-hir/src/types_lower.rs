//! ABAP type specification parser (`TYPE ...`, `TYPES BEGIN OF ... END OF ...`).

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_syntax::abap::SyntaxKind as K;
use abap_cloud_syntax::abap::SyntaxToken;
use abap_cloud_syntax::abap::ast::Statement;
use abap_cloud_value::{
    AbapType, AbapValue, SecondaryTableKey, StructField, StructType, TableKind, TableType,
    types::GenericKind,
};

pub struct TypeScope<'a> {
    pub local_types: &'a HashMap<String, AbapType>,
    pub class_types: &'a HashMap<String, AbapType>,
    pub global_types: &'a HashMap<String, AbapType>,
    pub known_classes_and_intfs: &'a std::collections::HashSet<String>,
}

impl TypeScope<'_> {
    #[must_use]
    pub fn resolve_named(&self, raw_name: &str) -> Option<AbapType> {
        let up = raw_name.to_ascii_uppercase();
        if let Some(ty) = builtin_type_by_name(&up) {
            return Some(ty);
        }
        if let Some(ty) = self.local_types.get(&up) {
            return Some(ty.clone());
        }
        if let Some(ty) = self.class_types.get(&up) {
            return Some(ty.clone());
        }
        if let Some(ty) = self.global_types.get(&up) {
            return Some(ty.clone());
        }
        // `cls=>ty` or `intf~ty` qualified type lookup
        for sep in ["=>", "~"] {
            if let Some((prefix, member)) = up.split_once(sep) {
                let qual = format!("{prefix}=>{member}");
                if let Some(ty) = self.global_types.get(&qual) {
                    return Some(ty.clone());
                }
            }
        }
        if self.known_classes_and_intfs.contains(&up)
            || up.starts_with("CX_")
            || up.starts_with("IF_")
            || up.starts_with("CL_")
        {
            return Some(AbapType::ObjRef(up));
        }
        None
    }
}

#[must_use]
pub fn builtin_type_by_name(up: &str) -> Option<AbapType> {
    match up {
        "INT1" => Some(AbapType::Int1),
        "INT2" => Some(AbapType::Int2),
        "I" | "INT4" | "CURSOR" => Some(AbapType::Int4),
        "INT8" => Some(AbapType::Int8),
        "F" => Some(AbapType::Float),
        "DECFLOAT16" => Some(AbapType::DecFloat16),
        "DECFLOAT34" => Some(AbapType::DecFloat34),
        "P" => Some(AbapType::Packed {
            len: 8,
            decimals: 0,
        }),
        "STRING" => Some(AbapType::String),
        "CLIKE" => Some(AbapType::Generic(GenericKind::Clike)),
        "CSEQUENCE" => Some(AbapType::Generic(GenericKind::CSequence)),
        "XSEQUENCE" => Some(AbapType::Generic(GenericKind::XSequence)),
        "C" => Some(AbapType::Char(1)),
        "N" => Some(AbapType::Numc(1)),
        "D" | "DATS" | "SYDATUM" | "SYST_DATUM" => Some(AbapType::Date),
        "T" | "TIMS" | "SYUZEIT" | "SYST_UZEIT" => Some(AbapType::Time),
        "UTCLONG"
        | "TIMESTAMPL"
        | "TIMESTAMP"
        | "ABP_CREATION_TSTMPL"
        | "ABP_LOCINST_LASTCHANGE_TSTMPL"
        | "ABP_LASTCHANGE_TSTMPL" => Some(AbapType::String),
        "SYUNAME" | "ABP_CREATION_USER" | "ABP_LOCINST_LASTCHANGE_USER" | "ABP_LASTCHANGE_USER" => {
            Some(AbapType::Char(12))
        }
        "B" | "BOOL" | "BOOLEAN" | "ABAP_BOOL" | "ABAP_BOOLEAN" | "XSDBOOL" | "XSDBOOLEAN" => {
            Some(AbapType::Bool)
        }
        "X" => Some(AbapType::Hex(1)),
        "XSTRING" | "SYSUUID_X16" | "/DMO/ATTACHMENT" => Some(AbapType::XString),
        "SYSUUID_C32" => Some(AbapType::Char(32)),
        "SYSUUID_C36" => Some(AbapType::Char(36)),
        "/DMO/CARRIER_ID" => Some(AbapType::Char(3)),
        "/DMO/CONNECTION_ID" => Some(AbapType::Numc(4)),
        "/DMO/TRAVEL_ID" => Some(AbapType::Numc(8)),
        "/DMO/CUSTOMER_ID" | "/DMO/AGENCY_ID" => Some(AbapType::Numc(6)),
        "/DMO/BEGIN_DATE" | "/DMO/END_DATE" | "/DMO/FLIGHT_DATE" | "/DMO/BOOKING_DATE" => {
            Some(AbapType::Date)
        }
        "/DMO/TOTAL_PRICE" | "/DMO/PRICE" | "/DMO/BOOKING_FEE" | "/DMO/FLIGHT_PRICE" => {
            Some(AbapType::Packed {
                len: 8,
                decimals: 2,
            })
        }
        "/DMO/CURRENCY_CODE" => Some(AbapType::Char(5)),
        "/DMO/DESCRIPTION" | "/DMO/MIME_TYPE" | "/DMO/FILENAME" => Some(AbapType::String),
        "/DMO/OVERALL_STATUS" | "/DMO/TRAVEL_STATUS" | "/DMO/BOOKING_STATUS" => {
            Some(AbapType::Char(1))
        }
        "IF_ABAP_BEHV=>T_XFLAG" | "ABP_BEHV_FLAG" => Some(AbapType::Numc(2)),
        "STRING_TABLE" => Some(AbapType::Table(Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::String,
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        }))),
        "ABAP_COMPONENTDESCR" => Some(AbapType::Struct(Rc::new(StructType {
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
                    name: "AS_INCLUDE".into(),
                    ty: AbapType::Bool,
                },
                StructField {
                    name: "SUFFIX".into(),
                    ty: AbapType::String,
                },
            ],
        }))),
        "ABAP_COMPONENT_TAB" | "CL_ABAP_STRUCTDESCR=>COMPONENT_TABLE" => {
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
                        name: "AS_INCLUDE".into(),
                        ty: AbapType::Bool,
                    },
                    StructField {
                        name: "SUFFIX".into(),
                        ty: AbapType::String,
                    },
                ],
            });
            Some(AbapType::Table(Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(row_st),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            })))
        }
        "CL_ABAP_CORRESPONDING=>MAPPING_LINE" => Some(AbapType::Struct(Rc::new(StructType {
            name: Some("MAPPING_LINE".into()),
            fields: vec![
                StructField {
                    name: "LEVEL".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "KIND".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "SRCNAME".into(),
                    ty: AbapType::String,
                },
                StructField {
                    name: "DSTNAME".into(),
                    ty: AbapType::String,
                },
            ],
        }))),
        "CL_ABAP_CORRESPONDING=>MAPPING_TABLE" => {
            let row_st = Rc::new(StructType {
                name: Some("MAPPING_LINE".into()),
                fields: vec![
                    StructField {
                        name: "LEVEL".into(),
                        ty: AbapType::Int4,
                    },
                    StructField {
                        name: "KIND".into(),
                        ty: AbapType::Int4,
                    },
                    StructField {
                        name: "SRCNAME".into(),
                        ty: AbapType::String,
                    },
                    StructField {
                        name: "DSTNAME".into(),
                        ty: AbapType::String,
                    },
                ],
            });
            Some(AbapType::Table(Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(row_st),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            })))
        }
        "CL_ABAP_ZIP=>T_FILE" => Some(AbapType::Struct(Rc::new(StructType {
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
        }))),
        "CL_ABAP_ZIP=>T_FILES" => {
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
            Some(AbapType::Table(Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(row_st),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            })))
        }
        "SUBMATCH_RESULT" => Some(submatch_result_type()),
        "SUBMATCH_RESULT_TAB" => Some(AbapType::Table(Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: submatch_result_type(),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        }))),
        "MATCH_RESULT" => Some(match_result_type()),
        "MATCH_RESULT_TAB" => Some(AbapType::Table(Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: match_result_type(),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        }))),
        "ABAP_PARMBIND" => Some(abap_parmbind_type()),
        "ABAP_PARMBIND_TAB" => Some(AbapType::Table(Rc::new(TableType {
            kind: TableKind::Hashed,
            row_type: abap_parmbind_type(),
            key_fields: vec!["NAME".into()],
            unique: true,
            secondary_keys: Vec::new(),
        }))),
        "ABAP_EXCPBIND" => Some(abap_excpbind_type()),
        "ABAP_EXCPBIND_TAB" => Some(AbapType::Table(Rc::new(TableType {
            kind: TableKind::Hashed,
            row_type: abap_excpbind_type(),
            key_fields: vec!["NAME".into()],
            unique: true,
            secondary_keys: Vec::new(),
        }))),
        "ANY" => Some(AbapType::Any),
        "DATA" => Some(AbapType::Generic(GenericKind::Data)),
        "NUMERIC" => Some(AbapType::Generic(GenericKind::Numeric)),
        "SIMPLE" => Some(AbapType::Generic(GenericKind::Simple)),
        "ANY TABLE" => Some(AbapType::Generic(GenericKind::AnyTable)),
        "INDEX TABLE" => Some(AbapType::Generic(GenericKind::IndexTable)),
        "STANDARD TABLE" => Some(AbapType::Generic(GenericKind::StandardTable)),
        "SORTED TABLE" => Some(AbapType::Generic(GenericKind::SortedTable)),
        "HASHED TABLE" => Some(AbapType::Generic(GenericKind::HashedTable)),
        _ => None,
    }
}

#[must_use]
pub fn submatch_result_type() -> AbapType {
    AbapType::Struct(Rc::new(StructType {
        name: Some("SUBMATCH_RESULT".into()),
        fields: vec![
            StructField {
                name: "OFFSET".into(),
                ty: AbapType::Int4,
            },
            StructField {
                name: "LENGTH".into(),
                ty: AbapType::Int4,
            },
        ],
    }))
}

#[must_use]
pub fn match_result_type() -> AbapType {
    AbapType::Struct(Rc::new(StructType {
        name: Some("MATCH_RESULT".into()),
        fields: vec![
            StructField {
                name: "LINE".into(),
                ty: AbapType::Int4,
            },
            StructField {
                name: "OFFSET".into(),
                ty: AbapType::Int4,
            },
            StructField {
                name: "LENGTH".into(),
                ty: AbapType::Int4,
            },
            StructField {
                name: "SUBMATCHES".into(),
                ty: AbapType::Table(Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: submatch_result_type(),
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                })),
            },
        ],
    }))
}

fn abap_parmbind_type() -> AbapType {
    AbapType::Struct(Rc::new(StructType {
        name: Some("ABAP_PARMBIND".into()),
        fields: vec![
            StructField {
                name: "NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "KIND".into(),
                ty: AbapType::Char(1),
            },
            StructField {
                name: "VALUE".into(),
                ty: AbapType::DataRef(Box::new(AbapType::Any)),
            },
        ],
    }))
}

fn abap_excpbind_type() -> AbapType {
    AbapType::Struct(Rc::new(StructType {
        name: Some("ABAP_EXCPBIND".into()),
        fields: vec![
            StructField {
                name: "NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "VALUE".into(),
                ty: AbapType::Int4,
            },
        ],
    }))
}

/// Parses a `TYPE ...` clause starting *after* the `TYPE` keyword from `toks`.
/// Returns `(AbapType, next_token_index)`.
#[must_use]
pub fn parse_type_spec_tokens(
    toks: &[SyntaxToken],
    mut idx: usize,
    scope: &TypeScope<'_>,
) -> (AbapType, usize) {
    if idx >= toks.len() {
        return (AbapType::Any, idx);
    }

    // ABAP 2611+ Polymorphic Structure: `ANY STRUCTURE [CONTAINING col1 TYPE t1 col2 TYPE t2 ...]`
    if kw_at(toks, idx, "ANY") && kw_at(toks, idx + 1, "STRUCTURE") {
        let mut cur = idx + 2;
        let mut fields = Vec::new();
        if kw_at(toks, cur, "CONTAINING") {
            cur += 1;
            while cur < toks.len() && !is_decl_terminator(toks, cur) {
                let (fname, mut next_c) = read_component_ident(toks, cur);
                if fname.is_empty() {
                    break;
                }
                if kw_at(toks, next_c, "TYPE") || kw_at(toks, next_c, "LIKE") {
                    next_c += 1;
                } else {
                    break;
                }
                let (mut fty, after_ty) = parse_type_spec_tokens(toks, next_c, scope);
                // Generic `c` (without explicit `(len)` or `LENGTH`) inside `ANY STRUCTURE CONTAINING`
                // matches any `c(n)`!
                if toks
                    .get(next_c)
                    .is_some_and(|t| t.text().eq_ignore_ascii_case("C"))
                    && after_ty == next_c + 1
                {
                    fty = AbapType::Char(0);
                }
                fields.push(StructField {
                    name: fname.to_ascii_uppercase(),
                    ty: fty,
                });
                cur = after_ty;
            }
        }
        return (
            AbapType::PolymorphicStruct(Rc::new(StructType { name: None, fields })),
            cur,
        );
    }

    // `REF TO <type_or_class>` (including recursive & circular structure references!)
    if kw_at(toks, idx, "REF") && kw_at(toks, idx + 1, "TO") {
        idx += 2;
        let (name, next_i) = read_qualified_name(toks, idx);
        let up = name.to_ascii_uppercase();
        if up == "DATA" {
            return (AbapType::DataRef(Box::new(AbapType::Any)), next_i);
        }
        if up == "OBJECT" {
            return (AbapType::ObjRef("OBJECT".into()), next_i);
        }
        if let Some(elem) = builtin_type_by_name(&up) {
            return (AbapType::DataRef(Box::new(elem)), next_i);
        }
        let is_class_or_intf = scope.known_classes_and_intfs.contains(&up)
            || up.starts_with("CX_")
            || up.starts_with("IF_")
            || up.starts_with("CL_")
            || up.starts_with("ZCL_")
            || up.starts_with("LCL_")
            || up.starts_with("ZIF_")
            || up.starts_with("LIF_")
            || up.starts_with("ZCX_")
            || up.starts_with("LCX_")
            || up.starts_with("/UI2/CL_")
            || up.starts_with("XCO_");
        if is_class_or_intf {
            return (AbapType::ObjRef(up), next_i);
        }
        // Symbolic `NamedDataType(up)` breaks any cycles for self-recursive (`next TYPE REF TO ty_struc`),
        // superordinate-recursive (`s_ty_1-s_ty_2`), and circular (`ty_a` <-> `ty_b`) structure references!
        return (
            AbapType::DataRef(Box::new(AbapType::NamedDataType(up))),
            next_i,
        );
    }

    // RAP Derived Types:
    // - `TABLE FOR (CREATE | UPDATE | DELETE | READ IMPORT | READ RESULT | READ CHANGES | ACTION IMPORT | ACTION RESULT | KEY OF | EVENT | HIERARCHY | PERMISSIONS RESULT | INSTANCE FEATURES | INSTANCE AUTHORIZATION) <Entity>[~<Action|Event>]`
    // - `STRUCTURE FOR (CREATE | UPDATE | READ RESULT | READ CHANGES | ACTION IMPORT | ACTION RESULT | EVENT | HIERARCHY | PERMISSIONS REQUEST | PERMISSIONS RESULT | GLOBAL AUTHORIZATION | ...) <Entity>`
    // - `RESPONSE FOR (MAPPED | FAILED | REPORTED) [EARLY | LATE] <RootEntity>`
    if (kw_at(toks, idx, "TABLE") || kw_at(toks, idx, "STRUCTURE")) && kw_at(toks, idx + 1, "FOR") {
        let is_table = kw_at(toks, idx, "TABLE");
        let mut cur = idx + 2;
        let prefix = if is_table { "TABLE_FOR" } else { "STRUCT_FOR" };
        let (op_key, fallback_key) = if kw_at(toks, cur, "CREATE") {
            cur += 1;
            (format!("{prefix}_CREATE"), None)
        } else if kw_at(toks, cur, "UPDATE") {
            cur += 1;
            (format!("{prefix}_UPDATE"), None)
        } else if kw_at(toks, cur, "DELETE") {
            cur += 1;
            (format!("{prefix}_DELETE"), Some(format!("{prefix}_KEY")))
        } else if kw_at(toks, cur, "READ") && kw_at(toks, cur + 1, "IMPORT") {
            cur += 2;
            (
                format!("{prefix}_READ_IMPORT"),
                Some(format!("{prefix}_KEY")),
            )
        } else if kw_at(toks, cur, "READ") && kw_at(toks, cur + 1, "CHANGES") {
            cur += 2;
            (format!("{prefix}_READ_CHANGES"), None)
        } else if kw_at(toks, cur, "READ") && kw_at(toks, cur + 1, "LINK") {
            cur += 2;
            (format!("{prefix}_READ_LINK"), None)
        } else if kw_at(toks, cur, "READ") && kw_at(toks, cur + 1, "RESULT") {
            cur += 2;
            (format!("{prefix}_READ_RESULT"), None)
        } else if kw_at(toks, cur, "ACTION") && kw_at(toks, cur + 1, "IMPORT") {
            cur += 2;
            (
                format!("{prefix}_ACTION_IMPORT"),
                Some(format!("{prefix}_KEY")),
            )
        } else if kw_at(toks, cur, "ACTION") && kw_at(toks, cur + 1, "RESULT") {
            cur += 2;
            (format!("{prefix}_ACTION_RESULT"), None)
        } else if kw_at(toks, cur, "EVENT") {
            cur += 1;
            (format!("{prefix}_EVENT"), Some(format!("{prefix}_KEY")))
        } else if kw_at(toks, cur, "HIERARCHY") {
            cur += 1;
            (format!("{prefix}_HIERARCHY"), None)
        } else if kw_at(toks, cur, "PERMISSIONS") && kw_at(toks, cur + 1, "REQUEST") {
            cur += 2;
            ("STRUCT_FOR_PERMISSIONS_REQUEST".into(), None)
        } else if kw_at(toks, cur, "PERMISSIONS") && kw_at(toks, cur + 1, "RESULT") {
            cur += 2;
            (format!("{prefix}_PERMISSIONS_RESULT"), None)
        } else if kw_at(toks, cur, "INSTANCE") && kw_at(toks, cur + 1, "FEATURES") {
            cur += 2;
            ("TABLE_FOR_INSTANCE_FEATURES".into(), None)
        } else if kw_at(toks, cur, "INSTANCE") && kw_at(toks, cur + 1, "AUTHORIZATION") {
            cur += 2;
            ("TABLE_FOR_INSTANCE_AUTHORIZATION".into(), None)
        } else if kw_at(toks, cur, "GLOBAL") && kw_at(toks, cur + 1, "AUTHORIZATION") {
            cur += 2;
            ("STRUCT_FOR_GLOBAL_AUTHORIZATION".into(), None)
        } else if kw_at(toks, cur, "REQUESTED") && kw_at(toks, cur + 1, "FEATURES") {
            cur += 2;
            ("STRUCT_FOR_REQUESTED_FEATURES".into(), None)
        } else if kw_at(toks, cur, "KEY") && kw_at(toks, cur + 1, "OF") {
            cur += 2;
            (format!("{prefix}_KEY"), None)
        } else {
            (format!("{prefix}_READ_RESULT"), None)
        };

        let (raw_ent, next_c) = read_qualified_name(toks, cur);
        // Normalize `root\\alias` -> `root\alias` and strip optional `~actionName` suffix for fallback
        let ent_up = raw_ent.replace("\\\\", "\\").to_ascii_uppercase();
        let base_ent = ent_up
            .split_once('~')
            .map_or(ent_up.as_str(), |(lhs, _)| lhs);
        let lookup_exact = format!("RAP::{op_key}::{ent_up}");
        let lookup_base = format!("RAP::{op_key}::{base_ent}");
        let resolved = scope
            .resolve_named(&lookup_exact)
            .or_else(|| scope.resolve_named(&lookup_base))
            .or_else(|| {
                fallback_key
                    .as_deref()
                    .and_then(|fk| scope.resolve_named(&format!("RAP::{fk}::{base_ent}")))
            })
            .unwrap_or(AbapType::Any);
        return (resolved, next_c);
    }

    if kw_at(toks, idx, "RESPONSE") && kw_at(toks, idx + 1, "FOR") {
        let mut cur = idx + 2;
        let kind_key = if kw_at(toks, cur, "MAPPED") {
            cur += 1;
            "RESPONSE_MAPPED"
        } else if kw_at(toks, cur, "FAILED") {
            cur += 1;
            "RESPONSE_FAILED"
        } else if kw_at(toks, cur, "REPORTED") {
            cur += 1;
            "RESPONSE_REPORTED"
        } else {
            "RESPONSE_FAILED"
        };
        if kw_at(toks, cur, "EARLY") || kw_at(toks, cur, "LATE") {
            cur += 1;
        }
        let (raw_root, next_c) = read_qualified_name(toks, cur);
        let lookup = format!("RAP::{kind_key}::{}", raw_root.to_ascii_uppercase());
        let resolved = scope.resolve_named(&lookup).unwrap_or(AbapType::Any);
        return (resolved, next_c);
    }

    // `RANGE OF <elem_type>` -> `STANDARD TABLE OF [SIGN c(1), OPTION c(2), LOW <elem>, HIGH <elem>]`
    if kw_at(toks, idx, "RANGE") && kw_at(toks, idx + 1, "OF") {
        let (val_ty, next_c) = parse_type_spec_tokens(toks, idx + 2, scope);
        let range_line = Rc::new(StructType {
            name: Some(format!("RANGE_OF_{}", val_ty.label())),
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
                    ty: val_ty.clone(),
                },
                StructField {
                    name: "HIGH".into(),
                    ty: val_ty,
                },
            ],
        });
        return (
            AbapType::Table(Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(range_line),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            })),
            next_c,
        );
    }

    // Generic table types without `OF`: `ANY TABLE`, `INDEX TABLE`
    if kw_at(toks, idx, "ANY") && kw_at(toks, idx + 1, "TABLE") {
        return (AbapType::Generic(GenericKind::AnyTable), idx + 2);
    }
    if kw_at(toks, idx, "INDEX") && kw_at(toks, idx + 1, "TABLE") {
        return (AbapType::Generic(GenericKind::IndexTable), idx + 2);
    }

    // `[STANDARD | SORTED | HASHED] TABLE [OF <row_type> [WITH ...]]`
    let table_kind = if kw_at(toks, idx, "STANDARD") && kw_at(toks, idx + 1, "TABLE") {
        idx += 2;
        Some(TableKind::Standard)
    } else if kw_at(toks, idx, "SORTED") && kw_at(toks, idx + 1, "TABLE") {
        idx += 2;
        Some(TableKind::Sorted)
    } else if kw_at(toks, idx, "HASHED") && kw_at(toks, idx + 1, "TABLE") {
        idx += 2;
        Some(TableKind::Hashed)
    } else if kw_at(toks, idx, "TABLE") && kw_at(toks, idx + 1, "OF") {
        idx += 1;
        Some(TableKind::Standard)
    } else {
        None
    };

    if let Some(kind) = table_kind {
        if !kw_at(toks, idx, "OF") {
            let gk = match kind {
                TableKind::Standard => GenericKind::StandardTable,
                TableKind::Sorted => GenericKind::SortedTable,
                TableKind::Hashed => GenericKind::HashedTable,
            };
            return (AbapType::Generic(gk), idx);
        }
        idx += 1;
        let (row_type, mut cur) = parse_type_spec_tokens(toks, idx, scope);
        let mut unique = matches!(kind, TableKind::Hashed);
        let mut key_fields = Vec::new();
        let mut secondary_keys = Vec::new();

        while cur < toks.len() {
            if kw_at(toks, cur, "WITH") {
                cur += 1;
                let mut clause_unique: Option<bool> = None;
                if kw_at(toks, cur, "UNIQUE") {
                    clause_unique = Some(true);
                    cur += 1;
                } else if kw_at(toks, cur, "NON-UNIQUE")
                    || (toks[cur].text().eq_ignore_ascii_case("NON")
                        && toks.get(cur + 1).is_some_and(|t| t.text() == "-")
                        && kw_at(toks, cur + 2, "UNIQUE"))
                {
                    clause_unique = Some(false);
                    cur += if toks[cur].text().eq_ignore_ascii_case("NON") {
                        3
                    } else {
                        1
                    };
                }
                if kw_at(toks, cur, "DEFAULT")
                    || kw_at(toks, cur, "EMPTY")
                    || kw_at(toks, cur, "PRIMARY")
                {
                    if let Some(u) = clause_unique {
                        unique = u;
                    }
                    cur += 1;
                    if kw_at(toks, cur, "KEY") {
                        cur += 1;
                    }
                } else if kw_at(toks, cur, "SORTED") || kw_at(toks, cur, "HASHED") {
                    // Secondary table key: `WITH [UNIQUE|NON-UNIQUE] (SORTED|HASHED) KEY <name> COMPONENTS <f1> <f2> ...`
                    let sec_kind = if kw_at(toks, cur, "HASHED") {
                        TableKind::Hashed
                    } else {
                        TableKind::Sorted
                    };
                    let sec_unique = clause_unique.unwrap_or(matches!(sec_kind, TableKind::Hashed));
                    cur += 1;
                    if kw_at(toks, cur, "KEY") {
                        cur += 1;
                    }
                    let sec_name = if cur < toks.len() {
                        let n = toks[cur].text().to_ascii_uppercase();
                        cur += 1;
                        n
                    } else {
                        String::new()
                    };
                    if kw_at(toks, cur, "ALIAS") && cur + 1 < toks.len() {
                        cur += 2;
                    }
                    let mut sec_fields = Vec::new();
                    if kw_at(toks, cur, "COMPONENTS") {
                        cur += 1;
                        while cur < toks.len()
                            && !is_decl_terminator(toks, cur)
                            && !kw_at(toks, cur, "WITH")
                            && !kw_at(toks, cur, "WITHOUT")
                            && !toks.get(cur + 1).is_some_and(|t| {
                                t.text().eq_ignore_ascii_case("TYPE")
                                    || t.text().eq_ignore_ascii_case("LIKE")
                            })
                        {
                            let (fnm, next_c) = read_component_ident(toks, cur);
                            if fnm.is_empty() {
                                break;
                            }
                            sec_fields.push(fnm.to_ascii_uppercase());
                            cur = next_c;
                        }
                    }
                    if !sec_name.is_empty() {
                        secondary_keys.push(SecondaryTableKey {
                            name: sec_name,
                            kind: sec_kind,
                            key_fields: sec_fields,
                            unique: sec_unique,
                        });
                    }
                    continue;
                } else if kw_at(toks, cur, "KEY") {
                    if let Some(u) = clause_unique {
                        unique = u;
                    }
                    cur += 1;
                } else if kw_at(toks, cur, "FURTHER") {
                    cur += 1;
                    while cur < toks.len()
                        && (kw_at(toks, cur, "SECONDARY") || kw_at(toks, cur, "KEYS"))
                    {
                        cur += 1;
                    }
                    continue;
                } else if let Some(u) = clause_unique {
                    unique = u;
                }
                while cur < toks.len()
                    && !is_decl_terminator(toks, cur)
                    && !kw_at(toks, cur, "WITH")
                    && !kw_at(toks, cur, "WITHOUT")
                    && !toks.get(cur + 1).is_some_and(|t| {
                        t.text().eq_ignore_ascii_case("TYPE")
                            || t.text().eq_ignore_ascii_case("LIKE")
                    })
                {
                    let (field_name, next_c) = read_component_ident(toks, cur);
                    if field_name.is_empty() {
                        break;
                    }
                    key_fields.push(field_name.to_ascii_uppercase());
                    cur = next_c;
                }
            } else if kw_at(toks, cur, "WITHOUT") && kw_at(toks, cur + 1, "FURTHER") {
                cur += 2;
                while cur < toks.len()
                    && (kw_at(toks, cur, "SECONDARY") || kw_at(toks, cur, "KEYS"))
                {
                    cur += 1;
                }
            } else if kw_at(toks, cur, "INITIAL") && kw_at(toks, cur + 1, "SIZE") {
                cur += 3;
            } else {
                break;
            }
        }

        return (
            AbapType::Table(Rc::new(TableType {
                kind,
                row_type,
                key_fields,
                unique,
                secondary_keys,
            })),
            cur,
        );
    }

    // Named / elementary type with optional `(len)` or `LENGTH len` and `DECIMALS dec`
    let (type_name, mut cur) = read_qualified_name(toks, idx);
    let up = type_name.to_ascii_uppercase();

    // Inline length `c(10)` or `n(4)` or `p(8)`
    let mut explicit_len: Option<usize> = None;
    let mut explicit_dec: Option<u8> = None;
    if cur + 2 < toks.len()
        && toks[cur].kind() == K::LParen
        && toks[cur + 2].kind() == K::RParen
        && let Ok(n) = toks[cur + 1].text().parse::<usize>()
    {
        explicit_len = Some(n);
        cur += 3;
    }

    while cur < toks.len() {
        if kw_at(toks, cur, "LENGTH") && cur + 1 < toks.len() {
            if let Ok(n) = toks[cur + 1].text().parse::<usize>() {
                explicit_len = Some(n);
            }
            cur += 2;
        } else if kw_at(toks, cur, "DECIMALS") && cur + 1 < toks.len() {
            if let Ok(d) = toks[cur + 1].text().parse::<u8>() {
                explicit_dec = Some(d);
            }
            cur += 2;
        } else if kw_at(toks, cur, "BOXED") {
            cur += 1;
        } else {
            break;
        }
    }

    let resolved = match up.as_str() {
        "C" => AbapType::Char(explicit_len.unwrap_or(1)),
        "N" => AbapType::Numc(explicit_len.unwrap_or(1)),
        "X" => AbapType::Hex(explicit_len.unwrap_or(1)),
        "P" => AbapType::Packed {
            len: explicit_len.unwrap_or(8).clamp(1, 16) as u8,
            decimals: explicit_dec.unwrap_or(0).min(14),
        },
        _ => scope.resolve_named(&up).unwrap_or(AbapType::Any),
    };
    (resolved, cur)
}

/// Consumes a `TYPES BEGIN OF <name> ... TYPES END OF <name>` sequence from `stmts[start..]`.
/// Returns `Some((struct_name_upper, AbapType::Struct, next_stmt_idx))` if `stmts[start]` is `BEGIN OF`.
pub fn try_parse_begin_of_struct(
    stmts: &[Statement],
    start: usize,
    head_kw: &str,
    scope: &TypeScope<'_>,
) -> Option<(String, AbapType, usize)> {
    let (sname, sty, _groups, next_i) =
        try_parse_begin_of_struct_with_groups(stmts, start, head_kw, scope)?;
    Some((sname, sty, next_i))
}

pub type ParsedStructWithGroups = (
    String,
    AbapType,
    Vec<(String, Vec<crate::model::StructGroup>)>,
    usize,
);

/// Consumes a `TYPES BEGIN OF <name> ... TYPES END OF <name>` sequence from `stmts[start..]`,
/// also returning any named `INCLUDE TYPE ... AS <group>` group descriptors (including nested structs).
pub fn try_parse_begin_of_struct_with_groups(
    stmts: &[Statement],
    start: usize,
    head_kw: &str,
    scope: &TypeScope<'_>,
) -> Option<ParsedStructWithGroups> {
    let stmt = stmts.get(start)?;
    let toks = stmt.tokens();
    if toks.len() < 4
        || !toks[0].text().eq_ignore_ascii_case(head_kw)
        || !toks[1].text().eq_ignore_ascii_case("BEGIN")
        || !toks[2].text().eq_ignore_ascii_case("OF")
        || toks[3].text().eq_ignore_ascii_case("ENUM")
        || toks[3].text().eq_ignore_ascii_case("MESH")
    {
        return None;
    }
    let struct_name = toks[3].text().to_ascii_uppercase();
    let mut fields = Vec::new();
    let mut my_groups: Vec<crate::model::StructGroup> = Vec::new();
    let mut all_groups: Vec<(String, Vec<crate::model::StructGroup>)> = Vec::new();
    let mut i = start + 1;

    while i < stmts.len() {
        let s = &stmts[i];
        let st = s.tokens();
        if st.len() >= 4
            && st[0].text().eq_ignore_ascii_case(head_kw)
            && st[1].text().eq_ignore_ascii_case("END")
            && st[2].text().eq_ignore_ascii_case("OF")
        {
            i += 1;
            break;
        }
        // Nested `BEGIN OF`
        if let Some((nested_name, nested_ty, nested_groups, next_i)) =
            try_parse_begin_of_struct_with_groups(stmts, i, head_kw, scope)
        {
            fields.push(StructField {
                name: nested_name,
                ty: nested_ty,
            });
            all_groups.extend(nested_groups);
            i = next_i;
            continue;
        }
        // `INCLUDE TYPE <struct_ty> [AS <group>] [RENAMING WITH SUFFIX <suf>]`
        if st.len() >= 3
            && st[0].text().eq_ignore_ascii_case("INCLUDE")
            && (st[1].text().eq_ignore_ascii_case("TYPE")
                || st[1].text().eq_ignore_ascii_case("STRUCTURE"))
        {
            let (inc_ty, mut cur) = parse_type_spec_tokens(&st, 2, scope);
            let mut group_name: Option<String> = None;
            let mut suffix: Option<String> = None;
            while cur < st.len() {
                if kw_at(&st, cur, "AS") && cur + 1 < st.len() {
                    group_name = Some(st[cur + 1].text().to_ascii_uppercase());
                    cur += 2;
                } else if kw_at(&st, cur, "RENAMING")
                    && kw_at(&st, cur + 1, "WITH")
                    && kw_at(&st, cur + 2, "SUFFIX")
                    && cur + 3 < st.len()
                {
                    suffix = Some(st[cur + 3].text().to_ascii_uppercase());
                    cur += 4;
                } else {
                    cur += 1;
                }
            }
            if let AbapType::Struct(inc_s) = inc_ty {
                let start_idx = fields.len();
                for f in &inc_s.fields {
                    let fname = if let Some(suf) = &suffix {
                        format!("{}{}", f.name, suf)
                    } else {
                        f.name.clone()
                    };
                    fields.push(StructField {
                        name: fname,
                        ty: f.ty.clone(),
                    });
                }
                if let Some(gname) = group_name {
                    my_groups.push(crate::model::StructGroup {
                        name: gname,
                        suffix,
                        ty: Rc::clone(&inc_s),
                        start_idx,
                    });
                }
            }
            i += 1;
            continue;
        }
        // Normal field `<head_kw> <field_name> TYPE <spec> [BOXED]`
        if st.len() >= 2 && st[0].text().eq_ignore_ascii_case(head_kw) {
            let (fname, mut cur) = read_component_ident(&st, 1);
            // Inline `field(len) TYPE c`
            let mut inline_len: Option<usize> = None;
            if cur + 2 < st.len()
                && st[cur].kind() == K::LParen
                && st[cur + 2].kind() == K::RParen
                && let Ok(n) = st[cur + 1].text().parse::<usize>()
            {
                inline_len = Some(n);
                cur += 3;
            }
            let fty = if kw_at(&st, cur, "TYPE") {
                let (mut ty, _) = parse_type_spec_tokens(&st, cur + 1, scope);
                if let Some(n) = inline_len {
                    match &mut ty {
                        AbapType::Char(l) | AbapType::Numc(l) => *l = n,
                        _ => {}
                    }
                }
                ty
            } else if let Some(n) = inline_len {
                AbapType::Char(n)
            } else {
                AbapType::Char(1)
            };
            if !fname.is_empty() {
                fields.push(StructField {
                    name: fname.to_ascii_uppercase(),
                    ty: fty,
                });
            }
        }
        i += 1;
    }

    if !my_groups.is_empty() {
        all_groups.push((struct_name.clone(), my_groups));
    }

    let st_ty = AbapType::Struct(Rc::new(StructType {
        name: Some(struct_name.clone()),
        fields,
    }));
    Some((struct_name, st_ty, all_groups, i))
}

/// Consumes a `TYPES BEGIN OF MESH <name> ... TYPES END OF MESH <name>` sequence from `stmts[start..]`.
/// Returns `Some((mesh_name_upper, AbapType::Struct, associations, next_stmt_idx))`.
pub fn try_parse_begin_of_mesh(
    stmts: &[Statement],
    start: usize,
    scope: &TypeScope<'_>,
) -> Option<(String, AbapType, Vec<crate::model::MeshAssociation>, usize)> {
    let stmt = stmts.get(start)?;
    let toks = stmt.tokens();
    if toks.len() < 5
        || !toks[0].text().eq_ignore_ascii_case("TYPES")
        || !toks[1].text().eq_ignore_ascii_case("BEGIN")
        || !toks[2].text().eq_ignore_ascii_case("OF")
        || !toks[3].text().eq_ignore_ascii_case("MESH")
    {
        return None;
    }
    let mesh_name = toks[4].text().to_ascii_uppercase();
    let mut fields = Vec::new();
    let mut associations = Vec::new();
    let mut i = start + 1;

    while i < stmts.len() {
        let st = stmts[i].tokens();
        if st.len() >= 4
            && st[0].text().eq_ignore_ascii_case("TYPES")
            && st[1].text().eq_ignore_ascii_case("END")
            && st[2].text().eq_ignore_ascii_case("OF")
        {
            i += 1;
            break;
        }
        if st.len() >= 2 && st[0].text().eq_ignore_ascii_case("TYPES") {
            let (fname, mut cur) = read_component_ident(&st, 1);
            let node_name = fname.to_ascii_uppercase();
            let fty = if kw_at(&st, cur, "TYPE") {
                let (ty, next_c) = parse_type_spec_tokens(&st, cur + 1, scope);
                cur = next_c;
                ty
            } else {
                AbapType::Any
            };
            if !node_name.is_empty() {
                fields.push(StructField {
                    name: node_name.clone(),
                    ty: fty,
                });
                // Parse zero or more `ASSOCIATION <_assoc> TO <target_node> ON <k1> = <k2> [AND ...] [USING KEY <k>]`
                while cur < st.len() {
                    if kw_at(&st, cur, "ASSOCIATION") && cur + 1 < st.len() {
                        let assoc_name = st[cur + 1].text().to_ascii_uppercase();
                        cur += 2;
                        let target_node = if kw_at(&st, cur, "TO") && cur + 1 < st.len() {
                            let tn = st[cur + 1].text().to_ascii_uppercase();
                            cur += 2;
                            tn
                        } else {
                            String::new()
                        };
                        let mut on_conditions = Vec::new();
                        if kw_at(&st, cur, "ON") {
                            cur += 1;
                            while cur < st.len()
                                && !kw_at(&st, cur, "ASSOCIATION")
                                && !kw_at(&st, cur, "USING")
                            {
                                if kw_at(&st, cur, "AND") {
                                    cur += 1;
                                    continue;
                                }
                                let lhs = st[cur].text().to_ascii_uppercase();
                                cur += 1;
                                if cur < st.len() && st[cur].text() == "=" {
                                    cur += 1;
                                } else {
                                    break;
                                }
                                if cur < st.len() {
                                    let rhs = st[cur].text().to_ascii_uppercase();
                                    cur += 1;
                                    on_conditions.push((lhs, rhs));
                                }
                            }
                        }
                        if kw_at(&st, cur, "USING") && kw_at(&st, cur + 1, "KEY") {
                            cur = (cur + 3).min(st.len());
                        }
                        if !assoc_name.is_empty() && !target_node.is_empty() {
                            associations.push(crate::model::MeshAssociation {
                                source_node: node_name.clone(),
                                name: assoc_name,
                                target_node,
                                on_conditions,
                            });
                        }
                    } else {
                        cur += 1;
                    }
                }
            }
        }
        i += 1;
    }

    let st_ty = AbapType::Struct(Rc::new(StructType {
        name: Some(mesh_name.clone()),
        fields,
    }));
    Some((mesh_name, st_ty, associations, i))
}

/// Parsed ABAP Cloud `TYPES BEGIN OF ENUM <name> [STRUCTURE <struc>] [BASE TYPE <ty>] ... END OF ENUM <name>`.
#[derive(Debug, Clone)]
pub struct ParsedEnumType {
    pub enum_name: String,
    pub base_type: AbapType,
    pub structure_name: Option<String>,
    pub members: Vec<(String, AbapValue)>,
    pub next_idx: usize,
}

/// Consumes a `TYPES BEGIN OF ENUM ... END OF ENUM` sequence from `stmts[start..]`.
pub fn try_parse_begin_of_enum(
    stmts: &[Statement],
    start: usize,
    scope: &TypeScope<'_>,
) -> Option<ParsedEnumType> {
    let stmt = stmts.get(start)?;
    let toks = stmt.tokens();
    if toks.len() < 5
        || !toks[0].text().eq_ignore_ascii_case("TYPES")
        || !toks[1].text().eq_ignore_ascii_case("BEGIN")
        || !toks[2].text().eq_ignore_ascii_case("OF")
        || !toks[3].text().eq_ignore_ascii_case("ENUM")
    {
        return None;
    }
    let enum_name = toks[4].text().to_ascii_uppercase();
    let mut structure_name = None;
    let mut base_type = AbapType::Int4;
    let mut cur = 5;
    while cur < toks.len() {
        if kw_at(&toks, cur, "STRUCTURE") && cur + 1 < toks.len() {
            structure_name = Some(toks[cur + 1].text().to_ascii_uppercase());
            cur += 2;
        } else if kw_at(&toks, cur, "BASE") && kw_at(&toks, cur + 1, "TYPE") {
            let (ty, next_c) = parse_type_spec_tokens(&toks, cur + 2, scope);
            base_type = ty;
            cur = next_c;
        } else {
            cur += 1;
        }
    }

    let mut members: Vec<(String, AbapValue)> = Vec::new();
    let mut next_auto_int: i32 = 0;
    let mut i = start + 1;
    while i < stmts.len() {
        let st = stmts[i].tokens();
        if st.len() >= 4
            && st[0].text().eq_ignore_ascii_case("TYPES")
            && st[1].text().eq_ignore_ascii_case("END")
            && st[2].text().eq_ignore_ascii_case("OF")
            && st[3].text().eq_ignore_ascii_case("ENUM")
        {
            i += 1;
            break;
        }
        if st.len() >= 2 && st[0].text().eq_ignore_ascii_case("TYPES") {
            let mname = st[1].text().to_ascii_uppercase();
            let val = if kw_at(&st, 2, "VALUE") {
                if kw_at(&st, 3, "IS") && kw_at(&st, 4, "INITIAL") {
                    next_auto_int = 1;
                    AbapValue::initial_for(&base_type)
                } else if let Some(lit_tok) = st.get(3) {
                    let raw = lit_tok.text();
                    let unq = if (raw.starts_with('\'') && raw.ends_with('\''))
                        || (raw.starts_with('`') && raw.ends_with('`'))
                    {
                        &raw[1..raw.len() - 1]
                    } else {
                        raw
                    };
                    if let Ok(n) = unq.parse::<i32>() {
                        next_auto_int = n + 1;
                    }
                    AbapValue::Str(Rc::from(unq))
                        .convert_to(&base_type)
                        .unwrap_or_else(|_| AbapValue::initial_for(&base_type))
                } else {
                    AbapValue::initial_for(&base_type)
                }
            } else {
                let v = AbapValue::Int4(next_auto_int)
                    .convert_to(&base_type)
                    .unwrap_or_else(|_| AbapValue::initial_for(&base_type));
                next_auto_int += 1;
                v
            };
            members.push((mname, val));
        }
        i += 1;
    }

    Some(ParsedEnumType {
        enum_name,
        base_type,
        structure_name,
        members,
        next_idx: i,
    })
}

#[must_use]
pub fn kw_at(toks: &[SyntaxToken], idx: usize, kw: &str) -> bool {
    toks.get(idx)
        .is_some_and(|t| t.text().eq_ignore_ascii_case(kw))
}

#[must_use]
pub fn read_component_ident(toks: &[SyntaxToken], mut idx: usize) -> (String, usize) {
    let mut out = String::new();
    while idx < toks.len() {
        let t = &toks[idx];
        if matches!(t.kind(), K::Ident | K::Keyword | K::Word) {
            out.push_str(t.text());
            idx += 1;
            // Hyphenated identifier (`non_unique` vs `carrier-id`: only join `-` if glued!)
            if idx + 1 < toks.len()
                && toks[idx].kind() == K::Dash
                && toks[idx].text_range().start() == t.text_range().end()
                && toks[idx + 1].text_range().start() == toks[idx].text_range().end()
            {
                out.push('_'); // Wait: in declarations `ls-comp` doesn't appear, `END-OF-PAGE` etc.; keep `-`!
                let _ = out.pop();
                out.push('-');
                idx += 1;
                continue;
            }
            break;
        }
        break;
    }
    (out, idx)
}

#[must_use]
pub fn read_qualified_name(toks: &[SyntaxToken], mut idx: usize) -> (String, usize) {
    let (mut name, next_i) = read_component_ident(toks, idx);
    idx = next_i;
    while idx < toks.len() {
        if idx + 1 < toks.len()
            && (toks[idx].kind() == K::Selector
                || toks[idx].text() == "\\"
                || toks[idx].text() == "\\\\")
        {
            name.push_str(toks[idx].text());
            if toks[idx].text() == "\\" && toks.get(idx + 1).is_some_and(|t| t.text() == "\\") {
                idx += 1;
                name.push('\\');
            }
            let (rhs, after) = read_component_ident(toks, idx + 1);
            name.push_str(&rhs);
            idx = after;
        } else if toks[idx].text().starts_with('\\') && toks[idx].text().len() > 1 {
            name.push_str(toks[idx].text());
            idx += 1;
        } else {
            break;
        }
    }
    (name, idx)
}

fn is_decl_terminator(toks: &[SyntaxToken], idx: usize) -> bool {
    kw_at(toks, idx, "VALUE")
        || kw_at(toks, idx, "READ-ONLY")
        || kw_at(toks, idx, "OPTIONAL")
        || kw_at(toks, idx, "DEFAULT")
        || kw_at(toks, idx, "RAISING")
        || kw_at(toks, idx, "IMPORTING")
        || kw_at(toks, idx, "EXPORTING")
        || kw_at(toks, idx, "CHANGING")
        || kw_at(toks, idx, "RETURNING")
        || kw_at(toks, idx, "PREFERRED")
        || kw_at(toks, idx, "BOXED")
        || kw_at(toks, idx, "ASSOCIATION")
}
