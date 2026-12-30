//! Built-in `/DMO/` Flight Reference Scenario DDIC table schemas (`SAP-samples/abap-platform-refscen-flight`).
//!
//! Exposes compile-time structure & table types so ABAP Cloud code, CDS View Entities,
//! hover cards, and autocomplete know all `/DMO/*` columns natively.

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_value::{AbapType, StructField, StructType, TableKind, TableType};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct DdicTableSchema {
    /// Uppercase canonical name (`/DMO/FLIGHT`, `BOOKS`, etc.).
    pub name: String,
    /// Optional original host/CAP entity name (e.g. `CatalogService.Books`).
    pub external_name: Option<String>,
    pub key_fields: Vec<String>,
    pub row_type: Rc<StructType>,
    /// Optional mapping from uppercase ABAP column name -> original external/CAP field name.
    pub external_field_names: HashMap<String, String>,
}

/// JSON-friendly column definition for registering external (e.g. CAP CSN) tables.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalColumnDef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_name: Option<String>,
    #[serde(rename = "type", default = "default_col_type")]
    pub col_type: String,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub decimals: Option<u8>,
    #[serde(default)]
    pub key: bool,
}

fn default_col_type() -> String {
    "string".into()
}

/// JSON-friendly external DDIC table definition (e.g. synthesized from CAP CSN entities).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalTableDef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_name: Option<String>,
    #[serde(default)]
    pub key_fields: Vec<String>,
    pub columns: Vec<ExternalColumnDef>,
}

impl ExternalTableDef {
    #[must_use]
    pub fn to_ddic_schema(&self) -> DdicTableSchema {
        let table_name = self.name.trim().to_ascii_uppercase();
        let mut fields = Vec::with_capacity(self.columns.len());
        let mut external_field_names = HashMap::new();
        let mut keys: Vec<String> = self
            .key_fields
            .iter()
            .map(|k| k.trim().to_ascii_uppercase())
            .collect();

        for col in &self.columns {
            let up = col.name.trim().to_ascii_uppercase();
            let ty = parse_external_col_type(&col.col_type, col.length, col.decimals);
            if col.key && !keys.iter().any(|k| k == &up) {
                keys.push(up.clone());
            }
            if let Some(ext) = &col.external_name {
                external_field_names.insert(up.clone(), ext.clone());
            }
            fields.push(StructField { name: up, ty });
        }

        DdicTableSchema {
            name: table_name.clone(),
            external_name: self.external_name.clone(),
            key_fields: keys,
            row_type: Rc::new(StructType {
                name: Some(table_name),
                fields,
            }),
            external_field_names,
        }
    }
}

fn parse_external_col_type(raw: &str, length: Option<usize>, decimals: Option<u8>) -> AbapType {
    match raw.trim().to_ascii_lowercase().as_str() {
        "i" | "int" | "int4" | "integer" | "int32" | "int16" | "uint8" => AbapType::Int4,
        "int8" | "integer64" | "bigint" => AbapType::Int8,
        "f" | "float" | "double" | "number" => AbapType::Float,
        "b" | "bool" | "boolean" | "abap_bool" => AbapType::Bool,
        "d" | "date" | "dats" => AbapType::Date,
        "t" | "time" | "tims" => AbapType::Time,
        "utclong" | "timestamp" | "datetime" => AbapType::String,
        "xstring" | "binary" | "largebinary" => AbapType::XString,
        "c" | "char" | "uuid" => {
            let len = length.unwrap_or_else(|| {
                if raw.eq_ignore_ascii_case("uuid") {
                    36
                } else {
                    1
                }
            });
            AbapType::Char(len.max(1))
        }
        "n" | "numc" => AbapType::Numc(length.unwrap_or(1).max(1)),
        "p" | "packed" | "decimal" | "dec" => {
            // ABAP `TYPE p LENGTH l DECIMALS d` stores up to (2*l - 1) digits.
            let len = length.unwrap_or(8).clamp(1, 16) as u8;
            let dec = decimals.unwrap_or(2).min(14);
            AbapType::Packed { len, decimals: dec }
        }
        _ => AbapType::String,
    }
}

/// Registers external DDIC table schemas (struct type `NAME` and standard table type `T_NAME`).
pub fn register_table_schemas(
    global_types: &mut HashMap<String, AbapType>,
    schemas: &[DdicTableSchema],
) {
    for schema in schemas {
        let st_ty = AbapType::Struct(Rc::clone(&schema.row_type));
        global_types.insert(schema.name.clone(), st_ty.clone());

        let tab_ty = AbapType::Table(Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: st_ty,
            key_fields: schema.key_fields.clone(),
            unique: false,
            secondary_keys: Vec::new(),
        }));
        let tab_alias = if let Some(short) = schema.name.strip_prefix("/DMO/") {
            format!("/DMO/T_{short}")
        } else {
            format!("T_{}", schema.name)
        };
        global_types.entry(tab_alias).or_insert(tab_ty);
    }
}

fn field(name: &str, ty: AbapType) -> StructField {
    StructField {
        name: name.to_ascii_uppercase(),
        ty,
    }
}

#[must_use]
pub fn builtin_dmo_schemas() -> Vec<DdicTableSchema> {
    let curr = || AbapType::Packed {
        len: 8,
        decimals: 2,
    };

    let carrier = DdicTableSchema {
        name: "/DMO/CARRIER".into(),
        external_name: None,
        key_fields: vec!["CARRIER_ID".into()],
        row_type: Rc::new(StructType {
            name: Some("/DMO/CARRIER".into()),
            fields: vec![
                field("CARRIER_ID", AbapType::Char(3)),
                field("NAME", AbapType::String),
                field("CURRENCY_CODE", AbapType::Char(5)),
            ],
        }),
        external_field_names: HashMap::new(),
    };

    let connection = DdicTableSchema {
        name: "/DMO/CONNECTION".into(),
        external_name: None,
        key_fields: vec!["CARRIER_ID".into(), "CONNECTION_ID".into()],
        row_type: Rc::new(StructType {
            name: Some("/DMO/CONNECTION".into()),
            fields: vec![
                field("CARRIER_ID", AbapType::Char(3)),
                field("CONNECTION_ID", AbapType::Numc(4)),
                field("AIRPORT_FROM_ID", AbapType::Char(3)),
                field("AIRPORT_TO_ID", AbapType::Char(3)),
                field("DEPARTURE_TIME", AbapType::Time),
                field("ARRIVAL_TIME", AbapType::Time),
                field("DISTANCE", AbapType::Int4),
                field("DISTANCE_UNIT", AbapType::Char(3)),
            ],
        }),
        external_field_names: HashMap::new(),
    };

    let flight = DdicTableSchema {
        name: "/DMO/FLIGHT".into(),
        external_name: None,
        key_fields: vec![
            "CARRIER_ID".into(),
            "CONNECTION_ID".into(),
            "FLIGHT_DATE".into(),
        ],
        row_type: Rc::new(StructType {
            name: Some("/DMO/FLIGHT".into()),
            fields: vec![
                field("CARRIER_ID", AbapType::Char(3)),
                field("CONNECTION_ID", AbapType::Numc(4)),
                field("FLIGHT_DATE", AbapType::Date),
                field("PRICE", curr()),
                field("CURRENCY_CODE", AbapType::Char(5)),
                field("PLANE_TYPE_ID", AbapType::Char(10)),
                field("SEATS_MAX", AbapType::Int4),
                field("SEATS_OCCUPIED", AbapType::Int4),
            ],
        }),
        external_field_names: HashMap::new(),
    };

    let agency = DdicTableSchema {
        name: "/DMO/AGENCY".into(),
        external_name: None,
        key_fields: vec!["AGENCY_ID".into()],
        row_type: Rc::new(StructType {
            name: Some("/DMO/AGENCY".into()),
            fields: vec![
                field("AGENCY_ID", AbapType::Numc(6)),
                field("NAME", AbapType::String),
                field("CITY", AbapType::String),
                field("COUNTRY_CODE", AbapType::Char(3)),
            ],
        }),
        external_field_names: HashMap::new(),
    };

    let customer = DdicTableSchema {
        name: "/DMO/CUSTOMER".into(),
        external_name: None,
        key_fields: vec!["CUSTOMER_ID".into()],
        row_type: Rc::new(StructType {
            name: Some("/DMO/CUSTOMER".into()),
            fields: vec![
                field("CUSTOMER_ID", AbapType::Numc(6)),
                field("FIRST_NAME", AbapType::String),
                field("LAST_NAME", AbapType::String),
                field("CITY", AbapType::String),
                field("COUNTRY_CODE", AbapType::Char(3)),
            ],
        }),
        external_field_names: HashMap::new(),
    };

    let travel = DdicTableSchema {
        name: "/DMO/TRAVEL".into(),
        external_name: None,
        key_fields: vec!["TRAVEL_ID".into()],
        row_type: Rc::new(StructType {
            name: Some("/DMO/TRAVEL".into()),
            fields: vec![
                field("TRAVEL_ID", AbapType::Numc(8)),
                field("AGENCY_ID", AbapType::Numc(6)),
                field("CUSTOMER_ID", AbapType::Numc(6)),
                field("BEGIN_DATE", AbapType::Date),
                field("END_DATE", AbapType::Date),
                field("BOOKING_FEE", curr()),
                field("TOTAL_PRICE", curr()),
                field("CURRENCY_CODE", AbapType::Char(5)),
                field("DESCRIPTION", AbapType::String),
                field("OVERALL_STATUS", AbapType::Char(1)),
                field("STATUS", AbapType::Char(1)),
                field("CREATEDBY", AbapType::Char(12)),
                field("CREATEDAT", AbapType::String),
                field("LASTCHANGEDBY", AbapType::Char(12)),
                field("LASTCHANGEDAT", AbapType::String),
            ],
        }),
        external_field_names: HashMap::new(),
    };

    let booking = DdicTableSchema {
        name: "/DMO/BOOKING".into(),
        external_name: None,
        key_fields: vec!["TRAVEL_ID".into(), "BOOKING_ID".into()],
        row_type: Rc::new(StructType {
            name: Some("/DMO/BOOKING".into()),
            fields: vec![
                field("TRAVEL_ID", AbapType::Numc(8)),
                field("BOOKING_ID", AbapType::Numc(4)),
                field("BOOKING_DATE", AbapType::Date),
                field("CUSTOMER_ID", AbapType::Numc(6)),
                field("CARRIER_ID", AbapType::Char(3)),
                field("CONNECTION_ID", AbapType::Numc(4)),
                field("FLIGHT_DATE", AbapType::Date),
                field("FLIGHT_PRICE", curr()),
                field("CURRENCY_CODE", AbapType::Char(5)),
                field("BOOKING_STATUS", AbapType::Char(1)),
            ],
        }),
        external_field_names: HashMap::new(),
    };

    let overall_status_vh = DdicTableSchema {
        name: "/DMO/I_OVERALL_STATUS_VH".into(),
        external_name: None,
        key_fields: vec!["OVERALLSTATUS".into()],
        row_type: Rc::new(StructType {
            name: Some("/DMO/I_OVERALL_STATUS_VH".into()),
            fields: vec![
                field("OVERALLSTATUS", AbapType::Char(1)),
                field("TEXT", AbapType::String),
            ],
        }),
        external_field_names: HashMap::new(),
    };

    let currency = DdicTableSchema {
        name: "I_CURRENCY".into(),
        external_name: None,
        key_fields: vec!["CURRENCY".into()],
        row_type: Rc::new(StructType {
            name: Some("I_CURRENCY".into()),
            fields: vec![
                field("CURRENCY", AbapType::Char(5)),
                field("DECIMALS", AbapType::Int4),
                field("CURRENCYISOCODE", AbapType::Char(3)),
                field("CURRENCY_TEXT", AbapType::String),
            ],
        }),
        external_field_names: HashMap::new(),
    };

    vec![
        carrier,
        connection,
        flight,
        agency,
        customer,
        travel,
        booking,
        overall_status_vh,
        currency,
    ]
}

/// Registers all `/DMO/*` DDIC structure types (and `/DMO/T_*` standard table types) into `global_types`.
pub fn register_dmo_types(global_types: &mut HashMap<String, AbapType>) {
    for schema in builtin_dmo_schemas() {
        let st_ty = AbapType::Struct(Rc::clone(&schema.row_type));
        global_types.insert(schema.name.clone(), st_ty.clone());

        // Also register `/DMO/T_<ENTITY>` table type convenience alias
        if let Some(short) = schema.name.strip_prefix("/DMO/") {
            let tab_ty = AbapType::Table(Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: st_ty,
                key_fields: schema.key_fields.clone(),
                unique: false,
                secondary_keys: Vec::new(),
            }));
            global_types.insert(format!("/DMO/T_{short}"), tab_ty);
        }
    }

    // Standard RAP100 abstract entity `/DMO/A_TRAVEL_DISCOUNT` for `deductDiscount` action parameter
    global_types.insert(
        "/DMO/A_TRAVEL_DISCOUNT".into(),
        AbapType::Struct(Rc::new(StructType {
            name: Some("/DMO/A_TRAVEL_DISCOUNT".into()),
            fields: vec![field("DISCOUNT_PERCENT", AbapType::Int4)],
        })),
    );
}
