//! Built-in `/DMO/` Flight Reference Scenario DDIC table schemas (`SAP-samples/abap-platform-refscen-flight`).
//!
//! Exposes compile-time structure & table types so ABAP Cloud code, CDS View Entities,
//! hover cards, and autocomplete know all `/DMO/*` columns natively.

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_value::{AbapType, StructField, StructType, TableKind, TableType};

#[derive(Debug, Clone)]
pub struct DdicTableSchema {
    /// Uppercase canonical name (`/DMO/FLIGHT`).
    pub name: String,
    pub key_fields: Vec<String>,
    pub row_type: Rc<StructType>,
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
        key_fields: vec!["CARRIER_ID".into()],
        row_type: Rc::new(StructType {
            name: Some("/DMO/CARRIER".into()),
            fields: vec![
                field("CARRIER_ID", AbapType::Char(3)),
                field("NAME", AbapType::String),
                field("CURRENCY_CODE", AbapType::Char(5)),
            ],
        }),
    };

    let connection = DdicTableSchema {
        name: "/DMO/CONNECTION".into(),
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
    };

    let flight = DdicTableSchema {
        name: "/DMO/FLIGHT".into(),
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
    };

    let agency = DdicTableSchema {
        name: "/DMO/AGENCY".into(),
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
    };

    let customer = DdicTableSchema {
        name: "/DMO/CUSTOMER".into(),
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
    };

    let travel = DdicTableSchema {
        name: "/DMO/TRAVEL".into(),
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
            ],
        }),
    };

    let booking = DdicTableSchema {
        name: "/DMO/BOOKING".into(),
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
    };

    vec![
        carrier, connection, flight, agency, customer, travel, booking,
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
            }));
            global_types.insert(format!("/DMO/T_{short}"), tab_ty);
        }
    }
}
