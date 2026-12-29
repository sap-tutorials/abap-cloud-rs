//! Pre-seeded in-memory `/DMO/` Flight Reference database (`SAP-samples/abap-platform-refscen-flight`).

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_hir::{DdicTableSchema, builtin_dmo_schemas};
use abap_cloud_value::{AbapType, AbapValue, PackedDecimal, StructType, StructValue};

#[derive(Debug, Clone)]
pub struct DbTableStore {
    pub schema: DdicTableSchema,
    pub rows: Vec<StructValue>,
}

#[derive(Debug, Clone)]
pub struct InMemoryDb {
    pub tables: HashMap<String, DbTableStore>,
}

impl Default for InMemoryDb {
    fn default() -> Self {
        Self::with_dmo_seed()
    }
}

impl InMemoryDb {
    #[must_use]
    pub fn new_empty() -> Self {
        Self {
            tables: HashMap::new(),
        }
    }

    pub fn register_table(&mut self, schema: DdicTableSchema, rows: Vec<StructValue>) {
        let name = schema.name.clone();
        self.tables.insert(name, DbTableStore { schema, rows });
    }

    #[must_use]
    pub fn with_dmo_seed() -> Self {
        let schemas: HashMap<String, DdicTableSchema> = builtin_dmo_schemas()
            .into_iter()
            .map(|s| (s.name.clone(), s))
            .collect();

        let mut tables = HashMap::new();
        for (name, schema) in &schemas {
            tables.insert(
                name.clone(),
                DbTableStore {
                    schema: schema.clone(),
                    rows: Vec::new(),
                },
            );
        }

        // 1. /DMO/CARRIER
        {
            let st = &schemas["/DMO/CARRIER"].row_type;
            let rows = [
                ("LH", "Lufthansa", "EUR"),
                ("SQ", "Singapore Airlines", "SGD"),
                ("UA", "United Airlines", "USD"),
                ("AA", "American Airlines", "USD"),
                ("BA", "British Airways", "GBP"),
                ("JL", "Japan Airlines", "JPY"),
            ];
            let dst = &mut tables.get_mut("/DMO/CARRIER").unwrap().rows;
            for (cid, name, curr) in rows {
                dst.push(make_struct(st, &[c(cid, 3), s(name), c(curr, 5)]));
            }
        }

        // 2. /DMO/CONNECTION
        {
            let st = &schemas["/DMO/CONNECTION"].row_type;
            let rows = [
                ("LH", "0400", "FRA", "JFK", "101500", "130500", 6162, "KM"),
                ("LH", "0401", "JFK", "FRA", "163000", "060500", 6162, "KM"),
                ("SQ", "0026", "FRA", "SIN", "215500", "162500", 10281, "KM"),
                ("UA", "0900", "SFO", "FRA", "135000", "094000", 9155, "KM"),
                ("AA", "0017", "JFK", "SFO", "080000", "113000", 4162, "KM"),
                ("BA", "0117", "LHR", "JFK", "082500", "111500", 5541, "KM"),
                ("JL", "0408", "FRA", "NRT", "194500", "150500", 9378, "KM"),
            ];
            let dst = &mut tables.get_mut("/DMO/CONNECTION").unwrap().rows;
            for (cid, conn, fr, to, dep, arr, dist, unit) in rows {
                dst.push(make_struct(
                    st,
                    &[
                        c(cid, 3),
                        n(conn, 4),
                        c(fr, 3),
                        c(to, 3),
                        t(dep),
                        t(arr),
                        AbapValue::Int4(dist),
                        c(unit, 3),
                    ],
                ));
            }
        }

        // 3. /DMO/FLIGHT
        {
            let st = &schemas["/DMO/FLIGHT"].row_type;
            let rows = [
                (
                    "LH", "0400", "20270115", "849.50", "EUR", "A350-900", 310, 285,
                ),
                (
                    "LH", "0400", "20270210", "920.00", "EUR", "A350-900", 310, 304,
                ),
                (
                    "LH", "0401", "20270122", "795.00", "EUR", "B747-8", 364, 312,
                ),
                (
                    "SQ", "0026", "20270118", "1290.00", "SGD", "A380-800", 471, 448,
                ),
                (
                    "SQ",
                    "0026",
                    "20270305",
                    "1150.00",
                    "EUR",
                    "B777-300ER",
                    264,
                    251,
                ),
                (
                    "UA", "0900", "20270201", "980.00", "USD", "B787-9", 257, 239,
                ),
                (
                    "AA", "0017", "20270214", "420.00", "USD", "A321neo", 196, 180,
                ),
                (
                    "BA",
                    "0117",
                    "20270312",
                    "660.00",
                    "GBP",
                    "A350-1000",
                    331,
                    299,
                ),
                (
                    "JL", "0408", "20270402", "1120.00", "EUR", "B787-9", 206, 198,
                ),
                (
                    "LH", "0400", "20270420", "640.00", "EUR", "A350-900", 310, 190,
                ),
            ];
            let dst = &mut tables.get_mut("/DMO/FLIGHT").unwrap().rows;
            for (cid, conn, fdate, pr, curr, plane, smax, socc) in rows {
                dst.push(make_struct(
                    st,
                    &[
                        c(cid, 3),
                        n(conn, 4),
                        d(fdate),
                        p(pr),
                        c(curr, 5),
                        c(plane, 10),
                        AbapValue::Int4(smax),
                        AbapValue::Int4(socc),
                    ],
                ));
            }
        }

        // 4. /DMO/AGENCY
        {
            let st = &schemas["/DMO/AGENCY"].row_type;
            let rows = [
                ("070001", "Sunshine Travel", "Berlin", "DE"),
                ("070002", "FlyHigh Corporate", "Munich", "DE"),
                ("070003", "Pacific Gateways", "San Francisco", "US"),
                ("070004", "Merlion Voyages", "Singapore", "SG"),
                ("070042", "Alpine Escapes", "Zurich", "CH"),
            ];
            let dst = &mut tables.get_mut("/DMO/AGENCY").unwrap().rows;
            for (aid, name, city, cc) in rows {
                dst.push(make_struct(st, &[n(aid, 6), s(name), s(city), c(cc, 3)]));
            }
        }

        // 5. /DMO/CUSTOMER
        {
            let st = &schemas["/DMO/CUSTOMER"].row_type;
            let rows = [
                ("000001", "Anna", "Weber", "Walldorf", "DE"),
                ("000002", "Liam", "Chen", "Singapore", "SG"),
                ("000003", "Sofia", "Martinez", "New York", "US"),
                ("000004", "Lukas", "Meyer", "Munich", "DE"),
                ("000005", "Mei", "Tanaka", "Tokyo", "JP"),
                ("000006", "Oliver", "Wright", "London", "GB"),
                ("000015", "Elena", "Richter", "Heidelberg", "DE"),
            ];
            let dst = &mut tables.get_mut("/DMO/CUSTOMER").unwrap().rows;
            for (cid, first, last, city, cc) in rows {
                dst.push(make_struct(
                    st,
                    &[n(cid, 6), s(first), s(last), s(city), c(cc, 3)],
                ));
            }
        }

        // 6. /DMO/TRAVEL
        {
            let st = &schemas["/DMO/TRAVEL"].row_type;
            let rows = [
                (
                    "00000001",
                    "070001",
                    "000001",
                    "20270115",
                    "20270122",
                    "45.00",
                    "1689.50",
                    "EUR",
                    "SAP TechEd Speaker Trip NYC",
                    "A",
                ),
                (
                    "00000002",
                    "070002",
                    "000004",
                    "20270210",
                    "20270218",
                    "50.00",
                    "970.00",
                    "EUR",
                    "Customer Workshop New York",
                    "O",
                ),
                (
                    "00000003",
                    "070004",
                    "000002",
                    "20270305",
                    "20270314",
                    "60.00",
                    "2360.00",
                    "EUR",
                    "APJ Architecture Summit",
                    "A",
                ),
                (
                    "00000004",
                    "070003",
                    "000003",
                    "20270201",
                    "20270209",
                    "40.00",
                    "1440.00",
                    "USD",
                    "BTP Cloud Advisory Frankfurt",
                    "A",
                ),
                (
                    "00000005",
                    "070001",
                    "000005",
                    "20270402",
                    "20270412",
                    "55.00",
                    "1175.00",
                    "EUR",
                    "Tokyo ABAP CodeJam",
                    "O",
                ),
                (
                    "00000006",
                    "070002",
                    "000006",
                    "20270312",
                    "20270319",
                    "35.00",
                    "695.00",
                    "GBP",
                    "London Partner Forum",
                    "X",
                ),
            ];
            let dst = &mut tables.get_mut("/DMO/TRAVEL").unwrap().rows;
            for (tid, aid, cid, bdate, edate, fee, tot, curr, desc, status) in rows {
                let raw_status = match status {
                    "A" => "B",
                    "O" => "N",
                    _ => "X",
                };
                dst.push(make_struct(
                    st,
                    &[
                        n(tid, 8),
                        n(aid, 6),
                        n(cid, 6),
                        d(bdate),
                        d(edate),
                        p(fee),
                        p(tot),
                        c(curr, 5),
                        s(desc),
                        c(status, 1),
                        c(raw_status, 1),
                        c("DEVELOPER", 12),
                        s("20261201120000"),
                        c("DEVELOPER", 12),
                        s("20261201120000"),
                    ],
                ));
            }
        }

        // 7. /DMO/BOOKING
        {
            let st = &schemas["/DMO/BOOKING"].row_type;
            let rows = [
                (
                    "00000001", "0001", "20261215", "000001", "LH", "0400", "20270115", "849.50",
                    "EUR", "B",
                ),
                (
                    "00000001", "0002", "20261215", "000001", "LH", "0401", "20270122", "795.00",
                    "EUR", "B",
                ),
                (
                    "00000002", "0001", "20261220", "000004", "LH", "0400", "20270210", "920.00",
                    "EUR", "N",
                ),
                (
                    "00000003", "0001", "20261222", "000002", "SQ", "0026", "20270305", "1150.00",
                    "EUR", "B",
                ),
                (
                    "00000003", "0002", "20261222", "000002", "SQ", "0026", "20270305", "1150.00",
                    "EUR", "B",
                ),
                (
                    "00000004", "0001", "20261218", "000003", "UA", "0900", "20270201", "980.00",
                    "USD", "B",
                ),
                (
                    "00000004", "0002", "20261218", "000003", "AA", "0017", "20270214", "420.00",
                    "USD", "B",
                ),
                (
                    "00000005", "0001", "20261224", "000005", "JL", "0408", "20270402", "1120.00",
                    "EUR", "N",
                ),
                (
                    "00000006", "0001", "20261210", "000006", "BA", "0117", "20270312", "660.00",
                    "GBP", "X",
                ),
            ];
            let dst = &mut tables.get_mut("/DMO/BOOKING").unwrap().rows;
            for (tid, bid, bdate, cid, carr, conn, fdate, fprice, curr, bstat) in rows {
                dst.push(make_struct(
                    st,
                    &[
                        n(tid, 8),
                        n(bid, 4),
                        d(bdate),
                        n(cid, 6),
                        c(carr, 3),
                        n(conn, 4),
                        d(fdate),
                        p(fprice),
                        c(curr, 5),
                        c(bstat, 1),
                    ],
                ));
            }
        }

        // 8. /DMO/I_OVERALL_STATUS_VH
        {
            let st = &schemas["/DMO/I_OVERALL_STATUS_VH"].row_type;
            let dst = &mut tables.get_mut("/DMO/I_OVERALL_STATUS_VH").unwrap().rows;
            for (code, text) in [("O", "Open"), ("A", "Accepted"), ("X", "Rejected")] {
                dst.push(make_struct(st, &[c(code, 1), s(text)]));
            }
        }

        // 9. I_CURRENCY
        {
            let st = &schemas["I_CURRENCY"].row_type;
            let dst = &mut tables.get_mut("I_CURRENCY").unwrap().rows;
            for (code, dec, iso, text) in [
                ("EUR", 2, "EUR", "Euro"),
                ("USD", 2, "USD", "US Dollar"),
                ("GBP", 2, "GBP", "British Pound"),
                ("JPY", 0, "JPY", "Japanese Yen"),
                ("SGD", 2, "SGD", "Singapore Dollar"),
                ("CHF", 2, "CHF", "Swiss Franc"),
                ("CAD", 2, "CAD", "Canadian Dollar"),
                ("AUD", 2, "AUD", "Australian Dollar"),
            ] {
                dst.push(make_struct(
                    st,
                    &[c(code, 5), AbapValue::Int4(dec), c(iso, 3), s(text)],
                ));
            }
        }

        Self { tables }
    }

    #[must_use]
    pub fn resolve_table_name<'a>(&'a self, raw_upper: &'a str) -> &'a str {
        match raw_upper {
            "/DMO/I_CARRIER" => "/DMO/CARRIER",
            "/DMO/I_CONNECTION" => "/DMO/CONNECTION",
            "/DMO/I_FLIGHT" => "/DMO/FLIGHT",
            "/DMO/I_AGENCY" | "/DMO/I_AGENCY_STDVH" => "/DMO/AGENCY",
            "/DMO/I_CUSTOMER" | "/DMO/I_CUSTOMER_STDVH" => "/DMO/CUSTOMER",
            "/DMO/I_TRAVEL_U" => "/DMO/TRAVEL",
            "/DMO/I_BOOKING_U" => "/DMO/BOOKING",
            "/DMO/I_OVERALL_STATUS_VH" => "/DMO/I_OVERALL_STATUS_VH",
            "I_CURRENCY" | "I_CURRENCYSTDVH" => "I_CURRENCY",
            other => other,
        }
    }

    #[must_use]
    pub fn get_table(&self, name_upper: &str) -> Option<&DbTableStore> {
        let canonical = self.resolve_table_name(name_upper);
        self.tables.get(canonical)
    }

    pub fn get_table_mut(&mut self, name_upper: &str) -> Option<&mut DbTableStore> {
        let canonical = self.resolve_table_name(name_upper).to_string();
        self.tables.get_mut(&canonical)
    }
}

fn make_struct(ty: &Rc<StructType>, vals: &[AbapValue]) -> StructValue {
    let mut fields = Vec::with_capacity(ty.fields.len());
    for (idx, sf) in ty.fields.iter().enumerate() {
        if let Some(v) = vals.get(idx) {
            fields.push(
                v.convert_to(&sf.ty)
                    .unwrap_or_else(|_| AbapValue::initial_for(&sf.ty)),
            );
        } else {
            fields.push(AbapValue::initial_for(&sf.ty));
        }
    }
    StructValue {
        ty: Rc::clone(ty),
        fields,
    }
}

fn c(val: &str, len: usize) -> AbapValue {
    AbapValue::Char {
        value: val.trim_end_matches(' ').to_string(),
        len,
    }
}

fn n(val: &str, len: usize) -> AbapValue {
    AbapValue::Str(Rc::from(val))
        .convert_to(&AbapType::Numc(len))
        .unwrap()
}

fn s(val: &str) -> AbapValue {
    AbapValue::Str(Rc::from(val))
}

fn d(val: &str) -> AbapValue {
    let mut out = *b"00000000";
    for (i, b) in val.bytes().take(8).enumerate() {
        out[i] = b;
    }
    AbapValue::Date(out)
}

fn t(val: &str) -> AbapValue {
    let mut out = *b"000000";
    for (i, b) in val.bytes().take(6).enumerate() {
        out[i] = b;
    }
    AbapValue::Time(out)
}

fn p(val: &str) -> AbapValue {
    AbapValue::Packed(PackedDecimal::parse_str(val, 8, 2).unwrap())
}
