//! ABAP Cloud runtime value & type foundation (`abap-cloud-value`).

pub mod datetime;
pub mod decfloat;
pub mod decimal;
pub mod types;
pub mod value;

use thiserror::Error;

pub use decfloat::{DecFloat, DecFloatKind};
pub use decimal::PackedDecimal;
pub use types::{AbapType, SecondaryTableKey, StructField, StructType, TableKind, TableType};
pub use value::{AbapValue, HeapId, ItabData, SortSpec, StructValue};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValueError {
    #[error("CX_SY_ZERODIVIDE: division by zero")]
    ZeroDivide,
    #[error("CX_SY_ARITHMETIC_OVERFLOW: arithmetic overflow")]
    ArithmeticOverflow,
    #[error("CX_SY_CONVERSION_NO_NUMBER: cannot interpret '{0}' as a number")]
    ConversionNoNumber(String),
    #[error("CX_SY_MOVE_CAST_ERROR: incompatible types '{from}' -> '{to}'")]
    IncompatibleTypes { from: String, to: String },
}

impl ValueError {
    /// Canonical ABAP system exception class name (`CX_SY_*`).
    #[must_use]
    pub const fn abap_exception_class(&self) -> &'static str {
        match self {
            Self::ZeroDivide => "CX_SY_ZERODIVIDE",
            Self::ArithmeticOverflow => "CX_SY_ARITHMETIC_OVERFLOW",
            Self::ConversionNoNumber(_) => "CX_SY_CONVERSION_NO_NUMBER",
            Self::IncompatibleTypes { .. } => "CX_SY_MOVE_CAST_ERROR",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;

    #[test]
    fn packed_decimal_commercial_half_away_rounding() {
        let a = PackedDecimal::parse_str("2.345", 8, 2).unwrap();
        assert_eq!(a.to_string(), "2.35");

        let b = PackedDecimal::parse_str("-2.345", 8, 2).unwrap();
        assert_eq!(b.to_string(), "-2.35");

        let div = PackedDecimal::from_i64(10, 8, 2)
            .unwrap()
            .div_to_scale(PackedDecimal::from_i64(3, 8, 2).unwrap(), 2)
            .unwrap();
        assert_eq!(div.to_string(), "3.33");

        let div_up = PackedDecimal::from_i64(20, 8, 2)
            .unwrap()
            .div_to_scale(PackedDecimal::from_i64(3, 8, 2).unwrap(), 2)
            .unwrap();
        assert_eq!(div_up.to_string(), "6.67");
    }

    #[test]
    fn date_arithmetic_crosses_year_boundary() {
        let d = AbapValue::Date(*b"20261227");
        let days = d.to_i64().unwrap();
        let next = AbapValue::Int8(days + 14)
            .convert_to(&AbapType::Date)
            .unwrap();
        assert_eq!(next.to_abap_string(), "20270110");

        let diff = next.to_i64().unwrap() - d.to_i64().unwrap();
        assert_eq!(diff, 14);
    }

    #[test]
    fn itab_copy_on_write_and_sorted_unique_key() {
        let st = Rc::new(StructType {
            name: Some("TY_FLIGHT".into()),
            fields: vec![
                StructField {
                    name: "CARRID".into(),
                    ty: AbapType::Char(3),
                },
                StructField {
                    name: "PRICE".into(),
                    ty: AbapType::Packed {
                        len: 8,
                        decimals: 2,
                    },
                },
            ],
        });
        let tt = Rc::new(TableType {
            kind: TableKind::Sorted,
            row_type: AbapType::Struct(Rc::clone(&st)),
            key_fields: vec!["CARRID".into()],
            unique: true,
            secondary_keys: Vec::new(),
        });

        let make_row = |carrid: &str, price: &str| {
            AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(&st),
                fields: vec![
                    AbapValue::Str(Rc::from(carrid))
                        .convert_to(&AbapType::Char(3))
                        .unwrap(),
                    AbapValue::Packed(PackedDecimal::parse_str(price, 8, 2).unwrap()),
                ],
            }))
        };

        let mut orig = AbapValue::initial_for(&AbapType::Table(Rc::clone(&tt)));
        if let AbapValue::Table(rc) = &mut orig {
            let tab = Rc::make_mut(rc);
            assert_eq!(
                tab.insert_by_key(make_row("UA", "550.00")).unwrap(),
                Some(1)
            );
            assert_eq!(
                tab.insert_by_key(make_row("LH", "420.50")).unwrap(),
                Some(1)
            );
            // Duplicate unique key rejected -> None (sy-subrc = 4)
            assert_eq!(tab.insert_by_key(make_row("LH", "999.00")).unwrap(), None);
        }

        // Copy-on-write assignment
        let mut copy = orig.convert_to(&AbapType::Table(Rc::clone(&tt))).unwrap();
        if let AbapValue::Table(rc) = &mut copy {
            let tab = Rc::make_mut(rc);
            assert_eq!(
                tab.insert_by_key(make_row("AA", "310.25")).unwrap(),
                Some(1)
            );
        }

        // Original stays untouched (2 sorted rows: LH, UA); copy has 3 (AA, LH, UA)
        if let (AbapValue::Table(orig_t), AbapValue::Table(copy_t)) = (&orig, &copy) {
            assert_eq!(orig_t.len(), 2);
            assert_eq!(copy_t.len(), 3);
            assert_eq!(
                copy_t
                    .get_1based(1)
                    .unwrap()
                    .field("CARRID")
                    .unwrap()
                    .to_abap_string(),
                "AA"
            );
            assert_eq!(
                copy_t
                    .get_1based(2)
                    .unwrap()
                    .field("CARRID")
                    .unwrap()
                    .to_abap_string(),
                "LH"
            );
        } else {
            panic!("expected tables");
        }
    }

    #[test]
    fn hashed_table_o1_index_and_sorted_binary_search() {
        let st = Rc::new(StructType {
            name: Some("TY_KV".into()),
            fields: vec![
                StructField {
                    name: "K".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "V".into(),
                    ty: AbapType::String,
                },
            ],
        });
        let hashed_ty = Rc::new(TableType {
            kind: TableKind::Hashed,
            row_type: AbapType::Struct(Rc::clone(&st)),
            key_fields: vec!["K".into()],
            unique: true,
            secondary_keys: Vec::new(),
        });
        let mut htab = ItabData::new(hashed_ty);
        for i in 0..2_000i32 {
            let row = AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(&st),
                fields: vec![
                    AbapValue::Int4(i),
                    AbapValue::Str(Rc::from(format!("v{i}"))),
                ],
            }));
            assert_eq!(htab.insert_by_key(row).unwrap(), Some((i + 1) as usize));
        }
        // Duplicate key rejected in O(1)
        let dup = AbapValue::Struct(Box::new(StructValue {
            ty: Rc::clone(&st),
            fields: vec![AbapValue::Int4(1_500), AbapValue::Str(Rc::from("dup"))],
        }));
        assert_eq!(htab.insert_by_key(dup).unwrap(), None);

        // O(1) lookup with Int8 probe matching Int4 key
        let (tabix, found) = htab
            .find_by_predicates(&[("K".into(), AbapValue::Int8(1_999))])
            .expect("found 1999");
        assert_eq!(tabix, 2_000);
        assert_eq!(found.field("V").unwrap().to_abap_string(), "v1999");

        // Sorted table O(log n) binary search
        let sorted_ty = Rc::new(TableType {
            kind: TableKind::Sorted,
            row_type: AbapType::Struct(Rc::clone(&st)),
            key_fields: vec!["K".into()],
            unique: true,
            secondary_keys: Vec::new(),
        });
        let mut stab = ItabData::new(sorted_ty);
        for i in (0..500i32).rev() {
            let row = AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(&st),
                fields: vec![
                    AbapValue::Int4(i),
                    AbapValue::Str(Rc::from(format!("s{i}"))),
                ],
            }));
            stab.insert_by_key(row).unwrap();
        }
        let (sidx, sfound) = stab
            .find_by_predicates(&[("K".into(), AbapValue::Int4(321))])
            .expect("found 321");
        assert_eq!(sidx, 322);
        assert_eq!(sfound.field("V").unwrap().to_abap_string(), "s321");
    }
}
