//! ABAP Cloud static & runtime type descriptors.

use std::rc::Rc;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TableKind {
    Standard,
    Sorted,
    Hashed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructField {
    /// Uppercase canonical field name (`CARRIER_ID`).
    pub name: String,
    pub ty: AbapType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructType {
    pub name: Option<String>,
    pub fields: Vec<StructField>,
}

impl StructType {
    #[must_use]
    pub fn field_index(&self, name: &str) -> Option<usize> {
        self.fields
            .iter()
            .position(|f| f.name.eq_ignore_ascii_case(name))
    }

    #[must_use]
    pub fn field_type(&self, name: &str) -> Option<&AbapType> {
        self.field_index(name).map(|i| &self.fields[i].ty)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecondaryTableKey {
    /// Uppercase canonical secondary key name (e.g. `BY_PRICE`).
    pub name: String,
    pub kind: TableKind,
    pub key_fields: Vec<String>,
    pub unique: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableType {
    pub kind: TableKind,
    pub row_type: AbapType,
    /// Empty means `DEFAULT KEY` (all non-numeric/non-table elementary fields, or whole line).
    pub key_fields: Vec<String>,
    pub unique: bool,
    #[serde(default)]
    pub secondary_keys: Vec<SecondaryTableKey>,
}

impl TableType {
    #[must_use]
    pub fn secondary_key(&self, name: &str) -> Option<&SecondaryTableKey> {
        self.secondary_keys
            .iter()
            .find(|k| k.name.eq_ignore_ascii_case(name))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GenericKind {
    Any,
    Data,
    Simple,
    Numeric,
    Clike,
    CSequence,
    XSequence,
    AnyTable,
    IndexTable,
    StandardTable,
    SortedTable,
    HashedTable,
}

impl GenericKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Data => "data",
            Self::Simple => "simple",
            Self::Numeric => "numeric",
            Self::Clike => "clike",
            Self::CSequence => "csequence",
            Self::XSequence => "xsequence",
            Self::AnyTable => "any table",
            Self::IndexTable => "index table",
            Self::StandardTable => "standard table",
            Self::SortedTable => "sorted table",
            Self::HashedTable => "hashed table",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbapType {
    /// `int1` (unsigned 8-bit integer `0..=255`)
    Int1,
    /// `int2` (signed 16-bit integer `-32768..=32767`)
    Int2,
    /// `i` (32-bit signed integer)
    Int4,
    /// `int8` (64-bit signed integer)
    Int8,
    /// `f` (IEEE-754 binary floating-point)
    Float,
    /// `decfloat16` (IEEE-754 decimal64: 16 significant digits, exp `-383..=384`)
    DecFloat16,
    /// `decfloat34` (IEEE-754 decimal128: 34 significant digits, exp `-6143..=6144`)
    DecFloat34,
    /// `p LENGTH len DECIMALS decimals` (default `len = 8, decimals = 0`)
    Packed { len: u8, decimals: u8 },
    /// `string` (variable-length character string)
    String,
    /// `c LENGTH len` (fixed-length space-padded character field)
    Char(usize),
    /// `n LENGTH len` (fixed-length zero-padded numeric text)
    Numc(usize),
    /// `d` (`YYYYMMDD`)
    Date,
    /// `t` (`HHMMSS`)
    Time,
    /// `abap_bool` (`'X'` or `' '`)
    Bool,
    /// `xstring` (variable-length byte string)
    XString,
    /// `x LENGTH len` (fixed-length right-zero-padded byte field)
    Hex(usize),
    /// Structured type (`TYPES BEGIN OF ... END OF ...`)
    Struct(Rc<StructType>),
    /// ABAP 2611+ Polymorphic Structure (`TYPES ty TYPE ANY STRUCTURE CONTAINING c1 TYPE i ...` or `ANY STRUCTURE`)
    PolymorphicStruct(Rc<StructType>),
    /// Internal table (`STANDARD` / `SORTED` / `HASHED TABLE OF ...`)
    Table(Rc<TableType>),
    /// `TYPE REF TO <class_or_interface>` (uppercase name)
    ObjRef(String),
    /// `TYPE REF TO data` or `TYPE REF TO <ty>`
    DataRef(Box<AbapType>),
    /// Symbolic reference to a named `TYPES` structure/type (breaks cycles in recursive & circular structure refs!)
    NamedDataType(String),
    /// Distinguished generic ABAP parameter / RTTI type (`NUMERIC`, `CLIKE`, `CSEQUENCE`, `XSEQUENCE`, `SIMPLE`, `DATA`, `ANY TABLE`, `INDEX TABLE`, ...)
    Generic(GenericKind),
    /// Generic `TYPE any` / untyped fallback
    Any,
}

impl AbapType {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Int1 => "int1".into(),
            Self::Int2 => "int2".into(),
            Self::Int4 => "i".into(),
            Self::Int8 => "int8".into(),
            Self::Float => "f".into(),
            Self::DecFloat16 => "decfloat16".into(),
            Self::DecFloat34 => "decfloat34".into(),
            Self::Packed { len, decimals } => format!("p({len}) DECIMALS {decimals}"),
            Self::String => "string".into(),
            Self::Char(n) => format!("c({n})"),
            Self::Numc(n) => format!("n({n})"),
            Self::Date => "d".into(),
            Self::Time => "t".into(),
            Self::Bool => "b".into(),
            Self::XString => "xstring".into(),
            Self::Hex(n) => format!("x({n})"),
            Self::Struct(s) => s.name.clone().unwrap_or_else(|| "structure".into()),
            Self::PolymorphicStruct(s) => {
                if s.fields.is_empty() {
                    "ANY STRUCTURE".into()
                } else {
                    s.name
                        .clone()
                        .unwrap_or_else(|| "ANY STRUCTURE CONTAINING ...".into())
                }
            }
            Self::Table(t) => format!("{:?} TABLE OF {}", t.kind, t.row_type.label()),
            Self::ObjRef(c) => format!("REF TO {}", c.to_ascii_lowercase()),
            Self::DataRef(inner) => format!("REF TO {}", inner.label()),
            Self::NamedDataType(n) => n.to_ascii_lowercase(),
            Self::Generic(gk) => gk.label().into(),
            Self::Any => "any".into(),
        }
    }

    #[must_use]
    pub const fn is_generic(&self) -> bool {
        matches!(self, Self::Any | Self::Generic(_))
    }

    #[must_use]
    pub const fn is_unconstrained_generic(&self) -> bool {
        matches!(
            self,
            Self::Any | Self::Generic(GenericKind::Any | GenericKind::Data)
        )
    }

    #[must_use]
    pub const fn is_numeric(&self) -> bool {
        matches!(
            self,
            Self::Int1
                | Self::Int2
                | Self::Int4
                | Self::Int8
                | Self::Float
                | Self::DecFloat16
                | Self::DecFloat34
                | Self::Packed { .. }
                | Self::Generic(GenericKind::Numeric)
        )
    }

    #[must_use]
    pub const fn is_clike(&self) -> bool {
        matches!(
            self,
            Self::String
                | Self::Char(_)
                | Self::Numc(_)
                | Self::Date
                | Self::Time
                | Self::Bool
                | Self::Generic(GenericKind::Clike | GenericKind::CSequence)
        )
    }

    #[must_use]
    pub const fn is_csequence(&self) -> bool {
        matches!(
            self,
            Self::String | Self::Char(_) | Self::Generic(GenericKind::CSequence)
        )
    }

    #[must_use]
    pub const fn is_xsequence(&self) -> bool {
        matches!(
            self,
            Self::XString | Self::Hex(_) | Self::Generic(GenericKind::XSequence)
        )
    }

    #[must_use]
    pub const fn is_simple(&self) -> bool {
        self.is_numeric()
            || self.is_clike()
            || self.is_xsequence()
            || matches!(self, Self::Generic(GenericKind::Simple))
    }

    /// ABAP 9.21 / 2611+ runtime type compatibility check (`IS COMPATIBLE WITH`, `CASE DATA TYPE OF`,
    /// `CAST`, generic method parameter checks, and `TYPE ANY STRUCTURE CONTAINING`).
    #[must_use]
    pub fn is_compatible_with(&self, expected: &Self) -> bool {
        match (self, expected) {
            (_, Self::Any | Self::Generic(GenericKind::Any | GenericKind::Data)) => true,
            (_, Self::Generic(GenericKind::Numeric)) => self.is_numeric(),
            (_, Self::Generic(GenericKind::Clike)) => self.is_clike(),
            (_, Self::Generic(GenericKind::CSequence)) => self.is_csequence(),
            (_, Self::Generic(GenericKind::XSequence)) => self.is_xsequence(),
            (_, Self::Generic(GenericKind::Simple)) => self.is_simple(),
            (actual, Self::Generic(GenericKind::AnyTable)) => matches!(
                actual,
                Self::Table(_)
                    | Self::Generic(
                        GenericKind::AnyTable
                            | GenericKind::IndexTable
                            | GenericKind::StandardTable
                            | GenericKind::SortedTable
                            | GenericKind::HashedTable
                    )
            ),
            (actual, Self::Generic(GenericKind::IndexTable)) => match actual {
                Self::Table(t) => matches!(t.kind, TableKind::Standard | TableKind::Sorted),
                Self::Generic(
                    GenericKind::IndexTable
                    | GenericKind::StandardTable
                    | GenericKind::SortedTable,
                ) => true,
                _ => false,
            },
            (actual, Self::Generic(GenericKind::StandardTable)) => match actual {
                Self::Table(t) => matches!(t.kind, TableKind::Standard),
                Self::Generic(GenericKind::StandardTable) => true,
                _ => false,
            },
            (actual, Self::Generic(GenericKind::SortedTable)) => match actual {
                Self::Table(t) => matches!(t.kind, TableKind::Sorted),
                Self::Generic(GenericKind::SortedTable) => true,
                _ => false,
            },
            (actual, Self::Generic(GenericKind::HashedTable)) => match actual {
                Self::Table(t) => matches!(t.kind, TableKind::Hashed),
                Self::Generic(GenericKind::HashedTable) => true,
                _ => false,
            },
            (Self::Struct(actual_st), Self::PolymorphicStruct(req_st))
            | (Self::PolymorphicStruct(actual_st), Self::PolymorphicStruct(req_st)) => {
                // Component order in `ANY STRUCTURE CONTAINING` is irrelevant; every required
                // component name must exist with a compatible type, and extra components are allowed!
                req_st.fields.iter().all(|rf| {
                    actual_st
                        .field_type(&rf.name)
                        .is_some_and(|actual_fty| actual_fty.is_compatible_with(&rf.ty))
                })
            }
            (Self::Struct(a), Self::Struct(b)) => {
                a.fields.len() == b.fields.len()
                    && a.fields
                        .iter()
                        .zip(&b.fields)
                        .all(|(fa, fb)| fa.name == fb.name && fa.ty.is_compatible_with(&fb.ty))
            }
            (Self::Table(actual_t), Self::Table(exp_t)) => {
                // Note: `exp_t.row_type == Self::Any` represents generic `ANY TABLE` / `SORTED TABLE` / `HASHED TABLE`!
                if exp_t.row_type == Self::Any {
                    // Generic table check: if `exp_t.unique` was flagged as generic `ANY TABLE` (`key_fields == ["__ANY_TABLE"]`)
                    if exp_t.key_fields.first().is_some_and(|k| k == "__ANY_TABLE") {
                        return true;
                    }
                    if exp_t
                        .key_fields
                        .first()
                        .is_some_and(|k| k == "__INDEX_TABLE")
                    {
                        return matches!(actual_t.kind, TableKind::Standard | TableKind::Sorted);
                    }
                    return actual_t.kind == exp_t.kind;
                }
                actual_t.kind == exp_t.kind && actual_t.row_type.is_compatible_with(&exp_t.row_type)
            }
            (Self::DataRef(a), Self::DataRef(b)) => {
                if b.is_unconstrained_generic() {
                    return true;
                }
                a.is_compatible_with(b)
            }
            (Self::NamedDataType(a), Self::NamedDataType(b)) => a.eq_ignore_ascii_case(b),
            (Self::NamedDataType(a), Self::Struct(st))
            | (Self::Struct(st), Self::NamedDataType(a)) => st
                .name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(a)),
            // Generic `c` (`Char(0)`) matches any `Char(n)`
            (Self::Char(_), Self::Char(0)) => true,
            (a, b) => a == b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_types_preserve_exact_abap_compatibility_distinctions() {
        let std_tab = AbapType::Table(Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::Int4,
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        }));
        let sorted_tab = AbapType::Table(Rc::new(TableType {
            kind: TableKind::Sorted,
            row_type: AbapType::Int4,
            key_fields: Vec::new(),
            unique: true,
            secondary_keys: Vec::new(),
        }));
        let hashed_tab = AbapType::Table(Rc::new(TableType {
            kind: TableKind::Hashed,
            row_type: AbapType::Int4,
            key_fields: Vec::new(),
            unique: true,
            secondary_keys: Vec::new(),
        }));

        // NUMERIC vs CLIKE vs CSEQUENCE vs XSEQUENCE vs SIMPLE
        assert!(AbapType::Int4.is_compatible_with(&AbapType::Generic(GenericKind::Numeric)));
        assert!(AbapType::DecFloat34.is_compatible_with(&AbapType::Generic(GenericKind::Numeric)));
        assert!(!AbapType::String.is_compatible_with(&AbapType::Generic(GenericKind::Numeric)));
        assert!(!AbapType::Int4.is_compatible_with(&AbapType::Generic(GenericKind::Clike)));

        assert!(AbapType::String.is_compatible_with(&AbapType::Generic(GenericKind::Clike)));
        assert!(AbapType::Date.is_compatible_with(&AbapType::Generic(GenericKind::Clike)));
        assert!(AbapType::String.is_compatible_with(&AbapType::Generic(GenericKind::CSequence)));
        assert!(AbapType::Char(5).is_compatible_with(&AbapType::Generic(GenericKind::CSequence)));
        assert!(!AbapType::Date.is_compatible_with(&AbapType::Generic(GenericKind::CSequence)));

        assert!(AbapType::XString.is_compatible_with(&AbapType::Generic(GenericKind::XSequence)));
        assert!(AbapType::Hex(4).is_compatible_with(&AbapType::Generic(GenericKind::XSequence)));
        assert!(!AbapType::String.is_compatible_with(&AbapType::Generic(GenericKind::XSequence)));

        assert!(AbapType::Int4.is_compatible_with(&AbapType::Generic(GenericKind::Simple)));
        assert!(AbapType::String.is_compatible_with(&AbapType::Generic(GenericKind::Simple)));
        assert!(AbapType::XString.is_compatible_with(&AbapType::Generic(GenericKind::Simple)));
        assert!(!std_tab.is_compatible_with(&AbapType::Generic(GenericKind::Simple)));

        // Generic table kinds
        assert!(std_tab.is_compatible_with(&AbapType::Generic(GenericKind::AnyTable)));
        assert!(sorted_tab.is_compatible_with(&AbapType::Generic(GenericKind::AnyTable)));
        assert!(hashed_tab.is_compatible_with(&AbapType::Generic(GenericKind::AnyTable)));
        assert!(!AbapType::Int4.is_compatible_with(&AbapType::Generic(GenericKind::AnyTable)));

        assert!(std_tab.is_compatible_with(&AbapType::Generic(GenericKind::IndexTable)));
        assert!(sorted_tab.is_compatible_with(&AbapType::Generic(GenericKind::IndexTable)));
        assert!(!hashed_tab.is_compatible_with(&AbapType::Generic(GenericKind::IndexTable)));

        assert!(std_tab.is_compatible_with(&AbapType::Generic(GenericKind::StandardTable)));
        assert!(!sorted_tab.is_compatible_with(&AbapType::Generic(GenericKind::StandardTable)));
        assert!(sorted_tab.is_compatible_with(&AbapType::Generic(GenericKind::SortedTable)));
        assert!(hashed_tab.is_compatible_with(&AbapType::Generic(GenericKind::HashedTable)));
        assert!(!std_tab.is_compatible_with(&AbapType::Generic(GenericKind::HashedTable)));
    }
}
