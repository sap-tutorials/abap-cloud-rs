//! ABAP Cloud built-in functions, PCRE regex engine, Range Table evaluator,
//! `utclong` timestamp math, `sy` system structure, and standard `cx_root` hierarchy.

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_value::{
    AbapType, AbapValue, DecFloat, DecFloatKind, ItabData, PackedDecimal, StructField, StructType,
    StructValue,
    datetime::{abap_int_to_dats, dats_to_abap_int},
    decimal::{div_round_half_away, pow10},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyState {
    pub subrc: i32,
    pub tabix: i32,
    pub index: i32,
    pub dbcnt: i32,
    #[serde(default)]
    pub fdpos: i32,
    pub datum: String,
    pub uzeit: String,
    pub mandt: String,
    pub sysid: String,
    pub uname: String,
    pub langu: String,
    #[serde(default)]
    pub msgid: String,
    #[serde(default)]
    pub msgty: String,
    #[serde(default)]
    pub msgno: String,
    #[serde(default)]
    pub msgv1: String,
    #[serde(default)]
    pub msgv2: String,
    #[serde(default)]
    pub msgv3: String,
    #[serde(default)]
    pub msgv4: String,
}

impl Default for SyState {
    fn default() -> Self {
        Self {
            subrc: 0,
            tabix: 0,
            index: 0,
            dbcnt: 0,
            fdpos: 0,
            datum: "20261227".into(),
            uzeit: "120000".into(),
            mandt: "100".into(),
            sysid: "CLD".into(),
            uname: "DEVELOPER".into(),
            langu: "E".into(),
            msgid: String::new(),
            msgty: String::new(),
            msgno: String::new(),
            msgv1: String::new(),
            msgv2: String::new(),
            msgv3: String::new(),
            msgv4: String::new(),
        }
    }
}

/// Compile-time resolved field of the ABAP `sy` / `syst` system structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyField {
    Subrc,
    Tabix,
    Index,
    Dbcnt,
    Fdpos,
    Datum,
    Uzeit,
    Mandt,
    Sysid,
    Uname,
    Langu,
    Msgid,
    Msgty,
    Msgno,
    Msgv1,
    Msgv2,
    Msgv3,
    Msgv4,
    Unknown,
}

impl SyField {
    #[must_use]
    pub fn from_name(field: &str) -> Self {
        if field.eq_ignore_ascii_case("SUBRC") {
            Self::Subrc
        } else if field.eq_ignore_ascii_case("TABIX") {
            Self::Tabix
        } else if field.eq_ignore_ascii_case("INDEX") {
            Self::Index
        } else if field.eq_ignore_ascii_case("DBCNT") {
            Self::Dbcnt
        } else if field.eq_ignore_ascii_case("FDPOS") {
            Self::Fdpos
        } else if field.eq_ignore_ascii_case("DATUM") {
            Self::Datum
        } else if field.eq_ignore_ascii_case("UZEIT") {
            Self::Uzeit
        } else if field.eq_ignore_ascii_case("MANDT") {
            Self::Mandt
        } else if field.eq_ignore_ascii_case("SYSID") {
            Self::Sysid
        } else if field.eq_ignore_ascii_case("UNAME") {
            Self::Uname
        } else if field.eq_ignore_ascii_case("LANGU") {
            Self::Langu
        } else if field.eq_ignore_ascii_case("MSGID") {
            Self::Msgid
        } else if field.eq_ignore_ascii_case("MSGTY") {
            Self::Msgty
        } else if field.eq_ignore_ascii_case("MSGNO") {
            Self::Msgno
        } else if field.eq_ignore_ascii_case("MSGV1") {
            Self::Msgv1
        } else if field.eq_ignore_ascii_case("MSGV2") {
            Self::Msgv2
        } else if field.eq_ignore_ascii_case("MSGV3") {
            Self::Msgv3
        } else if field.eq_ignore_ascii_case("MSGV4") {
            Self::Msgv4
        } else {
            Self::Unknown
        }
    }
}

impl SyState {
    #[must_use]
    #[inline]
    pub fn get_known_field(&self, field: SyField) -> AbapValue {
        match field {
            SyField::Subrc => AbapValue::Int4(self.subrc),
            SyField::Tabix => AbapValue::Int4(self.tabix),
            SyField::Index => AbapValue::Int4(self.index),
            SyField::Dbcnt => AbapValue::Int4(self.dbcnt),
            SyField::Fdpos => AbapValue::Int4(self.fdpos),
            SyField::Datum => {
                let mut d = *b"20261227";
                for (i, b) in self.datum.bytes().take(8).enumerate() {
                    d[i] = b;
                }
                AbapValue::Date(d)
            }
            SyField::Uzeit => {
                let mut t = *b"120000";
                for (i, b) in self.uzeit.bytes().take(6).enumerate() {
                    t[i] = b;
                }
                AbapValue::Time(t)
            }
            SyField::Mandt => AbapValue::Char {
                value: self.mandt.clone(),
                len: 3,
            },
            SyField::Sysid => AbapValue::Char {
                value: self.sysid.clone(),
                len: 3,
            },
            SyField::Uname => AbapValue::Char {
                value: self.uname.clone(),
                len: 12,
            },
            SyField::Langu => AbapValue::Char {
                value: self.langu.clone(),
                len: 1,
            },
            SyField::Msgid => AbapValue::Char {
                value: self.msgid.clone(),
                len: 20,
            },
            SyField::Msgty => AbapValue::Char {
                value: self.msgty.clone(),
                len: 1,
            },
            SyField::Msgno => AbapValue::Numc {
                digits: self.msgno.clone(),
                len: 3,
            },
            SyField::Msgv1 => AbapValue::Char {
                value: self.msgv1.clone(),
                len: 50,
            },
            SyField::Msgv2 => AbapValue::Char {
                value: self.msgv2.clone(),
                len: 50,
            },
            SyField::Msgv3 => AbapValue::Char {
                value: self.msgv3.clone(),
                len: 50,
            },
            SyField::Msgv4 => AbapValue::Char {
                value: self.msgv4.clone(),
                len: 50,
            },
            SyField::Unknown => AbapValue::Int4(0),
        }
    }

    pub fn set_field(&mut self, field: &str, val: &AbapValue) {
        match SyField::from_name(field) {
            SyField::Subrc => self.subrc = val.to_i64().unwrap_or(0) as i32,
            SyField::Tabix => self.tabix = val.to_i64().unwrap_or(0) as i32,
            SyField::Index => self.index = val.to_i64().unwrap_or(0) as i32,
            SyField::Dbcnt => self.dbcnt = val.to_i64().unwrap_or(0) as i32,
            SyField::Fdpos => self.fdpos = val.to_i64().unwrap_or(0) as i32,
            SyField::Msgid => self.msgid = val.to_abap_string(),
            SyField::Msgty => self.msgty = val.to_abap_string(),
            SyField::Msgno => self.msgno = val.to_abap_string(),
            SyField::Msgv1 => self.msgv1 = val.to_abap_string(),
            SyField::Msgv2 => self.msgv2 = val.to_abap_string(),
            SyField::Msgv3 => self.msgv3 = val.to_abap_string(),
            SyField::Msgv4 => self.msgv4 = val.to_abap_string(),
            _ => {}
        }
    }

    #[must_use]
    pub fn get_field(&self, field: &str) -> AbapValue {
        self.get_known_field(SyField::from_name(field))
    }

    /// Format current `sy-datum` + `sy-uzeit` as an ABAP `utclong` ISO-8601 timestamp
    /// (`YYYY-MM-DDTHH:MM:SS.0000000`).
    #[must_use]
    pub fn format_utclong(&self) -> String {
        let d =
            if self.datum.len() >= 8 && self.datum.as_bytes()[..8].iter().all(u8::is_ascii_digit) {
                &self.datum[..8]
            } else {
                "20261227"
            };
        let t =
            if self.uzeit.len() >= 6 && self.uzeit.as_bytes()[..6].iter().all(u8::is_ascii_digit) {
                &self.uzeit[..6]
            } else {
                "120000"
            };
        format!(
            "{}-{}-{}T{}:{}:{}.0000000",
            &d[0..4],
            &d[4..6],
            &d[6..8],
            &t[0..2],
            &t[2..4],
            &t[4..6]
        )
    }

    #[must_use]
    pub fn to_struct_value(&self) -> AbapValue {
        let st = Rc::new(StructType {
            name: Some("SYST".into()),
            fields: vec![
                StructField {
                    name: "SUBRC".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "TABIX".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "INDEX".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "DATUM".into(),
                    ty: AbapType::Date,
                },
            ],
        });
        AbapValue::Struct(Box::new(StructValue {
            ty: st,
            fields: vec![
                self.get_field("SUBRC"),
                self.get_field("TABIX"),
                self.get_field("INDEX"),
                self.get_field("DATUM"),
            ],
        }))
    }
}

/// Built-in parent class lookup for standard `CX_*` exceptions.
#[must_use]
pub fn std_exception_superclass(cls_upper: &str) -> Option<&'static str> {
    match cls_upper {
        "CX_ROOT" => None,
        "CX_STATIC_CHECK" | "CX_DYNAMIC_CHECK" | "CX_NO_CHECK" => Some("CX_ROOT"),
        "CX_WEB_HTTP_CLIENT_ERROR" | "CX_HTTP_DEST_PROVIDER_ERROR" => Some("CX_STATIC_CHECK"),
        s if s.starts_with("CX_SY_") => Some("CX_DYNAMIC_CHECK"),
        s if s.starts_with("CX_") => Some("CX_ROOT"),
        _ => None,
    }
}

/// Evaluate SAP Range Table membership (`val IN lr_range`).
///
/// Follows exact ABAP selection-table semantics:
/// - Empty range table => `true` (unrestricted).
/// - `(no 'I' rows OR any 'I' row matches) AND NOT (any 'E' row matches)`.
#[must_use]
pub fn eval_in_range_table(val: &AbapValue, range_tab: &ItabData) -> bool {
    if range_tab.is_empty() {
        return true;
    }
    let mut has_include = false;
    let mut matched_include = false;

    for row in &range_tab.rows {
        let sign = row.field("SIGN").map_or_else(
            || "I".to_string(),
            |v| v.to_abap_string().trim().to_ascii_uppercase(),
        );
        let opt = row.field("OPTION").map_or_else(
            || "EQ".to_string(),
            |v| v.to_abap_string().trim().to_ascii_uppercase(),
        );
        let low = row
            .field("LOW")
            .cloned()
            .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
        let high = row
            .field("HIGH")
            .cloned()
            .unwrap_or_else(|| AbapValue::Str(Rc::from("")));

        let cond = match opt.as_str() {
            "" | "EQ" => val.abap_eq(&low),
            "NE" => !val.abap_eq(&low),
            "BT" => val.abap_cmp(&low).is_ge() && val.abap_cmp(&high).is_le(),
            "NB" => val.abap_cmp(&low).is_lt() || val.abap_cmp(&high).is_gt(),
            "CP" => val.covers_pattern(&low),
            "NP" => !val.covers_pattern(&low),
            "LT" => val.abap_cmp(&low).is_lt(),
            "LE" => val.abap_cmp(&low).is_le(),
            "GT" => val.abap_cmp(&low).is_gt(),
            "GE" => val.abap_cmp(&low).is_ge(),
            _ => false,
        };

        if sign == "E" {
            if cond {
                return false;
            }
        } else {
            has_include = true;
            if cond {
                matched_include = true;
            }
        }
    }

    !has_include || matched_include
}

/// Evaluate pure built-in ABAP functions (`lines`, `strlen`, `matches`, `segment`, `round`, `utclong_*`, etc.).
pub fn eval_pure_builtin(
    name: &str,
    named_args: &[(Option<String>, AbapValue)],
    sy: &SyState,
) -> Result<AbapValue, String> {
    let arg_names: Vec<Option<String>> = named_args.iter().map(|(k, _)| k.clone()).collect();
    let arg_vals: Vec<AbapValue> = named_args.iter().map(|(_, v)| v.clone()).collect();
    eval_pure_builtin_parts(name, &arg_names, &arg_vals, sy)
}

/// Zero-allocation slice-based entry point for VM stack bytecode `Op::CallBuiltin`.
pub fn eval_pure_builtin_parts(
    name: &str,
    arg_names: &[Option<String>],
    arg_vals: &[AbapValue],
    sy: &SyState,
) -> Result<AbapValue, String> {
    debug_assert_eq!(arg_names.len(), arg_vals.len());

    let first_ref = || arg_vals.first();
    let first = || {
        arg_vals
            .first()
            .cloned()
            .unwrap_or_else(|| AbapValue::Str(Rc::from("")))
    };
    let get_arg = |key: &str| -> Option<&AbapValue> {
        arg_names
            .iter()
            .zip(arg_vals)
            .find(|(k, _)| k.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(key)))
            .map(|(_, v)| v)
            .or_else(|| {
                if key.eq_ignore_ascii_case("VAL") && arg_vals.len() == 1 && arg_names[0].is_none()
                {
                    Some(&arg_vals[0])
                } else {
                    None
                }
            })
    };
    let is_case_insensitive = || -> bool {
        get_arg("CASE").is_some_and(|v| match v {
            AbapValue::Bool(b) => !*b,
            other => other.to_abap_string().trim().is_empty(),
        })
    };

    match name {
        "LINES" => match first_ref() {
            Some(AbapValue::Table(t)) => Ok(AbapValue::Int4(t.len() as i32)),
            _ => Ok(AbapValue::Int4(0)),
        },
        "XSTRLEN" => match get_arg("VAL").or_else(first_ref) {
            Some(AbapValue::XString(bytes)) => Ok(AbapValue::Int4(bytes.len() as i32)),
            Some(other) => Ok(AbapValue::Int4((other.to_abap_string().len() / 2) as i32)),
            None => Ok(AbapValue::Int4(0)),
        },
        "STRLEN" => {
            let len = match get_arg("VAL").or_else(first_ref) {
                Some(AbapValue::Str(s)) => {
                    if s.is_ascii() {
                        s.len()
                    } else {
                        s.chars().count()
                    }
                }
                Some(AbapValue::Char { value, .. }) => {
                    let trimmed = value.trim_end_matches(' ');
                    if trimmed.is_ascii() {
                        trimmed.len()
                    } else {
                        trimmed.chars().count()
                    }
                }
                Some(other) => other.to_abap_string().chars().count(),
                None => 0,
            };
            Ok(AbapValue::Int4(len as i32))
        }
        "NUMOFCHAR" => {
            let v = get_arg("VAL").cloned().unwrap_or_else(first);
            let len = v.to_abap_string().trim_end_matches(' ').chars().count();
            Ok(AbapValue::Int4(len as i32))
        }
        "CHARLEN" => {
            let len = match get_arg("VAL").or_else(first_ref) {
                Some(AbapValue::Str(s)) => s.chars().next().map_or(0, |c| c.len_utf16() as i32),
                Some(AbapValue::Char { value, len }) => {
                    if *len == 0 {
                        0
                    } else {
                        value.chars().next().map_or(1, |c| c.len_utf16() as i32)
                    }
                }
                Some(other) => other
                    .to_abap_string()
                    .chars()
                    .next()
                    .map_or(0, |c| c.len_utf16() as i32),
                None => 0,
            };
            Ok(AbapValue::Int4(len))
        }
        "DBMAXLEN" => {
            let max_len = match get_arg("VAL").or_else(first_ref) {
                Some(AbapValue::Char { len, .. } | AbapValue::Numc { len, .. }) => *len as i32,
                Some(AbapValue::Date(_)) => 8,
                Some(AbapValue::Time(_)) => 6,
                Some(AbapValue::Bool(_)) => 1,
                Some(AbapValue::Str(_)) | None => 0,
                Some(_) => 0,
            };
            Ok(AbapValue::Int4(max_len))
        }
        "TO_UPPER" => {
            let s = match get_arg("VAL").or_else(first_ref) {
                Some(AbapValue::Str(raw)) => raw.to_uppercase(),
                Some(other) => other.to_abap_string().to_uppercase(),
                None => String::new(),
            };
            Ok(AbapValue::Str(Rc::from(s)))
        }
        "TO_LOWER" => {
            let s = match get_arg("VAL").or_else(first_ref) {
                Some(AbapValue::Str(raw)) => raw.to_lowercase(),
                Some(other) => other.to_abap_string().to_lowercase(),
                None => String::new(),
            };
            Ok(AbapValue::Str(Rc::from(s)))
        }
        "TO_MIXED" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let sep = get_arg("SEP").map_or_else(|| "_".to_string(), AbapValue::to_abap_string);
            let upper_first = get_arg("CASE")
                .is_some_and(|v| v.to_abap_string().starts_with(|c: char| c.is_uppercase()));
            let sep_ch = sep.chars().next().unwrap_or('_');
            let mut out = String::with_capacity(s.len());
            let mut cap_next = upper_first;
            let mut first_emitted = false;
            for ch in s.chars() {
                if ch == sep_ch {
                    if first_emitted {
                        cap_next = true;
                    }
                } else if !first_emitted {
                    first_emitted = true;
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
            }
            Ok(AbapValue::Str(Rc::from(out)))
        }
        "FROM_MIXED" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let sep = get_arg("SEP").map_or_else(|| "_".to_string(), AbapValue::to_abap_string);
            let lower_out = get_arg("CASE")
                .is_some_and(|v| v.to_abap_string().starts_with(|c: char| c.is_lowercase()));
            let mut out = String::with_capacity(s.len() + 4);
            for (idx, ch) in s.chars().enumerate() {
                if idx > 0 && ch.is_uppercase() {
                    out.push_str(&sep);
                }
                if lower_out {
                    out.extend(ch.to_lowercase());
                } else {
                    out.extend(ch.to_uppercase());
                }
            }
            Ok(AbapValue::Str(Rc::from(out)))
        }
        "REVERSE" => {
            let s: String = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string()
                .chars()
                .rev()
                .collect();
            Ok(AbapValue::Str(Rc::from(s)))
        }
        "CONDENSE" => {
            let val = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let from = get_arg("FROM").map_or_else(|| " ".to_string(), AbapValue::to_abap_string);
            let to = get_arg("TO").map_or_else(|| " ".to_string(), AbapValue::to_abap_string);
            let trimmed = val.trim();
            let collapsed = if to.is_empty() && !from.is_empty() {
                trimmed.replace(&from, "")
            } else {
                trimmed.split_whitespace().collect::<Vec<_>>().join(&to)
            };
            Ok(AbapValue::Str(Rc::from(collapsed)))
        }
        "SEGMENT" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let sep = get_arg("SEP")
                .or_else(|| get_arg("SPACE"))
                .map_or_else(|| " ".to_string(), AbapValue::to_abap_string);
            let idx = get_arg("INDEX").and_then(|v| v.to_i64().ok()).unwrap_or(1);
            let parts: Vec<&str> = if sep.is_empty() {
                vec![s.as_str()]
            } else {
                s.split(&sep).collect()
            };
            if idx == 0 {
                return Err("SEGMENT index cannot be 0".into());
            }
            let pos_opt = if idx > 0 {
                parts.get((idx - 1) as usize).copied()
            } else {
                let rev_idx = idx.unsigned_abs() as usize;
                if rev_idx <= parts.len() {
                    Some(parts[parts.len() - rev_idx])
                } else {
                    None
                }
            };
            let Some(seg) = pos_opt else {
                return Err(format!("CX_SY_STRG_PAR_VAL: segment {idx} out of range"));
            };
            Ok(AbapValue::Str(Rc::from(seg)))
        }
        "SHIFT_LEFT" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let chars: Vec<char> = s.chars().collect();
            if let Some(circ) = get_arg("CIRCULAR").and_then(|v| v.to_i64().ok()) {
                if chars.is_empty() {
                    return Ok(AbapValue::Str(Rc::from("")));
                }
                let k = (circ.rem_euclid(chars.len() as i64)) as usize;
                let rotated: String = chars[k..].iter().chain(&chars[..k]).collect();
                return Ok(AbapValue::Str(Rc::from(rotated)));
            }
            if let Some(places) = get_arg("PLACES").and_then(|v| v.to_i64().ok()) {
                let k = (places.max(0) as usize).min(chars.len());
                let res: String = chars[k..].iter().collect();
                return Ok(AbapValue::Str(Rc::from(res)));
            }
            let sub = get_arg("SUB").map_or_else(|| " ".to_string(), AbapValue::to_abap_string);
            let mut cur = s.as_str();
            while !sub.is_empty() && cur.starts_with(&sub) {
                cur = &cur[sub.len()..];
            }
            Ok(AbapValue::Str(Rc::from(cur)))
        }
        "SHIFT_RIGHT" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let chars: Vec<char> = s.chars().collect();
            if let Some(circ) = get_arg("CIRCULAR").and_then(|v| v.to_i64().ok()) {
                if chars.is_empty() {
                    return Ok(AbapValue::Str(Rc::from("")));
                }
                let k = (circ.rem_euclid(chars.len() as i64)) as usize;
                let split = chars.len() - k;
                let rotated: String = chars[split..].iter().chain(&chars[..split]).collect();
                return Ok(AbapValue::Str(Rc::from(rotated)));
            }
            if let Some(places) = get_arg("PLACES").and_then(|v| v.to_i64().ok()) {
                let k = (places.max(0) as usize).min(chars.len());
                let res: String = chars[..chars.len() - k].iter().collect();
                return Ok(AbapValue::Str(Rc::from(res)));
            }
            let sub = get_arg("SUB").map_or_else(|| " ".to_string(), AbapValue::to_abap_string);
            let mut cur = s.as_str();
            while !sub.is_empty() && cur.ends_with(&sub) {
                cur = &cur[..cur.len() - sub.len()];
            }
            Ok(AbapValue::Str(Rc::from(cur)))
        }
        "SUBSTRING" => {
            let s: Vec<char> = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string()
                .chars()
                .collect();
            let off = get_arg("OFF")
                .and_then(|v| v.to_i64().ok())
                .unwrap_or(0)
                .max(0) as usize;
            let len = get_arg("LEN")
                .and_then(|v| v.to_i64().ok())
                .map_or(s.len().saturating_sub(off), |n| n.max(0) as usize);
            let end = (off + len).min(s.len());
            let sub: String = if off <= s.len() {
                s[off..end].iter().collect()
            } else {
                String::new()
            };
            Ok(AbapValue::Str(Rc::from(sub)))
        }
        "SUBSTRING_BEFORE" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            if let Some(pat) = get_arg("PCRE").or_else(|| get_arg("REGEX")) {
                let re = MiniRegex::compile(&pat.to_abap_string(), is_case_insensitive())?;
                if let Some(m) = re.find(&s) {
                    let chars: Vec<char> = s.chars().collect();
                    let res: String = chars[..m.start_char].iter().collect();
                    return Ok(AbapValue::Str(Rc::from(res)));
                }
                return Ok(AbapValue::Str(Rc::from("")));
            }
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            let res = s.split_once(&sub).map_or("", |(before, _)| before);
            Ok(AbapValue::Str(Rc::from(res)))
        }
        "SUBSTRING_AFTER" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            if let Some(pat) = get_arg("PCRE").or_else(|| get_arg("REGEX")) {
                let re = MiniRegex::compile(&pat.to_abap_string(), is_case_insensitive())?;
                if let Some(m) = re.find(&s) {
                    let chars: Vec<char> = s.chars().collect();
                    let res: String = chars[m.end_char..].iter().collect();
                    return Ok(AbapValue::Str(Rc::from(res)));
                }
                return Ok(AbapValue::Str(Rc::from("")));
            }
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            let res = s.split_once(&sub).map_or("", |(_, after)| after);
            Ok(AbapValue::Str(Rc::from(res)))
        }
        "SUBSTRING_FROM" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let occ = get_arg("OCC").and_then(|v| v.to_i64().ok()).unwrap_or(1);
            let res_len = get_arg("LEN").and_then(|v| v.to_i64().ok());
            let chars: Vec<char> = s.chars().collect();
            let matches = find_all_sub_or_regex(
                &s,
                &chars,
                get_arg("PCRE").or_else(|| get_arg("REGEX")),
                get_arg("SUB"),
                None,
                None,
                is_case_insensitive(),
            )?;
            let Some(idx) = select_occ_index(matches.len(), occ)? else {
                return Ok(AbapValue::Str(Rc::from("")));
            };
            let (start_c, _) = matches[idx];
            let end_c = res_len.map_or(chars.len(), |l| {
                (start_c + l.max(0) as usize).min(chars.len())
            });
            let res: String = chars[start_c..end_c].iter().collect();
            Ok(AbapValue::Str(Rc::from(res)))
        }
        "SUBSTRING_TO" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let occ = get_arg("OCC").and_then(|v| v.to_i64().ok()).unwrap_or(1);
            let res_len = get_arg("LEN").and_then(|v| v.to_i64().ok());
            let chars: Vec<char> = s.chars().collect();
            let matches = find_all_sub_or_regex(
                &s,
                &chars,
                get_arg("PCRE").or_else(|| get_arg("REGEX")),
                get_arg("SUB"),
                None,
                None,
                is_case_insensitive(),
            )?;
            let Some(idx) = select_occ_index(matches.len(), occ)? else {
                return Ok(AbapValue::Str(Rc::from("")));
            };
            let (_, end_c) = matches[idx];
            let start_c = res_len.map_or(0, |l| end_c.saturating_sub(l.max(0) as usize));
            let res: String = chars[start_c..end_c].iter().collect();
            Ok(AbapValue::Str(Rc::from(res)))
        }
        "CHAR_OFF" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let add = get_arg("ADD").and_then(|v| v.to_i64().ok()).unwrap_or(0);
            let off = get_arg("OFF").and_then(|v| v.to_i64().ok()).unwrap_or(0);
            if off < 0 {
                return Ok(AbapValue::Int4(-1));
            }
            let mut u16_offsets = Vec::new();
            let mut cur_u16 = 0usize;
            for ch in s.chars() {
                u16_offsets.push(cur_u16);
                cur_u16 += ch.len_utf16();
            }
            let off_u = off as usize;
            let Some(char_idx) = u16_offsets.iter().position(|&o| o == off_u) else {
                return Ok(AbapValue::Int4(-1));
            };
            let target_idx = char_idx as i64 + add;
            if target_idx < 0 || target_idx >= u16_offsets.len() as i64 {
                Ok(AbapValue::Int4(-1))
            } else {
                Ok(AbapValue::Int4(u16_offsets[target_idx as usize] as i32))
            }
        }
        "REPLACE" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let with = get_arg("WITH").map_or_else(String::new, AbapValue::to_abap_string);
            let occ = get_arg("OCC").and_then(|v| v.to_i64().ok()).unwrap_or(1);
            if let Some(pat) = get_arg("PCRE").or_else(|| get_arg("REGEX")) {
                let re = MiniRegex::compile(&pat.to_abap_string(), is_case_insensitive())?;
                let res = re.replace(&s, &with, occ);
                return Ok(AbapValue::Str(Rc::from(res)));
            }
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            let res = if occ == 0 {
                s.replace(&sub, &with)
            } else {
                s.replacen(&sub, &with, occ.unsigned_abs() as usize)
            };
            Ok(AbapValue::Str(Rc::from(res)))
        }
        "REPEAT" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let occ = get_arg("OCC")
                .and_then(|v| v.to_i64().ok())
                .unwrap_or(0)
                .clamp(0, 100_000) as usize;
            Ok(AbapValue::Str(Rc::from(s.repeat(occ))))
        }
        "CONCAT_LINES_OF" => {
            let tab = get_arg("TABLE").cloned().unwrap_or_else(first);
            let sep = get_arg("SEP").map_or_else(String::new, AbapValue::to_abap_string);
            if let AbapValue::Table(t) = tab {
                let joined = t
                    .rows
                    .iter()
                    .map(AbapValue::to_abap_string)
                    .collect::<Vec<_>>()
                    .join(&sep);
                Ok(AbapValue::Str(Rc::from(joined)))
            } else {
                Ok(AbapValue::Str(Rc::from("")))
            }
        }
        "MATCHES" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let pat = get_arg("PCRE")
                .or_else(|| get_arg("REGEX"))
                .map_or_else(String::new, AbapValue::to_abap_string);
            let re = MiniRegex::compile(&pat, is_case_insensitive())?;
            Ok(AbapValue::Bool(re.is_full_match(&s)))
        }
        "MATCH" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let pat = get_arg("PCRE")
                .or_else(|| get_arg("REGEX"))
                .map_or_else(String::new, AbapValue::to_abap_string);
            let occ = get_arg("OCC")
                .and_then(|v| v.to_i64().ok())
                .unwrap_or(1)
                .max(1) as usize;
            let re = MiniRegex::compile(&pat, is_case_insensitive())?;
            let all = re.find_all(&s);
            if let Some(m) = all.get(occ - 1) {
                let chars: Vec<char> = s.chars().collect();
                let res: String = chars[m.start_char..m.end_char].iter().collect();
                Ok(AbapValue::Str(Rc::from(res)))
            } else {
                Ok(AbapValue::Str(Rc::from("")))
            }
        }
        "CONTAINS" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            if let Some(pat) = get_arg("PCRE").or_else(|| get_arg("REGEX")) {
                let re = MiniRegex::compile(&pat.to_abap_string(), is_case_insensitive())?;
                return Ok(AbapValue::Bool(re.find(&s).is_some()));
            }
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            Ok(AbapValue::Bool(s.contains(&sub)))
        }
        "CONTAINS_ANY_OF" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            Ok(AbapValue::Bool(s.chars().any(|c| sub.contains(c))))
        }
        "CONTAINS_ANY_NOT_OF" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            Ok(AbapValue::Bool(s.chars().any(|c| !sub.contains(c))))
        }
        "FIND" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            if let Some(pat) = get_arg("PCRE").or_else(|| get_arg("REGEX")) {
                let occ = get_arg("OCC")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1)
                    .max(1) as usize;
                let re = MiniRegex::compile(&pat.to_abap_string(), is_case_insensitive())?;
                let all = re.find_all(&s);
                let pos = all.get(occ - 1).map_or(-1, |m| m.start_char as i32);
                return Ok(AbapValue::Int4(pos));
            }
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            let pos = s
                .find(&sub)
                .map_or(-1, |byte_idx| s[..byte_idx].chars().count() as i32);
            Ok(AbapValue::Int4(pos))
        }
        "FIND_ANY_OF" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            let off = get_arg("OFF").and_then(|v| v.to_i64().ok());
            let len = get_arg("LEN").and_then(|v| v.to_i64().ok());
            let occ = get_arg("OCC").and_then(|v| v.to_i64().ok()).unwrap_or(1);
            let chars: Vec<char> = s.chars().collect();
            let (start_off, end_off) = subarea_bounds(chars.len(), off, len);
            let hits: Vec<usize> = (start_off..end_off)
                .filter(|&i| sub.contains(chars[i]))
                .collect();
            let pos = select_occ_index(hits.len(), occ)?.map_or(-1, |idx| hits[idx] as i32);
            Ok(AbapValue::Int4(pos))
        }
        "FIND_ANY_NOT_OF" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            let off = get_arg("OFF").and_then(|v| v.to_i64().ok());
            let len = get_arg("LEN").and_then(|v| v.to_i64().ok());
            let occ = get_arg("OCC").and_then(|v| v.to_i64().ok()).unwrap_or(1);
            let chars: Vec<char> = s.chars().collect();
            let (start_off, end_off) = subarea_bounds(chars.len(), off, len);
            let hits: Vec<usize> = (start_off..end_off)
                .filter(|&i| !sub.contains(chars[i]))
                .collect();
            let pos = select_occ_index(hits.len(), occ)?.map_or(-1, |idx| hits[idx] as i32);
            Ok(AbapValue::Int4(pos))
        }
        "FIND_END" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let off = get_arg("OFF").and_then(|v| v.to_i64().ok());
            let len = get_arg("LEN").and_then(|v| v.to_i64().ok());
            let occ = get_arg("OCC").and_then(|v| v.to_i64().ok()).unwrap_or(1);
            let chars: Vec<char> = s.chars().collect();
            let matches = find_all_sub_or_regex(
                &s,
                &chars,
                get_arg("PCRE").or_else(|| get_arg("REGEX")),
                get_arg("SUB"),
                off,
                len,
                is_case_insensitive(),
            )?;
            let pos = select_occ_index(matches.len(), occ)?.map_or(-1, |idx| matches[idx].1 as i32);
            Ok(AbapValue::Int4(pos))
        }
        "COUNT" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            if let Some(pat) = get_arg("PCRE").or_else(|| get_arg("REGEX")) {
                let re = MiniRegex::compile(&pat.to_abap_string(), is_case_insensitive())?;
                return Ok(AbapValue::Int4(re.find_all(&s).len() as i32));
            }
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            let c = if sub.is_empty() {
                0
            } else {
                s.matches(&sub).count() as i32
            };
            Ok(AbapValue::Int4(c))
        }
        "COUNT_ANY_OF" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            let off = get_arg("OFF").and_then(|v| v.to_i64().ok());
            let len = get_arg("LEN").and_then(|v| v.to_i64().ok());
            let chars: Vec<char> = s.chars().collect();
            let (start_off, end_off) = subarea_bounds(chars.len(), off, len);
            let c = (start_off..end_off)
                .filter(|&i| sub.contains(chars[i]))
                .count() as i32;
            Ok(AbapValue::Int4(c))
        }
        "COUNT_ANY_NOT_OF" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let sub = get_arg("SUB").map_or_else(String::new, AbapValue::to_abap_string);
            let off = get_arg("OFF").and_then(|v| v.to_i64().ok());
            let len = get_arg("LEN").and_then(|v| v.to_i64().ok());
            let chars: Vec<char> = s.chars().collect();
            let (start_off, end_off) = subarea_bounds(chars.len(), off, len);
            let c = (start_off..end_off)
                .filter(|&i| !sub.contains(chars[i]))
                .count() as i32;
            Ok(AbapValue::Int4(c))
        }
        "DISTANCE" => {
            let a: Vec<char> = get_arg("VAL1")
                .map_or_else(String::new, AbapValue::to_abap_string)
                .chars()
                .collect();
            let b: Vec<char> = get_arg("VAL2")
                .map_or_else(String::new, AbapValue::to_abap_string)
                .chars()
                .collect();
            Ok(AbapValue::Int4(levenshtein(&a, &b) as i32))
        }
        "ESCAPE" => {
            let s = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let fmt_code = get_arg("FORMAT").and_then(|v| v.to_i64().ok()).unwrap_or(4); // default `CL_ABAP_FORMAT=>E_HTML_TEXT` (4)
            let escaped = match fmt_code {
                // `CL_ABAP_FORMAT=>E_URL` (12)
                12 => {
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
                // `CL_ABAP_FORMAT=>E_JSON_STRING` (24)
                24 => s
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
                    .replace('\r', "\\r")
                    .replace('\t', "\\t"),
                // `CL_ABAP_FORMAT=>E_REGEX_EQ` (32)
                32 => {
                    let mut out = String::with_capacity(s.len());
                    for ch in s.chars() {
                        if matches!(
                            ch,
                            '\\' | '.'
                                | '+'
                                | '*'
                                | '?'
                                | '('
                                | ')'
                                | '['
                                | ']'
                                | '{'
                                | '}'
                                | '^'
                                | '$'
                                | '|'
                        ) {
                            out.push('\\');
                        }
                        out.push(ch);
                    }
                    out
                }
                // HTML / XML text & attributes (`E_XML_TEXT=0`, `E_XML_ATTR=1`, `E_HTML_TEXT=4`, `E_HTML_ATTR=5`)
                _ => s
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('"', "&quot;"),
            };
            Ok(AbapValue::Str(Rc::from(escaped)))
        }
        "ABS" => match get_arg("VAL").or_else(first_ref) {
            Some(AbapValue::Int4(n)) => Ok(AbapValue::Int4(n.abs())),
            Some(AbapValue::Int8(n)) => Ok(AbapValue::Int8(n.abs())),
            Some(AbapValue::Float(n)) => Ok(AbapValue::Float(n.abs())),
            Some(AbapValue::DecFloat(d)) => Ok(AbapValue::DecFloat(d.abs())),
            Some(AbapValue::Packed(p)) => {
                let mut cp = *p;
                cp.raw = cp.raw.abs();
                Ok(AbapValue::Packed(cp))
            }
            Some(other) => Ok(AbapValue::Int8(other.to_i64().unwrap_or(0).abs())),
            None => Ok(AbapValue::Int4(0)),
        },
        "SIGN" => {
            let v = get_arg("VAL").cloned().unwrap_or_else(first);
            let s = match v {
                AbapValue::DecFloat(d) => d.coeff.signum() as i32,
                _ => {
                    let f = v.to_f64().unwrap_or(0.0);
                    if f > 0.0 {
                        1
                    } else if f < 0.0 {
                        -1
                    } else {
                        0
                    }
                }
            };
            Ok(AbapValue::Int4(s))
        }
        "CEIL" => match get_arg("VAL").or_else(first_ref) {
            Some(AbapValue::DecFloat(d)) => {
                Ok(AbapValue::DecFloat(d.ceil().map_err(|e| e.to_string())?))
            }
            _ => {
                let f = get_arg("VAL")
                    .cloned()
                    .unwrap_or_else(first)
                    .to_f64()
                    .unwrap_or(0.0);
                Ok(AbapValue::Int8(f.ceil() as i64))
            }
        },
        "FLOOR" => match get_arg("VAL").or_else(first_ref) {
            Some(AbapValue::DecFloat(d)) => {
                Ok(AbapValue::DecFloat(d.floor().map_err(|e| e.to_string())?))
            }
            _ => {
                let f = get_arg("VAL")
                    .cloned()
                    .unwrap_or_else(first)
                    .to_f64()
                    .unwrap_or(0.0);
                Ok(AbapValue::Int8(f.floor() as i64))
            }
        },
        "TRUNC" => match get_arg("VAL").or_else(first_ref) {
            Some(AbapValue::DecFloat(d)) => Ok(AbapValue::DecFloat(d.trunc())),
            _ => {
                let f = get_arg("VAL")
                    .cloned()
                    .unwrap_or_else(first)
                    .to_f64()
                    .unwrap_or(0.0);
                Ok(AbapValue::Int8(f.trunc() as i64))
            }
        },
        "FRAC" => match get_arg("VAL").or_else(first_ref) {
            Some(AbapValue::DecFloat(d)) => {
                Ok(AbapValue::DecFloat(d.frac().map_err(|e| e.to_string())?))
            }
            _ => {
                let f = get_arg("VAL")
                    .cloned()
                    .unwrap_or_else(first)
                    .to_f64()
                    .unwrap_or(0.0);
                Ok(AbapValue::Float(f.fract()))
            }
        },
        "SQRT" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            if f < 0.0 {
                return Err("CX_SY_ARG_OUT_OF_DOMAIN: SQRT argument must be >= 0".into());
            }
            Ok(AbapValue::Float(f.sqrt()))
        }
        "SIN" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            Ok(AbapValue::Float(f.sin()))
        }
        "COS" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            Ok(AbapValue::Float(f.cos()))
        }
        "TAN" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            Ok(AbapValue::Float(f.tan()))
        }
        "ASIN" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            if !(-1.0..=1.0).contains(&f) {
                return Err("CX_SY_ARG_OUT_OF_DOMAIN: ASIN argument out of range [-1, 1]".into());
            }
            Ok(AbapValue::Float(f.asin()))
        }
        "ACOS" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            if !(-1.0..=1.0).contains(&f) {
                return Err("CX_SY_ARG_OUT_OF_DOMAIN: ACOS argument out of range [-1, 1]".into());
            }
            Ok(AbapValue::Float(f.acos()))
        }
        "ATAN" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            Ok(AbapValue::Float(f.atan()))
        }
        "EXP" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            Ok(AbapValue::Float(f.exp()))
        }
        "LOG" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            if f <= 0.0 {
                return Err("CX_SY_ARG_OUT_OF_DOMAIN: LOG argument must be > 0".into());
            }
            Ok(AbapValue::Float(f.ln()))
        }
        "LOG10" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            if f <= 0.0 {
                return Err("CX_SY_ARG_OUT_OF_DOMAIN: LOG10 argument must be > 0".into());
            }
            Ok(AbapValue::Float(f.log10()))
        }
        "COSH" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            Ok(AbapValue::Float(f.cosh()))
        }
        "SINH" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            Ok(AbapValue::Float(f.sinh()))
        }
        "TANH" => {
            let f = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_f64()
                .unwrap_or(0.0);
            Ok(AbapValue::Float(f.tanh()))
        }
        "IPOW" => {
            let base = get_arg("BASE").and_then(|v| v.to_i64().ok()).unwrap_or(0);
            let exp = get_arg("EXP").and_then(|v| v.to_i64().ok()).unwrap_or(0);
            if exp < 0 {
                Ok(AbapValue::Int8(0))
            } else {
                Ok(AbapValue::Int8(base.saturating_pow(exp as u32)))
            }
        }
        "ROUND" => {
            let val = get_arg("VAL").cloned().unwrap_or_else(first);
            let dec_raw = get_arg("DEC").and_then(|v| v.to_i64().ok()).unwrap_or(0);
            // Official `CL_ABAP_MATH=>ROUND_*` constants:
            // ROUND_UP = 0, ROUND_HALF_UP = 1 (default), ROUND_HALF_EVEN = 2,
            // ROUND_HALF_DOWN = 3, ROUND_DOWN = 4, ROUND_CEILING = 5, ROUND_FLOOR = 6
            let mode = get_arg("MODE").and_then(|v| v.to_i64().ok()).unwrap_or(1);
            if let AbapValue::DecFloat(d) = val {
                let r = rescale_decfloat(d, Some(dec_raw as i32), None, mode)?;
                return Ok(AbapValue::DecFloat(r));
            }
            let dec = dec_raw.clamp(0, 14) as u8;
            let pd = val.to_packed(16, 14).map_err(|e| e.to_string())?;
            let rounded = pd.rescale(16, dec).map_err(|e| e.to_string())?;
            let _ = (div_round_half_away, pow10, PackedDecimal::zero);
            Ok(AbapValue::Packed(rounded))
        }
        "RESCALE" => {
            let val = get_arg("VAL").cloned().unwrap_or_else(first);
            let dec = get_arg("DEC")
                .and_then(|v| v.to_i64().ok())
                .map(|n| n as i32);
            let prec = get_arg("PREC")
                .and_then(|v| v.to_i64().ok())
                .map(|n| n.max(0) as u32);
            // Official ABAP `rescale` default rounding mode is `ROUND_HALF_EVEN` (2).
            let mode = get_arg("MODE").and_then(|v| v.to_i64().ok()).unwrap_or(2);
            let df = match val {
                AbapValue::DecFloat(d) => d,
                AbapValue::Packed(p) => {
                    DecFloat::from_packed(p, DecFloatKind::DecFloat34).map_err(|e| e.to_string())?
                }
                AbapValue::Int4(n) => DecFloat::from_i64(i64::from(n), DecFloatKind::DecFloat34)
                    .map_err(|e| e.to_string())?,
                AbapValue::Int8(n) => {
                    DecFloat::from_i64(n, DecFloatKind::DecFloat34).map_err(|e| e.to_string())?
                }
                AbapValue::Float(f) => {
                    DecFloat::from_f64(f, DecFloatKind::DecFloat34).map_err(|e| e.to_string())?
                }
                other => DecFloat::parse_str(&other.to_abap_string(), DecFloatKind::DecFloat34)
                    .map_err(|e| e.to_string())?,
            };
            let res = rescale_decfloat(df, dec, prec, mode)?;
            Ok(AbapValue::DecFloat(res))
        }
        "BIT-SET" | "BIT_SET" => {
            let n = get_arg("VAL")
                .or_else(first_ref)
                .and_then(|v| v.to_i64().ok())
                .unwrap_or(0);
            if n <= 0 {
                return Ok(AbapValue::XString(Vec::new()));
            }
            if n > 1_048_576 {
                return Err("CX_SY_RANGE_OUT_OF_BOUNDS: BIT-SET bit index exceeds limit".into());
            }
            let byte_idx = ((n - 1) / 8) as usize;
            let bit_in_byte = ((n - 1) % 8) as u32;
            let mut bytes = vec![0u8; byte_idx + 1];
            bytes[byte_idx] = 0x80u8 >> bit_in_byte;
            Ok(AbapValue::XString(bytes))
        }
        "NMAX" | "CMAX" => {
            let mut best: Option<&AbapValue> = None;
            for v in arg_vals {
                best = Some(match best {
                    None => v,
                    Some(cur) if v.abap_cmp(cur).is_gt() => v,
                    Some(cur) => cur,
                });
            }
            Ok(best.cloned().unwrap_or(AbapValue::Int4(0)))
        }
        "NMIN" | "CMIN" => {
            let mut best: Option<&AbapValue> = None;
            for v in arg_vals {
                best = Some(match best {
                    None => v,
                    Some(cur) if v.abap_cmp(cur).is_lt() => v,
                    Some(cur) => cur,
                });
            }
            Ok(best.cloned().unwrap_or(AbapValue::Int4(0)))
        }
        "XSDBOOL" => {
            let b = matches!(first(), AbapValue::Bool(true));
            Ok(AbapValue::Bool(b))
        }
        "BOOLC" => {
            let b = matches!(first(), AbapValue::Bool(true));
            Ok(AbapValue::Str(Rc::from(if b { "X" } else { " " })))
        }
        "UTCLONG_CURRENT" => Ok(AbapValue::Str(Rc::from(sy.format_utclong()))),
        "UTCLONG_ADD" => {
            let raw = get_arg("VAL")
                .cloned()
                .unwrap_or_else(first)
                .to_abap_string();
            let days = get_arg("DAYS").and_then(|v| v.to_i64().ok()).unwrap_or(0);
            let hours = get_arg("HOURS").and_then(|v| v.to_i64().ok()).unwrap_or(0);
            let minutes = get_arg("MINUTES")
                .and_then(|v| v.to_i64().ok())
                .unwrap_or(0);
            let secs = get_arg("SECONDS")
                .and_then(|v| v.to_f64().ok())
                .unwrap_or(0.0);
            let total_secs = parse_utclong_epoch_secs(&raw)
                + (days * 86_400 + hours * 3_600 + minutes * 60) as f64
                + secs;
            Ok(AbapValue::Str(Rc::from(format_utclong_epoch_secs(
                total_secs,
            ))))
        }
        "UTCLONG_DIFF" => {
            let high = get_arg("HIGH").map_or_else(String::new, AbapValue::to_abap_string);
            let low = get_arg("LOW").map_or_else(String::new, AbapValue::to_abap_string);
            let diff = parse_utclong_epoch_secs(&high) - parse_utclong_epoch_secs(&low);
            if diff.fract() == 0.0 {
                Ok(AbapValue::Int8(diff as i64))
            } else {
                Ok(AbapValue::Float(diff))
            }
        }
        _ => Err(format!("unknown built-in function `{name}`")),
    }
}

fn subarea_bounds(total_chars: usize, off: Option<i64>, len: Option<i64>) -> (usize, usize) {
    let start = off.unwrap_or(0).clamp(0, total_chars as i64) as usize;
    let end = len.map_or(total_chars, |l| {
        (start + l.max(0) as usize).min(total_chars)
    });
    (start, end)
}

fn select_occ_index(total: usize, occ: i64) -> Result<Option<usize>, String> {
    if occ == 0 {
        return Err("CX_SY_STRG_PAR_VAL: OCC cannot be 0".into());
    }
    if occ > 0 {
        let idx = (occ - 1) as usize;
        Ok((idx < total).then_some(idx))
    } else {
        let rev = occ.unsigned_abs() as usize;
        Ok((rev <= total).then(|| total - rev))
    }
}

fn find_all_sub_or_regex(
    _s: &str,
    chars: &[char],
    regex_arg: Option<&AbapValue>,
    sub_arg: Option<&AbapValue>,
    off: Option<i64>,
    len: Option<i64>,
    ignore_case: bool,
) -> Result<Vec<(usize, usize)>, String> {
    let (start_off, end_off) = subarea_bounds(chars.len(), off, len);
    if let Some(pat) = regex_arg {
        let sub_str: String = chars[start_off..end_off].iter().collect();
        let re = MiniRegex::compile(&pat.to_abap_string(), ignore_case)?;
        return Ok(re
            .find_all(&sub_str)
            .into_iter()
            .map(|m| (m.start_char + start_off, m.end_char + start_off))
            .collect());
    }
    let sub_str = sub_arg.map_or_else(String::new, AbapValue::to_abap_string);
    if sub_str.is_empty() {
        return Ok(Vec::new());
    }
    let needle: Vec<char> = if ignore_case {
        sub_str.to_lowercase().chars().collect()
    } else {
        sub_str.chars().collect()
    };
    let hay: Vec<char> = if ignore_case {
        chars[start_off..end_off]
            .iter()
            .flat_map(|c| c.to_lowercase())
            .collect()
    } else {
        chars[start_off..end_off].to_vec()
    };
    let nlen = needle.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + nlen <= hay.len() {
        if hay[i..i + nlen] == needle[..] {
            out.push((start_off + i, start_off + i + nlen));
            i += nlen;
        } else {
            i += 1;
        }
    }
    Ok(out)
}

fn decimal_digits_u128_local(mut v: u128) -> u32 {
    if v == 0 {
        return 1;
    }
    let mut d = 0u32;
    while v > 0 {
        v /= 10;
        d += 1;
    }
    d
}

fn round_u128_div_pow10_mode(mag: u128, neg: bool, drop: u32, mode: i64) -> u128 {
    if drop == 0 {
        return mag;
    }
    let (q, rem_nonzero, cmp_half) = if drop > 38 {
        (0u128, mag != 0, std::cmp::Ordering::Less)
    } else {
        let d = 10u128.pow(drop);
        let half = d / 2;
        let q = mag / d;
        let rem = mag % d;
        (q, rem != 0, rem.cmp(&half))
    };
    let round_up = match mode {
        0 => rem_nonzero,      // ROUND_UP (away from zero)
        1 => cmp_half.is_ge(), // ROUND_HALF_UP
        2 => cmp_half.is_gt() || (cmp_half.is_eq() && q % 2 == 1), // ROUND_HALF_EVEN
        3 => cmp_half.is_gt(), // ROUND_HALF_DOWN
        4 => false,            // ROUND_DOWN (toward zero)
        5 => !neg && rem_nonzero, // ROUND_CEILING (+inf)
        6 => neg && rem_nonzero, // ROUND_FLOOR (-inf)
        _ => cmp_half.is_ge(),
    };
    if round_up { q + 1 } else { q }
}

fn rescale_decfloat(
    d: DecFloat,
    dec: Option<i32>,
    prec: Option<u32>,
    mode: i64,
) -> Result<DecFloat, String> {
    if d.coeff == 0 {
        return Ok(d);
    }
    let neg = d.coeff < 0;
    let mut mag = d.coeff.unsigned_abs();
    let mut exp = d.exp;
    if let Some(target_dec) = dec {
        let target_exp = -target_dec;
        if exp < target_exp {
            let drop = (target_exp - exp) as u32;
            mag = round_u128_div_pow10_mode(mag, neg, drop, mode);
            exp = target_exp;
        }
    }
    if let Some(target_prec) = prec {
        if target_prec == 0 {
            return Err("CX_SY_ARITHMETIC_ERROR: RESCALE prec must be >= 1".into());
        }
        let digits = decimal_digits_u128_local(mag);
        if digits > target_prec {
            let drop = digits - target_prec;
            mag = round_u128_div_pow10_mode(mag, neg, drop, mode);
            exp += drop as i32;
        }
    }
    DecFloat::from_parts(neg, mag, exp, d.kind).map_err(|e| e.to_string())
}

fn levenshtein(a: &[char], b: &[char]) -> usize {
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

pub fn parse_utclong_epoch_secs(raw: &str) -> f64 {
    let trimmed = raw.trim();
    // Supports both `2026-12-27T12:00:00.0000000` (ISO/utclong) and `20261227120000` (ABAP packed timestamp)
    let digits_only: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if digits_only.len() >= 14 {
        let mut d = [b'0'; 8];
        d.copy_from_slice(&digits_only.as_bytes()[0..8]);
        let day_int = dats_to_abap_int(&d) as f64;
        let hh: f64 = digits_only[8..10].parse().unwrap_or(0.0);
        let mm: f64 = digits_only[10..12].parse().unwrap_or(0.0);
        let ss: f64 = digits_only[12..14].parse().unwrap_or(0.0);
        let frac = if let Some((_, f)) = trimmed.split_once('.') {
            format!(
                "0.{}",
                f.chars().filter(char::is_ascii_digit).collect::<String>()
            )
            .parse::<f64>()
            .unwrap_or(0.0)
        } else {
            0.0
        };
        return day_int * 86_400.0 + hh * 3_600.0 + mm * 60.0 + ss + frac;
    }
    0.0
}

pub fn format_utclong_epoch_secs(total_secs: f64) -> String {
    let whole_secs = total_secs.floor() as i64;
    let frac_ticks = ((total_secs - whole_secs as f64) * 10_000_000.0).round() as i64;
    let day_int = whole_secs.div_euclid(86_400);
    let rem = whole_secs.rem_euclid(86_400);
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;
    let dats = abap_int_to_dats(day_int);
    let ds = std::str::from_utf8(&dats).unwrap_or("20261227");
    format!(
        "{}-{}-{}T{:02}:{:02}:{:02}.{:07}",
        &ds[0..4],
        &ds[4..6],
        &ds[6..8],
        hh,
        mm,
        ss,
        frac_ticks.clamp(0, 9_999_999)
    )
}

// ─── Bounded Pure-Rust PCRE Subset Engine (`MiniRegex`) ───────────────────────

#[derive(Debug, Clone, Copy, Default)]
struct ReFlags {
    ignore_case: bool,
    multiline: bool,
    dot_all: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct FlagDelta {
    ignore_case: Option<bool>,
    multiline: Option<bool>,
    dot_all: Option<bool>,
}

impl FlagDelta {
    const fn apply(self, mut base: ReFlags) -> ReFlags {
        if let Some(v) = self.ignore_case {
            base.ignore_case = v;
        }
        if let Some(v) = self.multiline {
            base.multiline = v;
        }
        if let Some(v) = self.dot_all {
            base.dot_all = v;
        }
        base
    }
}

#[derive(Debug, Clone)]
pub struct RegexMatch {
    pub start_char: usize,
    pub end_char: usize,
    pub groups: Vec<Option<(usize, usize)>>,
}

#[derive(Debug, Clone)]
pub struct MiniRegex {
    node: ReNode,
    flags: ReFlags,
    group_count: usize,
    named_groups: HashMap<String, usize>,
}

#[derive(Debug, Clone)]
enum ReNode {
    Seq(Vec<ReNode>),
    Alt(Vec<ReNode>),
    Group {
        idx: Option<usize>,
        inner: Box<ReNode>,
    },
    Lookahead {
        positive: bool,
        inner: Box<ReNode>,
    },
    SetFlags(FlagDelta),
    ScopedFlags {
        delta: FlagDelta,
        inner: Box<ReNode>,
    },
    Backref(usize),
    Repeat {
        inner: Box<ReNode>,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    },
    StartAnchor,
    EndAnchor,
    WordBoundary {
        negated: bool,
    },
    AnyChar,
    Literal(char),
    Shorthand(char), // d, D, w, W, s, S
    CharClass {
        ranges: Vec<(char, char)>,
        shorthands: Vec<char>,
        negated: bool,
    },
}

impl MiniRegex {
    pub fn compile(pattern: &str, ignore_case: bool) -> Result<Self, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut parser = ReParser {
            chars: &chars,
            pos: 0,
            groups: 0,
            named_groups: HashMap::new(),
        };
        let node = parser.parse_alt()?;
        if parser.pos < chars.len() {
            return Err("CX_SY_INVALID_REGEX: unmatched `)`".into());
        }
        Ok(Self {
            node,
            flags: ReFlags {
                ignore_case,
                multiline: false,
                dot_all: false,
            },
            group_count: parser.groups,
            named_groups: parser.named_groups,
        })
    }

    /// Return the 0-based capture group index for a named group `(?<name>...)`.
    #[must_use]
    pub fn group_index(&self, name: &str) -> Option<usize> {
        self.named_groups.get(name).copied()
    }

    #[must_use]
    pub fn is_full_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let mut matcher = ReExec {
            text: &chars,
            steps: 0,
            max_steps: 60_000,
        };
        let caps = vec![None; self.group_count];
        matcher
            .match_node(&self.node, 0, &caps, self.flags)
            .into_iter()
            .any(|(end_pos, _)| end_pos == chars.len())
    }

    #[must_use]
    pub fn find_at(&self, text: &str, start_offset: usize) -> Option<RegexMatch> {
        let chars: Vec<char> = text.chars().collect();
        if start_offset > chars.len() {
            return None;
        }
        for start in start_offset..=chars.len() {
            let mut matcher = ReExec {
                text: &chars,
                steps: 0,
                max_steps: 40_000,
            };
            let init_caps = vec![None; self.group_count];
            if let Some((end, final_caps)) = matcher
                .match_node(&self.node, start, &init_caps, self.flags)
                .into_iter()
                .next()
            {
                return Some(RegexMatch {
                    start_char: start,
                    end_char: end,
                    groups: final_caps,
                });
            }
        }
        None
    }

    #[must_use]
    pub fn find(&self, text: &str) -> Option<RegexMatch> {
        self.find_at(text, 0)
    }

    #[must_use]
    pub fn find_all(&self, text: &str) -> Vec<RegexMatch> {
        let chars: Vec<char> = text.chars().collect();
        let mut out = Vec::new();
        let mut cur = 0usize;
        while cur <= chars.len() {
            let Some(m) = self.find_at(text, cur) else {
                break;
            };
            let next_cur = if m.end_char == m.start_char {
                m.end_char + 1
            } else {
                m.end_char
            };
            out.push(m);
            cur = next_cur;
        }
        out
    }

    fn expand_replacement(&self, chars: &[char], m: &RegexMatch, rep_chars: &[char]) -> String {
        let mut expanded = String::new();
        let mut ri = 0;
        while ri < rep_chars.len() {
            if rep_chars[ri] == '$' && ri + 1 < rep_chars.len() {
                if rep_chars[ri + 1] == '&' {
                    expanded.extend(&chars[m.start_char..m.end_char]);
                    ri += 2;
                    continue;
                }
                if rep_chars[ri + 1] == '{' || rep_chars[ri + 1] == '<' {
                    let close = if rep_chars[ri + 1] == '{' { '}' } else { '>' };
                    let mut j = ri + 2;
                    while j < rep_chars.len() && rep_chars[j] != close {
                        j += 1;
                    }
                    if j < rep_chars.len() {
                        let name: String = rep_chars[ri + 2..j].iter().collect();
                        if let Some(&gid) = self.named_groups.get(&name)
                            && let Some(Some((gs, ge))) = m.groups.get(gid)
                        {
                            expanded.extend(&chars[*gs..*ge]);
                        }
                        ri = j + 1;
                        continue;
                    }
                }
                if let Some(d) = rep_chars[ri + 1].to_digit(10) {
                    if d == 0 {
                        expanded.extend(&chars[m.start_char..m.end_char]);
                    } else if let Some(Some((gs, ge))) = m.groups.get((d - 1) as usize) {
                        expanded.extend(&chars[*gs..*ge]);
                    }
                    ri += 2;
                    continue;
                }
            }
            expanded.push(rep_chars[ri]);
            ri += 1;
        }
        expanded
    }

    /// Replace first or all regex matches, returning `(new_text, count, last_offset_chars, last_len_chars)`.
    #[must_use]
    pub fn replace_with_info(
        &self,
        text: &str,
        replacement: &str,
        all: bool,
    ) -> (String, usize, usize, usize) {
        let chars: Vec<char> = text.chars().collect();
        let matches = self.find_all(text);
        if matches.is_empty() {
            return (text.to_string(), 0, 0, 0);
        }
        let selected: Vec<&RegexMatch> = if all {
            matches.iter().collect()
        } else {
            vec![&matches[0]]
        };
        let count = selected.len();
        let mut out = String::with_capacity(text.len());
        let mut out_chars = 0usize;
        let mut prev_end = 0usize;
        let mut last_off = 0usize;
        let mut last_len = 0usize;
        let rep_chars: Vec<char> = replacement.chars().collect();
        for m in selected {
            let prefix = &chars[prev_end..m.start_char];
            out.extend(prefix);
            out_chars += prefix.len();
            last_off = out_chars;

            let expanded = self.expand_replacement(&chars, m, &rep_chars);
            last_len = expanded.chars().count();
            out.push_str(&expanded);
            out_chars += last_len;
            prev_end = m.end_char;
        }
        out.extend(&chars[prev_end..]);
        (out, count, last_off, last_len)
    }

    #[must_use]
    pub fn replace(&self, text: &str, replacement: &str, occ: i64) -> String {
        let chars: Vec<char> = text.chars().collect();
        let matches = self.find_all(text);
        if matches.is_empty() {
            return text.to_string();
        }
        let selected: Vec<&RegexMatch> = if occ == 0 {
            matches.iter().collect()
        } else if occ > 0 {
            matches.get((occ - 1) as usize).into_iter().collect()
        } else {
            let ridx = occ.unsigned_abs() as usize;
            if ridx <= matches.len() {
                vec![&matches[matches.len() - ridx]]
            } else {
                Vec::new()
            }
        };
        if selected.is_empty() {
            return text.to_string();
        }

        let rep_chars: Vec<char> = replacement.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut prev_end = 0usize;
        for m in selected {
            out.extend(&chars[prev_end..m.start_char]);
            out.push_str(&self.expand_replacement(&chars, m, &rep_chars));
            prev_end = m.end_char;
        }
        out.extend(&chars[prev_end..]);
        out
    }
}

struct ReParser<'a> {
    chars: &'a [char],
    pos: usize,
    groups: usize,
    named_groups: HashMap<String, usize>,
}

impl ReParser<'_> {
    fn parse_alt(&mut self) -> Result<ReNode, String> {
        let mut branches = vec![self.parse_seq()?];
        while self.pos < self.chars.len() && self.chars[self.pos] == '|' {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(ReNode::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Result<ReNode, String> {
        let mut items = Vec::new();
        while self.pos < self.chars.len() && !matches!(self.chars[self.pos], '|' | ')') {
            let atom = self.parse_atom()?;
            let quantified = if matches!(atom, ReNode::SetFlags(_)) {
                atom
            } else {
                self.parse_quantifier(atom)?
            };
            items.push(quantified);
        }
        Ok(ReNode::Seq(items))
    }

    fn parse_group(&mut self) -> Result<ReNode, String> {
        if self.chars.get(self.pos) == Some(&'?') {
            match self.chars.get(self.pos + 1) {
                // Non-capturing group `(?:...)`
                Some(':') => {
                    self.pos += 2;
                    let inner = self.parse_alt()?;
                    if self.chars.get(self.pos) != Some(&')') {
                        return Err("CX_SY_INVALID_REGEX: unclosed `(`".into());
                    }
                    self.pos += 1;
                    return Ok(ReNode::Group {
                        idx: None,
                        inner: Box::new(inner),
                    });
                }
                // Positive lookahead `(?=...)` / Negative lookahead `(?!...)`
                Some('=' | '!') => {
                    let positive = self.chars[self.pos + 1] == '=';
                    self.pos += 2;
                    let inner = self.parse_alt()?;
                    if self.chars.get(self.pos) != Some(&')') {
                        return Err("CX_SY_INVALID_REGEX: unclosed lookahead".into());
                    }
                    self.pos += 1;
                    return Ok(ReNode::Lookahead {
                        positive,
                        inner: Box::new(inner),
                    });
                }
                // Named capture group `(?<name>...)`
                Some('<') => {
                    self.pos += 2;
                    let mut name = String::new();
                    while self.pos < self.chars.len() && self.chars[self.pos] != '>' {
                        let c = self.chars[self.pos];
                        if !c.is_alphanumeric() && c != '_' {
                            return Err(format!(
                                "CX_SY_INVALID_REGEX: invalid character `{c}` in named capture group"
                            ));
                        }
                        name.push(c);
                        self.pos += 1;
                    }
                    if self.chars.get(self.pos) != Some(&'>') || name.is_empty() {
                        return Err("CX_SY_INVALID_REGEX: malformed named capture group".into());
                    }
                    self.pos += 1; // consume '>'
                    let id = self.groups;
                    self.groups += 1;
                    self.named_groups.insert(name, id);
                    let inner = self.parse_alt()?;
                    if self.chars.get(self.pos) != Some(&')') {
                        return Err("CX_SY_INVALID_REGEX: unclosed named capture group".into());
                    }
                    self.pos += 1;
                    return Ok(ReNode::Group {
                        idx: Some(id),
                        inner: Box::new(inner),
                    });
                }
                // Python/PCRE named capture `(?P<name>...)` or named backref `(?P=name)`
                Some('P') => {
                    if self.chars.get(self.pos + 2) == Some(&'<') {
                        self.pos += 3;
                        let mut name = String::new();
                        while self.pos < self.chars.len() && self.chars[self.pos] != '>' {
                            name.push(self.chars[self.pos]);
                            self.pos += 1;
                        }
                        if self.chars.get(self.pos) != Some(&'>') || name.is_empty() {
                            return Err("CX_SY_INVALID_REGEX: malformed `(?P<name>...)`".into());
                        }
                        self.pos += 1;
                        let id = self.groups;
                        self.groups += 1;
                        self.named_groups.insert(name, id);
                        let inner = self.parse_alt()?;
                        if self.chars.get(self.pos) != Some(&')') {
                            return Err("CX_SY_INVALID_REGEX: unclosed `(?P<name>...)`".into());
                        }
                        self.pos += 1;
                        return Ok(ReNode::Group {
                            idx: Some(id),
                            inner: Box::new(inner),
                        });
                    } else if self.chars.get(self.pos + 2) == Some(&'=') {
                        self.pos += 3;
                        let mut name = String::new();
                        while self.pos < self.chars.len() && self.chars[self.pos] != ')' {
                            name.push(self.chars[self.pos]);
                            self.pos += 1;
                        }
                        if self.chars.get(self.pos) != Some(&')') || name.is_empty() {
                            return Err("CX_SY_INVALID_REGEX: malformed `(?P=name)`".into());
                        }
                        self.pos += 1;
                        let &gid = self.named_groups.get(&name).ok_or_else(|| {
                            format!("CX_SY_INVALID_REGEX: unknown named group `{name}`")
                        })?;
                        return Ok(ReNode::Backref(gid));
                    }
                }
                // Inline flags `(?i)`, `(?m)`, `(?s)`, `(?-i)`, or scoped `(?i:...)`
                Some('i' | 'm' | 's' | '-') => {
                    self.pos += 1; // consume '?'
                    let mut delta = FlagDelta::default();
                    let mut enable = true;
                    while self.pos < self.chars.len() {
                        match self.chars[self.pos] {
                            'i' => {
                                delta.ignore_case = Some(enable);
                                self.pos += 1;
                            }
                            'm' => {
                                delta.multiline = Some(enable);
                                self.pos += 1;
                            }
                            's' => {
                                delta.dot_all = Some(enable);
                                self.pos += 1;
                            }
                            '-' => {
                                enable = false;
                                self.pos += 1;
                            }
                            ')' => {
                                self.pos += 1;
                                return Ok(ReNode::SetFlags(delta));
                            }
                            ':' => {
                                self.pos += 1;
                                let inner = self.parse_alt()?;
                                if self.chars.get(self.pos) != Some(&')') {
                                    return Err(
                                        "CX_SY_INVALID_REGEX: unclosed scoped flag group".into()
                                    );
                                }
                                self.pos += 1;
                                return Ok(ReNode::ScopedFlags {
                                    delta,
                                    inner: Box::new(inner),
                                });
                            }
                            other => {
                                return Err(format!(
                                    "CX_SY_INVALID_REGEX: unsupported inline flag `{other}`"
                                ));
                            }
                        }
                    }
                    return Err("CX_SY_INVALID_REGEX: unclosed inline flag group".into());
                }
                _ => {}
            }
        }

        // Standard capturing group `(...)`
        let id = self.groups;
        self.groups += 1;
        let inner = self.parse_alt()?;
        if self.chars.get(self.pos) == Some(&')') {
            self.pos += 1;
        } else {
            return Err("CX_SY_INVALID_REGEX: unclosed `(`".into());
        }
        Ok(ReNode::Group {
            idx: Some(id),
            inner: Box::new(inner),
        })
    }

    fn parse_atom(&mut self) -> Result<ReNode, String> {
        let ch = self.chars[self.pos];
        self.pos += 1;
        match ch {
            '^' => Ok(ReNode::StartAnchor),
            '$' => Ok(ReNode::EndAnchor),
            '.' => Ok(ReNode::AnyChar),
            '(' => self.parse_group(),
            '[' => self.parse_char_class(),
            '\\' => {
                let Some(&esc) = self.chars.get(self.pos) else {
                    return Err("CX_SY_INVALID_REGEX: trailing `\\`".into());
                };
                self.pos += 1;
                match esc {
                    'd' | 'D' | 'w' | 'W' | 's' | 'S' => Ok(ReNode::Shorthand(esc)),
                    'b' => Ok(ReNode::WordBoundary { negated: false }),
                    'B' => Ok(ReNode::WordBoundary { negated: true }),
                    'n' => Ok(ReNode::Literal('\n')),
                    'r' => Ok(ReNode::Literal('\r')),
                    't' => Ok(ReNode::Literal('\t')),
                    '1'..='9' => {
                        let gid = (esc as u8 - b'1') as usize;
                        Ok(ReNode::Backref(gid))
                    }
                    'k' if self.chars.get(self.pos) == Some(&'<') => {
                        self.pos += 1;
                        let mut name = String::new();
                        while self.pos < self.chars.len() && self.chars[self.pos] != '>' {
                            name.push(self.chars[self.pos]);
                            self.pos += 1;
                        }
                        if self.chars.get(self.pos) != Some(&'>') || name.is_empty() {
                            return Err("CX_SY_INVALID_REGEX: malformed `\\k<name>`".into());
                        }
                        self.pos += 1;
                        let &gid = self.named_groups.get(&name).ok_or_else(|| {
                            format!("CX_SY_INVALID_REGEX: unknown named group `{name}`")
                        })?;
                        Ok(ReNode::Backref(gid))
                    }
                    other => Ok(ReNode::Literal(other)),
                }
            }
            other => Ok(ReNode::Literal(other)),
        }
    }

    fn parse_char_class(&mut self) -> Result<ReNode, String> {
        let negated = if self.chars.get(self.pos) == Some(&'^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut shorthands = Vec::new();

        while self.pos < self.chars.len() && self.chars[self.pos] != ']' {
            let c = if self.chars[self.pos] == '\\' {
                self.pos += 1;
                let Some(&esc) = self.chars.get(self.pos) else {
                    return Err("CX_SY_INVALID_REGEX: trailing `\\` in `[...]`".into());
                };
                self.pos += 1;
                if matches!(esc, 'd' | 'D' | 'w' | 'W' | 's' | 'S') {
                    shorthands.push(esc);
                    continue;
                }
                match esc {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    o => o,
                }
            } else {
                let ch = self.chars[self.pos];
                self.pos += 1;
                ch
            };

            if self.chars.get(self.pos) == Some(&'-')
                && self.chars.get(self.pos + 1).is_some_and(|&nxt| nxt != ']')
            {
                self.pos += 1; // '-'
                let end_c = if self.chars[self.pos] == '\\' {
                    self.pos += 1;
                    let ch = *self.chars.get(self.pos).unwrap_or(&c);
                    self.pos += 1;
                    ch
                } else {
                    let ch = self.chars[self.pos];
                    self.pos += 1;
                    ch
                };
                ranges.push((c, end_c));
            } else {
                ranges.push((c, c));
            }
        }
        if self.chars.get(self.pos) == Some(&']') {
            self.pos += 1;
        } else {
            return Err("CX_SY_INVALID_REGEX: unclosed `[`".into());
        }
        Ok(ReNode::CharClass {
            ranges,
            shorthands,
            negated,
        })
    }

    fn parse_quantifier(&mut self, inner: ReNode) -> Result<ReNode, String> {
        let Some(&ch) = self.chars.get(self.pos) else {
            return Ok(inner);
        };
        let (min, max) = match ch {
            '*' => {
                self.pos += 1;
                (0, None)
            }
            '+' => {
                self.pos += 1;
                (1, None)
            }
            '?' => {
                self.pos += 1;
                (0, Some(1))
            }
            '{' => {
                let save = self.pos;
                self.pos += 1;
                let mut m_str = String::new();
                while self.pos < self.chars.len() && self.chars[self.pos].is_ascii_digit() {
                    m_str.push(self.chars[self.pos]);
                    self.pos += 1;
                }
                let Ok(min_v) = m_str.parse::<usize>() else {
                    self.pos = save;
                    return Ok(inner);
                };
                let max_v = if self.chars.get(self.pos) == Some(&',') {
                    self.pos += 1;
                    let mut n_str = String::new();
                    while self.pos < self.chars.len() && self.chars[self.pos].is_ascii_digit() {
                        n_str.push(self.chars[self.pos]);
                        self.pos += 1;
                    }
                    if n_str.is_empty() {
                        None
                    } else {
                        Some(n_str.parse::<usize>().unwrap_or(min_v))
                    }
                } else {
                    Some(min_v)
                };
                if self.chars.get(self.pos) == Some(&'}') {
                    self.pos += 1;
                    (min_v, max_v)
                } else {
                    self.pos = save;
                    return Ok(inner);
                }
            }
            _ => return Ok(inner),
        };

        let greedy = if self.chars.get(self.pos) == Some(&'?') {
            self.pos += 1;
            false
        } else {
            true
        };

        Ok(ReNode::Repeat {
            inner: Box::new(inner),
            min,
            max,
            greedy,
        })
    }
}

type MatchStates = Vec<(usize, Vec<Option<(usize, usize)>>)>;

struct ReExec<'a> {
    text: &'a [char],
    steps: usize,
    max_steps: usize,
}

impl ReExec<'_> {
    fn match_node(
        &mut self,
        node: &ReNode,
        pos: usize,
        caps: &[Option<(usize, usize)>],
        flags: ReFlags,
    ) -> MatchStates {
        if self.steps >= self.max_steps {
            return Vec::new();
        }
        self.steps += 1;

        match node {
            ReNode::Seq(items) => {
                let mut cur_flags = flags;
                let mut states = vec![(pos, caps.to_vec())];
                for item in items {
                    if let ReNode::SetFlags(delta) = item {
                        cur_flags = delta.apply(cur_flags);
                        continue;
                    }
                    let mut next_states = Vec::new();
                    for (p, c) in states {
                        for ns in self.match_node(item, p, &c, cur_flags) {
                            if !next_states
                                .iter()
                                .any(|(ep, ec)| *ep == ns.0 && *ec == ns.1)
                            {
                                next_states.push(ns);
                            }
                        }
                    }
                    if next_states.is_empty() {
                        return Vec::new();
                    }
                    states = next_states;
                }
                states
            }
            ReNode::Alt(branches) => {
                let mut out = Vec::new();
                for b in branches {
                    out.extend(self.match_node(b, pos, caps, flags));
                }
                out
            }
            ReNode::Group { idx, inner } => {
                let sub = self.match_node(inner, pos, caps, flags);
                if let Some(gid) = idx {
                    sub.into_iter()
                        .map(|(end_p, mut c)| {
                            if let Some(slot) = c.get_mut(*gid) {
                                *slot = Some((pos, end_p));
                            }
                            (end_p, c)
                        })
                        .collect()
                } else {
                    sub
                }
            }
            ReNode::Lookahead { positive, inner } => {
                let sub = self.match_node(inner, pos, caps, flags);
                if *positive {
                    if let Some((_, sub_caps)) = sub.into_iter().next() {
                        vec![(pos, sub_caps)]
                    } else {
                        Vec::new()
                    }
                } else if sub.is_empty() {
                    vec![(pos, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::SetFlags(_) => vec![(pos, caps.to_vec())],
            ReNode::ScopedFlags { delta, inner } => {
                let scoped = delta.apply(flags);
                self.match_node(inner, pos, caps, scoped)
            }
            ReNode::Backref(gid) => {
                let Some(Some((gs, ge))) = caps.get(*gid) else {
                    return Vec::new();
                };
                let captured = &self.text[*gs..*ge];
                let end_pos = pos + captured.len();
                if end_pos > self.text.len() {
                    return Vec::new();
                }
                if captured
                    .iter()
                    .zip(&self.text[pos..end_pos])
                    .all(|(&a, &b)| chars_eq(a, b, flags.ignore_case))
                {
                    vec![(end_pos, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::Repeat {
                inner,
                min,
                max,
                greedy,
            } => {
                let mut results = Vec::new();
                self.expand_repeat(
                    inner,
                    pos,
                    caps,
                    flags,
                    0,
                    *min,
                    *max,
                    *greedy,
                    &mut results,
                );
                results
            }
            ReNode::StartAnchor => {
                let at_start = pos == 0 || (flags.multiline && self.text[pos - 1] == '\n');
                if at_start {
                    vec![(pos, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::EndAnchor => {
                let at_end = pos == self.text.len() || (flags.multiline && self.text[pos] == '\n');
                if at_end {
                    vec![(pos, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::WordBoundary { negated } => {
                let left_w = pos > 0 && is_word_char(self.text[pos - 1]);
                let right_w = pos < self.text.len() && is_word_char(self.text[pos]);
                let is_boundary = left_w != right_w;
                if is_boundary ^ *negated {
                    vec![(pos, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::AnyChar => {
                if let Some(&ch) = self.text.get(pos)
                    && (flags.dot_all || ch != '\n')
                {
                    vec![(pos + 1, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::Literal(expected) => {
                if let Some(&actual) = self.text.get(pos)
                    && chars_eq(actual, *expected, flags.ignore_case)
                {
                    vec![(pos + 1, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::Shorthand(kind) => {
                if let Some(&actual) = self.text.get(pos)
                    && match_shorthand(*kind, actual)
                {
                    vec![(pos + 1, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::CharClass {
                ranges,
                shorthands,
                negated,
            } => {
                let Some(&actual) = self.text.get(pos) else {
                    return Vec::new();
                };
                let hit_range = ranges.iter().any(|&(lo, hi)| {
                    if flags.ignore_case {
                        let a = actual.to_ascii_lowercase();
                        a >= lo.to_ascii_lowercase() && a <= hi.to_ascii_lowercase()
                    } else {
                        actual >= lo && actual <= hi
                    }
                });
                let hit_short = shorthands.iter().any(|&s| match_shorthand(s, actual));
                if (hit_range || hit_short) ^ *negated {
                    vec![(pos + 1, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_repeat(
        &mut self,
        inner: &ReNode,
        pos: usize,
        caps: &[Option<(usize, usize)>],
        flags: ReFlags,
        count: usize,
        min: usize,
        max: Option<usize>,
        greedy: bool,
        out: &mut MatchStates,
    ) {
        if self.steps >= self.max_steps {
            return;
        }
        if !greedy && count >= min {
            out.push((pos, caps.to_vec()));
        }
        if max.is_none_or(|m| count < m) {
            for (next_p, next_c) in self.match_node(inner, pos, caps, flags) {
                // Guard zero-width infinite repetition
                if next_p == pos && count >= min {
                    continue;
                }
                self.expand_repeat(
                    inner,
                    next_p,
                    &next_c,
                    flags,
                    count + 1,
                    min,
                    max,
                    greedy,
                    out,
                );
            }
        }
        if greedy && count >= min {
            out.push((pos, caps.to_vec()));
        }
    }
}

fn chars_eq(a: char, b: char, ignore_case: bool) -> bool {
    if ignore_case {
        a.eq_ignore_ascii_case(&b) || a.to_lowercase().eq(b.to_lowercase())
    } else {
        a == b
    }
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn match_shorthand(kind: char, c: char) -> bool {
    match kind {
        'd' => c.is_ascii_digit(),
        'D' => !c.is_ascii_digit(),
        'w' => is_word_char(c),
        'W' => !is_word_char(c),
        's' => c.is_whitespace(),
        'S' => !c.is_whitespace(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcre_lookahead_backref_named_groups_and_inline_flags() {
        // Positive & negative lookahead
        let pos_la = MiniRegex::compile(r"foo(?=bar)", false).unwrap();
        let m = pos_la.find("xxfoobar").unwrap();
        assert_eq!((m.start_char, m.end_char), (2, 5));
        assert!(pos_la.find("xxfoobaz").is_none());

        let neg_la = MiniRegex::compile(r"foo(?!bar)", false).unwrap();
        assert!(neg_la.find("foobar").is_none());
        let m2 = neg_la.find("foobaz").unwrap();
        assert_eq!((m2.start_char, m2.end_char), (0, 3));

        // Backreferences \1..\9
        let br = MiniRegex::compile(r"(\w+)-\1", false).unwrap();
        assert!(br.is_full_match("abc-abc"));
        assert!(!br.is_full_match("abc-def"));
        let br2 = MiniRegex::compile(r"([a-z])([0-9])\2\1", false).unwrap();
        assert!(br2.is_full_match("x77x"));
        assert!(!br2.is_full_match("x78x"));

        // Named capture groups (?<name>...) + \k<name> + ${name} replacement
        let named = MiniRegex::compile(r"(?<tag>[a-z]+)=(?<val>\d+)", false).unwrap();
        assert_eq!(named.group_index("tag"), Some(0));
        assert_eq!(named.group_index("val"), Some(1));
        assert_eq!(named.replace("id=42", "${val}:${tag}", 0), "42:id");
        let named_br = MiniRegex::compile(r"(?<w>\w+) \k<w>", false).unwrap();
        assert!(named_br.is_full_match("echo echo"));
        assert!(!named_br.is_full_match("echo bravo"));

        // Inline flags (?i), (?m), (?s), and scoped (?i:...)
        let scoped_i = MiniRegex::compile(r"(?i:abap)Cloud", false).unwrap();
        assert!(scoped_i.is_full_match("ABAPCloud"));
        assert!(scoped_i.is_full_match("abapCloud"));
        assert!(!scoped_i.is_full_match("ABAPCLOUD"));

        let multi = MiniRegex::compile(r"(?m)^line\d$", false).unwrap();
        let all = multi.find_all("line1\nline2\nline3");
        assert_eq!(all.len(), 3);

        let dotall = MiniRegex::compile(r"(?s)a.+b", false).unwrap();
        assert!(dotall.is_full_match("a\nb"));
        let no_dotall = MiniRegex::compile(r"a.+b", false).unwrap();
        assert!(!no_dotall.is_full_match("a\nb"));
    }
}
