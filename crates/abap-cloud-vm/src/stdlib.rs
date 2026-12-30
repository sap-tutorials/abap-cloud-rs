//! ABAP Cloud built-in functions, PCRE regex engine, Range Table evaluator,
//! `utclong` timestamp math, `sy` system structure, and standard `cx_root` hierarchy.

use std::rc::Rc;

use abap_cloud_value::{
    AbapType, AbapValue, ItabData, PackedDecimal, StructField, StructType, StructValue,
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
    pub datum: String,
    pub uzeit: String,
    pub mandt: String,
    pub sysid: String,
    pub uname: String,
    pub langu: String,
}

impl Default for SyState {
    fn default() -> Self {
        Self {
            subrc: 0,
            tabix: 0,
            index: 0,
            dbcnt: 0,
            datum: "20261227".into(),
            uzeit: "120000".into(),
            mandt: "100".into(),
            sysid: "CLD".into(),
            uname: "DEVELOPER".into(),
            langu: "E".into(),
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
    Datum,
    Uzeit,
    Mandt,
    Sysid,
    Uname,
    Langu,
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
            SyField::Unknown => AbapValue::Int4(0),
        }
    }

    #[must_use]
    pub fn get_field(&self, field: &str) -> AbapValue {
        self.get_known_field(SyField::from_name(field))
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
) -> Result<AbapValue, String> {
    let arg_names: Vec<Option<String>> = named_args.iter().map(|(k, _)| k.clone()).collect();
    let arg_vals: Vec<AbapValue> = named_args.iter().map(|(_, v)| v.clone()).collect();
    eval_pure_builtin_parts(name, &arg_names, &arg_vals)
}

/// Zero-allocation slice-based entry point for VM stack bytecode `Op::CallBuiltin`.
pub fn eval_pure_builtin_parts(
    name: &str,
    arg_names: &[Option<String>],
    arg_vals: &[AbapValue],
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
            Ok(AbapValue::Float(f.sqrt()))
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
                let half_even = mode == 2; // `CL_ABAP_MATH=>ROUND_HALF_EVEN`
                let r = d
                    .round_dec(dec_raw as i32, half_even)
                    .map_err(|e| e.to_string())?;
                return Ok(AbapValue::DecFloat(r));
            }
            let dec = dec_raw.clamp(0, 14) as u8;
            let pd = val.to_packed(16, 14).map_err(|e| e.to_string())?;
            let rounded = pd.rescale(16, dec).map_err(|e| e.to_string())?;
            let _ = (div_round_half_away, pow10, PackedDecimal::zero);
            Ok(AbapValue::Packed(rounded))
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
        "UTCLONG_CURRENT" => Ok(AbapValue::Str(Rc::from("2026-12-27T12:00:00.0000000"))),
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

/// Compile `pattern` and return all `(char_offset, char_len)` matches in `text`.
#[must_use]
pub(crate) fn find_all_regex_matches(
    pattern: &str,
    text: &str,
    ignore_case: bool,
) -> Vec<(usize, usize)> {
    let Ok(re) = MiniRegex::compile(pattern, ignore_case) else {
        return Vec::new();
    };
    re.find_all(text)
        .into_iter()
        .map(|m| (m.start_char, m.end_char.saturating_sub(m.start_char)))
        .collect()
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
    ignore_case: bool,
    group_count: usize,
}

#[derive(Debug, Clone)]
enum ReNode {
    Seq(Vec<ReNode>),
    Alt(Vec<ReNode>),
    Group {
        idx: Option<usize>,
        inner: Box<ReNode>,
    },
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
    pub fn compile(pattern: &str, mut ignore_case: bool) -> Result<Self, String> {
        let mut pat = pattern;
        if let Some(rest) = pat.strip_prefix("(?i)") {
            ignore_case = true;
            pat = rest;
        }
        let chars: Vec<char> = pat.chars().collect();
        let mut parser = ReParser {
            chars: &chars,
            pos: 0,
            groups: 0,
        };
        let node = parser.parse_alt()?;
        Ok(Self {
            node,
            ignore_case,
            group_count: parser.groups,
        })
    }

    #[must_use]
    pub fn is_full_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let mut matcher = ReExec {
            text: &chars,
            ignore_case: self.ignore_case,
            steps: 0,
            max_steps: 60_000,
        };
        let caps = vec![None; self.group_count];
        matcher
            .match_node(&self.node, 0, &caps)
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
                ignore_case: self.ignore_case,
                steps: 0,
                max_steps: 40_000,
            };
            let init_caps = vec![None; self.group_count];
            if let Some((end, final_caps)) = matcher
                .match_node(&self.node, start, &init_caps)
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

        let mut out = String::with_capacity(text.len());
        let mut prev_end = 0usize;
        for m in selected {
            out.extend(&chars[prev_end..m.start_char]);
            // Support `$1`..`$9` backreferences in replacement!
            let rep_chars: Vec<char> = replacement.chars().collect();
            let mut ri = 0;
            while ri < rep_chars.len() {
                if rep_chars[ri] == '$'
                    && let Some(d) = rep_chars.get(ri + 1).and_then(|c| c.to_digit(10))
                {
                    if d == 0 {
                        out.extend(&chars[m.start_char..m.end_char]);
                    } else if let Some(Some((gs, ge))) = m.groups.get((d - 1) as usize) {
                        out.extend(&chars[*gs..*ge]);
                    }
                    ri += 2;
                    continue;
                }
                out.push(rep_chars[ri]);
                ri += 1;
            }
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
            let quantified = self.parse_quantifier(atom)?;
            items.push(quantified);
        }
        Ok(ReNode::Seq(items))
    }

    fn parse_atom(&mut self) -> Result<ReNode, String> {
        let ch = self.chars[self.pos];
        self.pos += 1;
        match ch {
            '^' => Ok(ReNode::StartAnchor),
            '$' => Ok(ReNode::EndAnchor),
            '.' => Ok(ReNode::AnyChar),
            '(' => {
                let idx = if self.chars.get(self.pos) == Some(&'?')
                    && self.chars.get(self.pos + 1) == Some(&':')
                {
                    self.pos += 2;
                    None
                } else {
                    let id = self.groups;
                    self.groups += 1;
                    Some(id)
                };
                let inner = self.parse_alt()?;
                if self.chars.get(self.pos) == Some(&')') {
                    self.pos += 1;
                } else {
                    return Err("CX_SY_INVALID_REGEX: unclosed `(`".into());
                }
                Ok(ReNode::Group {
                    idx,
                    inner: Box::new(inner),
                })
            }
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
    ignore_case: bool,
    steps: usize,
    max_steps: usize,
}

impl ReExec<'_> {
    fn match_node(
        &mut self,
        node: &ReNode,
        pos: usize,
        caps: &[Option<(usize, usize)>],
    ) -> MatchStates {
        if self.steps >= self.max_steps {
            return Vec::new();
        }
        self.steps += 1;

        match node {
            ReNode::Seq(items) => {
                let mut states = vec![(pos, caps.to_vec())];
                for item in items {
                    let mut next_states = Vec::new();
                    for (p, c) in states {
                        for ns in self.match_node(item, p, &c) {
                            if !next_states.iter().any(|(ep, _)| *ep == ns.0)
                                || matches!(item, ReNode::Group { .. } | ReNode::Repeat { .. })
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
                    out.extend(self.match_node(b, pos, caps));
                }
                out
            }
            ReNode::Group { idx, inner } => {
                let sub = self.match_node(inner, pos, caps);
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
            ReNode::Repeat {
                inner,
                min,
                max,
                greedy,
            } => {
                let mut results = Vec::new();
                self.expand_repeat(inner, pos, caps, 0, *min, *max, *greedy, &mut results);
                results
            }
            ReNode::StartAnchor => {
                if pos == 0 {
                    vec![(pos, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::EndAnchor => {
                if pos == self.text.len() {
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
                    && ch != '\n'
                {
                    vec![(pos + 1, caps.to_vec())]
                } else {
                    Vec::new()
                }
            }
            ReNode::Literal(expected) => {
                if let Some(&actual) = self.text.get(pos)
                    && chars_eq(actual, *expected, self.ignore_case)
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
                    if self.ignore_case {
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
            for (next_p, next_c) in self.match_node(inner, pos, caps) {
                // Guard zero-width infinite repetition
                if next_p == pos && count >= min {
                    continue;
                }
                self.expand_repeat(inner, next_p, &next_c, count + 1, min, max, greedy, out);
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
