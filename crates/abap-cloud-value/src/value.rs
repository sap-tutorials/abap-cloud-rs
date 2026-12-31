//! Runtime `AbapValue`, copy-on-write `Itab`, ABAP assignment conversions, and comparisons.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::rc::Rc;

use serde::{Deserialize, Serialize};

use crate::ValueError;
use crate::datetime::{abap_int_to_dats, dats_to_abap_int, seconds_to_tims, tims_to_seconds};
use crate::decfloat::{DecFloat, DecFloatKind};
use crate::decimal::PackedDecimal;
use crate::types::{AbapType, GenericKind, StructType, TableKind, TableType};

/// Heap arena index for object instances (`CLASS`) or boxed `REF TO data`.
pub type HeapId = usize;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructValue {
    pub ty: Rc<StructType>,
    pub fields: Vec<AbapValue>,
}

impl StructValue {
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&AbapValue> {
        self.ty.field_index(name).map(|idx| &self.fields[idx])
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut AbapValue> {
        self.ty.field_index(name).map(|idx| &mut self.fields[idx])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SortSpec {
    pub field: Option<String>,
    pub descending: bool,
}

/// Error returned by strict ABAP `APPEND` validation (`ItabData::append_checked`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItabAppendError {
    Value(ValueError),
    HashedTableNotAllowed,
    SortOrderViolation,
    DuplicateKey,
}

/// Result of an internal table lookup, carrying both the physical 1-based row index
/// (for field-symbol / data-reference live binding) and the 1-based `sy-tabix`
/// relative to the key used.
#[derive(Debug, Clone, Copy)]
pub struct TableLookupHit<'a> {
    pub physical_1based: usize,
    pub key_tabix: usize,
    pub row: &'a AbapValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItabData {
    pub ty: Rc<TableType>,
    pub rows: Vec<AbapValue>,
    /// O(1) primary-key lookup index for `TableKind::Hashed` (`canonical_key -> 0-based row idx`).
    #[serde(skip, default)]
    hash_index: HashMap<String, usize>,
    /// O(1) secondary-key hash indices (`sec_key_name_upper -> (canonical_key -> 0-based row indices)`).
    #[serde(skip, default)]
    secondary_hash_indices: HashMap<String, HashMap<String, Vec<usize>>>,
    /// Cached sorted 0-based row indices for `SORTED` secondary keys (`sec_key_name_upper -> sorted row indices`).
    #[serde(skip, default)]
    secondary_sorted_indices: HashMap<String, Vec<usize>>,
}

impl ItabData {
    #[must_use]
    pub fn new(ty: Rc<TableType>) -> Self {
        Self {
            ty,
            rows: Vec::new(),
            hash_index: HashMap::new(),
            secondary_hash_indices: HashMap::new(),
            secondary_sorted_indices: HashMap::new(),
        }
    }

    #[must_use]
    pub fn from_rows(ty: Rc<TableType>, rows: Vec<AbapValue>) -> Self {
        let mut itab = Self {
            ty,
            rows,
            hash_index: HashMap::new(),
            secondary_hash_indices: HashMap::new(),
            secondary_sorted_indices: HashMap::new(),
        };
        itab.rebuild_hash_index();
        itab
    }

    pub fn clear(&mut self) {
        self.rows.clear();
        self.hash_index.clear();
        self.secondary_hash_indices.clear();
        self.secondary_sorted_indices.clear();
    }

    /// Rebuild primary-key hash index and all secondary key indices (both `HASHED` and `SORTED`)
    /// after bulk mutations, `DELETE`, `MODIFY`, or `SORT`.
    pub fn rebuild_hash_index(&mut self) {
        self.hash_index.clear();
        if matches!(self.ty.kind, TableKind::Hashed) {
            self.hash_index.reserve(self.rows.len());
            for (idx, row) in self.rows.iter().enumerate() {
                let key = row_key_fingerprint(row, &self.ty.key_fields);
                self.hash_index.entry(key).or_insert(idx);
            }
        }
        self.rebuild_secondary_indices();
    }

    fn rebuild_secondary_indices(&mut self) {
        self.secondary_hash_indices.clear();
        self.secondary_sorted_indices.clear();
        if self.ty.secondary_keys.is_empty() || self.rows.is_empty() {
            return;
        }
        for sk in &self.ty.secondary_keys {
            match sk.kind {
                TableKind::Hashed => {
                    let mut map: HashMap<String, Vec<usize>> =
                        HashMap::with_capacity(self.rows.len());
                    for (idx, row) in self.rows.iter().enumerate() {
                        let fp = row_key_fingerprint(row, &sk.key_fields);
                        map.entry(fp).or_default().push(idx);
                    }
                    self.secondary_hash_indices.insert(sk.name.clone(), map);
                }
                TableKind::Sorted => {
                    let mut indices: Vec<usize> = (0..self.rows.len()).collect();
                    if !sk.key_fields.is_empty() {
                        indices.sort_by(|&ia, &ib| {
                            compare_row_keys(&self.rows[ia], &self.rows[ib], &sk.key_fields)
                        });
                    }
                    self.secondary_sorted_indices
                        .insert(sk.name.clone(), indices);
                }
                TableKind::Standard => {}
            }
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Strict ABAP `APPEND row TO itab` (1-based `sy-tabix` returned):
    /// - Forbidden on `HASHED TABLE` (`ItabAppendError::HashedTableNotAllowed`).
    /// - On `SORTED TABLE`, requires the new row's primary key to be `>=` the last row's key
    ///   (and strictly `>` when `UNIQUE`), raising `SortOrderViolation` / `DuplicateKey` instead
    ///   of silently reordering.
    /// - Also enforces any `UNIQUE` secondary keys.
    pub fn append_checked(&mut self, row: AbapValue) -> Result<usize, ItabAppendError> {
        if matches!(self.ty.kind, TableKind::Hashed) {
            return Err(ItabAppendError::HashedTableNotAllowed);
        }
        let coerced = row
            .convert_to(&self.ty.row_type)
            .map_err(ItabAppendError::Value)?;

        if matches!(self.ty.kind, TableKind::Sorted)
            && let Some(last) = self.rows.last()
        {
            match compare_row_keys(last, &coerced, &self.ty.key_fields) {
                Ordering::Greater => return Err(ItabAppendError::SortOrderViolation),
                Ordering::Equal if self.ty.unique => return Err(ItabAppendError::DuplicateKey),
                _ => {}
            }
        }

        // Enforce any UNIQUE secondary keys
        for sk in &self.ty.secondary_keys {
            if sk.unique
                && !sk.key_fields.is_empty()
                && self
                    .rows
                    .iter()
                    .any(|ex| compare_row_keys(ex, &coerced, &sk.key_fields).is_eq())
            {
                return Err(ItabAppendError::DuplicateKey);
            }
        }

        self.rows.push(coerced);
        if !self.ty.secondary_keys.is_empty() {
            self.rebuild_secondary_indices();
        }
        Ok(self.rows.len())
    }

    /// Populate/insert a row into the internal table (used by table constructors `VALUE`,
    /// `FILTER`, `CORRESPONDING`, and runtime helpers; delegates sorted/hashed tables to `insert_by_key`).
    pub fn append(&mut self, row: AbapValue) -> Result<usize, ValueError> {
        let coerced = row.convert_to(&self.ty.row_type)?;
        if matches!(self.ty.kind, TableKind::Sorted | TableKind::Hashed) {
            return self.insert_by_key(coerced).map(|opt| opt.unwrap_or(0));
        }
        self.rows.push(coerced);
        if !self.ty.secondary_keys.is_empty() {
            self.rebuild_secondary_indices();
        }
        Ok(self.rows.len())
    }

    /// Return 0-based row indices ordered according to a named secondary key (or natural order
    /// for primary / hashed keys).
    #[must_use]
    pub fn row_indices_for_key(&self, key_name: Option<&str>) -> Vec<usize> {
        if let Some(kname) = key_name
            && !kname.eq_ignore_ascii_case("PRIMARY_KEY")
            && let Some(sk) = self.ty.secondary_key(kname)
            && matches!(sk.kind, TableKind::Sorted)
            && !sk.key_fields.is_empty()
        {
            if let Some(cached) = self.secondary_sorted_indices.get(&sk.name)
                && cached.len() == self.rows.len()
            {
                return cached.clone();
            }
            let mut indices: Vec<usize> = (0..self.rows.len()).collect();
            indices.sort_by(|&ia, &ib| {
                compare_row_keys(&self.rows[ia], &self.rows[ib], &sk.key_fields)
            });
            return indices;
        }
        (0..self.rows.len()).collect()
    }

    /// `INSERT row INTO TABLE itab`. Returns `Ok(Some(tabix_1based))` on success,
    /// `Ok(None)` when `UNIQUE` key rejected a duplicate (`sy-subrc = 4`).
    pub fn insert_by_key(&mut self, row: AbapValue) -> Result<Option<usize>, ValueError> {
        let coerced = row.convert_to(&self.ty.row_type)?;
        // Enforce any UNIQUE secondary keys
        for sk in &self.ty.secondary_keys {
            if sk.unique && !sk.key_fields.is_empty() {
                if matches!(sk.kind, TableKind::Hashed)
                    && let Some(smap) = self.secondary_hash_indices.get(&sk.name)
                {
                    let fp = row_key_fingerprint(&coerced, &sk.key_fields);
                    if let Some(idxs) = smap.get(&fp)
                        && idxs.iter().any(|&ex_i| {
                            self.rows.get(ex_i).is_some_and(|ex| {
                                compare_row_keys(ex, &coerced, &sk.key_fields).is_eq()
                            })
                        })
                    {
                        return Ok(None);
                    }
                } else if self
                    .rows
                    .iter()
                    .any(|ex| compare_row_keys(ex, &coerced, &sk.key_fields).is_eq())
                {
                    return Ok(None);
                }
            }
        }
        let inserted = match self.ty.kind {
            TableKind::Standard => {
                self.rows.push(coerced);
                Some(self.rows.len())
            }
            TableKind::Sorted => {
                let pos = self.rows.partition_point(|existing| {
                    compare_row_keys(existing, &coerced, &self.ty.key_fields).is_lt()
                });
                if self.ty.unique
                    && pos < self.rows.len()
                    && compare_row_keys(&self.rows[pos], &coerced, &self.ty.key_fields).is_eq()
                {
                    return Ok(None);
                }
                // For non-unique sorted tables, insert after equal-key peers
                let insert_at = if !self.ty.unique {
                    self.rows.partition_point(|existing| {
                        compare_row_keys(existing, &coerced, &self.ty.key_fields).is_le()
                    })
                } else {
                    pos
                };
                self.rows.insert(insert_at, coerced);
                Some(insert_at + 1)
            }
            TableKind::Hashed => {
                if self.hash_index.len() != self.rows.len() {
                    self.rebuild_hash_index();
                }
                let fp = row_key_fingerprint(&coerced, &self.ty.key_fields);
                if let Some(&existing_idx) = self.hash_index.get(&fp)
                    && self.rows.get(existing_idx).is_some_and(|ex| {
                        compare_row_keys(ex, &coerced, &self.ty.key_fields).is_eq()
                    })
                {
                    return Ok(None);
                }
                let new_idx = self.rows.len();
                self.rows.push(coerced);
                self.hash_index.insert(fp, new_idx);
                Some(new_idx + 1)
            }
        };
        if inserted.is_some() && !self.ty.secondary_keys.is_empty() {
            self.rebuild_secondary_indices();
        }
        Ok(inserted)
    }

    /// 1-based index lookup (`lt_tab[ idx ]` or `READ TABLE lt_tab INDEX idx`).
    #[must_use]
    pub fn get_1based(&self, idx: i64) -> Option<&AbapValue> {
        if idx <= 0 {
            return None;
        }
        self.rows.get((idx - 1) as usize)
    }

    /// 1-based index lookup honoring an optional `USING KEY <k>` secondary sorted key.
    #[must_use]
    pub fn get_1based_using_key(
        &self,
        idx: i64,
        key_name: Option<&str>,
    ) -> Option<TableLookupHit<'_>> {
        if idx <= 0 {
            return None;
        }
        let pos0 = (idx - 1) as usize;
        if let Some(kname) = key_name
            && !kname.eq_ignore_ascii_case("PRIMARY_KEY")
            && let Some(sk) = self.ty.secondary_key(kname)
        {
            let order = self.row_indices_for_key(Some(&sk.name));
            let &phys = order.get(pos0)?;
            let row = self.rows.get(phys)?;
            return Some(TableLookupHit {
                physical_1based: phys + 1,
                key_tabix: pos0 + 1,
                row,
            });
        }
        let row = self.rows.get(pos0)?;
        Some(TableLookupHit {
            physical_1based: pos0 + 1,
            key_tabix: pos0 + 1,
            row,
        })
    }

    pub fn get_1based_mut(&mut self, idx: i64) -> Option<&mut AbapValue> {
        if idx <= 0 {
            return None;
        }
        self.rows.get_mut((idx - 1) as usize)
    }

    /// Key lookup honoring an optional `USING KEY <k>` secondary key (`SORTED` or `HASHED`).
    #[must_use]
    pub fn find_by_predicates_using_key(
        &self,
        predicates: &[(String, AbapValue)],
        key_name: Option<&str>,
    ) -> Option<TableLookupHit<'_>> {
        if let Some(kname) = key_name
            && !kname.eq_ignore_ascii_case("PRIMARY_KEY")
            && let Some(sk) = self.ty.secondary_key(kname)
        {
            match sk.kind {
                TableKind::Hashed => {
                    // O(1) secondary hash index lookup when predicates cover the hashed secondary key
                    if let Some(smap) = self.secondary_hash_indices.get(&sk.name)
                        && let Some(fp) = predicates_key_fingerprint(predicates, &sk.key_fields)
                    {
                        if let Some(idxs) = smap.get(&fp) {
                            for &idx in idxs {
                                if let Some(row) = self.rows.get(idx)
                                    && row_matches_predicates(row, predicates)
                                {
                                    return Some(TableLookupHit {
                                        physical_1based: idx + 1,
                                        key_tabix: idx + 1,
                                        row,
                                    });
                                }
                            }
                        }
                        return None;
                    }
                    // Fallback linear scan (e.g. partial predicates or freshly deserialized table)
                    for (i, row) in self.rows.iter().enumerate() {
                        if row_matches_predicates(row, predicates) {
                            return Some(TableLookupHit {
                                physical_1based: i + 1,
                                key_tabix: i + 1,
                                row,
                            });
                        }
                    }
                    return None;
                }
                TableKind::Sorted => {
                    let order = self.row_indices_for_key(Some(&sk.name));
                    if !order.is_empty()
                        && let Some(probe_vals) =
                            extract_ordered_key_preds(predicates, &sk.key_fields)
                    {
                        let pos = order.partition_point(|&phys| {
                            compare_row_to_key_vals(&self.rows[phys], &sk.key_fields, &probe_vals)
                                .is_lt()
                        });
                        let mut kpos = pos;
                        while let Some(&phys) = order.get(kpos) {
                            let row = &self.rows[phys];
                            if !compare_row_to_key_vals(row, &sk.key_fields, &probe_vals).is_eq() {
                                break;
                            }
                            if row_matches_predicates(row, predicates) {
                                return Some(TableLookupHit {
                                    physical_1based: phys + 1,
                                    key_tabix: kpos + 1,
                                    row,
                                });
                            }
                            kpos += 1;
                        }
                        return None;
                    }
                    // Partial/free-key scan in sorted secondary key order
                    for (kpos, &phys) in order.iter().enumerate() {
                        let row = &self.rows[phys];
                        if row_matches_predicates(row, predicates) {
                            return Some(TableLookupHit {
                                physical_1based: phys + 1,
                                key_tabix: kpos + 1,
                                row,
                            });
                        }
                    }
                    return None;
                }
                TableKind::Standard => {}
            }
        }
        self.find_by_predicates(predicates)
            .map(|(idx, row)| TableLookupHit {
                physical_1based: idx,
                key_tabix: idx,
                row,
            })
    }

    /// Key lookup (`READ TABLE ... WITH KEY k1 = v1 ...` or `lt_tab[ k1 = v1 ]`).
    /// Uses O(1) hash lookup for `HASHED TABLE` and O(log n) binary search for `SORTED TABLE`
    /// when predicates cover the declared primary key. Returns `(1-based tabix, &AbapValue)`.
    #[must_use]
    pub fn find_by_predicates(
        &self,
        predicates: &[(String, AbapValue)],
    ) -> Option<(usize, &AbapValue)> {
        // Fast path 1: O(1) primary-key hash index for `HASHED TABLE`
        if matches!(self.ty.kind, TableKind::Hashed)
            && self.hash_index.len() == self.rows.len()
            && let Some(fp) = predicates_key_fingerprint(predicates, &self.ty.key_fields)
            && let Some(&idx) = self.hash_index.get(&fp)
            && let Some(row) = self.rows.get(idx)
            && row_matches_predicates(row, predicates)
        {
            return Some((idx + 1, row));
        }

        // Fast path 2: O(log n) binary search for `SORTED TABLE` when all key fields are supplied
        if matches!(self.ty.kind, TableKind::Sorted)
            && !self.rows.is_empty()
            && let Some(probe_vals) = extract_ordered_key_preds(predicates, &self.ty.key_fields)
        {
            let pos = self.rows.partition_point(|row| {
                compare_row_to_key_vals(row, &self.ty.key_fields, &probe_vals).is_lt()
            });
            let mut idx = pos;
            while let Some(row) = self.rows.get(idx) {
                if !compare_row_to_key_vals(row, &self.ty.key_fields, &probe_vals).is_eq() {
                    break;
                }
                if row_matches_predicates(row, predicates) {
                    return Some((idx + 1, row));
                }
                idx += 1;
            }
            return None;
        }

        for (i, row) in self.rows.iter().enumerate() {
            if row_matches_predicates(row, predicates) {
                return Some((i + 1, row));
            }
        }
        None
    }

    /// Zero-allocation counterpart to [`Self::find_by_predicates`] for VM bytecode stack slices
    /// (`keys.len() == vals.len()`).
    #[must_use]
    pub fn find_by_key_slices(
        &self,
        keys: &[String],
        vals: &[AbapValue],
    ) -> Option<(usize, &AbapValue)> {
        debug_assert_eq!(keys.len(), vals.len());

        // Fast path 1: O(1) primary-key hash index for `HASHED TABLE`
        if matches!(self.ty.kind, TableKind::Hashed)
            && self.hash_index.len() == self.rows.len()
            && let Some(fp) = key_slices_fingerprint(keys, vals, &self.ty.key_fields)
            && let Some(&idx) = self.hash_index.get(&fp)
            && let Some(row) = self.rows.get(idx)
            && row_matches_key_slices(row, keys, vals)
        {
            return Some((idx + 1, row));
        }

        // Fast path 2: O(log n) binary search for `SORTED TABLE`
        if matches!(self.ty.kind, TableKind::Sorted)
            && !self.rows.is_empty()
            && let Some(probe_vals) =
                extract_ordered_key_slice_vals(keys, vals, &self.ty.key_fields)
        {
            let pos = self.rows.partition_point(|row| {
                compare_row_to_key_vals(row, &self.ty.key_fields, &probe_vals).is_lt()
            });
            let mut idx = pos;
            while let Some(row) = self.rows.get(idx) {
                if !compare_row_to_key_vals(row, &self.ty.key_fields, &probe_vals).is_eq() {
                    break;
                }
                if row_matches_key_slices(row, keys, vals) {
                    return Some((idx + 1, row));
                }
                idx += 1;
            }
            return None;
        }

        for (i, row) in self.rows.iter().enumerate() {
            if row_matches_key_slices(row, keys, vals) {
                return Some((i + 1, row));
            }
        }
        None
    }

    pub fn sort(&mut self, specs: &[SortSpec], default_descending: bool) {
        if matches!(self.ty.kind, TableKind::Sorted) {
            return;
        }
        if specs.is_empty() {
            let keys = self.ty.key_fields.clone();
            self.rows.sort_by(|a, b| {
                let ord = if keys.is_empty() {
                    a.abap_cmp(b)
                } else {
                    compare_row_keys(a, b, &keys)
                };
                if default_descending {
                    ord.reverse()
                } else {
                    ord
                }
            });
            self.rebuild_hash_index();
            return;
        }
        self.rows.sort_by(|a, b| {
            for spec in specs {
                let ord = match &spec.field {
                    Some(f) if !f.eq_ignore_ascii_case("table_line") => {
                        match (a.field(f), b.field(f)) {
                            (Some(va), Some(vb)) => va.abap_cmp(vb),
                            _ => Ordering::Equal,
                        }
                    }
                    _ => a.abap_cmp(b),
                };
                if ord != Ordering::Equal {
                    return if spec.descending { ord.reverse() } else { ord };
                }
            }
            Ordering::Equal
        });
        self.rebuild_hash_index();
    }
}

fn row_matches_predicates(row: &AbapValue, predicates: &[(String, AbapValue)]) -> bool {
    predicates.iter().all(|(field, expected)| {
        if field.eq_ignore_ascii_case("table_line") || field.is_empty() {
            row.abap_eq(expected)
        } else if let Some(val) = row.field(field) {
            val.abap_eq(expected)
        } else {
            false
        }
    })
}

fn row_matches_key_slices(row: &AbapValue, keys: &[String], vals: &[AbapValue]) -> bool {
    keys.iter().zip(vals).all(|(field, expected)| {
        if field.eq_ignore_ascii_case("table_line") || field.is_empty() {
            row.abap_eq(expected)
        } else if let Some(val) = row.field(field) {
            val.abap_eq(expected)
        } else {
            false
        }
    })
}

fn key_slices_fingerprint(
    keys: &[String],
    vals: &[AbapValue],
    key_fields: &[String],
) -> Option<String> {
    if key_fields.is_empty() {
        let idx = keys
            .iter()
            .position(|f| f.is_empty() || f.eq_ignore_ascii_case("table_line"))?;
        return Some(abap_value_fingerprint(&vals[idx]));
    }
    let mut out = String::new();
    for (i, k) in key_fields.iter().enumerate() {
        if i > 0 {
            out.push('\x1f');
        }
        let idx = if k.eq_ignore_ascii_case("table_line") {
            keys.iter()
                .position(|f| f.is_empty() || f.eq_ignore_ascii_case("table_line"))?
        } else {
            keys.iter().position(|f| f.eq_ignore_ascii_case(k))?
        };
        out.push_str(&abap_value_fingerprint(&vals[idx]));
    }
    Some(out)
}

fn extract_ordered_key_slice_vals<'a>(
    keys: &[String],
    vals: &'a [AbapValue],
    key_fields: &[String],
) -> Option<Vec<&'a AbapValue>> {
    if key_fields.is_empty() {
        let idx = keys
            .iter()
            .position(|f| f.is_empty() || f.eq_ignore_ascii_case("table_line"))?;
        return Some(vec![&vals[idx]]);
    }
    let mut out = Vec::with_capacity(key_fields.len());
    for k in key_fields {
        let idx = if k.eq_ignore_ascii_case("table_line") {
            keys.iter()
                .position(|f| f.is_empty() || f.eq_ignore_ascii_case("table_line"))?
        } else {
            keys.iter().position(|f| f.eq_ignore_ascii_case(k))?
        };
        out.push(&vals[idx]);
    }
    Some(out)
}

/// Canonical string fingerprint for an `AbapValue` key component so ABAP-equal values
/// (`Char("LH")` == `Str("LH  ")`, `Int4(42)` == `Int8(42)` == `Packed(42.00)`) hash identically.
fn abap_value_fingerprint(val: &AbapValue) -> String {
    match val {
        AbapValue::Int4(n) => format!("N:{n}"),
        AbapValue::Int8(n) => format!("N:{n}"),
        AbapValue::Float(f) => {
            if f.fract() == 0.0 && *f >= i64::MIN as f64 && *f <= i64::MAX as f64 {
                format!("N:{}", *f as i64)
            } else {
                format!("F:{f}")
            }
        }
        AbapValue::DecFloat(d) => {
            let s = d.to_string();
            let trimmed = if s.contains('.') && !s.contains(['e', 'E']) {
                s.trim_end_matches('0').trim_end_matches('.')
            } else {
                s.as_str()
            };
            format!("N:{trimmed}")
        }
        AbapValue::Packed(p) => {
            let s = p.to_string();
            let trimmed = if s.contains('.') {
                s.trim_end_matches('0').trim_end_matches('.')
            } else {
                s.as_str()
            };
            format!("N:{trimmed}")
        }
        AbapValue::Bool(b) => {
            if *b {
                "S:X".into()
            } else {
                "S:".into()
            }
        }
        other => format!("S:{}", other.to_abap_string().trim_end_matches(' ')),
    }
}

fn row_key_fingerprint(row: &AbapValue, key_fields: &[String]) -> String {
    if key_fields.is_empty() {
        return abap_value_fingerprint(row);
    }
    let mut out = String::new();
    for (i, k) in key_fields.iter().enumerate() {
        if i > 0 {
            out.push('\x1f');
        }
        if k.eq_ignore_ascii_case("table_line") {
            out.push_str(&abap_value_fingerprint(row));
        } else if let Some(v) = row.field(k) {
            out.push_str(&abap_value_fingerprint(v));
        }
    }
    out
}

fn predicates_key_fingerprint(
    predicates: &[(String, AbapValue)],
    key_fields: &[String],
) -> Option<String> {
    if key_fields.is_empty() {
        let (_, v) = predicates
            .iter()
            .find(|(f, _)| f.is_empty() || f.eq_ignore_ascii_case("table_line"))?;
        return Some(abap_value_fingerprint(v));
    }
    let mut out = String::new();
    for (i, k) in key_fields.iter().enumerate() {
        if i > 0 {
            out.push('\x1f');
        }
        let (_, v) = if k.eq_ignore_ascii_case("table_line") {
            predicates
                .iter()
                .find(|(f, _)| f.is_empty() || f.eq_ignore_ascii_case("table_line"))?
        } else {
            predicates.iter().find(|(f, _)| f.eq_ignore_ascii_case(k))?
        };
        out.push_str(&abap_value_fingerprint(v));
    }
    Some(out)
}

fn extract_ordered_key_preds<'a>(
    predicates: &'a [(String, AbapValue)],
    key_fields: &[String],
) -> Option<Vec<&'a AbapValue>> {
    if key_fields.is_empty() {
        let (_, v) = predicates
            .iter()
            .find(|(f, _)| f.is_empty() || f.eq_ignore_ascii_case("table_line"))?;
        return Some(vec![v]);
    }
    let mut vals = Vec::with_capacity(key_fields.len());
    for k in key_fields {
        let (_, v) = if k.eq_ignore_ascii_case("table_line") {
            predicates
                .iter()
                .find(|(f, _)| f.is_empty() || f.eq_ignore_ascii_case("table_line"))?
        } else {
            predicates.iter().find(|(f, _)| f.eq_ignore_ascii_case(k))?
        };
        vals.push(v);
    }
    Some(vals)
}

fn compare_row_to_key_vals(
    row: &AbapValue,
    key_fields: &[String],
    vals: &[&AbapValue],
) -> Ordering {
    if key_fields.is_empty() {
        return vals.first().map_or(Ordering::Equal, |v| row.abap_cmp(v));
    }
    for (k, expected) in key_fields.iter().zip(vals) {
        let ord = if k.eq_ignore_ascii_case("table_line") {
            row.abap_cmp(expected)
        } else if let Some(actual) = row.field(k) {
            actual.abap_cmp(expected)
        } else {
            Ordering::Equal
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn compare_row_keys(a: &AbapValue, b: &AbapValue, key_fields: &[String]) -> Ordering {
    if key_fields.is_empty() {
        return a.abap_cmp(b);
    }
    for k in key_fields {
        if k.eq_ignore_ascii_case("table_line") {
            let ord = a.abap_cmp(b);
            if ord != Ordering::Equal {
                return ord;
            }
            continue;
        }
        if let (Some(va), Some(vb)) = (a.field(k), b.field(k)) {
            let ord = va.abap_cmp(vb);
            if ord != Ordering::Equal {
                return ord;
            }
        }
    }
    Ordering::Equal
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AbapValue {
    Int4(i32),
    Int8(i64),
    Float(f64),
    DecFloat(DecFloat),
    Packed(PackedDecimal),
    Str(Rc<str>),
    Char {
        /// Stored without trailing spaces beyond `len`, padded logically on read/length.
        value: String,
        len: usize,
    },
    Numc {
        /// Always exact `len` ASCII `'0'..'9'` characters.
        digits: String,
        len: usize,
    },
    Date([u8; 8]),
    Time([u8; 6]),
    Bool(bool),
    XString(Vec<u8>),
    Struct(Box<StructValue>),
    /// Copy-on-write internal table (`Rc::make_mut` provides value-copy isolation!).
    Table(Rc<ItabData>),
    ObjRef {
        class_name: String,
        target: Option<HeapId>,
    },
    DataRef {
        target_type: AbapType,
        target: Option<HeapId>,
    },
}

impl AbapValue {
    #[must_use]
    pub fn initial_for(ty: &AbapType) -> Self {
        match ty {
            AbapType::Int1 | AbapType::Int2 | AbapType::Int4 => Self::Int4(0),
            AbapType::Int8 => Self::Int8(0),
            AbapType::Float => Self::Float(0.0),
            AbapType::DecFloat16 => Self::DecFloat(DecFloat::zero(DecFloatKind::DecFloat16)),
            AbapType::DecFloat34 => Self::DecFloat(DecFloat::zero(DecFloatKind::DecFloat34)),
            AbapType::Packed { len, decimals } => {
                Self::Packed(PackedDecimal::zero(*len, *decimals))
            }
            AbapType::String | AbapType::Any => Self::Str(Rc::from("")),
            AbapType::Generic(gk) => match gk {
                GenericKind::Numeric => Self::Int4(0),
                GenericKind::XSequence => Self::XString(Vec::new()),
                GenericKind::AnyTable | GenericKind::IndexTable | GenericKind::StandardTable => {
                    Self::Table(Rc::new(ItabData::new(Rc::new(TableType {
                        kind: TableKind::Standard,
                        row_type: AbapType::Any,
                        key_fields: Vec::new(),
                        unique: false,
                        secondary_keys: Vec::new(),
                    }))))
                }
                GenericKind::SortedTable => {
                    Self::Table(Rc::new(ItabData::new(Rc::new(TableType {
                        kind: TableKind::Sorted,
                        row_type: AbapType::Any,
                        key_fields: Vec::new(),
                        unique: false,
                        secondary_keys: Vec::new(),
                    }))))
                }
                GenericKind::HashedTable => {
                    Self::Table(Rc::new(ItabData::new(Rc::new(TableType {
                        kind: TableKind::Hashed,
                        row_type: AbapType::Any,
                        key_fields: Vec::new(),
                        unique: true,
                        secondary_keys: Vec::new(),
                    }))))
                }
                GenericKind::Any
                | GenericKind::Data
                | GenericKind::Simple
                | GenericKind::Clike
                | GenericKind::CSequence => Self::Str(Rc::from("")),
            },
            AbapType::Char(len) => Self::Char {
                value: String::new(),
                len: (*len).max(1),
            },
            AbapType::Numc(len) => {
                let n = (*len).max(1);
                Self::Numc {
                    digits: "0".repeat(n),
                    len: n,
                }
            }
            AbapType::Date => Self::Date(*b"00000000"),
            AbapType::Time => Self::Time(*b"000000"),
            AbapType::Bool => Self::Bool(false),
            AbapType::XString => Self::XString(Vec::new()),
            AbapType::Hex(len) => Self::XString(vec![0u8; (*len).max(1)]),
            AbapType::Struct(st) | AbapType::PolymorphicStruct(st) => {
                let fields = st.fields.iter().map(|f| Self::initial_for(&f.ty)).collect();
                Self::Struct(Box::new(StructValue {
                    ty: Rc::clone(st),
                    fields,
                }))
            }
            AbapType::NamedDataType(_) => Self::Str(Rc::from("")),
            AbapType::Table(tt) => Self::Table(Rc::new(ItabData::new(Rc::clone(tt)))),
            AbapType::ObjRef(cls) => Self::ObjRef {
                class_name: cls.clone(),
                target: None,
            },
            AbapType::DataRef(inner) => Self::DataRef {
                target_type: (**inner).clone(),
                target: None,
            },
        }
    }

    #[must_use]
    pub fn abap_type(&self) -> AbapType {
        match self {
            Self::Int4(_) => AbapType::Int4,
            Self::Int8(_) => AbapType::Int8,
            Self::Float(_) => AbapType::Float,
            Self::DecFloat(d) => match d.kind {
                DecFloatKind::DecFloat16 => AbapType::DecFloat16,
                DecFloatKind::DecFloat34 => AbapType::DecFloat34,
            },
            Self::Packed(p) => AbapType::Packed {
                len: p.len,
                decimals: p.decimals,
            },
            Self::Str(_) => AbapType::String,
            Self::Char { len, .. } => AbapType::Char(*len),
            Self::Numc { len, .. } => AbapType::Numc(*len),
            Self::Date(_) => AbapType::Date,
            Self::Time(_) => AbapType::Time,
            Self::Bool(_) => AbapType::Bool,
            Self::XString(_) => AbapType::XString,
            Self::Struct(s) => AbapType::Struct(Rc::clone(&s.ty)),
            Self::Table(t) => AbapType::Table(Rc::clone(&t.ty)),
            Self::ObjRef { class_name, .. } => AbapType::ObjRef(class_name.clone()),
            Self::DataRef { target_type, .. } => AbapType::DataRef(Box::new(target_type.clone())),
        }
    }

    #[must_use]
    pub fn is_initial(&self) -> bool {
        match self {
            Self::Int4(v) => *v == 0,
            Self::Int8(v) => *v == 0,
            Self::Float(v) => *v == 0.0,
            Self::DecFloat(d) => d.is_zero(),
            Self::Packed(p) => p.raw == 0,
            Self::Str(s) => s.is_empty(),
            Self::Char { value, .. } => value.trim_end_matches(' ').is_empty(),
            Self::Numc { digits, .. } => digits.bytes().all(|b| b == b'0'),
            Self::Date(d) => d == b"00000000",
            Self::Time(t) => t == b"000000",
            Self::Bool(b) => !*b,
            Self::XString(b) => b.is_empty(),
            Self::Struct(s) => s.fields.iter().all(Self::is_initial),
            Self::Table(t) => t.is_empty(),
            Self::ObjRef { target, .. } | Self::DataRef { target, .. } => target.is_none(),
        }
    }

    #[must_use]
    pub fn is_bound(&self) -> bool {
        matches!(
            self,
            Self::ObjRef {
                target: Some(_),
                ..
            } | Self::DataRef {
                target: Some(_),
                ..
            }
        )
    }

    /// Clear value in-place to its type's ABAP `INITIAL` state.
    pub fn clear(&mut self) {
        let ty = self.abap_type();
        *self = Self::initial_for(&ty);
    }

    #[must_use]
    pub fn field(&self, name: &str) -> Option<&AbapValue> {
        match self {
            Self::Struct(s) => s.get(name),
            _ => None,
        }
    }

    pub fn field_mut(&mut self, name: &str) -> Option<&mut AbapValue> {
        match self {
            Self::Struct(s) => s.get_mut(name),
            _ => None,
        }
    }

    /// Display representation for string templates `|...{ val }...|` and `out->write`.
    #[must_use]
    pub fn to_abap_string(&self) -> String {
        match self {
            Self::Int4(v) => v.to_string(),
            Self::Int8(v) => v.to_string(),
            Self::Float(v) => {
                if v.fract() == 0.0 && v.abs() < 1e15 {
                    format!("{v:.1}")
                } else {
                    v.to_string()
                }
            }
            Self::DecFloat(d) => d.to_string(),
            Self::Packed(p) => p.to_string(),
            Self::Str(s) => s.to_string(),
            Self::Char { value, .. } => value.trim_end_matches(' ').to_string(),
            Self::Numc { digits, .. } => digits.clone(),
            Self::Date(d) => String::from_utf8_lossy(d).into_owned(),
            Self::Time(t) => String::from_utf8_lossy(t).into_owned(),
            Self::Bool(b) => {
                if *b {
                    "X".into()
                } else {
                    String::new()
                }
            }
            Self::XString(bytes) => {
                let mut hex = String::with_capacity(bytes.len() * 2);
                for b in bytes {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{b:02X}");
                }
                hex
            }
            Self::Struct(s) => {
                let parts: Vec<String> =
                    s.ty.fields
                        .iter()
                        .zip(&s.fields)
                        .map(|(f, v)| {
                            format!("{}: {}", f.name.to_ascii_lowercase(), v.to_abap_string())
                        })
                        .collect();
                format!("{{ {} }}", parts.join(", "))
            }
            Self::Table(t) => format!("[table: {} rows]", t.len()),
            Self::ObjRef {
                class_name,
                target: Some(id),
            } => format!("<ref {class_name}#{id}>"),
            Self::ObjRef { target: None, .. } | Self::DataRef { target: None, .. } => {
                "<initial ref>".into()
            }
            Self::DataRef {
                target: Some(id), ..
            } => format!("<dref#{id}>"),
        }
    }

    pub fn to_i64(&self) -> Result<i64, ValueError> {
        match self {
            Self::Int4(v) => Ok(i64::from(*v)),
            Self::Int8(v) => Ok(*v),
            Self::Float(v) => Ok(v.round() as i64),
            Self::DecFloat(d) => d.to_i64_rounded(),
            Self::Packed(p) => Ok(p.to_i64_rounded()),
            Self::Date(d) => Ok(dats_to_abap_int(d)),
            Self::Time(t) => Ok(tims_to_seconds(t)),
            Self::Bool(b) => Ok(i64::from(*b)),
            Self::Numc { digits, .. } => digits
                .trim()
                .parse::<i64>()
                .map_err(|_| ValueError::ConversionNoNumber(digits.clone())),
            Self::Str(s) => parse_str_to_i64(s),
            Self::Char { value, .. } => parse_str_to_i64(value),
            other => Err(ValueError::IncompatibleTypes {
                from: other.abap_type().label(),
                to: "int8".into(),
            }),
        }
    }

    pub fn to_packed(&self, len: u8, decimals: u8) -> Result<PackedDecimal, ValueError> {
        match self {
            Self::Packed(p) => p.rescale(len, decimals),
            Self::Int4(v) => PackedDecimal::from_i64(i64::from(*v), len, decimals),
            Self::Int8(v) => PackedDecimal::from_i64(*v, len, decimals),
            Self::Float(v) => PackedDecimal::from_f64(*v, len, decimals),
            Self::DecFloat(d) => d.to_packed(len, decimals),
            Self::Str(s) => PackedDecimal::parse_str(s, len, decimals),
            Self::Char { value, .. } => PackedDecimal::parse_str(value, len, decimals),
            Self::Numc { digits, .. } => PackedDecimal::parse_str(digits, len, decimals),
            Self::Date(d) => PackedDecimal::from_i64(dats_to_abap_int(d), len, decimals),
            Self::Time(t) => PackedDecimal::from_i64(tims_to_seconds(t), len, decimals),
            other => Err(ValueError::IncompatibleTypes {
                from: other.abap_type().label(),
                to: format!("p({len}) DECIMALS {decimals}"),
            }),
        }
    }

    pub fn to_decfloat(&self, kind: DecFloatKind) -> Result<DecFloat, ValueError> {
        match self {
            Self::DecFloat(d) => d.rescale_to(kind),
            Self::Int4(v) => DecFloat::from_i64(i64::from(*v), kind),
            Self::Int8(v) => DecFloat::from_i64(*v, kind),
            Self::Float(v) => DecFloat::from_f64(*v, kind),
            Self::Packed(p) => DecFloat::from_packed(*p, kind),
            Self::Date(d) => DecFloat::from_i64(dats_to_abap_int(d), kind),
            Self::Time(t) => DecFloat::from_i64(tims_to_seconds(t), kind),
            Self::Str(s) => DecFloat::parse_str(s, kind),
            Self::Char { value, .. } => DecFloat::parse_str(value, kind),
            Self::Numc { digits, .. } => DecFloat::parse_str(digits, kind),
            other => Err(ValueError::IncompatibleTypes {
                from: other.abap_type().label(),
                to: match kind {
                    DecFloatKind::DecFloat16 => "decfloat16".into(),
                    DecFloatKind::DecFloat34 => "decfloat34".into(),
                },
            }),
        }
    }

    pub fn to_f64(&self) -> Result<f64, ValueError> {
        match self {
            Self::Float(v) => Ok(*v),
            Self::DecFloat(d) => Ok(d.to_f64()),
            Self::Int4(v) => Ok(f64::from(*v)),
            Self::Int8(v) => Ok(*v as f64),
            Self::Packed(p) => Ok(p.to_f64()),
            Self::Date(d) => Ok(dats_to_abap_int(d) as f64),
            Self::Time(t) => Ok(tims_to_seconds(t) as f64),
            Self::Str(s) => s
                .trim()
                .parse::<f64>()
                .map_err(|_| ValueError::ConversionNoNumber(s.to_string())),
            Self::Char { value, .. } => value
                .trim()
                .parse::<f64>()
                .map_err(|_| ValueError::ConversionNoNumber(value.clone())),
            Self::Numc { digits, .. } => digits
                .parse::<f64>()
                .map_err(|_| ValueError::ConversionNoNumber(digits.clone())),
            other => Err(ValueError::IncompatibleTypes {
                from: other.abap_type().label(),
                to: "f".into(),
            }),
        }
    }

    /// Convert `self` to `target` following ABAP assignment / `CONV` conversion rules.
    pub fn convert_to(&self, target: &AbapType) -> Result<Self, ValueError> {
        match target {
            AbapType::Any | AbapType::Generic(GenericKind::Any | GenericKind::Data) => {
                Ok(self.clone())
            }
            AbapType::Generic(_) => {
                if self.abap_type().is_compatible_with(target) {
                    Ok(self.clone())
                } else {
                    Err(ValueError::IncompatibleTypes {
                        from: self.abap_type().label(),
                        to: target.label(),
                    })
                }
            }
            AbapType::Int1 => {
                let n = self.to_i64()?;
                if !(0..=255).contains(&n) {
                    return Err(ValueError::ArithmeticOverflow);
                }
                Ok(Self::Int4(n as i32))
            }
            AbapType::Int2 => {
                let n = self.to_i64()?;
                let v = i16::try_from(n).map_err(|_| ValueError::ArithmeticOverflow)?;
                Ok(Self::Int4(i32::from(v)))
            }
            AbapType::Int4 => {
                let n = self.to_i64()?;
                let v = i32::try_from(n).map_err(|_| ValueError::ArithmeticOverflow)?;
                Ok(Self::Int4(v))
            }
            AbapType::Int8 => Ok(Self::Int8(self.to_i64()?)),
            AbapType::Float => Ok(Self::Float(self.to_f64()?)),
            AbapType::DecFloat16 => Ok(Self::DecFloat(self.to_decfloat(DecFloatKind::DecFloat16)?)),
            AbapType::DecFloat34 => Ok(Self::DecFloat(self.to_decfloat(DecFloatKind::DecFloat34)?)),
            AbapType::Packed { len, decimals } => {
                Ok(Self::Packed(self.to_packed(*len, *decimals)?))
            }
            AbapType::String => Ok(Self::Str(Rc::from(self.to_abap_string()))),
            AbapType::Char(len) => {
                let max_len = (*len).max(1);
                let raw = match self {
                    Self::Bool(b) => {
                        if *b {
                            "X".to_string()
                        } else {
                            String::new()
                        }
                    }
                    _ => self.to_abap_string(),
                };
                let truncated: String = raw
                    .chars()
                    .take(max_len)
                    .collect::<String>()
                    .trim_end_matches(' ')
                    .to_string();
                Ok(Self::Char {
                    value: truncated,
                    len: max_len,
                })
            }
            AbapType::Numc(len) => {
                let n = (*len).max(1);
                let digits_only: String = match self {
                    Self::Int4(_)
                    | Self::Int8(_)
                    | Self::Packed(_)
                    | Self::DecFloat(_)
                    | Self::Float(_) => {
                        let iv = self.to_i64()?.unsigned_abs();
                        iv.to_string()
                    }
                    _ => self
                        .to_abap_string()
                        .chars()
                        .filter(char::is_ascii_digit)
                        .collect(),
                };
                let padded = if digits_only.len() >= n {
                    digits_only[digits_only.len() - n..].to_string()
                } else {
                    format!("{digits_only:0>n$}")
                };
                Ok(Self::Numc {
                    digits: padded,
                    len: n,
                })
            }
            AbapType::Date => match self {
                Self::Date(d) => Ok(Self::Date(*d)),
                Self::Int4(_)
                | Self::Int8(_)
                | Self::Packed(_)
                | Self::DecFloat(_)
                | Self::Float(_) => Ok(Self::Date(abap_int_to_dats(self.to_i64()?))),
                _ => {
                    let s = self.to_abap_string();
                    let mut out = *b"00000000";
                    for (i, b) in s.bytes().take(8).enumerate() {
                        out[i] = b;
                    }
                    Ok(Self::Date(out))
                }
            },
            AbapType::Time => match self {
                Self::Time(t) => Ok(Self::Time(*t)),
                Self::Int4(_)
                | Self::Int8(_)
                | Self::Packed(_)
                | Self::DecFloat(_)
                | Self::Float(_) => Ok(Self::Time(seconds_to_tims(self.to_i64()?))),
                _ => {
                    let s = self.to_abap_string();
                    let mut out = *b"000000";
                    for (i, b) in s.bytes().take(6).enumerate() {
                        out[i] = b;
                    }
                    Ok(Self::Time(out))
                }
            },
            AbapType::Bool => {
                let b = match self {
                    Self::Bool(v) => *v,
                    Self::Str(s) => s.as_ref() == "X" || s.eq_ignore_ascii_case("true"),
                    Self::Char { value, .. } => value == "X" || value.eq_ignore_ascii_case("true"),
                    _ => !self.is_initial(),
                };
                Ok(Self::Bool(b))
            }
            AbapType::XString => match self {
                Self::XString(b) => Ok(Self::XString(b.clone())),
                _ => {
                    let hex = self.to_abap_string();
                    let clean = hex.trim();
                    let mut bytes = Vec::with_capacity(clean.len() / 2);
                    let raw = clean.as_bytes();
                    let mut i = 0;
                    while i + 1 < raw.len() {
                        let pair = std::str::from_utf8(&raw[i..i + 2]).unwrap_or("00");
                        let byte = u8::from_str_radix(pair, 16)
                            .map_err(|_| ValueError::ConversionNoNumber(hex.clone()))?;
                        bytes.push(byte);
                        i += 2;
                    }
                    Ok(Self::XString(bytes))
                }
            },
            AbapType::Hex(len) => {
                let target_len = (*len).max(1);
                let Self::XString(mut bytes) = self.convert_to(&AbapType::XString)? else {
                    unreachable!()
                };
                bytes.resize(target_len, 0);
                Ok(Self::XString(bytes))
            }
            AbapType::PolymorphicStruct(req_st) => match self {
                Self::Struct(src_st) => {
                    // Validate every required component in `ANY STRUCTURE CONTAINING ...` (order-independent)
                    // and preserve ALL runtime fields (structural elasticity)!
                    let out_st = (**src_st).clone();
                    for rf in &req_st.fields {
                        let Some(fidx) = out_st.ty.field_index(&rf.name) else {
                            return Err(ValueError::IncompatibleTypes {
                                from: self.abap_type().label(),
                                to: target.label(),
                            });
                        };
                        if !out_st.ty.fields[fidx].ty.is_compatible_with(&rf.ty) {
                            return Err(ValueError::IncompatibleTypes {
                                from: out_st.ty.fields[fidx].ty.label(),
                                to: rf.ty.label(),
                            });
                        }
                    }
                    Ok(Self::Struct(Box::new(out_st)))
                }
                other => Err(ValueError::IncompatibleTypes {
                    from: other.abap_type().label(),
                    to: target.label(),
                }),
            },
            AbapType::NamedDataType(_) => Ok(self.clone()),
            AbapType::Struct(target_st) => match self {
                Self::Struct(src_st) => {
                    if Rc::ptr_eq(&src_st.ty, target_st) {
                        return Ok(self.clone());
                    }
                    let is_rap_derived = |st: &StructType| {
                        st.name
                            .as_deref()
                            .is_some_and(|n| n.starts_with('%') || n.contains(" LINE FOR "))
                    };
                    // Positional assignment if exact same layout, name-based for RAP derived structs
                    // (e.g. Base vs Projection `%ELEMENT`/`%CONTROL`/`%DATA`/`REPORTED LINE FOR ...`),
                    // otherwise positional fallback for flat/compatible ABAP structures.
                    if src_st.ty.fields.len() == target_st.fields.len()
                        && src_st
                            .ty
                            .fields
                            .iter()
                            .zip(&target_st.fields)
                            .all(|(a, b)| a.name == b.name)
                    {
                        let mut fields = Vec::with_capacity(target_st.fields.len());
                        for (val, tf) in src_st.fields.iter().zip(&target_st.fields) {
                            fields.push(val.convert_to(&tf.ty)?);
                        }
                        Ok(Self::Struct(Box::new(StructValue {
                            ty: Rc::clone(target_st),
                            fields,
                        })))
                    } else if is_rap_derived(&src_st.ty) || is_rap_derived(target_st) {
                        let mut fields = Vec::with_capacity(target_st.fields.len());
                        for tf in &target_st.fields {
                            if let Some(sv) = src_st.get(&tf.name) {
                                fields.push(sv.convert_to(&tf.ty)?);
                            } else {
                                fields.push(Self::initial_for(&tf.ty));
                            }
                        }
                        Ok(Self::Struct(Box::new(StructValue {
                            ty: Rc::clone(target_st),
                            fields,
                        })))
                    } else {
                        // Component-by-position fallback for flat/compatible structures
                        let mut fields = Vec::with_capacity(target_st.fields.len());
                        for (idx, tf) in target_st.fields.iter().enumerate() {
                            if let Some(sv) = src_st.fields.get(idx) {
                                fields.push(sv.convert_to(&tf.ty)?);
                            } else {
                                fields.push(Self::initial_for(&tf.ty));
                            }
                        }
                        Ok(Self::Struct(Box::new(StructValue {
                            ty: Rc::clone(target_st),
                            fields,
                        })))
                    }
                }
                other => {
                    // Allow scalar string assignment into RAP `%FAIL` single-field `{ CAUSE }` struct
                    if target_st.fields.len() == 1 && target_st.fields[0].name == "CAUSE" {
                        let c = other.convert_to(&target_st.fields[0].ty)?;
                        return Ok(Self::Struct(Box::new(StructValue {
                            ty: Rc::clone(target_st),
                            fields: vec![c],
                        })));
                    }
                    Err(ValueError::IncompatibleTypes {
                        from: other.abap_type().label(),
                        to: target.label(),
                    })
                }
            },
            AbapType::Table(target_tt) => match self {
                Self::Table(src_tt) => {
                    if src_tt.ty == *target_tt {
                        // O(1) Copy-on-write share!
                        return Ok(Self::Table(Rc::clone(src_tt)));
                    }
                    let mut new_itab = ItabData::new(Rc::clone(target_tt));
                    for row in &src_tt.rows {
                        let _ = new_itab.insert_by_key(row.clone())?;
                    }
                    Ok(Self::Table(Rc::new(new_itab)))
                }
                other => Err(ValueError::IncompatibleTypes {
                    from: other.abap_type().label(),
                    to: target.label(),
                }),
            },
            AbapType::ObjRef(target_cls) => match self {
                Self::ObjRef { target, .. } => Ok(Self::ObjRef {
                    class_name: target_cls.clone(),
                    target: *target,
                }),
                other => Err(ValueError::IncompatibleTypes {
                    from: other.abap_type().label(),
                    to: target.label(),
                }),
            },
            AbapType::DataRef(inner) => match self {
                Self::DataRef { target, .. } => Ok(Self::DataRef {
                    target_type: (**inner).clone(),
                    target: *target,
                }),
                other => Err(ValueError::IncompatibleTypes {
                    from: other.abap_type().label(),
                    to: target.label(),
                }),
            },
        }
    }

    /// `CORRESPONDING #( src [MAPPING dst = src ...] )` component-by-name copy!
    pub fn move_corresponding_from(
        &mut self,
        src: &AbapValue,
        mappings: &[(String, String)],
    ) -> Result<(), ValueError> {
        self.move_corresponding_with_options(src, mappings, false, &[], false)
    }

    /// `CORRESPONDING #( [DEEP] src [DISCARDING DUPLICATES] [MAPPING dst = src ...] [EXCEPT * | f1 f2 ...] )`
    pub fn move_corresponding_with_options(
        &mut self,
        src: &AbapValue,
        mappings: &[(String, String)],
        except_all: bool,
        except_fields: &[String],
        discarding_duplicates: bool,
    ) -> Result<(), ValueError> {
        self.move_corresponding_impl(
            src,
            mappings,
            except_all,
            except_fields,
            discarding_duplicates,
            true,
        )
    }

    pub fn move_corresponding_impl(
        &mut self,
        src: &AbapValue,
        mappings: &[(String, String)],
        except_all: bool,
        except_fields: &[String],
        discarding_duplicates: bool,
        is_deep: bool,
    ) -> Result<(), ValueError> {
        match (self, src) {
            (Self::Struct(dst_s), Self::Struct(src_s)) => {
                let dst_fields = dst_s.ty.fields.clone();
                for (idx, df) in dst_fields.iter().enumerate() {
                    let mapped_src = mappings
                        .iter()
                        .find(|(target_f, _)| target_f.eq_ignore_ascii_case(&df.name))
                        .map(|(_, src_f)| src_f.as_str());
                    if mapped_src.is_none()
                        && (except_all
                            || except_fields
                                .iter()
                                .any(|ef| ef.eq_ignore_ascii_case(&df.name)))
                    {
                        continue;
                    }
                    let src_name = mapped_src.unwrap_or(df.name.as_str());
                    if let Some(sv) = src_s.get(src_name) {
                        if is_deep
                            && ((matches!(df.ty, AbapType::Struct(_))
                                && matches!(sv, AbapValue::Struct(_)))
                                || (matches!(df.ty, AbapType::Table(_))
                                    && matches!(sv, AbapValue::Table(_))))
                        {
                            dst_s.fields[idx].move_corresponding_impl(
                                sv,
                                &[],
                                false,
                                &[],
                                false,
                                true,
                            )?;
                        } else {
                            dst_s.fields[idx] = sv.convert_to(&df.ty)?;
                        }
                    }
                }
                Ok(())
            }
            (Self::Table(dst_rc), Self::Table(src_rc)) => {
                let dst_tab = Rc::make_mut(dst_rc);
                dst_tab.clear();
                for srow in &src_rc.rows {
                    let mut drow = AbapValue::initial_for(&dst_tab.ty.row_type);
                    drow.move_corresponding_impl(
                        srow,
                        mappings,
                        except_all,
                        except_fields,
                        false,
                        is_deep,
                    )?;
                    if discarding_duplicates {
                        let is_dup = if dst_tab.ty.key_fields.is_empty() {
                            dst_tab.rows.iter().any(|ex| ex.abap_eq(&drow))
                        } else {
                            dst_tab.rows.iter().any(|ex| {
                                dst_tab.ty.key_fields.iter().all(|kf| {
                                    match (ex.field(kf), drow.field(kf)) {
                                        (Some(a), Some(b)) => a.abap_eq(b),
                                        _ => false,
                                    }
                                })
                            })
                        };
                        if is_dup {
                            continue;
                        }
                    }
                    let _ = dst_tab.insert_by_key(drow)?;
                }
                Ok(())
            }
            (dst, other) => Err(ValueError::IncompatibleTypes {
                from: other.abap_type().label(),
                to: dst.abap_type().label(),
            }),
        }
    }

    #[must_use]
    pub fn abap_eq(&self, other: &Self) -> bool {
        self.abap_cmp(other) == Ordering::Equal
    }

    #[must_use]
    pub fn abap_cmp(&self, other: &Self) -> Ordering {
        // Numeric promotion if either operand is numeric (and the other can parse or is numeric)
        if self.abap_type().is_numeric() || other.abap_type().is_numeric() {
            if matches!(self, Self::Float(_)) || matches!(other, Self::Float(_)) {
                if let (Ok(a), Ok(b)) = (self.to_f64(), other.to_f64()) {
                    return a.total_cmp(&b);
                }
            } else if matches!(self, Self::DecFloat(_)) || matches!(other, Self::DecFloat(_)) {
                if let (Ok(a), Ok(b)) = (
                    self.to_decfloat(DecFloatKind::DecFloat34),
                    other.to_decfloat(DecFloatKind::DecFloat34),
                ) {
                    return a.cmp(&b);
                }
            } else if matches!(self, Self::Packed(_)) || matches!(other, Self::Packed(_)) {
                if let (Ok(a), Ok(b)) = (self.to_packed(16, 14), other.to_packed(16, 14)) {
                    return a.cmp(&b);
                }
            } else if let (Ok(a), Ok(b)) = (self.to_i64(), other.to_i64()) {
                return a.cmp(&b);
            }
        }

        // Date / Time integer promotion when compared against numbers handled above; same-type next:
        match (self, other) {
            (Self::Str(a), Self::Str(b)) => a.cmp(b),
            // ABAP `c` comparison ignores trailing blanks; `string` vs `c` converts `c` trimmed!
            (Self::Char { value: a, .. }, Self::Char { value: b, .. }) => {
                a.trim_end_matches(' ').cmp(b.trim_end_matches(' '))
            }
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::ObjRef { target: a, .. }, Self::ObjRef { target: b, .. }) => a.cmp(b),
            (Self::Struct(a), Self::Struct(b)) => {
                for (va, vb) in a.fields.iter().zip(&b.fields) {
                    let ord = va.abap_cmp(vb);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                a.fields.len().cmp(&b.fields.len())
            }
            (Self::Table(a), Self::Table(b)) => {
                for (ra, rb) in a.rows.iter().zip(&b.rows) {
                    let ord = ra.abap_cmp(rb);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                a.len().cmp(&b.len())
            }
            _ => {
                let sa = self.to_abap_string();
                let sb = other.to_abap_string();
                sa.trim_end_matches(' ').cmp(sb.trim_end_matches(' '))
            }
        }
    }

    /// ABAP `CS` (Contains String, case-insensitive).
    #[must_use]
    pub fn contains_string(&self, needle: &Self) -> bool {
        let hay = self.to_abap_string().to_ascii_lowercase();
        let sub = needle.to_abap_string().to_ascii_lowercase();
        hay.contains(&sub)
    }

    /// ABAP `CP` (Covers Pattern: `*` any chars, `+` single char, `#` escape; case-insensitive unless escaped).
    #[must_use]
    pub fn covers_pattern(&self, pattern: &Self) -> bool {
        let text: Vec<char> = self.to_abap_string().chars().collect();
        let pat: Vec<char> = pattern.to_abap_string().chars().collect();
        cp_match(&text, &pat)
    }
}

fn parse_str_to_i64(s: &str) -> Result<i64, ValueError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if let Ok(v) = trimmed.parse::<i64>() {
        return Ok(v);
    }
    let pd = PackedDecimal::parse_str(trimmed, 16, 6)?;
    Ok(pd.to_i64_rounded())
}

fn cp_match(text: &[char], pat: &[char]) -> bool {
    if pat.is_empty() {
        return text.is_empty();
    }
    if pat[0] == '*' {
        for skip in 0..=text.len() {
            if cp_match(&text[skip..], &pat[1..]) {
                return true;
            }
        }
        return false;
    }
    if pat[0] == '#' {
        if pat.len() < 2 || text.is_empty() {
            return false;
        }
        return text[0] == pat[1] && cp_match(&text[1..], &pat[2..]);
    }
    if text.is_empty() {
        return false;
    }
    if pat[0] == '+' || text[0].eq_ignore_ascii_case(&pat[0]) {
        return cp_match(&text[1..], &pat[1..]);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{SecondaryTableKey, StructField};

    #[test]
    fn append_checked_enforces_sorted_and_hashed_constraints() {
        let hashed_ty = Rc::new(TableType {
            kind: TableKind::Hashed,
            row_type: AbapType::Int4,
            key_fields: vec!["TABLE_LINE".into()],
            unique: true,
            secondary_keys: Vec::new(),
        });
        let mut htab = ItabData::new(hashed_ty);
        assert_eq!(
            htab.append_checked(AbapValue::Int4(1)),
            Err(ItabAppendError::HashedTableNotAllowed)
        );

        let sorted_unique_ty = Rc::new(TableType {
            kind: TableKind::Sorted,
            row_type: AbapType::Int4,
            key_fields: vec!["TABLE_LINE".into()],
            unique: true,
            secondary_keys: Vec::new(),
        });
        let mut stab = ItabData::new(sorted_unique_ty);
        assert_eq!(stab.append_checked(AbapValue::Int4(10)), Ok(1));
        assert_eq!(stab.append_checked(AbapValue::Int4(20)), Ok(2));
        assert_eq!(
            stab.append_checked(AbapValue::Int4(20)),
            Err(ItabAppendError::DuplicateKey)
        );
        assert_eq!(
            stab.append_checked(AbapValue::Int4(15)),
            Err(ItabAppendError::SortOrderViolation)
        );

        let sorted_nonunique_ty = Rc::new(TableType {
            kind: TableKind::Sorted,
            row_type: AbapType::Int4,
            key_fields: vec!["TABLE_LINE".into()],
            unique: false,
            secondary_keys: Vec::new(),
        });
        let mut snu = ItabData::new(sorted_nonunique_ty);
        assert_eq!(snu.append_checked(AbapValue::Int4(10)), Ok(1));
        assert_eq!(snu.append_checked(AbapValue::Int4(10)), Ok(2));
        assert_eq!(
            snu.append_checked(AbapValue::Int4(5)),
            Err(ItabAppendError::SortOrderViolation)
        );
    }

    #[test]
    fn secondary_sorted_and_hashed_key_lookups_work() {
        let st = Rc::new(StructType {
            name: Some("TY_ITEM".into()),
            fields: vec![
                StructField {
                    name: "CODE".into(),
                    ty: AbapType::String,
                },
                StructField {
                    name: "PRICE".into(),
                    ty: AbapType::Int4,
                },
            ],
        });
        let tt = Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::Struct(Rc::clone(&st)),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: vec![
                SecondaryTableKey {
                    name: "BY_PRICE".into(),
                    kind: TableKind::Sorted,
                    key_fields: vec!["PRICE".into()],
                    unique: false,
                },
                SecondaryTableKey {
                    name: "BY_CODE".into(),
                    kind: TableKind::Hashed,
                    key_fields: vec!["CODE".into()],
                    unique: true,
                },
            ],
        });
        let mk = |code: &str, price: i32| {
            AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(&st),
                fields: vec![AbapValue::Str(Rc::from(code)), AbapValue::Int4(price)],
            }))
        };
        let mut tab = ItabData::new(tt);
        tab.append_checked(mk("C3", 300)).unwrap();
        tab.append_checked(mk("A1", 100)).unwrap();
        tab.append_checked(mk("B2", 200)).unwrap();
        // Duplicate on unique hashed secondary key rejected!
        assert_eq!(
            tab.append_checked(mk("B2", 999)),
            Err(ItabAppendError::DuplicateKey)
        );

        let first_by_price = tab.get_1based_using_key(1, Some("BY_PRICE")).unwrap();
        assert_eq!(first_by_price.key_tabix, 1);
        assert_eq!(first_by_price.physical_1based, 2);
        assert_eq!(
            first_by_price.row.field("CODE").unwrap().to_abap_string(),
            "A1"
        );

        let by_code = tab
            .find_by_predicates_using_key(
                &[("CODE".into(), AbapValue::Str(Rc::from("B2")))],
                Some("BY_CODE"),
            )
            .unwrap();
        assert_eq!(by_code.physical_1based, 3);
        assert_eq!(by_code.row.field("PRICE").unwrap().to_i64().unwrap(), 200);
    }
}
