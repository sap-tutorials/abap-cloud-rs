//! ABAP CDS Metadata Extension (`DDLX` — `ANNOTATE VIEW ...`) & UI/Semantic Annotation lowerer.
//!
//! Extracts structured Fiori Elements UI annotations (`@UI.headerInfo`, `@UI.facet`,
//! `@UI.lineItem`, `@UI.identification`, `@UI.selectionField`, `@UI.hidden`,
//! `@UI.textArrangement`), value helps (`@Consumption.valueHelpDefinition`), text elements
//! (`@ObjectModel.text.element`, `@ObjectModel.semanticKey`), search (`@Search.*`), and
//! semantics (`@Semantics.amount.currencyCode`, `@Semantics.largeObject`) from both `DDLS`
//! views and `DDLX` metadata extensions.

use std::collections::HashMap;

use abap_cloud_syntax::SourceText;
use abap_cloud_syntax::cds::SyntaxKind as K;
use abap_cloud_syntax::cds::SyntaxNode;
use abap_cloud_syntax::cds::ast::{Annotation, AstNode, Definition, Element, SourceFile};
use serde::{Deserialize, Serialize};

use crate::diagnostics::CloudDiagnostic;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiHeaderInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name_plural: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiFacetDef {
    pub id: String,
    pub facet_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub position: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_element: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiActionAnnotation {
    pub data_action: String,
    pub label: String,
    pub position: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValueHelpDef {
    pub entity_name: String,
    pub element: String,
    #[serde(default)]
    pub use_for_validation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeObjectDef {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acceptable_mime_types: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiFieldAnnotation {
    /// Original-case field name (e.g. `TravelID`).
    pub field_name: String,
    /// Uppercase canonical field name (`TRAVELID`).
    pub field_upper: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_item_position: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_item_importance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identification_position: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_field_position: Option<i32>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_element: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_arrangement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currency_code_field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_help: Option<ValueHelpDef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub large_object: Option<LargeObjectDef>,
    #[serde(default)]
    pub default_search_element: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub line_item_actions: Vec<UiActionAnnotation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identification_actions: Vec<UiActionAnnotation>,
}

/// Merged Fiori UI & Semantic metadata for a CDS View Entity (combining base `DDLS`,
/// projection `DDLS`, and `DDLX` metadata extensions).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityUiMetadata {
    /// Uppercase target CDS entity name (`ZRAP100_C_TRAVELTP_SOL`).
    pub entity_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub searchable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub semantic_keys: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_info: Option<UiHeaderInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facets: Vec<UiFacetDef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<UiFieldAnnotation>,
}

impl EntityUiMetadata {
    fn field_mut(&mut self, field_name: &str) -> &mut UiFieldAnnotation {
        let up = field_name.trim().to_ascii_uppercase();
        if let Some(pos) = self.fields.iter().position(|f| f.field_upper == up) {
            return &mut self.fields[pos];
        }
        self.fields.push(UiFieldAnnotation {
            field_name: field_name.trim().to_string(),
            field_upper: up,
            ..Default::default()
        });
        self.fields.last_mut().unwrap()
    }

    pub fn merge_from(&mut self, other: &EntityUiMetadata) {
        if other.label.is_some() {
            self.label = other.label.clone();
        }
        if other.searchable {
            self.searchable = true;
        }
        if !other.semantic_keys.is_empty() {
            self.semantic_keys = other.semantic_keys.clone();
        }
        if let Some(hi) = &other.header_info {
            let dst = self.header_info.get_or_insert_with(UiHeaderInfo::default);
            if hi.type_name.is_some() {
                dst.type_name = hi.type_name.clone();
            }
            if hi.type_name_plural.is_some() {
                dst.type_name_plural = hi.type_name_plural.clone();
            }
            if hi.title_value.is_some() {
                dst.title_value = hi.title_value.clone();
            }
            if hi.description_value.is_some() {
                dst.description_value = hi.description_value.clone();
            }
            if hi.image_url.is_some() {
                dst.image_url = hi.image_url.clone();
            }
        }
        for fac in &other.facets {
            if !self.facets.iter().any(|f| f.id == fac.id) {
                self.facets.push(fac.clone());
            }
        }
        for of in &other.fields {
            let df = self.field_mut(&of.field_name);
            if of.label.is_some() {
                df.label = of.label.clone();
            }
            if of.line_item_position.is_some() {
                df.line_item_position = of.line_item_position;
            }
            if of.line_item_importance.is_some() {
                df.line_item_importance = of.line_item_importance.clone();
            }
            if of.identification_position.is_some() {
                df.identification_position = of.identification_position;
            }
            if of.selection_field_position.is_some() {
                df.selection_field_position = of.selection_field_position;
            }
            if of.hidden {
                df.hidden = true;
            }
            if of.text_element.is_some() {
                df.text_element = of.text_element.clone();
            }
            if of.text_arrangement.is_some() {
                df.text_arrangement = of.text_arrangement.clone();
            }
            if of.currency_code_field.is_some() {
                df.currency_code_field = of.currency_code_field.clone();
            }
            if of.value_help.is_some() {
                df.value_help = of.value_help.clone();
            }
            if of.large_object.is_some() {
                df.large_object = of.large_object.clone();
            }
            if of.default_search_element {
                df.default_search_element = true;
            }
            for act in &of.line_item_actions {
                if !df
                    .line_item_actions
                    .iter()
                    .any(|a| a.data_action.eq_ignore_ascii_case(&act.data_action))
                {
                    df.line_item_actions.push(act.clone());
                }
            }
            for act in &of.identification_actions {
                if !df
                    .identification_actions
                    .iter()
                    .any(|a| a.data_action.eq_ignore_ascii_case(&act.data_action))
                {
                    df.identification_actions.push(act.clone());
                }
            }
        }
    }
}

/// Extract and merge Fiori UI & Semantic annotations from all `DDLS` and `DDLX` files.
pub fn lower_ui_metadata(
    cds_sources: &[(String, SourceText)],
    ddlx_sources: &[(String, SourceText)],
    projection_bases: &HashMap<String, String>,
    _diagnostics: &mut Vec<CloudDiagnostic>,
) -> HashMap<String, EntityUiMetadata> {
    let mut map: HashMap<String, EntityUiMetadata> = HashMap::new();

    // Pass 1: Extract annotations directly from `DDLS` view entities
    for (_file_name, src) in cds_sources {
        let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Ddls);
        let Some(sf) = SourceFile::cast(parse.syntax()) else {
            continue;
        };
        let file_annots: Vec<Annotation> = sf.annotations().collect();
        for def in sf.definitions() {
            if !matches!(def.kind(), K::ViewEntityDef | K::ViewDef) {
                continue;
            }
            let Some(raw_name) = def.name() else {
                continue;
            };
            let entity_up = raw_name.trim().to_ascii_uppercase();
            let entry = map
                .entry(entity_up.clone())
                .or_insert_with(|| EntityUiMetadata {
                    entity_name: entity_up,
                    ..Default::default()
                });
            apply_header_annotations(entry, &file_annots);
            let def_annots: Vec<Annotation> = def
                .syntax()
                .children()
                .filter_map(Annotation::cast)
                .collect();
            apply_header_annotations(entry, &def_annots);
            extract_elements_from_definition(entry, &def);
        }
    }

    // Inherit base view semantic/UI annotations (e.g. `@Semantics.amount.currencyCode`, `@Semantics.largeObject`)
    // onto `AS PROJECTION ON <BaseView>` views before applying `DDLX` overlays!
    let base_snapshot = map.clone();
    for (proj_name, base_name) in projection_bases {
        if let Some(base_meta) = base_snapshot.get(base_name) {
            let mut merged = base_meta.clone();
            merged.entity_name = proj_name.clone();
            if let Some(proj_own) = map.get(proj_name) {
                merged.merge_from(proj_own);
            }
            map.insert(proj_name.clone(), merged);
        }
    }

    // Pass 2: Overlay `DDLX` (`ANNOTATE VIEW <Target> WITH { ... }`) metadata extensions
    for (_file_name, src) in ddlx_sources {
        let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Ddlx);
        let Some(sf) = SourceFile::cast(parse.syntax()) else {
            continue;
        };
        let file_annots: Vec<Annotation> = sf.annotations().collect();
        for def in sf.definitions() {
            if def.kind() != K::AnnotateDef {
                continue;
            }
            let Some(target) = extract_annotate_target(&def) else {
                continue;
            };
            let target_up = target.to_ascii_uppercase();
            let mut overlay = EntityUiMetadata {
                entity_name: target_up.clone(),
                ..Default::default()
            };
            apply_header_annotations(&mut overlay, &file_annots);
            let def_annots: Vec<Annotation> = def
                .syntax()
                .children()
                .filter_map(Annotation::cast)
                .collect();
            apply_header_annotations(&mut overlay, &def_annots);
            extract_elements_from_definition(&mut overlay, &def);

            map.entry(target_up.clone())
                .or_insert_with(|| EntityUiMetadata {
                    entity_name: target_up,
                    ..Default::default()
                })
                .merge_from(&overlay);
        }
    }

    // Sort facets by position
    for meta in map.values_mut() {
        meta.facets.sort_by_key(|f| f.position);
    }

    map
}

fn extract_annotate_target(def: &Definition) -> Option<String> {
    if let Some(n) = def.name() {
        let t = n.trim();
        if !t.is_empty() && !t.eq_ignore_ascii_case("view") && !t.eq_ignore_ascii_case("entity") {
            return Some(t.to_string());
        }
    }
    let text = def.syntax().text().to_string();
    let before_brace = text.split('{').next().unwrap_or("");
    let words: Vec<&str> = before_brace.split_whitespace().collect();
    for (idx, w) in words.iter().enumerate() {
        if (w.eq_ignore_ascii_case("view") || w.eq_ignore_ascii_case("entity"))
            && let Some(next) = words.get(idx + 1)
        {
            return Some((*next).to_string());
        }
    }
    None
}

fn extract_elements_from_definition(meta: &mut EntityUiMetadata, def: &Definition) {
    for el in def.elements() {
        let Some(fname) = extract_element_field_name(&el) else {
            continue;
        };
        let annots: Vec<Annotation> = el.annotations().collect();
        if annots.is_empty() {
            continue;
        }
        apply_element_annotations(meta, &fname, &annots);
    }
}

fn extract_element_field_name(el: &Element) -> Option<String> {
    if let Some(al) = el.alias() {
        let t = al.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    // Strip leading annotations and pick the field identifier before `;` or `,`
    let mut text = el.syntax().text().to_string();
    // Remove nested annotation text from the front
    for an in el.annotations() {
        let at = an.syntax().text().to_string();
        if let Some(pos) = text.find(&at) {
            text.replace_range(pos..pos + at.len(), " ");
        }
    }
    let cleaned = text.trim().trim_end_matches([';', ',']).trim();
    let words: Vec<&str> = cleaned.split_whitespace().collect();
    if words.is_empty() {
        return None;
    }
    if let Some(as_pos) = words.iter().position(|w| w.eq_ignore_ascii_case("as"))
        && let Some(al) = words.get(as_pos + 1)
    {
        return Some(al.trim_matches([':', ';', ',']).to_string());
    }
    let candidate = if words[0].eq_ignore_ascii_case("key") {
        words.get(1).copied().unwrap_or("")
    } else {
        words[0]
    };
    let clean_cand = candidate
        .rsplit('.')
        .next()
        .unwrap_or(candidate)
        .trim_matches([';', ',', ':']);
    if clean_cand.is_empty() || clean_cand.starts_with('_') {
        None
    } else {
        Some(clean_cand.to_string())
    }
}

// ─── Minimal CDS Annotation Value Parser ─────────────────────────────────────

#[derive(Debug, Clone)]
enum AnnotVal {
    Str(String),
    Enum(String),
    Bool(bool),
    Num(f64),
    Array(Vec<AnnotVal>),
    Object(Vec<(String, AnnotVal)>),
}

impl AnnotVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) | Self::Enum(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_i32(&self) -> Option<i32> {
        match self {
            Self::Num(n) => Some(*n as i32),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn get(&self, key: &str) -> Option<&AnnotVal> {
        if let Self::Object(entries) = self {
            return entries
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v);
        }
        None
    }
    fn as_array(&self) -> Option<&[AnnotVal]> {
        if let Self::Array(v) = self {
            Some(v.as_slice())
        } else {
            None
        }
    }
}

fn parse_annotation_entry(an: &Annotation) -> Option<(String, AnnotVal)> {
    let raw = an.syntax().text().to_string();
    let stripped = strip_line_and_block_comments(&raw);
    let s = stripped.trim().strip_prefix('@')?;
    let (key_part, val_part) = s.split_once(':')?;
    let key = key_part.trim().to_ascii_uppercase();
    let val = parse_annot_value(val_part.trim())?;
    Some((key, val))
}

fn apply_header_annotations(meta: &mut EntityUiMetadata, annots: &[Annotation]) {
    for an in annots {
        let Some((key, val)) = parse_annotation_entry(an) else {
            continue;
        };
        match key.as_str() {
            "ENDUSERTEXT.LABEL" => {
                if let Some(s) = val.as_str() {
                    meta.label = Some(s.to_string());
                }
            }
            "SEARCH.SEARCHABLE" => {
                if let Some(b) = val.as_bool() {
                    meta.searchable = b;
                }
            }
            "OBJECTMODEL.SEMANTICKEY" => {
                if let Some(arr) = val.as_array() {
                    meta.semantic_keys = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                }
            }
            "UI.HEADERINFO" => {
                apply_header_info_obj(meta, &val);
            }
            "UI" => {
                if let Some(hi) = val.get("headerInfo") {
                    apply_header_info_obj(meta, hi);
                }
            }
            _ if key.starts_with("UI.HEADERINFO.") => {
                let sub = &key["UI.HEADERINFO.".len()..];
                let dst = meta.header_info.get_or_insert_with(UiHeaderInfo::default);
                match sub {
                    "TYPENAME" => dst.type_name = val.as_str().map(str::to_string),
                    "TYPENAMEPLURAL" => dst.type_name_plural = val.as_str().map(str::to_string),
                    "IMAGEURL" => dst.image_url = val.as_str().map(str::to_string),
                    "TITLE.VALUE" => dst.title_value = val.as_str().map(str::to_string),
                    "DESCRIPTION.VALUE" => {
                        dst.description_value = val.as_str().map(str::to_string);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn apply_header_info_obj(meta: &mut EntityUiMetadata, obj: &AnnotVal) {
    let dst = meta.header_info.get_or_insert_with(UiHeaderInfo::default);
    if let Some(s) = obj.get("typeName").and_then(AnnotVal::as_str) {
        dst.type_name = Some(s.to_string());
    }
    if let Some(s) = obj.get("typeNamePlural").and_then(AnnotVal::as_str) {
        dst.type_name_plural = Some(s.to_string());
    }
    if let Some(s) = obj.get("imageUrl").and_then(AnnotVal::as_str) {
        dst.image_url = Some(s.to_string());
    }
    if let Some(s) = obj
        .get("title")
        .and_then(|t| t.get("value"))
        .and_then(AnnotVal::as_str)
    {
        dst.title_value = Some(s.to_string());
    }
    if let Some(s) = obj
        .get("description")
        .and_then(|d| d.get("value"))
        .and_then(AnnotVal::as_str)
    {
        dst.description_value = Some(s.to_string());
    }
}

fn apply_element_annotations(meta: &mut EntityUiMetadata, field_name: &str, annots: &[Annotation]) {
    for an in annots {
        let Some((key, val)) = parse_annotation_entry(an) else {
            continue;
        };
        match key.as_str() {
            "ENDUSERTEXT.LABEL" => {
                if let Some(s) = val.as_str() {
                    meta.field_mut(field_name).label = Some(s.to_string());
                }
            }
            "UI.FACET" => {
                if let Some(arr) = val.as_array() {
                    for item in arr {
                        let id = item
                            .get("id")
                            .and_then(AnnotVal::as_str)
                            .unwrap_or("facet")
                            .to_string();
                        let facet_type = item
                            .get("type")
                            .and_then(AnnotVal::as_str)
                            .unwrap_or("IDENTIFICATION_REFERENCE")
                            .to_string();
                        let label = item
                            .get("label")
                            .and_then(AnnotVal::as_str)
                            .map(str::to_string);
                        let position = item
                            .get("position")
                            .and_then(AnnotVal::as_i32)
                            .unwrap_or(10);
                        let target_element = item
                            .get("targetElement")
                            .and_then(AnnotVal::as_str)
                            .map(str::to_string);
                        meta.facets.push(UiFacetDef {
                            id,
                            facet_type,
                            label,
                            position,
                            target_element,
                        });
                    }
                }
            }
            "UI" => {
                let f = meta.field_mut(field_name);
                if let Some(li) = val.get("lineItem") {
                    apply_line_item_val(f, li);
                }
                if let Some(id_v) = val.get("identification") {
                    apply_identification_val(f, id_v);
                }
                if let Some(sf_v) = val.get("selectionField") {
                    apply_selection_field_val(f, sf_v);
                }
                if let Some(h) = val.get("hidden").and_then(AnnotVal::as_bool) {
                    f.hidden = h;
                }
                if let Some(ta) = val.get("textArrangement").and_then(AnnotVal::as_str) {
                    f.text_arrangement = Some(ta.to_string());
                }
            }
            "UI.LINEITEM" => apply_line_item_val(meta.field_mut(field_name), &val),
            "UI.IDENTIFICATION" => apply_identification_val(meta.field_mut(field_name), &val),
            "UI.SELECTIONFIELD" => apply_selection_field_val(meta.field_mut(field_name), &val),
            "UI.HIDDEN" => {
                if let Some(b) = val.as_bool() {
                    meta.field_mut(field_name).hidden = b;
                }
            }
            "UI.TEXTARRANGEMENT" => {
                if let Some(s) = val.as_str() {
                    meta.field_mut(field_name).text_arrangement = Some(s.to_string());
                }
            }
            "OBJECTMODEL.TEXT.ELEMENT" => {
                if let Some(arr) = val.as_array()
                    && let Some(first) = arr.first().and_then(AnnotVal::as_str)
                {
                    meta.field_mut(field_name).text_element = Some(first.to_string());
                } else if let Some(s) = val.as_str() {
                    meta.field_mut(field_name).text_element = Some(s.to_string());
                }
            }
            "SEMANTICS.AMOUNT.CURRENCYCODE" => {
                if let Some(s) = val.as_str() {
                    meta.field_mut(field_name).currency_code_field = Some(s.to_string());
                }
            }
            "SEMANTICS.LARGEOBJECT" => {
                let lo = LargeObjectDef {
                    mime_type: val
                        .get("mimeType")
                        .and_then(AnnotVal::as_str)
                        .map(str::to_string),
                    file_name: val
                        .get("fileName")
                        .and_then(AnnotVal::as_str)
                        .map(str::to_string),
                    acceptable_mime_types: val
                        .get("acceptableMimeTypes")
                        .and_then(AnnotVal::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default(),
                };
                meta.field_mut(field_name).large_object = Some(lo);
            }
            "CONSUMPTION.VALUEHELPDEFINITION" => {
                let first = val.as_array().and_then(|a| a.first()).unwrap_or(&val);
                if let Some(ent_obj) = first.get("entity")
                    && let Some(ename) = ent_obj.get("name").and_then(AnnotVal::as_str)
                    && let Some(elem) = ent_obj.get("element").and_then(AnnotVal::as_str)
                {
                    let ufv = first
                        .get("useForValidation")
                        .and_then(AnnotVal::as_bool)
                        .unwrap_or(false);
                    meta.field_mut(field_name).value_help = Some(ValueHelpDef {
                        entity_name: ename.to_string(),
                        element: elem.to_string(),
                        use_for_validation: ufv,
                    });
                }
            }
            "SEARCH.DEFAULTSEARCHELEMENT" => {
                if let Some(b) = val.as_bool() {
                    meta.field_mut(field_name).default_search_element = b;
                }
            }
            _ => {}
        }
    }
}

fn apply_line_item_val(f: &mut UiFieldAnnotation, val: &AnnotVal) {
    let items: Vec<&AnnotVal> = match val.as_array() {
        Some(a) => a.iter().collect(),
        None => vec![val],
    };
    for item in items {
        let is_action = item
            .get("type")
            .and_then(AnnotVal::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("FOR_ACTION"));
        if is_action {
            if let Some(act) = item.get("dataAction").and_then(AnnotVal::as_str) {
                let label = item
                    .get("label")
                    .and_then(AnnotVal::as_str)
                    .unwrap_or(act)
                    .to_string();
                let position = item
                    .get("position")
                    .and_then(AnnotVal::as_i32)
                    .unwrap_or(100);
                f.line_item_actions.push(UiActionAnnotation {
                    data_action: act.to_string(),
                    label,
                    position,
                });
            }
        } else {
            if let Some(pos) = item.get("position").and_then(AnnotVal::as_i32) {
                f.line_item_position = Some(pos);
            }
            if let Some(imp) = item.get("importance").and_then(AnnotVal::as_str) {
                f.line_item_importance = Some(imp.to_string());
            }
            if let Some(lbl) = item.get("label").and_then(AnnotVal::as_str) {
                f.label = Some(lbl.to_string());
            }
        }
    }
}

fn apply_identification_val(f: &mut UiFieldAnnotation, val: &AnnotVal) {
    let items: Vec<&AnnotVal> = match val.as_array() {
        Some(a) => a.iter().collect(),
        None => vec![val],
    };
    for item in items {
        let is_action = item
            .get("type")
            .and_then(AnnotVal::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("FOR_ACTION"));
        if is_action {
            if let Some(act) = item.get("dataAction").and_then(AnnotVal::as_str) {
                let label = item
                    .get("label")
                    .and_then(AnnotVal::as_str)
                    .unwrap_or(act)
                    .to_string();
                let position = item
                    .get("position")
                    .and_then(AnnotVal::as_i32)
                    .unwrap_or(100);
                f.identification_actions.push(UiActionAnnotation {
                    data_action: act.to_string(),
                    label,
                    position,
                });
            }
        } else {
            if let Some(pos) = item.get("position").and_then(AnnotVal::as_i32) {
                f.identification_position = Some(pos);
            }
            if let Some(lbl) = item.get("label").and_then(AnnotVal::as_str) {
                f.label = Some(lbl.to_string());
            }
        }
    }
}

fn apply_selection_field_val(f: &mut UiFieldAnnotation, val: &AnnotVal) {
    let items: Vec<&AnnotVal> = match val.as_array() {
        Some(a) => a.iter().collect(),
        None => vec![val],
    };
    for item in items {
        if let Some(pos) = item.get("position").and_then(AnnotVal::as_i32) {
            f.selection_field_position = Some(pos);
        }
    }
}

fn strip_line_and_block_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if !in_str && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !in_str && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        if ch == '\'' {
            in_str = !in_str;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

struct AnnotParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> AnnotParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }
    fn skip_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }
    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }
    fn parse_value(&mut self) -> Option<AnnotVal> {
        self.skip_ws();
        match self.peek()? {
            '\'' => self.parse_string(),
            '#' => {
                self.bump();
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_alphanumeric() || c == '_' {
                        self.pos += c.len_utf8();
                    } else {
                        break;
                    }
                }
                Some(AnnotVal::Enum(self.src[start..self.pos].to_string()))
            }
            '[' => {
                self.bump();
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    if self.peek() == Some(']') {
                        self.bump();
                        break;
                    }
                    let v = self.parse_value()?;
                    items.push(v);
                    self.skip_ws();
                    if self.peek() == Some(',') {
                        self.bump();
                    } else if self.peek() == Some(']') {
                        self.bump();
                        break;
                    } else {
                        break;
                    }
                }
                Some(AnnotVal::Array(items))
            }
            '{' => {
                self.bump();
                let mut entries = Vec::new();
                loop {
                    self.skip_ws();
                    if self.peek() == Some('}') {
                        self.bump();
                        break;
                    }
                    let k = self.parse_ident()?;
                    self.skip_ws();
                    if self.peek() != Some(':') {
                        break;
                    }
                    self.bump();
                    let v = self.parse_value()?;
                    entries.push((k, v));
                    self.skip_ws();
                    if self.peek() == Some(',') {
                        self.bump();
                    } else if self.peek() == Some('}') {
                        self.bump();
                        break;
                    } else {
                        break;
                    }
                }
                Some(AnnotVal::Object(entries))
            }
            c if c.is_ascii_digit() || c == '-' => {
                let start = self.pos;
                self.bump();
                while let Some(ch) = self.peek() {
                    if ch.is_ascii_digit() || ch == '.' {
                        self.pos += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                self.src[start..self.pos]
                    .parse::<f64>()
                    .ok()
                    .map(AnnotVal::Num)
            }
            _ => {
                let ident = self.parse_ident()?;
                if ident.eq_ignore_ascii_case("true") {
                    Some(AnnotVal::Bool(true))
                } else if ident.eq_ignore_ascii_case("false") {
                    Some(AnnotVal::Bool(false))
                } else {
                    Some(AnnotVal::Str(ident))
                }
            }
        }
    }
    fn parse_string(&mut self) -> Option<AnnotVal> {
        self.bump()?; // opening `'`
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            if ch == '\'' {
                if self.peek() == Some('\'') {
                    self.bump();
                    out.push('\'');
                } else {
                    break;
                }
            } else {
                out.push(ch);
            }
        }
        Some(AnnotVal::Str(out))
    }
    fn parse_ident(&mut self) -> Option<String> {
        self.skip_ws();
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_alphanumeric() || c == '_' || c == '.' || c == '/' {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            None
        } else {
            Some(self.src[start..self.pos].to_string())
        }
    }
}

fn parse_annot_value(raw: &str) -> Option<AnnotVal> {
    let mut p = AnnotParser::new(raw);
    p.parse_value()
}

/// Extract base entity names for `AS PROJECTION ON <Base>` views from CDS sources.
pub fn collect_projection_bases(cds_sources: &[(String, SourceText)]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (_name, src) in cds_sources {
        let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Ddls);
        let Some(sf) = SourceFile::cast(parse.syntax()) else {
            continue;
        };
        for def in sf.definitions() {
            if !matches!(def.kind(), K::ViewEntityDef | K::ViewDef) {
                continue;
            }
            let Some(vname) = def.name() else { continue };
            if let Some(proj) = def
                .syntax()
                .children()
                .find(|n| n.kind() == K::ProjectionSource)
                && let Some(base) = extract_projection_target(&proj)
            {
                out.insert(
                    vname.trim().to_ascii_uppercase(),
                    base.trim().to_ascii_uppercase(),
                );
            }
        }
    }
    out
}

fn extract_projection_target(proj_node: &SyntaxNode) -> Option<String> {
    let text = proj_node.text().to_string();
    let words: Vec<&str> = text.split_whitespace().collect();
    for (idx, w) in words.iter().enumerate() {
        if w.eq_ignore_ascii_case("on") {
            return words.get(idx + 1).map(|s| (*s).to_string());
        }
    }
    None
}
