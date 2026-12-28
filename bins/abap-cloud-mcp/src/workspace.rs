//! Unified ABAP File Format (AFF) & workspace provider for both local `--workspace`
//! mode (`SAPSE.adt-vscode` compatible) and stateless `developers.sap.com/mcp/abap` mode.

use std::fs;
use std::path::{Component, Path, PathBuf};

use abap_cloud_hir::{
    MAX_WORKSPACE_FILES, MAX_WORKSPACE_SOURCE_BYTES, SourceFileInput, builtin_dmo_schemas,
    is_allowed_playground_object_name,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_DESTINATION: &str = "ABAP_PLAYGROUND";
pub const DEFAULT_PACKAGE: &str = "$TMP";

/// Supported ABAP Cloud Playground AFF object types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AffObjectType {
    Clas,
    Intf,
    Ddls,
    Bdef,
    Ddlx,
    Dcls,
    Srvd,
}

impl AffObjectType {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "CLAS" | "CLAS/OC" | "CLASS" => Some(Self::Clas),
            "INTF" | "INTF/OI" | "INTERFACE" => Some(Self::Intf),
            "DDLS" | "DDLS/DF" | "CDS" => Some(Self::Ddls),
            "BDEF" | "BDEF/BDO" => Some(Self::Bdef),
            "DDLX" | "DDLX/EX" => Some(Self::Ddlx),
            "DCLS" | "DCL" | "DCLS/DL" => Some(Self::Dcls),
            "SRVD" | "SRVD/SRV" => Some(Self::Srvd),
            _ => None,
        }
    }

    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Clas => "CLAS",
            Self::Intf => "INTF",
            Self::Ddls => "DDLS",
            Self::Bdef => "BDEF",
            Self::Ddlx => "DDLX",
            Self::Dcls => "DCLS",
            Self::Srvd => "SRVD",
        }
    }

    #[must_use]
    pub fn description(self) -> &'static str {
        match self {
            Self::Clas => "ABAP Cloud Class (Language Version 5)",
            Self::Intf => "ABAP Cloud Interface",
            Self::Ddls => "ABAP CDS Data Definition (View Entity)",
            Self::Bdef => "RAP Behavior Definition",
            Self::Ddlx => "ABAP CDS Metadata Extension",
            Self::Dcls => "ABAP CDS Access Control",
            Self::Srvd => "ABAP CDS Service Definition",
        }
    }

    #[must_use]
    pub fn main_file_name(self, name: &str, use_acds: bool) -> String {
        let low = name.trim().to_ascii_lowercase();
        match self {
            Self::Clas => format!("{low}.clas.abap"),
            Self::Intf => format!("{low}.intf.abap"),
            Self::Ddls => {
                if use_acds {
                    format!("{low}.ddls.acds")
                } else {
                    format!("{low}.ddls.asddls")
                }
            }
            Self::Bdef => {
                if use_acds {
                    format!("{low}.bdef.acds")
                } else {
                    format!("{low}.bdef.asbdef")
                }
            }
            Self::Ddlx => {
                if use_acds {
                    format!("{low}.ddlx.acds")
                } else {
                    format!("{low}.ddlx.asddlx")
                }
            }
            Self::Dcls => {
                if use_acds {
                    format!("{low}.dcls.acds")
                } else {
                    format!("{low}.dcls.asdcls")
                }
            }
            Self::Srvd => {
                if use_acds {
                    format!("{low}.srvd.acds")
                } else {
                    format!("{low}.srvd.assrvd")
                }
            }
        }
    }

    #[must_use]
    pub fn all() -> &'static [Self] {
        &[
            Self::Clas,
            Self::Intf,
            Self::Ddls,
            Self::Bdef,
            Self::Ddlx,
            Self::Dcls,
            Self::Srvd,
        ]
    }
}

/// Parsed metadata for an AFF filename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AffFileInfo {
    pub file_name: String,
    pub object_name: String,
    pub object_type: String,
    pub include_kind: String,
    pub is_main: bool,
}

/// Classify a workspace filename into AFF object metadata.
#[must_use]
pub fn parse_aff_file_name(file_name: &str) -> Option<AffFileInfo> {
    let base = Path::new(file_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);
    let low = base.to_ascii_lowercase();

    let (stem, obj_type, include_kind, is_main) =
        if let Some(s) = low.strip_suffix(".clas.testclasses.abap") {
            (s, "CLAS", "testclasses", false)
        } else if let Some(s) = low.strip_suffix(".clas.locals_def.abap") {
            (s, "CLAS", "locals_def", false)
        } else if let Some(s) = low.strip_suffix(".clas.locals_imp.abap") {
            (s, "CLAS", "locals_imp", false)
        } else if let Some(s) = low.strip_suffix(".clas.abap") {
            (s, "CLAS", "main", true)
        } else if let Some(s) = low.strip_suffix(".intf.abap") {
            (s, "INTF", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".ddls.asddls")
            .or_else(|| low.strip_suffix(".ddls.acds"))
            .or_else(|| low.strip_suffix(".asddls"))
            .or_else(|| low.strip_suffix(".ddls"))
        {
            (s, "DDLS", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".bdef.asbdef")
            .or_else(|| low.strip_suffix(".bdef.acds"))
            .or_else(|| low.strip_suffix(".asbdef"))
            .or_else(|| low.strip_suffix(".bdef"))
        {
            (s, "BDEF", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".ddlx.asddlx")
            .or_else(|| low.strip_suffix(".ddlx.acds"))
            .or_else(|| low.strip_suffix(".asddlx"))
            .or_else(|| low.strip_suffix(".ddlx"))
        {
            (s, "DDLX", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".dcls.asdcls")
            .or_else(|| low.strip_suffix(".dcls.acds"))
            .or_else(|| low.strip_suffix(".dcl.acds"))
            .or_else(|| low.strip_suffix(".asdcls"))
            .or_else(|| low.strip_suffix(".dcls"))
            .or_else(|| low.strip_suffix(".dcl"))
        {
            (s, "DCLS", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".srvd.assrvd")
            .or_else(|| low.strip_suffix(".srvd.acds"))
            .or_else(|| low.strip_suffix(".assrvd"))
            .or_else(|| low.strip_suffix(".srvd"))
        {
            (s, "SRVD", "main", true)
        } else if let Some(s) = low.strip_suffix(".acds") {
            (s, "DDLS", "main", true)
        } else {
            let s = low.strip_suffix(".abap")?;
            (s, "CLAS", "main", true)
        };

    if stem.is_empty() {
        return None;
    }

    Some(AffFileInfo {
        file_name: file_name.to_owned(),
        object_name: stem.to_ascii_uppercase(),
        object_type: obj_type.to_owned(),
        include_kind: include_kind.to_owned(),
        is_main,
    })
}

/// Returns `true` if `file_name` has a supported ABAP/CDS AFF source extension.
#[must_use]
pub fn is_supported_source_file(file_name: &str) -> bool {
    parse_aff_file_name(file_name).is_some()
}

/// Validate a candidate object name for creation under ABAP Cloud Playground rules.
pub fn validate_object_creation(
    obj_type: AffObjectType,
    name: &str,
    package: Option<&str>,
) -> Result<String, Vec<Value>> {
    let trimmed = name.trim();
    let mut errors = Vec::new();

    if trimmed.is_empty() {
        errors.push(json!({
            "code": "INVALID_NAME",
            "message": "Object name must not be empty."
        }));
    } else if trimmed.len() > 30 {
        errors.push(json!({
            "code": "NAME_TOO_LONG",
            "message": format!("Object name `{trimmed}` exceeds 30 characters.")
        }));
    } else if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/'))
    {
        errors.push(json!({
            "code": "INVALID_CHARACTERS",
            "message": format!("Object name `{trimmed}` contains invalid characters (allowed: A-Z, 0-9, _, /).")
        }));
    } else if !is_allowed_playground_object_name(trimmed) {
        errors.push(json!({
            "code": "CLOUD_SAP_NAMESPACE",
            "message": format!(
                "Object `{}` (`{}`) is in a SAP-reserved namespace. Use customer (`Z*`/`Y*`) or local (`LCL_*`, `LTCL_*`, `LHC_*`) namespaces.",
                trimmed.to_ascii_uppercase(),
                obj_type.code()
            )
        }));
    }

    if let Some(pkg) = package {
        let p = pkg.trim().to_ascii_uppercase();
        if !p.is_empty()
            && p != "$TMP"
            && p != "ZLOCAL"
            && !p.starts_with('Z')
            && !p.starts_with('Y')
        {
            errors.push(json!({
                "code": "SANDBOX_PACKAGE_RESTRICTION",
                "message": format!("Playground supports local package `$TMP` (or `Z*`/`Y*` virtual packages); got `{pkg}`.")
            }));
        }
    }

    if errors.is_empty() {
        Ok(trimmed.to_ascii_uppercase())
    } else {
        Err(errors)
    }
}

/// Generate clean ABAP Cloud AFF skeleton file(s) for a new object.
#[must_use]
pub fn scaffold_object(
    obj_type: AffObjectType,
    name_upper: &str,
    description: Option<&str>,
    interfaces: &[String],
    include_test_class: bool,
    use_acds: bool,
) -> Vec<SourceFileInput> {
    let low = name_upper.to_ascii_lowercase();
    let label = description
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(name_upper);

    match obj_type {
        AffObjectType::Clas => {
            let mut intf_lines = String::new();
            let mut impl_lines = String::new();
            let effective_interfaces: Vec<String> = if interfaces.is_empty() {
                vec!["if_oo_adt_classrun".into()]
            } else {
                interfaces.to_vec()
            };
            for i in &effective_interfaces {
                let ilow = i.trim().to_ascii_lowercase();
                if ilow.is_empty() {
                    continue;
                }
                intf_lines.push_str(&format!("    INTERFACES {ilow}.\n"));
                if ilow == "if_oo_adt_classrun" {
                    impl_lines.push_str(
                        "  METHOD if_oo_adt_classrun~main.\n    out->write( |Hello from ABAP Cloud!| ).\n  ENDMETHOD.\n",
                    );
                }
            }
            let main_src = format!(
                "\"! {label}\nCLASS {low} DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n{intf_lines}ENDCLASS.\n\nCLASS {low} IMPLEMENTATION.\n{impl_lines}ENDCLASS.\n"
            );
            let mut files = vec![SourceFileInput {
                name: obj_type.main_file_name(name_upper, use_acds),
                content: main_src,
            }];
            if include_test_class {
                let test_src = format!(
                    "\"* use this source file for your ABAP unit test classes\nCLASS ltcl_{low} DEFINITION FINAL FOR TESTING\n  DURATION SHORT\n  RISK LEVEL HARMLESS.\n  PRIVATE SECTION.\n    METHODS first_test FOR TESTING.\nENDCLASS.\n\nCLASS ltcl_{low} IMPLEMENTATION.\n  METHOD first_test.\n    cl_abap_unit_assert=>assert_equals( act = 1 + 1 exp = 2 ).\n  ENDMETHOD.\nENDCLASS.\n"
                );
                files.push(SourceFileInput {
                    name: format!("{low}.clas.testclasses.abap"),
                    content: test_src,
                });
            }
            files
        }
        AffObjectType::Intf => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "\"! {label}\nINTERFACE {low} PUBLIC.\n  METHODS execute RETURNING VALUE(rv_result) TYPE string.\nENDINTERFACE.\n"
            ),
        }],
        AffObjectType::Ddls => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "@AccessControl.authorizationCheck: #NOT_REQUIRED\n@EndUserText.label: '{label}'\ndefine view entity {name_upper}\n  as select from /dmo/travel\n{{\n  key travel_id      as TravelId,\n      agency_id      as AgencyId,\n      customer_id    as CustomerId,\n      total_price    as TotalPrice,\n      currency_code  as CurrencyCode,\n      overall_status as OverallStatus\n}}\n"
            ),
        }],
        AffObjectType::Bdef => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "managed implementation in class zbp_{low} unique;\nstrict ( 2 );\n\ndefine behavior for {name_upper} alias Entity\npersistent table /dmo/travel\nlock master\nauthorization master ( instance )\n{{\n  create;\n  update;\n  delete;\n\n  field ( readonly, numbering : managed ) TravelId;\n}}\n"
            ),
        }],
        AffObjectType::Ddlx => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "@Metadata.layer: #CORE\nannotate entity {name_upper} with\n{{\n  @UI.lineItem: [ {{ position: 10 }} ]\n  TravelId;\n}}\n"
            ),
        }],
        AffObjectType::Dcls => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "@EndUserText.label: '{label}'\n@MappingRole: true\ndefine role {name_upper} {{\n  grant select on {name_upper};\n}}\n"
            ),
        }],
        AffObjectType::Srvd => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "@EndUserText.label: '{label}'\ndefine service {name_upper} {{\n  expose /DMO/I_Travel as Travel;\n}}\n"
            ),
        }],
    }
}

/// Released standard library classes available inside the ABAP Cloud Playground.
#[must_use]
pub fn builtin_stdlib_catalog() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "/UI2/CL_JSON",
            "CLAS",
            "JSON serializer & deserializer (pretty_mode-camel_case, compress)",
        ),
        ("XCO_CP_JSON", "CLAS", "XCO fluent JSON builder & parser"),
        (
            "CL_SYSTEM_UUID",
            "CLAS",
            "UUID v4 generator (create_uuid_c36_static, c32, x16)",
        ),
        (
            "CL_ABAP_TYPEDESCR",
            "CLAS",
            "RTTI type descriptor (describe_by_data, describe_by_name)",
        ),
        (
            "CL_ABAP_STRUCTDESCR",
            "CLAS",
            "RTTI structure descriptor (get_components, components)",
        ),
        (
            "CL_ABAP_TABLEDESCR",
            "CLAS",
            "RTTI internal table descriptor",
        ),
        (
            "CL_ABAP_REGEX",
            "CLAS",
            "PCRE regular expression compiler (create_pcre, create_matcher)",
        ),
        (
            "CL_ABAP_MATCHER",
            "CLAS",
            "PCRE regular expression matcher (find_next, get_submatch, replace_all)",
        ),
        (
            "CL_ABAP_RANDOM_INT",
            "CLAS",
            "Deterministic PRNG integer generator",
        ),
        (
            "CL_ABAP_CONV_CODEPAGE",
            "CLAS",
            "UTF-8 string <-> xstring codepage converter",
        ),
        (
            "CL_ABAP_CHAR_UTILITIES",
            "CLAS",
            "Character constants (newline, cr_lf, horizontal_tab)",
        ),
        (
            "CL_ABAP_CONTEXT_INFO",
            "CLAS",
            "System context info (get_system_date, get_system_time, get_user_alias)",
        ),
        ("CL_ABAP_TSTMP", "CLAS", "Timestamp arithmetic helper"),
        ("CL_CSV_WRITER", "CLAS", "ABAP 2611 CSV writer utility"),
        (
            "CL_ABAP_UNIT_ASSERT",
            "CLAS",
            "ABAP Unit assertions (assert_equals, assert_true, assert_initial, fail)",
        ),
        (
            "CL_ABAP_BEHAVIOR_HANDLER",
            "CLAS",
            "RAP local behavior handler base class",
        ),
        (
            "IF_OO_ADT_CLASSRUN",
            "INTF",
            "ADT console application entrypoint interface (main)",
        ),
        (
            "IF_ABAP_BEHV",
            "INTF",
            "RAP behavior constants (cop-create/update/delete, mk-on/off)",
        ),
    ]
}

/// Format a built-in `/DMO/*` table/view schema as readable ABAP DDIC DDL text.
#[must_use]
pub fn format_builtin_dmo_ddl(entity_name: &str) -> Option<String> {
    let target = entity_name.trim().to_ascii_uppercase();
    let schema = builtin_dmo_schemas()
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(&target))?;
    let mut ddl = format!(
        "@EndUserText.label : 'Built-in /DMO/ Flight Reference Schema'\ndefine table {} {{\n",
        schema.name.to_ascii_lowercase()
    );
    for col in &schema.row_type.fields {
        let is_key = schema
            .key_fields
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&col.name));
        let key_prefix = if is_key { "  key " } else { "      " };
        ddl.push_str(&format!(
            "{key_prefix}{:<18} : {};\n",
            col.name.to_ascii_lowercase(),
            col.ty.label()
        ));
    }
    ddl.push_str("}\n");
    Some(ddl)
}

/// Case-insensitive glob matcher supporting `*` and `?` (matching ADT repository search).
#[must_use]
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_ascii_uppercase().chars().collect();
    let t: Vec<char> = text.to_ascii_uppercase().chars().collect();
    if p.is_empty() {
        return true;
    }
    // If pattern has no wildcards, do substring match (ergonomic for AI agents).
    if !p.contains(&'*') && !p.contains(&'?') {
        let ps: String = p.iter().collect();
        let ts: String = t.iter().collect();
        return ts.contains(&ps);
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Local AFF directory workspace (or `None` when running in stateless cloud mode).
#[derive(Debug, Clone)]
pub struct WorkspaceStore {
    root: Option<PathBuf>,
}

impl WorkspaceStore {
    #[must_use]
    pub fn stateless() -> Self {
        Self { root: None }
    }

    pub fn local(dir: PathBuf) -> Result<Self, String> {
        if !dir.exists() {
            fs::create_dir_all(&dir)
                .map_err(|e| format!("Failed to create workspace `{}`: {e}", dir.display()))?;
        }
        let canon = fs::canonicalize(&dir)
            .map_err(|e| format!("Failed to canonicalize workspace `{}`: {e}", dir.display()))?;
        Ok(Self { root: Some(canon) })
    }

    #[must_use]
    pub fn is_local(&self) -> bool {
        self.root.is_some()
    }

    #[must_use]
    pub fn root_display(&self) -> Option<String> {
        self.root.as_ref().map(|p| p.display().to_string())
    }

    /// Format a canonical URI for `relative_file_name`.
    #[must_use]
    pub fn file_uri(&self, relative_file_name: &str) -> String {
        let norm = relative_file_name.replace('\\', "/");
        if let Some(root) = &self.root {
            let full = root.join(&norm);
            let s = full.to_string_lossy().replace('\\', "/");
            if s.starts_with('/') {
                format!("file://{s}")
            } else {
                format!("file:///{s}")
            }
        } else {
            format!("abap://{DEFAULT_DESTINATION}/{DEFAULT_PACKAGE}/{norm}")
        }
    }

    /// Convert an inbound `uri` or relative filename into a safe relative path within workspace.
    pub fn normalize_file_ref(&self, uri_or_name: &str) -> Result<String, String> {
        let trimmed = uri_or_name.trim();
        if trimmed.is_empty() {
            return Err("File URI or name must not be empty.".into());
        }
        let raw = if let Some(rest) = trimmed.strip_prefix("abap://") {
            // abap://ABAP_PLAYGROUND/$TMP/zcl_demo.clas.abap -> zcl_demo.clas.abap
            let parts: Vec<&str> = rest.splitn(3, '/').collect();
            parts.last().copied().unwrap_or(rest).to_owned()
        } else if let Some(rest) = trimmed.strip_prefix("file://") {
            let path_str = if cfg!(windows)
                && rest.starts_with('/')
                && rest.len() >= 3
                && rest.as_bytes()[2] == b':'
            {
                &rest[1..]
            } else {
                rest
            };
            if let Some(root) = &self.root {
                let candidate = PathBuf::from(path_str);
                let rel = candidate.strip_prefix(root).map_err(|_| {
                    format!("URI `{trimmed}` is outside the configured workspace root.")
                })?;
                rel.to_string_lossy().replace('\\', "/")
            } else {
                Path::new(path_str)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(path_str)
                    .to_owned()
            }
        } else {
            trimmed.replace('\\', "/")
        };

        validate_relative_path(&raw)?;
        Ok(raw)
    }

    /// Safely resolve a relative AFF path inside the local workspace root (preventing traversal).
    pub fn resolve_local_path(&self, rel_path: &str) -> Result<PathBuf, String> {
        let root = self.root.as_ref().ok_or_else(|| {
            "Server is running in stateless mode (no local --workspace configured).".to_owned()
        })?;
        validate_relative_path(rel_path)?;
        let candidate = root.join(rel_path);
        if candidate.exists() {
            let canon = fs::canonicalize(&candidate)
                .map_err(|e| format!("Failed to resolve `{rel_path}`: {e}"))?;
            if !canon.starts_with(root) {
                return Err(format!("Path `{rel_path}` escapes workspace root."));
            }
            Ok(canon)
        } else {
            if let Some(parent) = candidate.parent()
                && parent.exists()
            {
                let canon_parent = fs::canonicalize(parent)
                    .map_err(|e| format!("Failed to resolve parent of `{rel_path}`: {e}"))?;
                if !canon_parent.starts_with(root) {
                    return Err(format!("Path `{rel_path}` escapes workspace root."));
                }
            }
            Ok(candidate)
        }
    }

    /// Recursively load all supported ABAP/CDS AFF source files from the local workspace
    /// (sorted deterministically, bounded by sandbox limits).
    pub fn load_local_files(&self) -> Result<Vec<SourceFileInput>, String> {
        let Some(root) = &self.root else {
            return Ok(Vec::new());
        };
        let mut paths = Vec::new();
        collect_aff_paths(root, root, &mut paths)?;
        paths.sort();

        if paths.len() > MAX_WORKSPACE_FILES {
            return Err(format!(
                "Workspace contains {} ABAP/CDS files, exceeding the educational playground limit of {MAX_WORKSPACE_FILES}.",
                paths.len()
            ));
        }

        let mut total_bytes = 0usize;
        let mut files = Vec::with_capacity(paths.len());
        for rel in paths {
            let full = root.join(&rel);
            let content =
                fs::read_to_string(&full).map_err(|e| format!("Failed to read `{rel}`: {e}"))?;
            total_bytes += content.len();
            if total_bytes > MAX_WORKSPACE_SOURCE_BYTES {
                return Err(format!(
                    "Workspace source exceeds the educational playground limit of {MAX_WORKSPACE_SOURCE_BYTES} bytes."
                ));
            }
            files.push(SourceFileInput { name: rel, content });
        }
        Ok(files)
    }

    /// Write an AFF file into the local workspace (creating subdirectories if needed).
    pub fn write_local_file(&self, rel_path: &str, content: &str) -> Result<String, String> {
        if !is_supported_source_file(rel_path) {
            return Err(format!(
                "Unsupported ABAP/CDS file extension for `{rel_path}`. Use AFF extensions such as .clas.abap, .clas.testclasses.abap, .intf.abap, .ddls.asddls, .ddls.acds, or .bdef.asbdef."
            ));
        }
        if content.len() > MAX_WORKSPACE_SOURCE_BYTES {
            return Err(format!(
                "File content ({} bytes) exceeds maximum workspace size ({MAX_WORKSPACE_SOURCE_BYTES} bytes).",
                content.len()
            ));
        }
        let target = self.resolve_local_path(rel_path)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory for `{rel_path}`: {e}"))?;
        }
        fs::write(&target, content).map_err(|e| format!("Failed to write `{rel_path}`: {e}"))?;
        Ok(self.file_uri(rel_path))
    }

    /// Read a single AFF file from the local workspace.
    pub fn read_local_file(&self, rel_path: &str) -> Result<String, String> {
        let target = self.resolve_local_path(rel_path)?;
        fs::read_to_string(&target).map_err(|e| format!("Failed to read `{rel_path}`: {e}"))
    }
}

fn validate_relative_path(rel: &str) -> Result<(), String> {
    if rel.contains('\0') {
        return Err("File path contains null byte.".into());
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("Expected relative workspace path, got `{rel}`."));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Path traversal is not permitted: `{rel}`."));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

fn collect_aff_paths(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory `{}`: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || name_str == "node_modules" || name_str == "target" {
            continue;
        }
        if path.is_dir() {
            collect_aff_paths(root, &path, out)?;
        } else if path.is_file()
            && is_supported_source_file(&name_str)
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}
