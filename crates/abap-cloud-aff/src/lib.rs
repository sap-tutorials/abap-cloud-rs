//! Shared ABAP File Format (AFF) metadata, validation, object scaffolding,
//! built-in `/DMO/*` DDL rendering, and wildcard repository search helpers.
//!
//! Kept outside `abap-cloud-hir` so browser WASM bundles (`abap-cloud-wasm`) remain minimal.

use std::path::Path;

use abap_cloud_hir::{SourceFileInput, builtin_dmo_schemas, is_allowed_playground_object_name};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_DESTINATION: &str = "ABAP_PLAYGROUND";
pub const DEFAULT_PACKAGE: &str = "$TMP";

/// Supported ABAP Cloud Playground creatable AFF object types.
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
    Tabl,
    Dtel,
    Doma,
    Stru,
    Msag,
    Srvb,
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
            "TABL" | "TABL/DT" | "TABLE" => Some(Self::Tabl),
            "DTEL" | "DTEL/DE" | "DATA_ELEMENT" => Some(Self::Dtel),
            "DOMA" | "DOMA/DO" | "DOMAIN" => Some(Self::Doma),
            "STRU" | "TABL/DS" | "STRUCTURE" => Some(Self::Stru),
            "MSAG" | "MSAG/N" | "MESSAGE_CLASS" => Some(Self::Msag),
            "SRVB" | "SRVB/SVB" | "SERVICE_BINDING" => Some(Self::Srvb),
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
            Self::Tabl => "TABL",
            Self::Dtel => "DTEL",
            Self::Doma => "DOMA",
            Self::Stru => "STRU",
            Self::Msag => "MSAG",
            Self::Srvb => "SRVB",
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
            Self::Tabl => "ABAP DDIC Database Table",
            Self::Dtel => "ABAP DDIC Data Element",
            Self::Doma => "ABAP DDIC Domain",
            Self::Stru => "ABAP DDIC Structure",
            Self::Msag => "ABAP Message Class",
            Self::Srvb => "ABAP RAP Service Binding (OData V4)",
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
            Self::Tabl => {
                if use_acds {
                    format!("{low}.tabl.acds")
                } else {
                    format!("{low}.tabl.abap")
                }
            }
            Self::Dtel => format!("{low}.dtel.json"),
            Self::Doma => format!("{low}.doma.json"),
            Self::Stru => {
                if use_acds {
                    format!("{low}.stru.acds")
                } else {
                    format!("{low}.stru.abap")
                }
            }
            Self::Msag => format!("{low}.msag.json"),
            Self::Srvb => format!("{low}.srvb.json"),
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
            Self::Tabl,
            Self::Dtel,
            Self::Doma,
            Self::Stru,
            Self::Msag,
            Self::Srvb,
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
            .strip_suffix(".tabl.abap")
            .or_else(|| low.strip_suffix(".tabl.acds"))
            .or_else(|| low.strip_suffix(".tabl.json"))
            .or_else(|| low.strip_suffix(".astabl"))
            .or_else(|| low.strip_suffix(".tabl"))
        {
            (s, "TABL", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".stru.abap")
            .or_else(|| low.strip_suffix(".stru.acds"))
            .or_else(|| low.strip_suffix(".stru.asstru"))
            .or_else(|| low.strip_suffix(".stru.json"))
            .or_else(|| low.strip_suffix(".asstru"))
            .or_else(|| low.strip_suffix(".stru"))
        {
            (s, "STRU", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".dtel.json")
            .or_else(|| low.strip_suffix(".dtel.xml"))
            .or_else(|| low.strip_suffix(".dtel"))
        {
            (s, "DTEL", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".doma.json")
            .or_else(|| low.strip_suffix(".doma.xml"))
            .or_else(|| low.strip_suffix(".doma"))
        {
            (s, "DOMA", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".msag.json")
            .or_else(|| low.strip_suffix(".msag.xml"))
            .or_else(|| low.strip_suffix(".msag"))
        {
            (s, "MSAG", "main", true)
        } else if let Some(s) = low
            .strip_suffix(".srvb.json")
            .or_else(|| low.strip_suffix(".srvb.xml"))
            .or_else(|| low.strip_suffix(".srvb"))
        {
            (s, "SRVB", "main", true)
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
        AffObjectType::Tabl => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "@EndUserText.label : '{label}'\n@AbapCatalog.enhancement.category : #NOT_EXTENSIBLE\n@AbapCatalog.tableCategory : #TRANSPARENT\n@AbapCatalog.deliveryClass : #A\n@AbapCatalog.dataMaintenance : #RESTRICTED\ndefine table {low} {{\n  key client  : abap.clnt not null;\n  key id      : abap.numc(8) not null;\n  description : abap.char(80);\n}}\n"
            ),
        }],
        AffObjectType::Stru => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "@EndUserText.label : '{label}'\n@AbapCatalog.enhancement.category : #NOT_EXTENSIBLE\ndefine structure {low} {{\n  id          : abap.numc(8);\n  description : abap.char(80);\n}}\n"
            ),
        }],
        AffObjectType::Dtel => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "{{\n  \"formatVersion\": \"1\",\n  \"header\": {{\n    \"description\": \"{label}\",\n    \"originalLanguage\": \"en\",\n    \"abapLanguageVersion\": \"cloudDevelopment\"\n  }},\n  \"dataType\": {{\n    \"typeKind\": \"predefinedAbapType\",\n    \"dataType\": \"CHAR\",\n    \"length\": 40\n  }},\n  \"fieldLabels\": {{\n    \"short\": \"{label}\",\n    \"medium\": \"{label}\",\n    \"long\": \"{label}\",\n    \"heading\": \"{label}\"\n  }}\n}}\n"
            ),
        }],
        AffObjectType::Doma => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "{{\n  \"formatVersion\": \"1\",\n  \"header\": {{\n    \"description\": \"{label}\",\n    \"originalLanguage\": \"en\",\n    \"abapLanguageVersion\": \"cloudDevelopment\"\n  }},\n  \"format\": {{\n    \"dataType\": \"CHAR\",\n    \"length\": 10\n  }},\n  \"outputInformation\": {{\n    \"length\": 10\n  }}\n}}\n"
            ),
        }],
        AffObjectType::Msag => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "{{\n  \"formatVersion\": \"1\",\n  \"header\": {{\n    \"description\": \"{label}\",\n    \"originalLanguage\": \"en\",\n    \"abapLanguageVersion\": \"cloudDevelopment\"\n  }},\n  \"messages\": [\n    {{\n      \"number\": \"001\",\n      \"text\": \"Sample message &1\",\n      \"selfexplanatory\": true\n    }}\n  ]\n}}\n"
            ),
        }],
        AffObjectType::Srvb => vec![SourceFileInput {
            name: obj_type.main_file_name(name_upper, use_acds),
            content: format!(
                "{{\n  \"formatVersion\": \"1\",\n  \"header\": {{\n    \"description\": \"{label}\",\n    \"originalLanguage\": \"en\",\n    \"abapLanguageVersion\": \"cloudDevelopment\"\n  }},\n  \"bindingType\": \"odataV4Ui\",\n  \"services\": [\n    {{\n      \"serviceDefinition\": \"{name_upper}\",\n      \"version\": \"0001\"\n    }}\n  ]\n}}\n"
            ),
        }],
    }
}

/// Released standard library classes & interfaces available inside the ABAP Cloud Playground.
#[must_use]
pub fn builtin_stdlib_catalog() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        // JSON, XML, CSV, ZIP & compression
        (
            "/UI2/CL_JSON",
            "CLAS",
            "JSON serializer & deserializer (pretty_mode-camel_case, compress)",
        ),
        ("CL_CSV_WRITER", "CLAS", "ABAP 2611 CSV writer utility"),
        ("CL_CSV_FACTORY", "CLAS", "ABAP 2611 CSV writer factory"),
        ("IF_CSV_WRITER", "INTF", "CSV writer interface"),
        (
            "CL_SXML_STRING_WRITER",
            "CLAS",
            "sXML streaming XML/JSON string writer",
        ),
        (
            "CL_SXML_STRING_READER",
            "CLAS",
            "sXML streaming XML/JSON string reader",
        ),
        (
            "IF_SXML",
            "INTF",
            "sXML format constants (co_xt_xml10, co_xt_json)",
        ),
        (
            "IF_SXML_NODE",
            "INTF",
            "sXML token node type constants (co_nt_*)",
        ),
        ("IF_SXML_WRITER", "INTF", "sXML writer interface"),
        ("IF_SXML_READER", "INTF", "sXML reader interface"),
        (
            "CL_ABAP_ZIP",
            "CLAS",
            "ZIP archive reader & writer (load, add, get, save)",
        ),
        (
            "CL_ABAP_GZIP",
            "CLAS",
            "GZIP/DEFLATE binary & text compression helper",
        ),
        // UUID, RTTI, Regex, Random, Codepage, Formatting, Crypto & Utilities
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
            "CL_ABAP_DATADESCR",
            "CLAS",
            "RTTI data type descriptor base class",
        ),
        (
            "CL_ABAP_COMPLEXDESCR",
            "CLAS",
            "RTTI complex type descriptor base class",
        ),
        (
            "CL_ABAP_ELEMDESCR",
            "CLAS",
            "RTTI elementary type descriptor (get_c, get_i, get_string, get_p)",
        ),
        (
            "CL_ABAP_STRUCTDESCR",
            "CLAS",
            "RTTI structure descriptor (get_components, create)",
        ),
        (
            "CL_ABAP_TABLEDESCR",
            "CLAS",
            "RTTI internal table descriptor (create, tablekind_*)",
        ),
        ("CL_ABAP_REFDESCR", "CLAS", "RTTI reference type descriptor"),
        (
            "CL_ABAP_OBJECTDESCR",
            "CLAS",
            "RTTI object descriptor base class (parameter binding kinds)",
        ),
        (
            "CL_ABAP_CLASSDESCR",
            "CLAS",
            "RTTI class descriptor (methods, attributes, interfaces)",
        ),
        ("CL_ABAP_INTFDESCR", "CLAS", "RTTI interface descriptor"),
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
            "Deterministic PRNG bounded integer generator",
        ),
        (
            "CL_ABAP_RANDOM_FLOAT",
            "CLAS",
            "Deterministic PRNG floating-point generator",
        ),
        (
            "CL_ABAP_RANDOM_PACKED",
            "CLAS",
            "Deterministic PRNG packed decimal generator",
        ),
        (
            "CL_ABAP_RANDOM_DECFLOAT34",
            "CLAS",
            "Deterministic PRNG decfloat34 generator",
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
            "CL_ABAP_STRING_UTILITIES",
            "CLAS",
            "String manipulation utilities (del_trailing_blanks, c2str_preserving_blanks)",
        ),
        (
            "CL_ABAP_MATH",
            "CLAS",
            "Rounding modes (round_half_up, ...) and numeric min/max constants",
        ),
        (
            "CL_ABAP_FORMAT",
            "CLAS",
            "String escaping format constants (e_xml_text, e_url, e_json_string)",
        ),
        (
            "CL_ABAP_EXCEPTIONAL_VALUES",
            "CLAS",
            "Numeric type min/max extreme value helper",
        ),
        (
            "CL_ABAP_CORRESPONDING",
            "CLAS",
            "Dynamic structure/table field mapping helper (create, execute)",
        ),
        (
            "CL_ABAP_CONTEXT_INFO",
            "CLAS",
            "System context info (get_system_date, get_system_time, get_user_alias)",
        ),
        ("CL_ABAP_TSTMP", "CLAS", "Timestamp arithmetic helper"),
        (
            "CL_ABAP_DATFM",
            "CLAS",
            "Locale date formatting & parsing helper",
        ),
        (
            "CL_ABAP_TIMEFM",
            "CLAS",
            "Locale time formatting & parsing helper",
        ),
        (
            "CL_ABAP_RUNTIME",
            "CLAS",
            "High-resolution runtime timer factory (create_hr_timer)",
        ),
        (
            "IF_ABAP_RUNTIME",
            "INTF",
            "Runtime timer interface (get_runtime)",
        ),
        (
            "CL_ABAP_MESSAGE_DIGEST",
            "CLAS",
            "Cryptographic hash digest (SHA-256, SHA-512, SHA-1, MD5)",
        ),
        (
            "CL_ABAP_HMAC",
            "CLAS",
            "Keyed-hash message authentication code (HMAC-SHA256/512)",
        ),
        (
            "CL_NUMBERRANGE_RUNTIME",
            "CLAS",
            "Number range interval generator (number_get)",
        ),
        // Transactional, Parallel Processing & Mail (BCS)
        (
            "CL_ABAP_TX",
            "CLAS",
            "RAP controlled-LUW transactional phase markers (save, modify)",
        ),
        (
            "CL_ABAP_PARALLEL",
            "CLAS",
            "Deterministic parallel task runner (run, run_inst)",
        ),
        (
            "IF_ABAP_PARALLEL",
            "INTF",
            "Parallel task instance interface (do)",
        ),
        (
            "CL_BCS_MAIL_MESSAGE",
            "CLAS",
            "ABAP Cloud outbound email builder & sender (create_instance, send)",
        ),
        (
            "CL_BCS_MAIL_TEXTPART",
            "CLAS",
            "Plain/HTML email text body part (create_instance)",
        ),
        (
            "CL_BCS_MAIL_BINARYPART",
            "CLAS",
            "Binary email attachment part (create_instance)",
        ),
        (
            "CL_BCS_MAIL_ADDRESS_RECEIVER",
            "CLAS",
            "Email address recipient wrapper (create_instance)",
        ),
        // HTTP Client / Inbound Services
        (
            "CL_HTTP_DESTINATION_PROVIDER",
            "CLAS",
            "HTTP destination factory (create_by_url, create_by_cloud_destination)",
        ),
        (
            "IF_HTTP_DESTINATION",
            "INTF",
            "HTTP destination handle interface",
        ),
        (
            "CL_WEB_HTTP_CLIENT_MANAGER",
            "CLAS",
            "Outbound HTTP client factory (create_by_http_destination)",
        ),
        (
            "IF_WEB_HTTP_CLIENT",
            "INTF",
            "Outbound HTTP client interface (get_http_request, execute)",
        ),
        (
            "IF_WEB_HTTP_REQUEST",
            "INTF",
            "HTTP request interface (get/set header, query param, text, binary)",
        ),
        (
            "IF_WEB_HTTP_RESPONSE",
            "INTF",
            "HTTP response interface (get/set status, header, text, binary)",
        ),
        (
            "IF_HTTP_SERVICE_EXTENSION",
            "INTF",
            "Inbound HTTP service handler interface (handle_request)",
        ),
        (
            "CL_WEB_HTTP_UTILITY",
            "CLAS",
            "HTTP URL/HTML/Base64 encode & decode utilities",
        ),
        // ABAP Unit & Test Doubles
        (
            "CL_ABAP_UNIT_ASSERT",
            "CLAS",
            "ABAP Unit assertions (assert_equals, assert_true, assert_initial, fail)",
        ),
        (
            "IF_AUNIT_CONSTANTS",
            "INTF",
            "ABAP Unit quit & severity constants",
        ),
        (
            "CL_ABAP_TESTDOUBLE",
            "CLAS",
            "OO interface test double framework (create, configure_call, verify_expectations)",
        ),
        (
            "IF_ABAP_TESTDOUBLE_CONFIG",
            "INTF",
            "Test double call configuration fluent interface",
        ),
        (
            "IF_ABAP_TESTDOUBLE_MATCHER",
            "INTF",
            "Test double argument matcher interface",
        ),
        (
            "CL_OSQL_TEST_ENVIRONMENT",
            "CLAS",
            "ABAP SQL database test double environment (create, insert_test_data, destroy)",
        ),
        (
            "IF_OSQL_TEST_ENVIRONMENT",
            "INTF",
            "ABAP SQL test double environment interface",
        ),
        (
            "CL_CDS_TEST_ENVIRONMENT",
            "CLAS",
            "ABAP CDS test double environment (create, insert_test_data, destroy)",
        ),
        (
            "IF_CDS_TEST_ENVIRONMENT",
            "INTF",
            "ABAP CDS test double environment interface",
        ),
        // ADT Console, RAP Behavior & Custom Entity Query Interfaces
        (
            "IF_OO_ADT_CLASSRUN",
            "INTF",
            "ADT console application entrypoint interface (main)",
        ),
        (
            "IF_OO_ADT_CLASSRUN_OUT",
            "INTF",
            "ADT console output writer interface (write, get)",
        ),
        (
            "CL_ABAP_BEHAVIOR_HANDLER",
            "CLAS",
            "RAP local behavior handler base class",
        ),
        (
            "CL_ABAP_BEHAVIOR_SAVER",
            "CLAS",
            "RAP local behavior saver base class",
        ),
        (
            "CL_ABAP_BEHV",
            "CLAS",
            "RAP behavior helper base class (new_message, new_message_with_text)",
        ),
        (
            "CL_ABAP_BEHV_AUX",
            "CLAS",
            "RAP transactional phase helper (get_current_handler_info, phase)",
        ),
        (
            "CL_ABAP_BEHV_EVENT_HANDLER",
            "CLAS",
            "RAP local business event handler base class",
        ),
        (
            "IF_ABAP_BEHV",
            "INTF",
            "RAP behavior constants (cop, mk, fc, auth, op, cause, perm)",
        ),
        (
            "IF_ABAP_BEHV_MESSAGE",
            "INTF",
            "RAP message interface and severity constants",
        ),
        (
            "/DMO/CM_FLIGHT_MESSAGES",
            "CLAS",
            "/DMO/ Flight Reference RAP message exception class",
        ),
        (
            "IF_RAP_QUERY_PROVIDER",
            "INTF",
            "RAP unmanaged custom entity query provider interface (select)",
        ),
        (
            "IF_RAP_QUERY_REQUEST",
            "INTF",
            "RAP query request interface (get_paging, get_filter, get_parameters)",
        ),
        (
            "IF_RAP_QUERY_RESPONSE",
            "INTF",
            "RAP query response interface (set_data, set_total_number_of_records)",
        ),
        (
            "IF_RAP_QUERY_PAGING",
            "INTF",
            "RAP query paging interface (get_page_size, get_offset)",
        ),
        (
            "IF_RAP_QUERY_FILTER",
            "INTF",
            "RAP query filter interface (get_as_ranges, get_as_sql_string)",
        ),
        (
            "IF_SADL_EXIT_CALC_ELEMENT_READ",
            "INTF",
            "CDS virtual element calculation exit interface",
        ),
        // XCO Cloud Platform Library (XCO_CP*)
        (
            "XCO_CP",
            "CLAS",
            "XCO Cloud Platform root entrypoint (sy, string, uuid, xstring, message)",
        ),
        (
            "XCO_CP_STRING",
            "CLAS",
            "XCO fluent single-string transformation & decomposition API",
        ),
        (
            "XCO_CP_STRINGS",
            "CLAS",
            "XCO fluent string-table transformation & joining API",
        ),
        (
            "XCO_CP_XSTRING",
            "CLAS",
            "XCO fluent binary xstring encoding & conversion API",
        ),
        (
            "XCO_CP_UUID",
            "CLAS",
            "XCO UUID factory & format converter (c32, c36, c22, x16)",
        ),
        (
            "XCO_CP_MESSAGE",
            "CLAS",
            "XCO T100 message builder & formatting API",
        ),
        (
            "XCO_CP_DATE",
            "CLAS",
            "XCO date representation & ISO-8601 formatter",
        ),
        (
            "XCO_CP_TIME",
            "CLAS",
            "XCO time, timestamp & Unix epoch API",
        ),
        ("XCO_CP_JSON", "CLAS", "XCO fluent JSON builder & parser"),
        (
            "XCO_CP_REGULAR_EXPRESSION",
            "CLAS",
            "XCO PCRE regular expression builder & matcher",
        ),
        (
            "XCO_CP_CHARACTER",
            "CLAS",
            "XCO character codepage & encoding constants (code_page->utf_8)",
        ),
        (
            "XCO_CP_BINARY",
            "CLAS",
            "XCO binary encoding helpers (text_encoding->base64)",
        ),
        (
            "XCO_CP_HASH",
            "CLAS",
            "XCO cryptographic hash algorithms (sha256, sha512, md5)",
        ),
        (
            "XCO_CP_LANGUAGE",
            "CLAS",
            "XCO SAP/ISO language representation & conversion API",
        ),
        (
            "XCO_CP_ABAP",
            "CLAS",
            "XCO ABAP object metadata & introspection API (class, interface)",
        ),
        (
            "XCO_CP_ABAP_DICTIONARY",
            "CLAS",
            "XCO ABAP Dictionary introspection API (database_table, structure, data_element)",
        ),
        (
            "XCO_CP_CDS",
            "CLAS",
            "XCO CDS View Entity & Behavior Definition introspection API",
        ),
        (
            "XCO_CP_ABAP_REPOSITORY",
            "CLAS",
            "XCO ABAP repository object & package query API",
        ),
        (
            "XCO_CP_BAL",
            "CLAS",
            "XCO Business Application Log (BAL) API",
        ),
        (
            "XCO_CP_XLSX",
            "CLAS",
            "XCO Excel (XLSX) workbook read & write API",
        ),
        (
            "XCO_CP_CALL_STACK",
            "CLAS",
            "XCO runtime ABAP call stack inspection API",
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
    // If pattern has no wildcards, do substring match (ergonomic for CLI & AI agents).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aff_filenames_including_tables_and_acds() {
        let cls = parse_aff_file_name("src/zcl_demo.clas.testclasses.abap").unwrap();
        assert_eq!(cls.object_name, "ZCL_DEMO");
        assert_eq!(cls.object_type, "CLAS");
        assert_eq!(cls.include_kind, "testclasses");
        assert!(!cls.is_main);

        let tbl = parse_aff_file_name("zrap100_atrav.tabl.abap").unwrap();
        assert_eq!(tbl.object_name, "ZRAP100_ATRAV");
        assert_eq!(tbl.object_type, "TABL");
        assert!(tbl.is_main);

        let cds = parse_aff_file_name("zi_travel.ddls.acds").unwrap();
        assert_eq!(cds.object_name, "ZI_TRAVEL");
        assert_eq!(cds.object_type, "DDLS");

        assert!(parse_aff_file_name("README.md").is_none());
    }

    #[test]
    fn validates_and_scaffolds_objects() {
        assert!(validate_object_creation(AffObjectType::Clas, "zcl_demo", None).is_ok());
        assert!(validate_object_creation(AffObjectType::Clas, "cl_std", None).is_err());

        let files = scaffold_object(
            AffObjectType::Clas,
            "ZCL_DEMO",
            Some("Demo"),
            &[],
            true,
            false,
        );
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].name, "zcl_demo.clas.abap");
        assert_eq!(files[1].name, "zcl_demo.clas.testclasses.abap");
    }

    #[test]
    fn wildcard_match_supports_star_question_and_substring() {
        assert!(wildcard_match("Z*TRAVEL*", "ZI_TRAVEL_TP"));
        assert!(wildcard_match("ZCL_?", "ZCL_A"));
        assert!(!wildcard_match("ZCL_?", "ZCL_AB"));
        assert!(wildcard_match("travel", "/DMO/I_TRAVEL"));
    }

    #[test]
    fn supports_extended_aff_object_types_tabl_dtel_doma_stru_msag_srvb() {
        let cases = [
            (AffObjectType::Tabl, "TABL", "zorders.tabl.abap"),
            (AffObjectType::Stru, "STRU", "zst_addr.stru.abap"),
            (AffObjectType::Dtel, "DTEL", "zde_status.dtel.json"),
            (AffObjectType::Doma, "DOMA", "zdo_status.doma.json"),
            (AffObjectType::Msag, "MSAG", "zcm_travel.msag.json"),
            (AffObjectType::Srvb, "SRVB", "zui_travel_o4.srvb.json"),
        ];
        for (ty, code, expected_file) in cases {
            assert_eq!(AffObjectType::parse(code), Some(ty));
            assert_eq!(ty.code(), code);
            assert!(AffObjectType::all().contains(&ty));

            let info = parse_aff_file_name(expected_file).expect("parse aff filename");
            assert_eq!(info.object_type, code);
            assert!(info.is_main);

            let obj_name = info.object_name.clone();
            assert!(validate_object_creation(ty, &obj_name, Some("$TMP")).is_ok());

            let files = scaffold_object(ty, &obj_name, Some("Test Obj"), &[], false, false);
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].name, expected_file);

            // Every scaffolded object must lower cleanly in HirWorkspace with zero errors!
            let ws = abap_cloud_hir::lower_workspace(&files);
            assert!(
                !ws.has_errors(),
                "scaffolded {code} had errors: {:?}",
                ws.diagnostics
            );
        }
    }

    #[test]
    fn builtin_stdlib_catalog_is_complete_unique_and_well_typed() {
        let catalog = builtin_stdlib_catalog();
        let mut seen = std::collections::HashSet::new();
        for (name, obj_type, desc) in &catalog {
            assert!(
                seen.insert(*name),
                "duplicate entry `{name}` in builtin_stdlib_catalog()"
            );
            assert!(
                matches!(*obj_type, "CLAS" | "INTF"),
                "unexpected object type `{obj_type}` for `{name}`"
            );
            assert!(!desc.trim().is_empty(), "empty description for `{name}`");
        }

        let required = [
            // Newly added cloud stdlib classes
            ("CL_ABAP_TX", "CLAS"),
            ("CL_ABAP_PARALLEL", "CLAS"),
            ("IF_ABAP_PARALLEL", "INTF"),
            ("CL_BCS_MAIL_MESSAGE", "CLAS"),
            ("CL_BCS_MAIL_TEXTPART", "CLAS"),
            ("CL_BCS_MAIL_BINARYPART", "CLAS"),
            ("CL_BCS_MAIL_ADDRESS_RECEIVER", "CLAS"),
            ("CL_OSQL_TEST_ENVIRONMENT", "CLAS"),
            ("IF_OSQL_TEST_ENVIRONMENT", "INTF"),
            ("CL_CDS_TEST_ENVIRONMENT", "CLAS"),
            ("IF_CDS_TEST_ENVIRONMENT", "INTF"),
            // Core stdlib classes & interfaces from stdlib_classes.rs
            ("/UI2/CL_JSON", "CLAS"),
            ("CL_SYSTEM_UUID", "CLAS"),
            ("CL_ABAP_ZIP", "CLAS"),
            ("CL_ABAP_GZIP", "CLAS"),
            ("CL_ABAP_CORRESPONDING", "CLAS"),
            ("CL_ABAP_MESSAGE_DIGEST", "CLAS"),
            ("CL_ABAP_HMAC", "CLAS"),
            ("CL_ABAP_TESTDOUBLE", "CLAS"),
            ("CL_SXML_STRING_WRITER", "CLAS"),
            ("CL_SXML_STRING_READER", "CLAS"),
            ("IF_SXML", "INTF"),
            ("IF_SXML_NODE", "INTF"),
            ("CL_WEB_HTTP_CLIENT_MANAGER", "CLAS"),
            ("CL_HTTP_DESTINATION_PROVIDER", "CLAS"),
            ("CL_WEB_HTTP_UTILITY", "CLAS"),
            ("CL_NUMBERRANGE_RUNTIME", "CLAS"),
            ("CL_ABAP_RUNTIME", "CLAS"),
            ("CL_ABAP_BEHV_AUX", "CLAS"),
            ("IF_OO_ADT_CLASSRUN", "INTF"),
            ("IF_ABAP_BEHV", "INTF"),
            // Full XCO_* suite
            ("XCO_CP", "CLAS"),
            ("XCO_CP_STRING", "CLAS"),
            ("XCO_CP_STRINGS", "CLAS"),
            ("XCO_CP_XSTRING", "CLAS"),
            ("XCO_CP_UUID", "CLAS"),
            ("XCO_CP_MESSAGE", "CLAS"),
            ("XCO_CP_TIME", "CLAS"),
            ("XCO_CP_JSON", "CLAS"),
            ("XCO_CP_REGULAR_EXPRESSION", "CLAS"),
            ("XCO_CP_CHARACTER", "CLAS"),
            ("XCO_CP_BINARY", "CLAS"),
            ("XCO_CP_HASH", "CLAS"),
            ("XCO_CP_LANGUAGE", "CLAS"),
            ("XCO_CP_ABAP", "CLAS"),
            ("XCO_CP_ABAP_DICTIONARY", "CLAS"),
            ("XCO_CP_CDS", "CLAS"),
            ("XCO_CP_ABAP_REPOSITORY", "CLAS"),
            ("XCO_CP_BAL", "CLAS"),
            ("XCO_CP_XLSX", "CLAS"),
            ("XCO_CP_CALL_STACK", "CLAS"),
        ];

        for (req_name, req_type) in required {
            let found = catalog.iter().find(|(n, _, _)| *n == req_name);
            assert!(
                found.is_some(),
                "missing `{req_name}` in builtin_stdlib_catalog()"
            );
            assert_eq!(
                found.unwrap().1,
                req_type,
                "wrong object type for `{req_name}`"
            );
        }
    }
}
