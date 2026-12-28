//! SARIF 2.1.0 serializer for GitHub Code Scanning / PR annotations (`check --format sarif`).

use std::collections::BTreeMap;

use abap_cloud_hir::{CloudDiagnostic, Severity};
use serde_json::{Value, json};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const REPO_URL: &str = "https://github.com/sap-tutorials/abap-cloud-rs";

fn rule_short_description(code: &str) -> &'static str {
    match code {
        "CLOUD_SAP_NAMESPACE" => {
            "Object declaration in SAP-reserved namespace is forbidden in ABAP Cloud Playground"
        }
        "CLOUD_NO_WRITE" => {
            "Classic WRITE list output is forbidden in ABAP Cloud; use out->write( ... )"
        }
        "CLOUD_NO_CLASSIC_LIST" => {
            "Classic list formatting statements (ULINE/SKIP/FORMAT/NEW-LINE/NEW-PAGE) are forbidden in ABAP Cloud"
        }
        "CLOUD_NO_REPORT" => {
            "Classic REPORT/PROGRAM executable headers are forbidden in ABAP Cloud; use if_oo_adt_classrun"
        }
        "CLOUD_NO_SUBROUTINES" => {
            "Classic FORM/PERFORM subroutines are forbidden in ABAP Cloud; use class methods"
        }
        "CLOUD_NO_TABLES" => {
            "Classic TABLES interface work areas are forbidden in ABAP Cloud; use local DATA declarations"
        }
        "CLOUD_NO_CLASSIC_UI" => {
            "Classic SAP GUI / Dynpro UI statements are forbidden in ABAP Cloud"
        }
        "CLOUD_OBSOLETE_MOVE" => "Obsolete MOVE statement; replace with `=` assignment",
        "CLOUD_OBSOLETE_MOVE_CORRESPONDING" => {
            "Obsolete MOVE-CORRESPONDING; replace with CORRESPONDING #( ... )"
        }
        "CLOUD_OBSOLETE_COMPUTE" => "Obsolete COMPUTE keyword; use direct assignment",
        "CLOUD_OBSOLETE_ARITHMETIC" => {
            "Obsolete ADD/SUBTRACT/MULTIPLY/DIVIDE; use `+=`, `-=`, `*=`, `/=`"
        }
        "CLOUD_NO_MACROS" => "Classic DEFINE macros are forbidden in ABAP Cloud",
        "CLOUD_NO_EXEC_SQL" => "Native EXEC SQL is forbidden in ABAP Cloud; use ABAP SQL or AMDP",
        "CLOUD_NO_HEADER_LINE" => {
            "Internal tables with OCCURS / WITH HEADER LINE are forbidden in ABAP Cloud"
        }
        "SYNTAX_ERROR" => "ABAP syntax error",
        "CDS_SYNTAX_ERROR" => "ABAP CDS syntax error",
        "CDS_LOWER_ERROR" => "ABAP CDS lowering / semantic error",
        "SANDBOX_LIMIT_FILES" => "Workspace exceeds educational sandbox file count ceiling",
        "SANDBOX_LIMIT_SIZE" => "Workspace exceeds educational sandbox source byte ceiling",
        _ => "ABAP Cloud Clean Core diagnostic",
    }
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    }
}

#[must_use]
pub fn render_sarif(diagnostics: &[CloudDiagnostic]) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(diagnostics.len());

    for d in diagnostics {
        rules_map.entry(d.code.clone()).or_insert_with(|| {
            json!({
                "id": d.code,
                "shortDescription": {
                    "text": rule_short_description(&d.code)
                },
                "helpUri": format!("{REPO_URL}#scope-boundaries--why-sap-s4hana-code-cannot-execute-here")
            })
        });

        let uri = d.loc.file.replace('\\', "/");
        let start_line = d.loc.line.max(1);
        let start_col = d.loc.column.max(1);
        let end_line = d.loc.end_line.max(start_line);
        let end_col = if end_line == start_line {
            d.loc.end_column.max(start_col)
        } else {
            d.loc.end_column.max(1)
        };

        let region = json!({
            "startLine": start_line,
            "startColumn": start_col,
            "endLine": end_line,
            "endColumn": end_col
        });

        let mut res_obj = json!({
            "ruleId": d.code,
            "level": sarif_level(d.severity),
            "message": { "text": d.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri },
                    "region": region
                }
            }]
        });

        if let Some(qf) = &d.quick_fix {
            res_obj["fixes"] = json!([{
                "description": { "text": qf.title },
                "artifactChanges": [{
                    "artifactLocation": { "uri": d.loc.file.replace('\\', "/") },
                    "replacements": [{
                        "deletedRegion": region,
                        "insertedContent": { "text": qf.replacement }
                    }]
                }]
            }]);
        }

        results.push(res_obj);
    }

    let rules: Vec<Value> = rules_map.into_values().collect();

    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "abap-cloud",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": REPO_URL,
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}
