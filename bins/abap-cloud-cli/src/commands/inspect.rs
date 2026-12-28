//! Introspection and utility subcommands: `symbols`, `search`, `schemas`, `expand`, `disasm`.

use std::path::PathBuf;

use abap_cloud_aff::{
    builtin_stdlib_catalog, format_builtin_dmo_ddl, parse_aff_file_name, wildcard_match,
};
use abap_cloud_hir::{
    builtin_dmo_schemas, document_symbols, expand_scratchpad_to_adt_class, lower_workspace,
};
use abap_cloud_vm::{compile_workspace, disassemble_program};
use serde_json::{Value, json};

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK};
use crate::discovery::{load_inputs, read_single_file, to_source_inputs};
use crate::output::text::print_diagnostics;

pub fn run_symbols(paths: Vec<PathBuf>, json_out: bool) -> u8 {
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let mut per_file = Vec::with_capacity(files.len());
    for f in &files {
        let syms = document_symbols(&f.display_name, &f.content);
        per_file.push((&f.display_name, syms));
    }

    if json_out {
        let payload: Vec<Value> = per_file
            .iter()
            .map(|(name, syms)| json!({ "file": name, "symbols": syms }))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "[]".into())
        );
    } else {
        for (name, syms) in &per_file {
            for s in syms {
                let container = s
                    .container_name
                    .as_deref()
                    .map(|c| format!(" (in {c})"))
                    .unwrap_or_default();
                println!("{name}:{}: [{}] {}{container}", s.line, s.kind, s.name);
            }
        }
    }
    EXIT_OK
}

pub fn run_search(
    query: String,
    paths: Vec<PathBuf>,
    object_type: Option<String>,
    max_results: usize,
    json_out: bool,
) -> u8 {
    let files = if paths.is_empty() {
        load_inputs(&paths, true).unwrap_or_default()
    } else {
        match load_inputs(&paths, false) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("error: {e}");
                return EXIT_ERR;
            }
        }
    };

    let type_filter = object_type.map(|t| t.trim().to_ascii_uppercase());
    let mut hits: Vec<Value> = Vec::new();
    let limit = max_results.clamp(1, 500);

    // 1. Workspace AFF files
    for f in &files {
        if hits.len() >= limit {
            break;
        }
        let Some(info) = parse_aff_file_name(&f.display_name) else {
            continue;
        };
        if !info.is_main {
            continue;
        }
        if let Some(ref tf) = type_filter
            && !info.object_type.eq_ignore_ascii_case(tf)
        {
            continue;
        }
        if wildcard_match(&query, &info.object_name) {
            hits.push(json!({
                "name": info.object_name,
                "type": info.object_type,
                "source": "workspace",
                "file": f.display_name,
            }));
        }
    }

    // 2. Built-in /DMO/* Flight Reference schemas
    for schema in builtin_dmo_schemas() {
        if hits.len() >= limit {
            break;
        }
        let obj_type = if schema.name.contains("/I_") {
            "DDLS"
        } else {
            "TABL"
        };
        if let Some(ref tf) = type_filter
            && !obj_type.eq_ignore_ascii_case(tf)
        {
            continue;
        }
        if wildcard_match(&query, &schema.name) {
            hits.push(json!({
                "name": schema.name,
                "type": obj_type,
                "source": "builtin-dmo",
                "description": format!("Built-in /DMO/ schema ({} columns)", schema.row_type.fields.len()),
            }));
        }
    }

    // 3. Released ABAP Cloud standard library classes/interfaces
    for (name, obj_type, desc) in builtin_stdlib_catalog() {
        if hits.len() >= limit {
            break;
        }
        if let Some(ref tf) = type_filter
            && !obj_type.eq_ignore_ascii_case(tf)
        {
            continue;
        }
        if wildcard_match(&query, name) {
            hits.push(json!({
                "name": name,
                "type": obj_type,
                "source": "builtin-stdlib",
                "description": desc,
            }));
        }
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&hits).unwrap_or_else(|_| "[]".into())
        );
    } else if hits.is_empty() {
        println!("No matching ABAP objects found for `{query}`.");
    } else {
        for h in &hits {
            let name = h["name"].as_str().unwrap_or("");
            let ty = h["type"].as_str().unwrap_or("");
            let src = h["source"].as_str().unwrap_or("");
            let detail = h
                .get("file")
                .or_else(|| h.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("");
            println!("{ty:<5} {name:<26} [{src}] {detail}");
        }
    }

    EXIT_OK
}

pub fn run_schemas(entity: Option<String>, json_out: bool) -> u8 {
    let schemas = builtin_dmo_schemas();

    if let Some(name) = entity {
        let target = name.trim().to_ascii_uppercase();
        if json_out {
            let Some(s) = schemas
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(&target))
            else {
                eprintln!("error: built-in schema `{target}` not found");
                return EXIT_FAIL;
            };
            let cols: Vec<Value> = s
                .row_type
                .fields
                .iter()
                .map(|c| {
                    json!({
                        "name": c.name,
                        "type": c.ty.label(),
                        "key": s.key_fields.iter().any(|k| k.eq_ignore_ascii_case(&c.name))
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": s.name,
                    "keys": s.key_fields,
                    "columns": cols
                }))
                .unwrap_or_default()
            );
            return EXIT_OK;
        }
        return match format_builtin_dmo_ddl(&target) {
            Some(ddl) => {
                print!("{ddl}");
                EXIT_OK
            }
            None => {
                eprintln!("error: built-in schema `{target}` not found");
                EXIT_FAIL
            }
        };
    }

    if json_out {
        let list: Vec<Value> = schemas
            .iter()
            .map(|s| {
                let cols: Vec<Value> = s
                    .row_type
                    .fields
                    .iter()
                    .map(|c| {
                        json!({
                            "name": c.name,
                            "type": c.ty.label(),
                            "key": s.key_fields.iter().any(|k| k.eq_ignore_ascii_case(&c.name))
                        })
                    })
                    .collect();
                json!({
                    "name": s.name,
                    "keys": s.key_fields,
                    "columns": cols
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into())
        );
    } else {
        for s in &schemas {
            println!(
                "{:<22} ({} columns, keys: {})",
                s.name,
                s.row_type.fields.len(),
                s.key_fields.join(", ")
            );
        }
    }

    EXIT_OK
}

pub fn run_expand(file: PathBuf, class_name: String) -> u8 {
    match read_single_file(&file) {
        Ok((_, snippet)) => {
            print!("{}", expand_scratchpad_to_adt_class(&snippet, &class_name));
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_ERR
        }
    }
}

pub fn run_disasm(paths: Vec<PathBuf>) -> u8 {
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        eprintln!("error: no ABAP/CDS files found to disassemble");
        return EXIT_ERR;
    }

    let inputs = to_source_inputs(&files);
    let ws = lower_workspace(&inputs);
    if ws.has_errors() {
        print_diagnostics(&ws.diagnostics, &files);
        return EXIT_FAIL;
    }
    let prog = compile_workspace(&ws);
    print!("{}", disassemble_program(&prog));
    EXIT_OK
}
