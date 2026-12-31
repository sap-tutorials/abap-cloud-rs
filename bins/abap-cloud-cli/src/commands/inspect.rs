//! Introspection and utility subcommands: `symbols`, `def`, `refs`, `hover`, `sig`, `search`, `schemas`, `expand`, `disasm`.

use std::path::{Path, PathBuf};

use abap_cloud_aff::{
    builtin_stdlib_catalog, format_builtin_dmo_ddl, parse_aff_file_name, wildcard_match,
};
use abap_cloud_hir::{
    DefinitionLocation, HoverInfo, ReferenceLocation, SignatureHelp, builtin_dmo_schemas,
    document_symbols, expand_scratchpad_to_adt_class, find_definition_at, find_references_at,
    hover_at, lower_workspace, signature_help_at,
};
use abap_cloud_mcp::tools::line_col_to_utf16_offset;
use abap_cloud_vm::{compile_workspace, disassemble_program};
use serde_json::{Value, json};

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK, TextJsonFormat};
use crate::discovery::{DiscoveredFile, load_inputs, read_single_file, to_source_inputs};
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

pub(crate) struct ResolvedNavRequest {
    pub files: Vec<DiscoveredFile>,
    pub target_file: String,
    pub line: u32,
    pub column: u32,
}

fn parse_file_line_col_shorthand(arg: &str) -> Option<(String, u32, u32)> {
    let (rest, col_s) = arg.rsplit_once(':')?;
    let col: u32 = col_s.parse().ok()?;
    let (file_part, line_s) = rest.rsplit_once(':')?;
    let line: u32 = line_s.parse().ok()?;
    if file_part.is_empty() || line == 0 || col == 0 {
        return None;
    }
    Some((file_part.to_owned(), line, col))
}

fn match_target_file(files: &[DiscoveredFile], raw_target: &str) -> Option<String> {
    let norm = raw_target
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_owned();

    // 1. Exact display_name match (case-insensitive)
    if let Some(f) = files
        .iter()
        .find(|f| f.display_name.eq_ignore_ascii_case(&norm))
    {
        return Some(f.display_name.clone());
    }

    // 2. Match against backing Path (normalized)
    if let Some(f) = files.iter().find(|f| {
        f.path.as_ref().is_some_and(|p| {
            let ps = p
                .to_string_lossy()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_owned();
            ps.eq_ignore_ascii_case(&norm)
        })
    }) {
        return Some(f.display_name.clone());
    }

    // 3. Suffix match (`src/zcl_demo.clas.abap` matches `zcl_demo.clas.abap`)
    let norm_low = norm.to_ascii_lowercase();
    let suffix_matches: Vec<&DiscoveredFile> = files
        .iter()
        .filter(|f| {
            let d = f.display_name.to_ascii_lowercase();
            d.ends_with(&format!("/{norm_low}")) || norm_low.ends_with(&format!("/{d}"))
        })
        .collect();
    if suffix_matches.len() == 1 {
        return Some(suffix_matches[0].display_name.clone());
    }

    // 4. Basename match
    let base_low = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    if let Some(bl) = base_low {
        let base_matches: Vec<&DiscoveredFile> = files
            .iter()
            .filter(|f| {
                Path::new(&f.display_name)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(&bl))
            })
            .collect();
        if base_matches.len() == 1 {
            return Some(base_matches[0].display_name.clone());
        }
    }

    None
}

pub(crate) fn resolve_nav_request(
    raw_paths: Vec<String>,
    mut file: Option<String>,
    mut line: Option<u32>,
    mut column: Option<u32>,
) -> Result<ResolvedNavRequest, String> {
    let mut workspace_paths: Vec<PathBuf> = Vec::new();
    let mut shorthand_file: Option<String> = None;

    for raw in raw_paths {
        if line.is_none()
            && column.is_none()
            && let Some((fpart, ln, col)) = parse_file_line_col_shorthand(&raw)
        {
            shorthand_file = Some(fpart.clone());
            if file.is_none() {
                file = Some(fpart);
            }
            line = Some(ln);
            column = Some(col);
            continue;
        }
        workspace_paths.push(PathBuf::from(raw));
    }

    // If only `<FILE>:<LINE>:<COL>` was passed with no separate workspace dir,
    // load that file (or its parent directory if needed? Loading the file itself keeps single-file fast;
    // passing `<DIR> <FILE>:<LINE>:<COL>` loads the whole directory!).
    if workspace_paths.is_empty()
        && let Some(ref sf) = shorthand_file
        && Path::new(sf).exists()
    {
        workspace_paths.push(PathBuf::from(sf));
    }

    let line_num = line.filter(|&n| n >= 1).ok_or_else(|| {
        "missing 1-based `--line <LINE>` (or `<FILE>:<LINE>:<COL>` shorthand)".to_owned()
    })?;
    let col_num = column.filter(|&n| n >= 1).ok_or_else(|| {
        "missing 1-based `--column <COL>` (or `<FILE>:<LINE>:<COL>` shorthand)".to_owned()
    })?;

    let files = load_inputs(&workspace_paths, true)?;
    if files.is_empty() {
        return Err("no ABAP/CDS files found in workspace".to_owned());
    }

    let target_file = if let Some(ref raw_target) = file {
        match_target_file(&files, raw_target).ok_or_else(|| {
            format!("target file `{raw_target}` was not found among loaded workspace files")
        })?
    } else if files.len() == 1 {
        files[0].display_name.clone()
    } else {
        return Err(
            "multiple files loaded; specify `--file <FILE>` (or `<FILE>:<LINE>:<COL>` shorthand)"
                .to_owned(),
        );
    };

    Ok(ResolvedNavRequest {
        files,
        target_file,
        line: line_num,
        column: col_num,
    })
}

pub(crate) fn print_definition_result(
    def: Option<&DefinitionLocation>,
    target_file: &str,
    line: u32,
    column: u32,
    json_out: bool,
) -> u8 {
    if json_out {
        let payload = json!({
            "found": def.is_some(),
            "definition": def
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else if let Some(d) = def {
        println!(
            "{}:{}:{} ({} {})",
            d.file, d.line, d.column, d.kind, d.symbol
        );
    } else {
        eprintln!("No definition found at {target_file}:{line}:{column}.");
    }
    if def.is_some() { EXIT_OK } else { EXIT_FAIL }
}

pub(crate) fn print_references_result(
    refs: &[ReferenceLocation],
    target_file: &str,
    line: u32,
    column: u32,
    json_out: bool,
) -> u8 {
    if json_out {
        let payload = json!({
            "count": refs.len(),
            "references": refs
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else if refs.is_empty() {
        println!("No references found at {target_file}:{line}:{column}.");
    } else {
        for r in refs {
            println!("{}:{}:{}  {}", r.file, r.line, r.column, r.line_preview);
        }
    }
    EXIT_OK
}

pub fn run_def(
    paths: Vec<String>,
    file: Option<String>,
    line: Option<u32>,
    column: Option<u32>,
    json_out: bool,
) -> u8 {
    let req = match resolve_nav_request(paths, file, line, column) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let inputs = to_source_inputs(&req.files);
    let def = find_definition_at(&inputs, &req.target_file, req.line, req.column);
    print_definition_result(
        def.as_ref(),
        &req.target_file,
        req.line,
        req.column,
        json_out,
    )
}

pub fn run_refs(
    paths: Vec<String>,
    file: Option<String>,
    line: Option<u32>,
    column: Option<u32>,
    json_out: bool,
) -> u8 {
    let req = match resolve_nav_request(paths, file, line, column) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let inputs = to_source_inputs(&req.files);
    let refs = find_references_at(&inputs, &req.target_file, req.line, req.column);
    print_references_result(&refs, &req.target_file, req.line, req.column, json_out)
}

pub(crate) fn load_file_with_workspace(
    file: PathBuf,
    workspace: Option<PathBuf>,
) -> Result<(Vec<DiscoveredFile>, String), String> {
    let raw_target = file.to_string_lossy().into_owned();
    let mut files = if let Some(ws_path) = workspace {
        load_inputs(&[ws_path], false)?
    } else {
        load_inputs(std::slice::from_ref(&file), false)?
    };

    if let Some(matched) = match_target_file(&files, &raw_target) {
        return Ok((files, matched));
    }

    // If `--workspace` did not contain `file`, also load `file` directly.
    let mut extra = load_inputs(&[file], false)?;
    let target_name = extra
        .first()
        .map(|f| f.display_name.clone())
        .ok_or_else(|| format!("target file `{raw_target}` could not be loaded"))?;
    files.append(&mut extra);
    Ok((files, target_name))
}

pub(crate) fn print_hover_result(
    hover: Option<&HoverInfo>,
    target_file: &str,
    line: u32,
    col: u32,
    format: TextJsonFormat,
) -> u8 {
    if format == TextJsonFormat::Json {
        let payload = json!({
            "found": hover.is_some(),
            "hover": hover
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else if let Some(h) = hover {
        println!("[{}] {}", h.category, h.signature);
        if let Some(doc) = &h.documentation
            && !doc.trim().is_empty()
        {
            println!("\n{doc}");
        }
        if !h.fields.is_empty() {
            println!("\nFields:");
            for (fname, fty) in &h.fields {
                println!("  {fname:<24} : {fty}");
            }
        }
    } else {
        eprintln!("No hover information found at {target_file}:{line}:{col}.");
    }
    if hover.is_some() { EXIT_OK } else { EXIT_FAIL }
}

pub(crate) fn print_sig_result(
    sig: Option<&SignatureHelp>,
    target_file: &str,
    line: u32,
    col: u32,
    format: TextJsonFormat,
) -> u8 {
    if format == TextJsonFormat::Json {
        let payload = json!({
            "found": sig.is_some(),
            "signatureHelp": sig
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else if let Some(s) = sig {
        println!("{}", s.label);
        if let Some(doc) = &s.documentation
            && !doc.trim().is_empty()
        {
            println!("  {doc}");
        }
        if !s.parameters.is_empty() {
            println!("Parameters (active: {}):", s.active_parameter);
            for (idx, p) in s.parameters.iter().enumerate() {
                let marker = if idx == s.active_parameter { ">" } else { " " };
                let opt = if p.optional { " (optional)" } else { "" };
                println!("  {marker} {} {} : {}{opt}", p.kind, p.name, p.type_name);
            }
        }
    } else {
        eprintln!("No signature help found at {target_file}:{line}:{col}.");
    }
    if sig.is_some() { EXIT_OK } else { EXIT_FAIL }
}

pub fn run_hover(
    file: PathBuf,
    line: u32,
    col: u32,
    workspace: Option<PathBuf>,
    format: TextJsonFormat,
) -> u8 {
    if line == 0 || col == 0 {
        eprintln!("error: `line` and `col` must be >= 1");
        return EXIT_ERR;
    }
    let (files, target_file) = match load_file_with_workspace(file, workspace) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let inputs = to_source_inputs(&files);
    let content = inputs
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(&target_file))
        .map(|f| f.content.as_str())
        .unwrap_or("");
    let offset = line_col_to_utf16_offset(content, line, col);
    let hov = hover_at(&inputs, &target_file, offset);
    print_hover_result(hov.as_ref(), &target_file, line, col, format)
}

pub fn run_sig(
    file: PathBuf,
    line: u32,
    col: u32,
    workspace: Option<PathBuf>,
    format: TextJsonFormat,
) -> u8 {
    if line == 0 || col == 0 {
        eprintln!("error: `line` and `col` must be >= 1");
        return EXIT_ERR;
    }
    let (files, target_file) = match load_file_with_workspace(file, workspace) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let inputs = to_source_inputs(&files);
    let sig = signature_help_at(&inputs, &target_file, line, col);
    print_sig_result(sig.as_ref(), &target_file, line, col, format)
}
