//! `wasm-bindgen` exports compiled exclusively for `wasm32-unknown-unknown`.

use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = checkWorkspaceJson)]
pub fn check_workspace_json_wasm(req_json: &str) -> String {
    crate::check_workspace_json(req_json)
}

#[wasm_bindgen(js_name = runWorkspaceJson)]
pub fn run_workspace_json_wasm(req_json: &str) -> String {
    crate::run_workspace_json(req_json)
}

#[wasm_bindgen(js_name = expandScratchpadJson)]
pub fn expand_scratchpad_json_wasm(req_json: &str) -> String {
    crate::expand_scratchpad_json(req_json)
}

#[wasm_bindgen(js_name = disassembleWorkspaceJson)]
pub fn disassemble_workspace_json_wasm(req_json: &str) -> String {
    crate::disassemble_workspace_json(req_json)
}

#[wasm_bindgen(js_name = highlightSourceJson)]
pub fn highlight_source_json_wasm(req_json: &str) -> String {
    crate::highlight_source_json(req_json)
}

#[wasm_bindgen(js_name = completeAtJson)]
pub fn complete_at_json_wasm(req_json: &str) -> String {
    crate::complete_at_json(req_json)
}

#[wasm_bindgen(js_name = hoverAtJson)]
pub fn hover_at_json_wasm(req_json: &str) -> String {
    crate::hover_at_json(req_json)
}

#[wasm_bindgen(js_name = findDefinitionAtJson)]
pub fn find_definition_at_json_wasm(req_json: &str) -> String {
    crate::find_definition_at_json(req_json)
}

#[wasm_bindgen(js_name = findReferencesAtJson)]
pub fn find_references_at_json_wasm(req_json: &str) -> String {
    crate::find_references_at_json(req_json)
}

#[wasm_bindgen(js_name = signatureHelpAtJson)]
pub fn signature_help_at_json_wasm(req_json: &str) -> String {
    crate::signature_help_at_json(req_json)
}

#[wasm_bindgen(js_name = previewEntityJson)]
pub fn preview_entity_json_wasm(req_json: &str) -> String {
    crate::preview_entity_json(req_json)
}

#[wasm_bindgen(js_name = debugWorkspaceJson)]
pub fn debug_workspace_json_wasm(req_json: &str) -> String {
    crate::debug_workspace_json(req_json)
}

#[wasm_bindgen(js_name = formatSourceJson)]
pub fn format_source_json_wasm(req_json: &str) -> String {
    crate::format_source_json(req_json)
}

#[wasm_bindgen(js_name = compileScriptWorkspaceJson)]
pub fn compile_script_workspace_json_wasm(req_json: &str) -> String {
    crate::compile_script_workspace_json(req_json)
}

#[wasm_bindgen(js_name = invokeScriptJson)]
pub fn invoke_script_json_wasm(req_json: &str) -> String {
    crate::invoke_script_json(req_json)
}

#[wasm_bindgen(js_name = handleHttpJson)]
pub fn handle_http_json_wasm(req_json: &str) -> String {
    crate::handle_http_json(req_json)
}

#[wasm_bindgen(js_name = disposeProgramJson)]
pub fn dispose_program_json_wasm(req_json: &str) -> String {
    crate::dispose_program_json(req_json)
}

#[wasm_bindgen(js_name = compileSqlJson)]
pub fn compile_sql_json_wasm(req_json: &str) -> String {
    crate::compile_sql_json(req_json)
}

#[wasm_bindgen(js_name = handleOdataJson)]
pub fn handle_odata_json_wasm(req_json: &str) -> String {
    crate::handle_odata_json(req_json)
}

#[wasm_bindgen(js_name = compileDeltaSqlJson)]
pub fn compile_delta_sql_json_wasm(req_json: &str) -> String {
    crate::compile_delta_sql_json(req_json)
}

#[wasm_bindgen(js_name = applyQuickFixesJson)]
pub fn apply_quick_fixes_json_wasm(req_json: &str) -> String {
    crate::apply_quick_fixes_json(req_json)
}

#[wasm_bindgen(js_name = listObjectTypesJson)]
pub fn list_object_types_json_wasm() -> String {
    crate::list_object_types_json()
}

#[wasm_bindgen(js_name = validateObjectCreationJson)]
pub fn validate_object_creation_json_wasm(req_json: &str) -> String {
    crate::validate_object_creation_json(req_json)
}

#[wasm_bindgen(js_name = scaffoldObjectJson)]
pub fn scaffold_object_json_wasm(req_json: &str) -> String {
    crate::scaffold_object_json(req_json)
}
