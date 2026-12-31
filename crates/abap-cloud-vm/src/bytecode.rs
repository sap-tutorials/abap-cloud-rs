//! Stack-based ABAP Cloud Bytecode ISA, constant/descriptor pools, and disassembler.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::rc::Rc;

use abap_cloud_hir::{
    AssignOp, AtBreakKind, BinOp, CdsViewDef, DclAspectDef, DclRoleDef, DdicTableSchema,
    ExecutionMode, HirAttrDecl, HirExpr, HirInterface, HirLoopAt, HirMethodSig, HirPlace,
    HirSelect, HirStmtKind, MeshAssociation, RapBdef, ServiceDefinition, SourceLoc, StructGroup,
    TemplateAlign, TemplateCase, TemplateDateFormat, TemplateNumberFormat, TemplateTimeFormat,
    TemplateTimestampFormat, UnaryOp, Visibility,
};
use abap_cloud_value::{AbapType, AbapValue};

use crate::stdlib::SyField;

/// Compact bytecode instruction executed by the fuel-capped VM.
#[derive(Debug, Clone)]
pub enum Op {
    /// Push constant `constants[idx]` onto the operand stack.
    LoadConst(u32),
    /// Push local variable `slots[slot]` onto the stack (falls back to `read_var` if slot is `None`).
    LoadSlot(u16),
    /// Push non-slotted/dynamic variable `names[name_idx]` (uppercase) via `read_var`.
    LoadVar(u32),
    /// Push `sy-<field>` directly onto the stack without string hashing or uppercasing.
    LoadSyField(SyField),
    /// Pop base value, push component `names[field_idx]`.
    LoadField(u32),
    /// Borrow `slots[slot]` in-place and push only component `names[field_idx]` (avoids cloning whole structs).
    LoadSlotField { slot: u16, field_idx: u32 },
    /// Evaluate fallback HIR expression descriptor `exprs[idx]` and push result onto the stack.
    EvalExpr(u32),
    /// Pop top of stack and discard.
    Pop,
    /// Declare/initialize local variable slot `(slot, ty_idx, has_init_on_stack, is_readonly)`.
    DeclareLocalSlot {
        slot: u16,
        ty_idx: u32,
        has_init: bool,
        is_readonly: bool,
        is_static_local: bool,
    },
    /// Declare local field-symbol `(names[name_idx], ty_idx)`.
    DeclareFs { name_idx: u32, ty_idx: u32 },
    /// Pop value from stack and store/apply `op` into local variable `slots[slot]`.
    StoreSlot {
        slot: u16,
        op: AssignOp,
        inline_decl: bool,
    },
    /// Pop value from stack and mutate component `names[field_idx]` of struct in `slots[slot]` in-place.
    StoreSlotField {
        slot: u16,
        field_idx: u32,
        op: AssignOp,
    },
    /// Clear local variable `slots[slot]` to its ABAP `INITIAL` value in-place.
    ClearSlot(u16),
    /// Pop value from stack and store/apply `op` into `places[place_idx]`.
    StorePlace { place_idx: u32, op: AssignOp },
    /// Clear `places[place_idx]` to its ABAP `INITIAL` value.
    ClearPlace(u32),
    /// `ASSIGN places[place_idx] TO <names[fs_name_idx]>`.
    AssignFs { fs_name_idx: u32, place_idx: u32 },
    /// `UNASSIGN <names[fs_name_idx]>`.
    UnassignFs(u32),
    /// Apply binary operator to top 2 stack values.
    Binary(BinOp),
    /// Apply unary operator to top stack value.
    Unary(UnaryOp),
    /// Normalize top stack value to `AbapValue::Bool(is_truthy(v))`.
    ToBool,
    /// Pop value and push `AbapValue::Bool(v.is_initial() ^ negated)`.
    IsInitial { negated: bool },
    /// Pop value and push `AbapValue::Bool(v.is_bound() ^ negated)`.
    IsBound { negated: bool },
    /// Push `AbapValue::Bool(is_assigned(names[fs_name_idx]) ^ negated)`.
    IsAssigned { fs_name_idx: u32, negated: bool },
    /// Pop `high`, `low`, `val` and push `AbapValue::Bool((val >= low && val <= high) ^ negated)`.
    Between { negated: bool },
    /// Pop value, convert to resolved `types[ty_idx]`, push result.
    ConvertTo(u32),
    /// Push `AbapValue::initial_for(&resolved(types[ty_idx]))`.
    LoadInitial(u32),
    /// Call pure ABAP built-in `builtins[idx]` consuming top `arg_names.len()` stack values.
    CallBuiltin(u32),
    /// Format ABAP string template `templates[idx]` consuming top `embed_count` stack values.
    FormatTemplate(u32),
    /// Table index lookup: pop `index` and `table`. On miss, jump to `miss_jump` if `Some`, push initial if `optional`, or raise `CX_SY_ITAB_LINE_NOT_FOUND`.
    TableLookupIndex {
        optional: bool,
        miss_jump: Option<u32>,
    },
    /// Table key lookup using `table_lookups[desc_idx]`: pop `keys.len()` values and `table`.
    TableLookupKeys {
        desc_idx: u32,
        miss_jump: Option<u32>,
    },
    /// Save current `Option<AbapValue>` of `slots[slot]` onto the chunk's lexical save stack.
    SaveSlot(u16),
    /// Restore previously saved `Option<AbapValue>` of `slots[slot]`.
    RestoreSlot(u16),
    /// Push a fresh empty internal table for `types[ty_idx]`.
    NewTable(u32),
    /// Pop `field_count` values and push a `StructValue` using `struct_builds[desc_idx]`.
    MakeStruct(u32),
    /// Pop row from stack and append into internal table in `slots[tab_slot]` in-place (COW-safe).
    TableAppendSlot { tab_slot: u16, set_sy: bool },
    /// Advance `FOR wa IN lt` iterator: consume fuel, check `idx < tab.len()`, store row into `row_slot` (and optional 1-based index into `index_into_slot`), increment `idx`, or jump to `end_target`.
    TableIterNext {
        tab_slot: u16,
        idx_slot: u16,
        row_slot: u16,
        index_into_slot: Option<u16>,
        end_target: u32,
    },
    /// Evaluate fallback `WHERE` expression `exprs[cond_expr_idx]` against row in `slots[row_slot]`; jump to `skip_target` if false.
    CheckRowWhere {
        row_slot: u16,
        cond_expr_idx: u32,
        skip_target: u32,
    },
    /// Unconditional jump to instruction index `target`.
    Jump(u32),
    /// Pop condition; jump to `target` if falsy.
    JumpIfFalse(u32),
    /// Pop condition; jump to `target` if truthy.
    JumpIfTrue(u32),
    /// Decrement VM instruction fuel on loop back-edge and bump `sy-index` if `bump_sy_index`.
    LoopTick { bump_sy_index: bool },
    /// Push saved `sy-index` before entering `DO` / `WHILE`, setting `sy-index = 0`.
    EnterCountLoop,
    /// Restore outer `sy-index` when exiting `DO` / `WHILE`.
    LeaveCountLoop,
    /// Return from current method (`has_val` pops return value into RETURNING parameter).
    Return { has_val: bool },
    /// Push exception handler frame `(try_desc_idx)`.
    ExecTry(u32),
    /// Execute `LOOP AT` descriptor `loops[idx]`.
    ExecLoopAt(u32),
    /// Check whether the enclosing `LOOP AT` control-level break (`AT FIRST`/`NEW`/`END OF`/`LAST`) is active; pushes `Bool`.
    CheckAtBreak(AtBreakKind),
    /// Execute ABAP SQL `SELECT` descriptor `selects[idx]`.
    ExecSelect(u32),
    /// Execute `TEST-SEAM` descriptor `test_seams[idx]` (runs active injection if in unit test mode, else default body).
    ExecTestSeam(u32),
    /// Register `TEST-INJECTION` descriptor `test_injections[idx]` into VM `active_test_injections`.
    RegisterTestInjection(u32),
    /// Execute high-level statement descriptor `stmts[idx]` (`APPEND`, `READ TABLE`, `SORT`, `RAISE`, `ASSERT`, DB DML, string stmts).
    ExecStmt(u32),
}

#[derive(Debug, Clone)]
pub struct BuiltinCallDescriptor {
    pub name: String,
    pub arg_names: Vec<Option<String>>,
}

#[derive(Debug, Clone)]
pub enum TemplateSegment {
    Text(String),
    Embed {
        width: Option<usize>,
        align: TemplateAlign,
        pad: char,
        case: Option<TemplateCase>,
        date: Option<TemplateDateFormat>,
        time: Option<TemplateTimeFormat>,
        timestamp: Option<TemplateTimestampFormat>,
        number: Option<TemplateNumberFormat>,
        xsd: Option<bool>,
        has_country: bool,
    },
}

#[derive(Debug, Clone)]
pub struct TemplateDescriptor {
    pub segments: Vec<TemplateSegment>,
    pub embed_count: usize,
    pub static_len: usize,
}

#[derive(Debug, Clone)]
pub struct TableLookupDescriptor {
    pub keys: Vec<String>,
    pub optional: bool,
}

#[derive(Debug, Clone)]
pub struct StructBuildDescriptor {
    pub ty_idx: u32,
    pub field_indices: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct TryDescriptor {
    pub body: Chunk,
    pub catches: Vec<CatchDescriptor>,
    pub cleanup: Chunk,
}

#[derive(Debug, Clone)]
pub struct CatchDescriptor {
    pub exception_classes: Vec<String>,
    pub into_var: Option<(String, bool)>,
    pub into_slot: Option<u16>,
    pub before_unwind: bool,
    pub body: Chunk,
}

#[derive(Debug, Clone)]
pub struct LoopAtDescriptor {
    pub spec: HirLoopAt,
    pub table_slot: Option<u16>,
    pub into_slot: Option<u16>,
    pub into_inline_decl: bool,
    pub has_at_break: bool,
    pub body: Chunk,
}

#[derive(Debug, Clone)]
pub struct SelectDescriptor {
    pub spec: HirSelect,
    pub loop_body: Chunk,
}

#[derive(Debug, Clone)]
pub struct TestSeamDescriptor {
    pub name: String,
    pub default_body: Chunk,
}

#[derive(Debug, Clone)]
pub struct TestInjectionDescriptor {
    pub name: String,
    pub body: Chunk,
}

#[derive(Debug, Clone)]
pub struct Chunk {
    pub code: Vec<Op>,
    pub locs: Vec<SourceLoc>,
    pub constants: Vec<AbapValue>,
    pub names: Vec<String>,
    pub types: Vec<AbapType>,
    pub exprs: Vec<HirExpr>,
    pub places: Vec<HirPlace>,
    pub builtins: Vec<BuiltinCallDescriptor>,
    pub templates: Vec<TemplateDescriptor>,
    pub table_lookups: Vec<TableLookupDescriptor>,
    pub struct_builds: Vec<StructBuildDescriptor>,
    pub tries: Vec<TryDescriptor>,
    pub loops: Vec<LoopAtDescriptor>,
    pub selects: Vec<SelectDescriptor>,
    pub test_seams: Vec<TestSeamDescriptor>,
    pub test_injections: Vec<TestInjectionDescriptor>,
    pub stmts: Vec<HirStmtKind>,
}

impl Default for Chunk {
    fn default() -> Self {
        Self::new()
    }
}

impl Chunk {
    #[must_use]
    pub fn new() -> Self {
        Self {
            code: Vec::new(),
            locs: Vec::new(),
            constants: Vec::new(),
            names: Vec::new(),
            types: Vec::new(),
            exprs: Vec::new(),
            places: Vec::new(),
            builtins: Vec::new(),
            templates: Vec::new(),
            table_lookups: Vec::new(),
            struct_builds: Vec::new(),
            tries: Vec::new(),
            loops: Vec::new(),
            selects: Vec::new(),
            test_seams: Vec::new(),
            test_injections: Vec::new(),
            stmts: Vec::new(),
        }
    }

    pub fn emit(&mut self, op: Op, loc: SourceLoc) -> u32 {
        let ip = self.code.len() as u32;
        self.code.push(op);
        self.locs.push(loc);
        ip
    }
}

#[derive(Debug, Clone)]
pub struct CompiledMethod {
    pub sig: HirMethodSig,
    pub chunk: Chunk,
    pub loc: SourceLoc,
    /// Uppercase local variable names indexed by slot ID (`0..local_names.len()`).
    pub local_names: Rc<Vec<String>>,
    /// Uppercase local variable name -> slot ID lookup table.
    pub local_slots: Rc<HashMap<String, u16>>,
}

#[derive(Debug, Clone)]
pub struct CompiledClass {
    pub name: String,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub friends: Vec<String>,
    pub aliases: HashMap<String, String>,
    pub create_visibility: Visibility,
    pub is_for_testing: bool,
    pub is_abstract: bool,
    pub attributes: Vec<HirAttrDecl>,
    pub methods: HashMap<String, CompiledMethod>,
    pub method_order: Vec<String>,
    pub types: HashMap<String, AbapType>,
    pub behavior_pool_for: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CompiledProgram {
    pub mode: ExecutionMode,
    pub entrypoint_class: Option<String>,
    pub test_classes: Vec<String>,
    pub interfaces: HashMap<String, HirInterface>,
    pub classes: HashMap<String, CompiledClass>,
    pub class_order: Vec<String>,
    pub cds_views: HashMap<String, CdsViewDef>,
    pub cds_view_order: Vec<String>,
    pub bdefs: HashMap<String, RapBdef>,
    pub services: HashMap<String, ServiceDefinition>,
    pub service_order: Vec<String>,
    pub dcl_roles: Vec<DclRoleDef>,
    pub dcl_aspects: Vec<DclAspectDef>,
    pub ui_metadata: HashMap<String, abap_cloud_hir::EntityUiMetadata>,
    pub extra_tables: Vec<DdicTableSchema>,
    pub global_types: HashMap<String, AbapType>,
    pub message_classes: HashMap<(String, String), String>,
    pub service_bindings: Vec<abap_cloud_hir::ServiceBindingDef>,
    pub mesh_associations: HashMap<String, Vec<MeshAssociation>>,
    pub struct_groups: HashMap<String, Vec<StructGroup>>,
}

impl CompiledProgram {
    /// Returns true if `cls` implements `IF_OO_ADT_CLASSRUN` (`~MAIN`).
    #[must_use]
    pub fn is_runnable_class(&self, cls_name: &str) -> bool {
        let up = cls_name.to_ascii_uppercase();
        self.classes.get(&up).is_some_and(|c| {
            !c.is_for_testing
                && (c
                    .interfaces
                    .iter()
                    .any(|i| i.eq_ignore_ascii_case("IF_OO_ADT_CLASSRUN"))
                    || c.methods.contains_key("IF_OO_ADT_CLASSRUN~MAIN"))
        })
    }

    /// Resolve which `IF_OO_ADT_CLASSRUN` class to run, preferring explicit `entry_class`,
    /// then any runnable class declared in `active_file`, and finally `self.entrypoint_class`.
    #[must_use]
    pub fn resolve_entrypoint(
        &self,
        entry_class: Option<&str>,
        active_file: Option<&str>,
    ) -> Option<String> {
        if let Some(ec) = entry_class.map(str::trim).filter(|s| !s.is_empty()) {
            let up = ec.to_ascii_uppercase();
            if self.is_runnable_class(&up) {
                return Some(up);
            }
        }
        if let Some(af) = active_file.map(str::trim).filter(|s| !s.is_empty()) {
            for cname in &self.class_order {
                if !self.is_runnable_class(cname) {
                    continue;
                }
                if let Some(c) = self.classes.get(cname)
                    && c.methods
                        .values()
                        .any(|m| m.loc.file.eq_ignore_ascii_case(af))
                {
                    return Some(cname.clone());
                }
            }
            let base = af.rsplit(['/', '\\']).next().unwrap_or(af);
            if let Some(stem) = base.split('.').next() {
                let up = stem.to_ascii_uppercase();
                if self.is_runnable_class(&up) {
                    return Some(up);
                }
            }
        }
        self.entrypoint_class.clone()
    }

    /// Returns all classes in the workspace implementing `IF_HTTP_SERVICE_EXTENSION`.
    #[must_use]
    pub fn http_handler_classes(&self) -> Vec<String> {
        self.class_order
            .iter()
            .filter(|cname| {
                self.classes.get(*cname).is_some_and(|c| {
                    c.interfaces
                        .iter()
                        .any(|i| i.eq_ignore_ascii_case("IF_HTTP_SERVICE_EXTENSION"))
                        || c.methods
                            .contains_key("IF_HTTP_SERVICE_EXTENSION~HANDLE_REQUEST")
                })
            })
            .cloned()
            .collect()
    }
}

#[must_use]
pub fn disassemble_program(prog: &CompiledProgram) -> String {
    let mut out = String::new();
    for cname in &prog.class_order {
        let Some(cls) = prog.classes.get(cname) else {
            continue;
        };
        let _ = writeln!(&mut out, "=== CLASS {} ===", cls.name);
        for mname in &cls.method_order {
            if let Some(m) = cls.methods.get(mname) {
                let _ = writeln!(&mut out, "  METHOD {}:", m.sig.name);
                disassemble_chunk(&m.chunk, "    ", &mut out);
            }
        }
    }
    out
}

fn disassemble_chunk(chunk: &Chunk, indent: &str, out: &mut String) {
    for (ip, (op, loc)) in chunk.code.iter().zip(&chunk.locs).enumerate() {
        let _ = writeln!(out, "{indent}{ip:04} [L{:>3}] {op:?}", loc.line);
    }
}
