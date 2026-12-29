//! Stack-based ABAP Cloud Bytecode ISA, constant/descriptor pools, and disassembler.

use std::collections::HashMap;
use std::fmt::Write as _;

use abap_cloud_hir::{
    AssignOp, BinOp, CdsViewDef, DclRoleDef, DdicTableSchema, ExecutionMode, HirAttrDecl, HirExpr,
    HirLoopAt, HirMethodSig, HirPlace, HirSelect, HirStmtKind, RapBdef, ServiceDefinition,
    SourceLoc, UnaryOp,
};
use abap_cloud_value::{AbapType, AbapValue};

/// Compact bytecode instruction executed by the fuel-capped VM.
#[derive(Debug, Clone)]
pub enum Op {
    /// Push constant `constants[idx]` onto the operand stack.
    LoadConst(u32),
    /// Evaluate expression descriptor `exprs[idx]` and push result onto the stack.
    EvalExpr(u32),
    /// Pop top of stack and discard.
    Pop,
    /// Declare local variable `(name, ty_idx, has_init_on_stack, is_readonly)`.
    DeclareLocal {
        name: String,
        ty_idx: u32,
        has_init: bool,
        is_readonly: bool,
    },
    /// Declare local field-symbol `(name, ty_idx)`.
    DeclareFs { name: String, ty_idx: u32 },
    /// Pop value from stack and store/apply `op` into `places[place_idx]`.
    StorePlace { place_idx: u32, op: AssignOp },
    /// Clear `places[place_idx]` to its ABAP `INITIAL` value.
    ClearPlace(u32),
    /// `ASSIGN places[place_idx] TO <fs_name>`.
    AssignFs { fs_name: String, place_idx: u32 },
    /// `UNASSIGN <fs_name>`.
    UnassignFs(String),
    /// Apply binary operator to top 2 stack values.
    Binary(BinOp),
    /// Apply unary operator to top stack value.
    Unary(UnaryOp),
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
    /// Execute ABAP SQL `SELECT` descriptor `selects[idx]`.
    ExecSelect(u32),
    /// Execute high-level statement descriptor `stmt_ops[idx]` (`APPEND`, `READ TABLE`, `SORT`, `RAISE`, `ASSERT`, DB DML, string stmts).
    ExecStmt(u32),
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
    pub body: Chunk,
}

#[derive(Debug, Clone)]
pub struct LoopAtDescriptor {
    pub spec: HirLoopAt,
    pub body: Chunk,
}

#[derive(Debug, Clone)]
pub struct SelectDescriptor {
    pub spec: HirSelect,
    pub loop_body: Chunk,
}

#[derive(Debug, Clone)]
pub struct Chunk {
    pub code: Vec<Op>,
    pub locs: Vec<SourceLoc>,
    pub constants: Vec<AbapValue>,
    pub types: Vec<AbapType>,
    pub exprs: Vec<HirExpr>,
    pub places: Vec<HirPlace>,
    pub tries: Vec<TryDescriptor>,
    pub loops: Vec<LoopAtDescriptor>,
    pub selects: Vec<SelectDescriptor>,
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
            types: Vec::new(),
            exprs: Vec::new(),
            places: Vec::new(),
            tries: Vec::new(),
            loops: Vec::new(),
            selects: Vec::new(),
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
}

#[derive(Debug, Clone)]
pub struct CompiledClass {
    pub name: String,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub is_for_testing: bool,
    pub is_abstract: bool,
    pub attributes: Vec<HirAttrDecl>,
    pub methods: HashMap<String, CompiledMethod>,
    pub method_order: Vec<String>,
    pub types: HashMap<String, AbapType>,
}

#[derive(Debug, Clone)]
pub struct CompiledProgram {
    pub mode: ExecutionMode,
    pub entrypoint_class: Option<String>,
    pub test_classes: Vec<String>,
    pub classes: HashMap<String, CompiledClass>,
    pub class_order: Vec<String>,
    pub cds_views: HashMap<String, CdsViewDef>,
    pub cds_view_order: Vec<String>,
    pub bdefs: HashMap<String, RapBdef>,
    pub services: HashMap<String, ServiceDefinition>,
    pub service_order: Vec<String>,
    pub dcl_roles: Vec<DclRoleDef>,
    pub ui_metadata: HashMap<String, abap_cloud_hir::EntityUiMetadata>,
    pub extra_tables: Vec<DdicTableSchema>,
    pub global_types: HashMap<String, AbapType>,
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
