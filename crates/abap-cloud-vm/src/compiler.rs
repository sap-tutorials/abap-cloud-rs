//! HIR-to-Bytecode compiler (`compile_workspace`).

use std::collections::HashMap;

use abap_cloud_hir::{HirExpr, HirPlace, HirStmt, HirStmtKind, HirWorkspace, SourceLoc};
use abap_cloud_value::AbapType;

use crate::bytecode::{
    CatchDescriptor, Chunk, CompiledClass, CompiledMethod, CompiledProgram, LoopAtDescriptor, Op,
    SelectDescriptor, TryDescriptor,
};

#[derive(Default)]
struct LoopPatchFrame {
    exit_jumps: Vec<u32>,
    continue_jumps: Vec<u32>,
}

#[must_use]
pub fn compile_workspace(ws: &HirWorkspace) -> CompiledProgram {
    let mut classes = HashMap::new();
    let mut class_order = Vec::new();

    // Merge interface constants/types into implementing classes so `zif_foo~c_val` & `c_val` resolve cleanly
    let intf_map: HashMap<String, _> = ws.interfaces.iter().map(|i| (i.name.clone(), i)).collect();

    for hcls in &ws.classes {
        let mut attributes = hcls.attributes.clone();
        let mut types = hcls.types.clone();

        for iname in &hcls.interfaces {
            if let Some(intf) = intf_map.get(iname) {
                for c in &intf.constants {
                    let mut qual = c.clone();
                    qual.name = format!("{iname}~{}", c.name);
                    attributes.push(qual);
                    if !attributes.iter().any(|a| a.name == c.name) {
                        attributes.push(c.clone());
                    }
                }
                for (tname, tty) in &intf.types {
                    types.insert(format!("{iname}~{tname}"), tty.clone());
                    types.entry(tname.clone()).or_insert_with(|| tty.clone());
                }
            }
        }

        let mut methods = HashMap::new();
        let mut method_order = Vec::new();
        for hm in &hcls.methods {
            let chunk = compile_stmts(&hm.body, &hm.loc);
            let mname = hm.sig.name.clone();
            method_order.push(mname.clone());
            methods.insert(
                mname,
                CompiledMethod {
                    sig: hm.sig.clone(),
                    chunk,
                    loc: hm.loc.clone(),
                },
            );
        }

        class_order.push(hcls.name.clone());
        classes.insert(
            hcls.name.clone(),
            CompiledClass {
                name: hcls.name.clone(),
                superclass: hcls.superclass.clone(),
                interfaces: hcls.interfaces.clone(),
                is_for_testing: hcls.is_for_testing,
                is_abstract: hcls.is_abstract,
                attributes,
                methods,
                method_order,
                types,
            },
        );
    }

    let mut cds_views = HashMap::new();
    let mut cds_view_order = Vec::new();
    for cv in &ws.cds_views {
        cds_view_order.push(cv.name.clone());
        cds_views.insert(cv.name.clone(), cv.clone());
    }

    let mut bdefs = HashMap::new();
    for bdef in &ws.bdefs {
        bdefs.insert(bdef.root_entity.clone(), bdef.clone());
    }

    let mut services = HashMap::new();
    let mut service_order = Vec::new();
    for srv in &ws.services {
        service_order.push(srv.name.clone());
        services.insert(srv.name.clone(), srv.clone());
    }

    CompiledProgram {
        mode: ws.mode,
        entrypoint_class: ws.entrypoint_class.clone(),
        test_classes: ws.test_classes.clone(),
        classes,
        class_order,
        cds_views,
        cds_view_order,
        bdefs,
        services,
        service_order,
        dcl_roles: ws.dcl_roles.clone(),
        ui_metadata: ws.ui_metadata.clone(),
        extra_tables: ws.extra_tables.clone(),
        global_types: ws.global_types.clone(),
    }
}

struct ChunkBuilder {
    chunk: Chunk,
    loop_stack: Vec<LoopPatchFrame>,
}

impl ChunkBuilder {
    fn new() -> Self {
        Self {
            chunk: Chunk::new(),
            loop_stack: Vec::new(),
        }
    }

    fn add_type(&mut self, ty: AbapType) -> u32 {
        let idx = self.chunk.types.len() as u32;
        self.chunk.types.push(ty);
        idx
    }

    fn add_place(&mut self, place: HirPlace) -> u32 {
        let idx = self.chunk.places.len() as u32;
        self.chunk.places.push(place);
        idx
    }

    fn add_expr(&mut self, expr: HirExpr) -> u32 {
        let idx = self.chunk.exprs.len() as u32;
        self.chunk.exprs.push(expr);
        idx
    }

    fn emit_expr(&mut self, expr: &HirExpr, loc: &SourceLoc) {
        match expr {
            HirExpr::Literal(val) => {
                let cidx = self.chunk.constants.len() as u32;
                self.chunk.constants.push(val.clone());
                self.chunk.emit(Op::LoadConst(cidx), loc.clone());
            }
            HirExpr::Binary { op, lhs, rhs }
                if !matches!(op, abap_cloud_hir::BinOp::And | abap_cloud_hir::BinOp::Or) =>
            {
                self.emit_expr(lhs, loc);
                self.emit_expr(rhs, loc);
                self.chunk.emit(Op::Binary(*op), loc.clone());
            }
            HirExpr::Unary { op, expr: inner } => {
                self.emit_expr(inner, loc);
                self.chunk.emit(Op::Unary(*op), loc.clone());
            }
            other => {
                let eidx = self.add_expr(other.clone());
                self.chunk.emit(Op::EvalExpr(eidx), loc.clone());
            }
        }
    }

    fn compile_stmt(&mut self, stmt: &HirStmt) {
        let loc = &stmt.loc;
        match &stmt.kind {
            HirStmtKind::Declare {
                name,
                ty,
                init,
                is_readonly,
            } => {
                let has_init = if let Some(init_e) = init {
                    self.emit_expr(init_e, loc);
                    true
                } else {
                    false
                };
                let ty_idx = self.add_type(ty.clone());
                self.chunk.emit(
                    Op::DeclareLocal {
                        name: name.clone(),
                        ty_idx,
                        has_init,
                        is_readonly: *is_readonly,
                    },
                    loc.clone(),
                );
            }
            HirStmtKind::DeclareFieldSymbol { name, ty } => {
                let ty_idx = self.add_type(ty.clone());
                self.chunk.emit(
                    Op::DeclareFs {
                        name: name.clone(),
                        ty_idx,
                    },
                    loc.clone(),
                );
            }
            HirStmtKind::Assign { target, op, value } => {
                // Note: for `VALUE #( ... )` / `NEW #( ... )` / `CONV #( ... )`, evaluating via `ExecStmt`
                // when `value` uses `#` contextual target typing lets the VM inspect `target`'s exact type!
                if needs_target_type_inference(value) {
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(stmt.kind.clone());
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                } else {
                    self.emit_expr(value, loc);
                    let pidx = self.add_place(target.clone());
                    self.chunk.emit(
                        Op::StorePlace {
                            place_idx: pidx,
                            op: *op,
                        },
                        loc.clone(),
                    );
                }
            }
            HirStmtKind::AssignFieldSymbol { fs_name, target } => {
                let pidx = self.add_place(target.clone());
                self.chunk.emit(
                    Op::AssignFs {
                        fs_name: fs_name.clone(),
                        place_idx: pidx,
                    },
                    loc.clone(),
                );
            }
            HirStmtKind::UnassignFieldSymbol { fs_name } => {
                self.chunk
                    .emit(Op::UnassignFs(fs_name.clone()), loc.clone());
            }
            HirStmtKind::Expr(expr) => {
                self.emit_expr(expr, loc);
                self.chunk.emit(Op::Pop, loc.clone());
            }
            HirStmtKind::Clear(place) => {
                let pidx = self.add_place(place.clone());
                self.chunk.emit(Op::ClearPlace(pidx), loc.clone());
            }
            HirStmtKind::If {
                branches,
                else_body,
            } => {
                let mut end_jumps = Vec::new();
                for (cond, body) in branches {
                    self.emit_expr(cond, loc);
                    let jfalse = self.chunk.emit(Op::JumpIfFalse(0), loc.clone());
                    for s in body {
                        self.compile_stmt(s);
                    }
                    end_jumps.push(self.chunk.emit(Op::Jump(0), loc.clone()));
                    let next_branch = self.chunk.code.len() as u32;
                    self.patch_jump(jfalse, next_branch);
                }
                for s in else_body {
                    self.compile_stmt(s);
                }
                let after_if = self.chunk.code.len() as u32;
                for j in end_jumps {
                    self.patch_jump(j, after_if);
                }
            }
            HirStmtKind::Case {
                operand,
                arms,
                others_body,
            } => {
                // Store case operand in synthetic temp local `__CASE_TMP_<depth>`
                let tmp_name = format!("__CASE_{}", self.chunk.code.len());
                self.emit_expr(operand, loc);
                let any_ty = self.add_type(AbapType::Any);
                self.chunk.emit(
                    Op::DeclareLocal {
                        name: tmp_name.clone(),
                        ty_idx: any_ty,
                        has_init: true,
                        is_readonly: false,
                    },
                    loc.clone(),
                );

                let mut end_jumps = Vec::new();
                for (vals, body) in arms {
                    let mut arm_true_jumps = Vec::new();
                    for v in vals {
                        self.emit_expr(&HirExpr::Var(tmp_name.clone()), loc);
                        self.emit_expr(v, loc);
                        self.chunk
                            .emit(Op::Binary(abap_cloud_hir::BinOp::Eq), loc.clone());
                        arm_true_jumps.push(self.chunk.emit(Op::JumpIfTrue(0), loc.clone()));
                    }
                    let skip_arm = self.chunk.emit(Op::Jump(0), loc.clone());
                    let body_start = self.chunk.code.len() as u32;
                    for jt in arm_true_jumps {
                        self.patch_jump(jt, body_start);
                    }
                    for s in body {
                        self.compile_stmt(s);
                    }
                    end_jumps.push(self.chunk.emit(Op::Jump(0), loc.clone()));
                    let next_arm = self.chunk.code.len() as u32;
                    self.patch_jump(skip_arm, next_arm);
                }
                for s in others_body {
                    self.compile_stmt(s);
                }
                let after_case = self.chunk.code.len() as u32;
                for j in end_jumps {
                    self.patch_jump(j, after_case);
                }
            }
            HirStmtKind::Do { times, body } => {
                let limit_var = times.as_ref().map(|t_expr| {
                    let vname = format!("__DO_LIM_{}", self.chunk.code.len());
                    self.emit_expr(t_expr, loc);
                    let int_ty = self.add_type(AbapType::Int8);
                    self.chunk.emit(
                        Op::DeclareLocal {
                            name: vname.clone(),
                            ty_idx: int_ty,
                            has_init: true,
                            is_readonly: false,
                        },
                        loc.clone(),
                    );
                    vname
                });

                self.chunk.emit(Op::EnterCountLoop, loc.clone());
                let loop_head = self.chunk.code.len() as u32;
                self.chunk.emit(
                    Op::LoopTick {
                        bump_sy_index: true,
                    },
                    loc.clone(),
                );

                let mut limit_exit = None;
                if let Some(lvar) = limit_var {
                    // Check `sy-index <= limit_var`
                    let cond = HirExpr::Binary {
                        op: abap_cloud_hir::BinOp::Le,
                        lhs: Box::new(HirExpr::Field {
                            base: Box::new(HirExpr::Var("SY".into())),
                            field: "INDEX".into(),
                        }),
                        rhs: Box::new(HirExpr::Var(lvar)),
                    };
                    self.emit_expr(&cond, loc);
                    limit_exit = Some(self.chunk.emit(Op::JumpIfFalse(0), loc.clone()));
                }

                self.loop_stack.push(LoopPatchFrame::default());
                for s in body {
                    self.compile_stmt(s);
                }
                let frame = self.loop_stack.pop().unwrap_or_default();
                let cont_target = self.chunk.code.len() as u32;
                for cj in frame.continue_jumps {
                    self.patch_jump(cj, cont_target);
                }
                self.chunk.emit(Op::Jump(loop_head), loc.clone());

                let exit_target = self.chunk.code.len() as u32;
                if let Some(le) = limit_exit {
                    self.patch_jump(le, exit_target);
                }
                for ej in frame.exit_jumps {
                    self.patch_jump(ej, exit_target);
                }
                self.chunk.emit(Op::LeaveCountLoop, loc.clone());
            }
            HirStmtKind::While { cond, body } => {
                self.chunk.emit(Op::EnterCountLoop, loc.clone());
                let loop_head = self.chunk.code.len() as u32;
                self.chunk.emit(
                    Op::LoopTick {
                        bump_sy_index: true,
                    },
                    loc.clone(),
                );
                self.emit_expr(cond, loc);
                let cond_exit = self.chunk.emit(Op::JumpIfFalse(0), loc.clone());

                self.loop_stack.push(LoopPatchFrame::default());
                for s in body {
                    self.compile_stmt(s);
                }
                let frame = self.loop_stack.pop().unwrap_or_default();
                let cont_target = self.chunk.code.len() as u32;
                for cj in frame.continue_jumps {
                    self.patch_jump(cj, cont_target);
                }
                self.chunk.emit(Op::Jump(loop_head), loc.clone());

                let exit_target = self.chunk.code.len() as u32;
                self.patch_jump(cond_exit, exit_target);
                for ej in frame.exit_jumps {
                    self.patch_jump(ej, exit_target);
                }
                self.chunk.emit(Op::LeaveCountLoop, loc.clone());
            }
            HirStmtKind::LoopAt(loop_box) => {
                let sub_chunk = compile_stmts_in_loop(&loop_box.body, loc);
                let lidx = self.chunk.loops.len() as u32;
                self.chunk.loops.push(LoopAtDescriptor {
                    spec: (**loop_box).clone(),
                    body: sub_chunk,
                });
                self.chunk.emit(Op::ExecLoopAt(lidx), loc.clone());
            }
            HirStmtKind::Select(sel_box) => {
                let sub_chunk = compile_stmts_in_loop(&sel_box.loop_body, loc);
                let sidx = self.chunk.selects.len() as u32;
                self.chunk.selects.push(SelectDescriptor {
                    spec: (**sel_box).clone(),
                    loop_body: sub_chunk,
                });
                self.chunk.emit(Op::ExecSelect(sidx), loc.clone());
            }
            HirStmtKind::Exit => {
                if let Some(top) = self.loop_stack.last_mut() {
                    let j = self.chunk.emit(Op::Jump(0), loc.clone());
                    top.exit_jumps.push(j);
                } else {
                    // `EXIT` outside a loop exits the current method (or sub-chunk in `LOOP AT`)!
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(HirStmtKind::Exit);
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                }
            }
            HirStmtKind::Continue => {
                if let Some(top) = self.loop_stack.last_mut() {
                    let j = self.chunk.emit(Op::Jump(0), loc.clone());
                    top.continue_jumps.push(j);
                } else {
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(HirStmtKind::Continue);
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                }
            }
            HirStmtKind::Check(cond) => {
                self.emit_expr(cond, loc);
                let ok_jump = self.chunk.emit(Op::JumpIfTrue(0), loc.clone());
                // When CHECK fails: inside `DO`/`WHILE` acts like `CONTINUE`; inside `LOOP AT` subchunk or method exits iteration/method!
                if let Some(top) = self.loop_stack.last_mut() {
                    let j = self.chunk.emit(Op::Jump(0), loc.clone());
                    top.continue_jumps.push(j);
                } else {
                    let sidx = self.chunk.stmts.len() as u32;
                    self.chunk.stmts.push(HirStmtKind::Continue);
                    self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
                }
                let after_check = self.chunk.code.len() as u32;
                self.patch_jump(ok_jump, after_check);
            }
            HirStmtKind::Return(val) => {
                let has_val = if let Some(v) = val {
                    self.emit_expr(v, loc);
                    true
                } else {
                    false
                };
                self.chunk.emit(Op::Return { has_val }, loc.clone());
            }
            HirStmtKind::Try {
                body,
                catches,
                cleanup,
            } => {
                let body_chunk = compile_stmts(body, loc);
                let catch_descs = catches
                    .iter()
                    .map(|c| CatchDescriptor {
                        exception_classes: c.exception_classes.clone(),
                        into_var: c.into_var.clone(),
                        body: compile_stmts(&c.body, loc),
                    })
                    .collect();
                let cleanup_chunk = compile_stmts(cleanup, loc);
                let tidx = self.chunk.tries.len() as u32;
                self.chunk.tries.push(TryDescriptor {
                    body: body_chunk,
                    catches: catch_descs,
                    cleanup: cleanup_chunk,
                });
                self.chunk.emit(Op::ExecTry(tidx), loc.clone());
            }
            other => {
                let sidx = self.chunk.stmts.len() as u32;
                self.chunk.stmts.push(other.clone());
                self.chunk.emit(Op::ExecStmt(sidx), loc.clone());
            }
        }
    }

    fn patch_jump(&mut self, ip: u32, target: u32) {
        match &mut self.chunk.code[ip as usize] {
            Op::Jump(t) | Op::JumpIfFalse(t) | Op::JumpIfTrue(t) => *t = target,
            _ => {}
        }
    }
}

fn compile_stmts(stmts: &[HirStmt], fallback_loc: &SourceLoc) -> Chunk {
    let mut b = ChunkBuilder::new();
    for s in stmts {
        b.compile_stmt(s);
    }
    if b.chunk.code.is_empty() {
        b.chunk
            .emit(Op::Return { has_val: false }, fallback_loc.clone());
    }
    b.chunk
}

pub(crate) fn compile_stmts_in_loop(stmts: &[HirStmt], _fallback_loc: &SourceLoc) -> Chunk {
    let mut b = ChunkBuilder::new();
    for s in stmts {
        b.compile_stmt(s);
    }
    b.chunk
}

fn needs_target_type_inference(expr: &HirExpr) -> bool {
    if let HirExpr::Let { body, .. } = expr {
        return needs_target_type_inference(body);
    }
    matches!(
        expr,
        HirExpr::ConstructorValue {
            type_name: None,
            ..
        } | HirExpr::ConstructorNew {
            type_name: None,
            ..
        } | HirExpr::ConstructorConv {
            type_name: None,
            ..
        } | HirExpr::ConstructorRef {
            type_name: None,
            ..
        } | HirExpr::ConstructorCorresponding {
            type_name: None,
            ..
        } | HirExpr::ConstructorCond {
            type_name: None,
            ..
        } | HirExpr::ConstructorSwitch {
            type_name: None,
            ..
        } | HirExpr::ConstructorReduce {
            type_name: None,
            ..
        } | HirExpr::ConstructorFilter {
            type_name: None,
            ..
        }
    )
}
