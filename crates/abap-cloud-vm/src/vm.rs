//! Deterministic, fuel- and memory-capped ABAP Cloud Virtual Machine.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use abap_cloud_hir::model::CompatibleTarget;
use abap_cloud_hir::{
    AssignCast, AssignOp, AtBreakKind, BinOp, CallReceiver, CorrespondingMapping, DbDmlKind,
    DeleteSelector, DynamicCallTarget, DynamicName, ExecutionMode, HirCallArg, HirExpr,
    HirForClause, HirPlace, HirStmtKind, HirTemplatePart, HirValueRow, IndicatorMode, InsertSource,
    LoopTarget, MethodDefault, ParamKind, QueryPlan, RaiseMessageSpec, ReadTarget,
    SelectIntoTarget, SelectItem, SourceLoc, SqlIndicatorsSpec, SqlSource, SqlSourceKind,
    TableLookup, TemplateAlign, TemplateAlpha, TemplateCase, TemplateDateFormat,
    TemplateNumberFormat, TemplateSign, TemplateTimeFormat, TemplateTimestampFormat, UnaryOp,
};
use abap_cloud_value::{
    AbapType, AbapValue, HeapId, ItabData, PackedDecimal, SortSpec, StructField, StructType,
    StructValue, TableKind, TableType, ValueError, value::ItabAppendError,
};
use serde::{Deserialize, Serialize};

use crate::bytecode::{
    Chunk, CompiledMethod, CompiledProgram, Op, SelectDescriptor, TemplateSegment,
};
use crate::console::MemoryConsole;
use crate::debug::{
    DebugRecorder, DebugSessionTrace, DebugStepSnapshot, snapshot_abap_value, snapshot_rap_buffer,
};
use crate::dmo_seed::InMemoryDb;
use crate::rap_exec::{RapRaisedEvent, RapTransactionalBuffer};
use crate::stdlib::{
    SyState, eval_in_range_table, eval_pure_builtin, eval_pure_builtin_parts,
    std_exception_superclass,
};
use crate::stdlib_classes::std_rtti_superclass;

/// Hard compile-time ceiling on VM instruction/loop fuel steps per execution.
pub const HARD_MAX_FUEL: u64 = 1_000_000;

/// Hard compile-time ceiling on heap object allocations per execution.
pub const HARD_MAX_HEAP_OBJECTS: usize = 100_000;

/// Hard compile-time ceiling on rows stored in any in-memory `/DMO/*` database table.
pub const MAX_DB_TABLE_ROWS: usize = 5_000;

/// Hard compile-time ceiling on Time-Travel Debugger trace snapshots.
pub const HARD_MAX_TRACE_STEPS: usize = 5_000;

/// Hard compile-time ceiling on `F8` Data Preview rows returned.
pub const HARD_MAX_PREVIEW_ROWS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmConfig {
    /// Maximum VM instruction/loop steps before halting cleanly (`default = 250_000`, clamped to `HARD_MAX_FUEL`).
    pub max_fuel: u64,
    /// Maximum heap object allocations (`default = 50_000`, clamped to `HARD_MAX_HEAP_OBJECTS`).
    pub max_heap_objects: usize,
}

impl VmConfig {
    /// Clamp caller-supplied resource limits to the educational sandbox hard ceilings.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            max_fuel: self.max_fuel.clamp(1, HARD_MAX_FUEL),
            max_heap_objects: self.max_heap_objects.clamp(16, HARD_MAX_HEAP_OBJECTS),
        }
    }
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            max_fuel: 250_000,
            max_heap_objects: 50_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StackFrameInfo {
    pub class_name: String,
    pub method_name: String,
    pub loc: SourceLoc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeError {
    pub exception_class: String,
    pub message: String,
    pub loc: SourceLoc,
    pub stack_trace: Vec<StackFrameInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnitMethodResult {
    pub class_name: String,
    pub method_name: String,
    pub passed: bool,
    #[serde(default)]
    pub skipped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loc: Option<SourceLoc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionResult {
    pub mode: ExecutionMode,
    pub console: MemoryConsole,
    pub sy: SyState,
    pub unit_tests: Vec<UnitMethodResult>,
    pub fuel_used: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rap_events: Vec<RapRaisedEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_error: Option<RuntimeError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataPreviewResult {
    pub entity_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `(column_name, abap_type_label)`
    pub columns: Vec<(String, String)>,
    pub rows: Vec<Vec<String>>,
    pub row_count: usize,
    pub fuel_used: u64,
}

/// Boxed unwinding signal so `Result<T, VmSignal>` stays 1 pointer wide on the VM hot path.
#[derive(Debug, Clone)]
pub(crate) struct VmSignal(Box<VmSignalKind>);

impl From<VmSignalKind> for VmSignal {
    fn from(kind: VmSignalKind) -> Self {
        Self(Box::new(kind))
    }
}

#[derive(Debug, Clone)]
enum VmSignalKind {
    AbapException {
        class_name: String,
        message: String,
        obj_id: HeapId,
        loc: SourceLoc,
        stack_trace: Vec<StackFrameInfo>,
    },
    /// Produced when a `CATCH BEFORE UNWIND` handler finished WITHOUT calling `RESUME`.
    BeforeUnwindDone {
        try_id: u64,
        result: Result<FlowOutcome, VmSignal>,
    },
    UnitAssertFailed {
        message: String,
        expected: Option<String>,
        actual: Option<String>,
        loc: SourceLoc,
        quit: u8,
    },
    UnitSkipped {
        message: Option<String>,
        loc: SourceLoc,
    },
    Fatal(RuntimeError),
}

#[derive(Debug, Clone)]
pub(crate) struct SqlCursorState {
    pub(crate) rel: crate::sql_exec::RelationResult,
    pub(crate) offset: usize,
    pub(crate) single_scalar_proj: bool,
}

#[derive(Debug, Clone)]
struct UnitFailureRecord {
    message: String,
    expected: Option<String>,
    actual: Option<String>,
    loc: SourceLoc,
}

#[derive(Debug, Clone)]
struct BeforeUnwindHandler {
    try_id: u64,
    frame_depth: usize,
    catches: Vec<crate::bytecode::CatchDescriptor>,
}

#[derive(Debug, Clone)]
struct LoopBreakContext {
    is_first: bool,
    is_last: bool,
    prev_row: Option<AbapValue>,
    cur_row: AbapValue,
    next_row: Option<AbapValue>,
}

#[derive(Debug, Clone)]
enum DataRefTarget {
    LocalVar {
        frame_idx: usize,
        var_name: String,
    },
    HeapAttr {
        obj_id: HeapId,
        attr: String,
    },
    LocalTableRow {
        frame_idx: usize,
        var_name: String,
        row_1based: usize,
    },
    AttrTableRow {
        obj_id: HeapId,
        attr: String,
        row_1based: usize,
    },
}

#[derive(Debug, Clone)]
enum FlowOutcome {
    Normal,
    MethodReturn(Option<AbapValue>),
    LoopExit,
    LoopContinue,
    Retry,
    Resume,
}

#[derive(Debug, Clone)]
struct EventSubscription {
    /// Event name (uppercase) and source class/interface name (uppercase).
    event_name: String,
    source_class: String,
    /// `None` = static event or `FOR ALL INSTANCES`; `Some(id)` = specific sender object instance.
    sender_filter: Option<HeapId>,
    /// Handler receiver (`None` = static handler class, `Some(id)` = handler object instance).
    handler_obj: Option<HeapId>,
    handler_class: String,
    handler_method: String,
}

#[derive(Debug, Clone)]
enum FsBinding {
    Unassigned,
    LocalVar(String),
    TableRow {
        base_var: String,
        row_1based: usize,
    },
    HeapAttr {
        obj_id: HeapId,
        attr: String,
    },
    StaticAttr {
        class_name: String,
        attr: String,
    },
    DataRefVal {
        obj_id: HeapId,
    },
    StructField {
        base: Box<FsBinding>,
        field: String,
    },
    CastView {
        base: Box<FsBinding>,
        cast_ty: AbapType,
    },
}

#[derive(Debug, Clone)]
struct HeapObject {
    class_name: String,
    attrs: HashMap<String, AbapValue>,
}

pub(crate) struct CallFrame {
    pub(crate) class_name: String,
    pub(crate) method_name: String,
    pub(crate) me: Option<HeapId>,
    /// Indexed local variable slots (`None` = compile-time slot not yet declared/active).
    pub(crate) slots: Vec<Option<AbapValue>>,
    /// Declared narrow/fixed-width types (`Int1`, `Int2`, `Hex(n)`) enforced on slot writes.
    pub(crate) slot_types: Vec<Option<AbapType>>,
    /// Slot ID -> uppercase variable name (shared from `CompiledMethod` for O(1) frame push).
    pub(crate) slot_names: Rc<Vec<String>>,
    /// Uppercase variable name -> slot ID (shared from `CompiledMethod`).
    pub(crate) slot_map: Rc<HashMap<String, u16>>,
    /// Dynamic locals not statically assigned a method slot (host frames, `WHERE` row fields, `__RAP_*`, etc.).
    pub(crate) dynamic_locals: HashMap<String, AbapValue>,
    field_symbols: HashMap<String, FsBinding>,
    pub(crate) field_symbol_types: HashMap<String, AbapType>,
    supplied_params: HashSet<String>,
    static_locals: HashSet<String>,
    saved_sy_index: Vec<i32>,
    current_loc: SourceLoc,
}

impl CallFrame {
    pub(crate) fn new_for_method(
        class_name: String,
        method_name: String,
        me: Option<HeapId>,
        method: &CompiledMethod,
        loc: SourceLoc,
    ) -> Self {
        Self {
            class_name,
            method_name,
            me,
            slots: vec![None; method.local_names.len()],
            slot_types: vec![None; method.local_names.len()],
            slot_names: Rc::clone(&method.local_names),
            slot_map: Rc::clone(&method.local_slots),
            dynamic_locals: HashMap::new(),
            field_symbols: HashMap::new(),
            field_symbol_types: HashMap::new(),
            supplied_params: HashSet::new(),
            static_locals: HashSet::new(),
            saved_sy_index: Vec::new(),
            current_loc: loc,
        }
    }

    pub(crate) fn new_host(tag: &str, locals: HashMap<String, AbapValue>, loc: SourceLoc) -> Self {
        Self {
            class_name: tag.into(),
            method_name: tag.into(),
            me: None,
            slots: Vec::new(),
            slot_types: Vec::new(),
            slot_names: Rc::new(Vec::new()),
            slot_map: Rc::new(HashMap::new()),
            dynamic_locals: locals,
            field_symbols: HashMap::new(),
            field_symbol_types: HashMap::new(),
            supplied_params: HashSet::new(),
            static_locals: HashSet::new(),
            saved_sy_index: Vec::new(),
            current_loc: loc,
        }
    }

    #[inline]
    pub(crate) fn get_local(&self, up_name: &str) -> Option<&AbapValue> {
        if let Some(&slot) = self.slot_map.get(up_name) {
            return self.slots[slot as usize].as_ref();
        }
        self.dynamic_locals.get(up_name)
    }

    #[inline]
    pub(crate) fn contains_local(&self, up_name: &str) -> bool {
        if let Some(&slot) = self.slot_map.get(up_name) {
            return self.slots[slot as usize].is_some();
        }
        self.dynamic_locals.contains_key(up_name)
    }

    #[inline]
    pub(crate) fn set_local(&mut self, up_name: &str, val: AbapValue) -> Option<AbapValue> {
        if let Some(&slot) = self.slot_map.get(up_name) {
            return self.slots[slot as usize].replace(val);
        }
        self.dynamic_locals.insert(up_name.to_string(), val)
    }

    #[inline]
    pub(crate) fn remove_local(&mut self, up_name: &str) -> Option<AbapValue> {
        if let Some(&slot) = self.slot_map.get(up_name) {
            return self.slots[slot as usize].take();
        }
        self.dynamic_locals.remove(up_name)
    }

    #[inline]
    pub(crate) fn restore_local(&mut self, up_name: &str, prev: Option<AbapValue>) {
        if let Some(&slot) = self.slot_map.get(up_name) {
            self.slots[slot as usize] = prev;
        } else if let Some(old) = prev {
            self.dynamic_locals.insert(up_name.to_string(), old);
        } else {
            self.dynamic_locals.remove(up_name);
        }
    }

    pub(crate) fn iter_locals(&self) -> impl Iterator<Item = (&str, &AbapValue)> {
        let slotted = self
            .slot_names
            .iter()
            .zip(&self.slots)
            .filter_map(|(name, opt)| opt.as_ref().map(|v| (name.as_str(), v)));
        let dyn_it = self
            .dynamic_locals
            .iter()
            .map(|(name, v)| (name.as_str(), v));
        slotted.chain(dyn_it)
    }
}

pub type RapEventListener = Box<dyn FnMut(&RapRaisedEvent)>;

pub struct Vm<'p> {
    pub(crate) program: &'p CompiledProgram,
    pub(crate) config: VmConfig,
    pub(crate) fuel_left: u64,
    pub(crate) console: MemoryConsole,
    pub(crate) sy: SyState,
    pub(crate) user_date: Option<String>,
    pub(crate) user_timezone: String,
    pub(crate) system_url: String,
    pub(crate) caller_roles: Vec<String>,
    pub(crate) destinations: HashMap<String, String>,
    pub(crate) outbound_responses: HashMap<String, crate::http_client::OutboundHttpResponse>,
    pub(crate) allow_async_http_replay: bool,
    pub(crate) outbound_transport: Option<Box<dyn crate::http_client::OutboundHttpTransport>>,
    pub(crate) pending_http_request: Option<crate::http_client::OutboundHttpRequest>,
    pub(crate) db: InMemoryDb,
    /// Snapshot of `self.db` at the last `COMMIT WORK` (or lazily captured before the first DML).
    pub(crate) db_committed_snapshot: Option<InMemoryDb>,
    pub(crate) sql_cursors: HashMap<i32, SqlCursorState>,
    next_sql_cursor_id: i32,
    pub(crate) rap_buffer: RapTransactionalBuffer,
    /// Committed RAP business events flushed on `COMMIT ENTITIES`.
    pub rap_events: Vec<RapRaisedEvent>,
    /// Uncommitted RAP business events raised in the current LUW (flushed on `COMMIT`, cleared on `ROLLBACK`).
    pub(crate) rap_pending_events: Vec<RapRaisedEvent>,
    /// Optional host callbacks invoked deterministically whenever RAP business events commit.
    pub(crate) rap_event_listeners: Vec<RapEventListener>,
    /// Active `$search` expression pushed down from OData V4 into `IF_RAP_QUERY_REQUEST->get_search_expression()`.
    pub(crate) active_rap_search: Option<String>,
    /// Tracks whether an `IF_RAP_QUERY_PROVIDER` consumed `get_paging()->get_offset()` so outer SQL doesn't double-apply `OFFSET`.
    pub(crate) rap_query_offset_consumed: bool,
    pub(crate) test_double_backups: HashMap<HeapId, HashMap<String, Vec<StructValue>>>,
    pub(crate) test_doubles: HashMap<HeapId, crate::stdlib_classes::TestDoubleState>,
    pub(crate) active_test_injections: HashMap<String, Chunk>,
    pub(crate) in_unit_test: bool,
    unit_nonfatal_failures: Vec<UnitFailureRecord>,
    pub(crate) number_range_counters: HashMap<String, i64>,
    pub(crate) rtti_types: HashMap<HeapId, AbapType>,
    pub(crate) sxml_writers: HashMap<HeapId, crate::stdlib_classes::SxmlWriterState>,
    pub(crate) sxml_readers: HashMap<HeapId, crate::stdlib_classes::SxmlReaderState>,
    pub(crate) runtime_ticks: u64,
    data_ref_targets: HashMap<HeapId, DataRefTarget>,
    loop_break_stack: Vec<LoopBreakContext>,
    before_unwind_handlers: Vec<BeforeUnwindHandler>,
    next_try_id: u64,
    heap: Vec<HeapObject>,
    static_attrs: HashMap<(String, String), AbapValue>,
    event_handlers: Vec<EventSubscription>,
    initialized_classes: HashSet<String>,
    pub(crate) frames: Vec<CallFrame>,
    pub(crate) console_obj_id: HeapId,
    uuid_counter: u64,
    debug_recorder: Option<DebugRecorder>,
}

impl<'p> Vm<'p> {
    #[must_use]
    pub fn new(program: &'p CompiledProgram, config: VmConfig) -> Self {
        Self::with_context(program, config, &crate::script::RuntimeContext::default())
    }

    #[must_use]
    pub fn with_context(
        program: &'p CompiledProgram,
        config: VmConfig,
        ctx: &crate::script::RuntimeContext,
    ) -> Self {
        let config = config.clamped();
        // Heap slot 0 = built-in `out` (`IF_OO_ADT_CLASSRUN_OUT`) singleton
        let heap = vec![HeapObject {
            class_name: "IF_OO_ADT_CLASSRUN_OUT".into(),
            attrs: HashMap::new(),
        }];
        let mut db = if ctx.seed_dmo {
            InMemoryDb::with_dmo_seed()
        } else {
            InMemoryDb::new_empty()
        };
        for schema in &program.extra_tables {
            db.register_table(schema.clone(), Vec::new());
        }
        let mut sy = SyState::default();
        if let Some(u) = &ctx.uname {
            sy.uname = u.clone();
        }
        if let Some(m) = &ctx.mandt {
            sy.mandt = m.clone();
        }
        if let Some(d) = &ctx.datum {
            sy.datum = d.clone();
        }
        if let Some(t) = &ctx.uzeit {
            sy.uzeit = t.clone();
        }
        if let Some(l) = &ctx.langu {
            sy.langu = l.clone();
        }
        if let Some(s) = &ctx.sysid {
            sy.sysid = s.clone();
        }
        let system_url = ctx
            .system_url
            .clone()
            .unwrap_or_else(|| "https://developers.sap.com/abap-playground".into());
        Self {
            program,
            fuel_left: config.max_fuel,
            config,
            console: MemoryConsole::new(),
            sy,
            user_date: ctx.datum.clone(),
            user_timezone: ctx
                .timezone
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("UTC")
                .to_string(),
            system_url,
            caller_roles: ctx.roles.clone(),
            destinations: ctx.destinations.clone(),
            outbound_responses: ctx.outbound_responses.clone(),
            allow_async_http_replay: ctx.allow_async_http_replay,
            outbound_transport: None,
            pending_http_request: None,
            db,
            db_committed_snapshot: None,
            sql_cursors: HashMap::new(),
            next_sql_cursor_id: 1,
            rap_buffer: RapTransactionalBuffer::default(),
            rap_events: Vec::new(),
            rap_pending_events: Vec::new(),
            rap_event_listeners: Vec::new(),
            active_rap_search: None,
            rap_query_offset_consumed: false,
            test_double_backups: HashMap::new(),
            test_doubles: HashMap::new(),
            active_test_injections: HashMap::new(),
            in_unit_test: false,
            unit_nonfatal_failures: Vec::new(),
            number_range_counters: HashMap::new(),
            rtti_types: HashMap::new(),
            sxml_writers: HashMap::new(),
            sxml_readers: HashMap::new(),
            runtime_ticks: 0,
            data_ref_targets: HashMap::new(),
            loop_break_stack: Vec::new(),
            before_unwind_handlers: Vec::new(),
            next_try_id: 1,
            heap,
            static_attrs: HashMap::new(),
            event_handlers: Vec::new(),
            initialized_classes: HashSet::new(),
            frames: Vec::new(),
            console_obj_id: 0,
            uuid_counter: ctx.uuid_seed.unwrap_or(1),
            debug_recorder: None,
        }
    }

    pub fn set_user_date(&mut self, date: impl Into<String>) {
        self.user_date = Some(date.into());
    }

    pub fn set_user_timezone(&mut self, timezone: impl Into<String>) {
        self.user_timezone = timezone.into();
    }

    pub fn set_outbound_transport(
        &mut self,
        transport: Box<dyn crate::http_client::OutboundHttpTransport>,
    ) {
        self.outbound_transport = Some(transport);
    }

    /// Return all committed RAP business events raised via `RAISE ENTITY EVENT` and flushed by `COMMIT ENTITIES`.
    #[must_use]
    pub fn rap_events(&self) -> &[RapRaisedEvent] {
        &self.rap_events
    }

    /// Return uncommitted RAP business events currently buffered in the active LUW.
    #[must_use]
    pub fn pending_rap_events(&self) -> &[RapRaisedEvent] {
        &self.rap_pending_events
    }

    /// Subscribe a deterministic listener callback invoked for each committed RAP business event.
    pub fn add_rap_event_listener(&mut self, listener: impl FnMut(&RapRaisedEvent) + 'static) {
        self.rap_event_listeners.push(Box::new(listener));
    }

    /// Remove all registered RAP business event listeners.
    pub fn clear_rap_event_listeners(&mut self) {
        self.rap_event_listeners.clear();
    }

    /// Alias returning all committed RAP business events flushed during this VM session.
    #[must_use]
    pub fn committed_rap_events(&self) -> &[RapRaisedEvent] {
        &self.rap_events
    }

    /// Drain and return all committed RAP business events buffered on the VM.
    pub fn take_committed_rap_events(&mut self) -> Vec<RapRaisedEvent> {
        self.rap_buffer.committed_events.clear();
        std::mem::take(&mut self.rap_events)
    }

    /// Register an external lock conflict on `(entity, key_pairs)` so `SET LOCKS` / `MODIFY ENTITIES`
    /// fails with `if_abap_behv=>cause-locked` (`"LOCKED"`).
    pub fn register_rap_lock_conflict(
        &mut self,
        entity: &str,
        key_pairs: Vec<(String, AbapValue)>,
    ) {
        let up = entity.to_ascii_uppercase();
        let normalized: Vec<(String, AbapValue)> = key_pairs
            .into_iter()
            .map(|(k, v)| (k.to_ascii_uppercase(), v))
            .collect();
        self.rap_buffer
            .external_locked_keys
            .entry(up)
            .or_default()
            .push(normalized);
    }

    /// Clear all externally registered RAP lock conflicts.
    pub fn clear_rap_lock_conflicts(&mut self) {
        self.rap_buffer.external_locked_keys.clear();
    }

    /// Inspect whether `(entity, key_pairs)` is currently locked in the active RAP LUW.
    #[must_use]
    pub fn is_rap_key_locked(&self, entity: &str, key_pairs: &[(String, AbapValue)]) -> bool {
        let up = entity.to_ascii_uppercase();
        let normalized: Vec<(String, AbapValue)> = key_pairs
            .iter()
            .map(|(k, v)| (k.to_ascii_uppercase(), v.clone()))
            .collect();
        self.rap_buffer.locked_keys.get(&up).is_some_and(|list| {
            list.iter().any(|existing| {
                existing.len() == normalized.len()
                    && existing
                        .iter()
                        .zip(&normalized)
                        .all(|((ka, va), (kb, vb))| ka == kb && va.abap_eq(vb))
            })
        })
    }

    pub(crate) fn push_host_frame(
        &mut self,
        tag: &str,
        locals: HashMap<String, AbapValue>,
        loc: SourceLoc,
    ) {
        self.frames.push(CallFrame::new_host(tag, locals, loc));
    }

    pub(crate) fn alloc_stdlib_object(
        &mut self,
        class_name: &str,
        attrs: HashMap<String, AbapValue>,
    ) -> HeapId {
        let id = self.heap.len();
        self.heap.push(HeapObject {
            class_name: class_name.to_ascii_uppercase(),
            attrs,
        });
        id
    }

    pub(crate) fn get_stdlib_attr(&self, obj_id: HeapId, key: &str) -> Option<AbapValue> {
        self.heap
            .get(obj_id)
            .and_then(|o| o.attrs.get(key).cloned())
    }

    pub(crate) fn set_stdlib_attr(&mut self, obj_id: HeapId, key: &str, val: AbapValue) {
        if let Some(obj) = self.heap.get_mut(obj_id) {
            obj.attrs.insert(key.to_string(), val);
        }
    }

    pub(crate) fn retain_stdlib_attrs<F: FnMut(&String, &mut AbapValue) -> bool>(
        &mut self,
        obj_id: HeapId,
        f: F,
    ) {
        if let Some(obj) = self.heap.get_mut(obj_id) {
            obj.attrs.retain(f);
        }
    }

    pub(crate) fn next_deterministic_uuid_bytes(&mut self) -> [u8; 16] {
        let splitmix = |x: &mut u64| -> u64 {
            *x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *x;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let hi = splitmix(&mut self.uuid_counter);
        let lo = splitmix(&mut self.uuid_counter);
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&hi.to_be_bytes());
        b[8..16].copy_from_slice(&lo.to_be_bytes());
        // RFC 4122 version 4 & variant 1 bits
        b[6] = (b[6] & 0x0F) | 0x40;
        b[8] = (b[8] & 0x3F) | 0x80;
        b
    }

    /// Execute the workspace while recording a deterministic statement-by-statement
    /// Time-Travel Debugger trace (`steps` capped at `max_trace_steps`).
    pub fn execute_with_trace(
        &mut self,
        run_unit_tests: bool,
        max_trace_steps: usize,
    ) -> DebugSessionTrace {
        self.execute_with_trace_and_entrypoint(None, run_unit_tests, max_trace_steps)
    }

    /// Execute a specific (or default) `if_oo_adt_classrun` entrypoint while recording a debugger trace.
    pub fn execute_with_trace_and_entrypoint(
        &mut self,
        entry_class: Option<&str>,
        run_unit_tests: bool,
        max_trace_steps: usize,
    ) -> DebugSessionTrace {
        self.debug_recorder = Some(DebugRecorder::new(
            max_trace_steps.clamp(10, HARD_MAX_TRACE_STEPS),
        ));
        let execution = self.execute_with_entrypoint(entry_class, run_unit_tests);
        let rec = self
            .debug_recorder
            .take()
            .unwrap_or_else(|| DebugRecorder::new(0));
        DebugSessionTrace {
            execution,
            steps: rec.steps,
            trace_truncated: rec.truncated,
        }
    }

    /// ADT-style `F8` Data Preview on any CDS View Entity or `/DMO/*` database table!
    pub fn preview_entity(
        &mut self,
        entity_name: &str,
        raw_params: &HashMap<String, String>,
        max_rows: usize,
    ) -> Result<DataPreviewResult, Box<RuntimeError>> {
        let up = entity_name.trim().to_ascii_uppercase();
        let loc = SourceLoc::synthetic(&up);

        let mut args = Vec::new();
        for (k, v) in raw_params {
            args.push((
                k.to_ascii_uppercase(),
                abap_cloud_hir::SqlExpr::Literal(AbapValue::Str(Rc::from(v.as_str()))),
            ));
        }

        let label = self
            .program
            .cds_views
            .get(&up)
            .and_then(|v| v.label.clone());

        let plan = QueryPlan {
            ctes: Vec::new(),
            distinct: false,
            from: SqlSource {
                kind: SqlSourceKind::NamedEntity {
                    name: up.clone(),
                    args,
                },
                alias: up.clone(),
            },
            joins: Vec::new(),
            associations: Vec::new(),
            for_all_entries: None,
            projections: vec![SelectItem::AllColumns],
            where_clause: None,
            group_by: Vec::new(),
            grouping_sets: Vec::new(),
            having: None,
            order_by: Vec::new(),
            up_to_rows: Some(abap_cloud_hir::SqlExpr::Literal(AbapValue::Int4(
                max_rows.clamp(1, HARD_MAX_PREVIEW_ROWS) as i32,
            ))),
            offset: None,
            unions: Vec::new(),
            // ADT F8 Data Preview is a developer inspection tool (no PFCG user context).
            // ABAP SQL `SELECT` and OData V4 enforce DCL unless `WITH PRIVILEGED ACCESS` / `roles: ['*']`.
            privileged_access: true,
        };

        // Ensure a dummy frame exists in case a default expression needs evaluation
        self.frames.push(CallFrame::new_host(
            "__PREVIEW",
            HashMap::new(),
            loc.clone(),
        ));
        let rel_res = self.eval_query_plan(&plan, &HashMap::new(), &loc, 0);
        self.frames.pop();

        let rel = rel_res.map_err(|s| Box::new(self.signal_to_runtime_error(s)))?;
        let columns: Vec<(String, String)> = rel
            .row_type
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.ty.label()))
            .collect();
        let rows: Vec<Vec<String>> = rel
            .rows
            .iter()
            .map(|r| r.fields.iter().map(AbapValue::to_abap_string).collect())
            .collect();
        let row_count = rows.len();

        Ok(DataPreviewResult {
            entity_name: up,
            label,
            columns,
            rows,
            row_count,
            fuel_used: self.config.max_fuel.saturating_sub(self.fuel_left),
        })
    }

    /// Execute the workspace's `if_oo_adt_classrun~main` entrypoint (and optionally `FOR TESTING` classes).
    pub fn execute(&mut self, run_unit_tests: bool) -> ExecutionResult {
        self.execute_filtered(run_unit_tests, None, None)
    }

    /// Execute the workspace's entrypoint and optionally run a filtered subset of ABAP Unit
    /// test classes / test methods.
    pub fn execute_filtered(
        &mut self,
        run_unit_tests: bool,
        test_class: Option<&str>,
        test_method: Option<&str>,
    ) -> ExecutionResult {
        self.execute_with_entrypoint_filtered(None, run_unit_tests, test_class, test_method)
    }

    /// Execute a specific (or default) `if_oo_adt_classrun~main` entrypoint (and optionally `FOR TESTING` classes).
    pub fn execute_with_entrypoint(
        &mut self,
        entry_class: Option<&str>,
        run_unit_tests: bool,
    ) -> ExecutionResult {
        self.execute_with_entrypoint_filtered(entry_class, run_unit_tests, None, None)
    }

    /// Execute a specific (or default) `if_oo_adt_classrun~main` entrypoint and optionally
    /// run ABAP Unit tests filtered by class name and/or method name.
    pub fn execute_with_entrypoint_filtered(
        &mut self,
        entry_class: Option<&str>,
        run_unit_tests: bool,
        test_class: Option<&str>,
        test_method: Option<&str>,
    ) -> ExecutionResult {
        let mut runtime_error = None;
        let mut unit_tests = Vec::new();

        let resolved = entry_class
            .map(|c| c.to_ascii_uppercase())
            .or_else(|| self.program.entrypoint_class.clone());
        if let Some(entry_cls) = &resolved
            && let Err(sig) = self.run_adt_classrun(entry_cls)
        {
            runtime_error = Some(self.signal_to_runtime_error(sig));
        }

        if run_unit_tests && runtime_error.is_none() {
            unit_tests = self.run_filtered_unit_tests(test_class, test_method);
        }

        ExecutionResult {
            mode: self.program.mode,
            console: self.console.clone(),
            sy: self.sy.clone(),
            unit_tests,
            fuel_used: self.config.max_fuel.saturating_sub(self.fuel_left),
            rap_events: self.rap_events.clone(),
            runtime_error,
        }
    }

    fn run_adt_classrun(&mut self, class_name: &str) -> Result<(), VmSignal> {
        let synth_loc = SourceLoc::synthetic(class_name);
        self.ensure_class_initialized(class_name, &synth_loc)?;
        let inst_id = self.instantiate_object(class_name, &[], &synth_loc)?;
        let out_ref = AbapValue::ObjRef {
            class_name: "IF_OO_ADT_CLASSRUN_OUT".into(),
            target: Some(self.console_obj_id),
        };
        let args = vec![HirCallArg {
            name: Some("OUT".into()),
            expr: HirExpr::Literal(out_ref),
            target_place: None,
        }];
        let _ = self.invoke_method(
            Some(inst_id),
            class_name,
            "IF_OO_ADT_CLASSRUN",
            "IF_OO_ADT_CLASSRUN~MAIN",
            &args,
            &synth_loc,
        )?;
        Ok(())
    }

    fn run_filtered_unit_tests(
        &mut self,
        test_class_filter: Option<&str>,
        test_method_filter: Option<&str>,
    ) -> Vec<UnitMethodResult> {
        let mut results = Vec::new();
        let cls_filter_up = test_class_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_uppercase);
        let meth_filter_up = test_method_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_uppercase);
        let test_classes: Vec<String> = self
            .program
            .test_classes
            .iter()
            .filter(|tcls| {
                cls_filter_up
                    .as_deref()
                    .is_none_or(|f| tcls.eq_ignore_ascii_case(f))
            })
            .cloned()
            .collect();
        self.in_unit_test = true;
        let mut quit_all_tests = false;

        for tcls in test_classes {
            if quit_all_tests {
                break;
            }
            let Some(cdef) = self.program.classes.get(&tcls) else {
                continue;
            };
            let test_methods: Vec<String> = cdef
                .method_order
                .iter()
                .filter(|mname| {
                    cdef.methods
                        .get(*mname)
                        .is_some_and(|m| m.sig.is_for_testing)
                        && meth_filter_up
                            .as_deref()
                            .is_none_or(|f| mname.eq_ignore_ascii_case(f))
                })
                .cloned()
                .collect();
            if test_methods.is_empty() {
                continue;
            }
            let synth_loc = SourceLoc::synthetic(&tcls);
            if self.ensure_class_initialized(&tcls, &synth_loc).is_err() {
                continue;
            }
            self.active_test_injections.clear();
            // Optional `CLASS_SETUP`
            if cdef.methods.contains_key("CLASS_SETUP") {
                let _ = self.invoke_method(None, &tcls, &tcls, "CLASS_SETUP", &[], &synth_loc);
            }
            let class_setup_injections = self.active_test_injections.clone();

            for mname in test_methods {
                self.active_test_injections = class_setup_injections.clone();
                self.unit_nonfatal_failures.clear();
                let Ok(inst_id) = self.instantiate_object(&tcls, &[], &synth_loc) else {
                    continue;
                };
                if cdef.methods.contains_key("SETUP") {
                    let _ =
                        self.invoke_method(Some(inst_id), &tcls, &tcls, "SETUP", &[], &synth_loc);
                }

                let outcome =
                    self.invoke_method(Some(inst_id), &tcls, &tcls, &mname, &[], &synth_loc);

                if cdef.methods.contains_key("TEARDOWN") {
                    let _ = self.invoke_method(
                        Some(inst_id),
                        &tcls,
                        &tcls,
                        "TEARDOWN",
                        &[],
                        &synth_loc,
                    );
                }
                self.active_test_injections.clear();

                let mut quit_class = false;
                match outcome {
                    Ok(_) => {
                        if self.unit_nonfatal_failures.is_empty() {
                            results.push(UnitMethodResult {
                                class_name: tcls.clone(),
                                method_name: mname,
                                passed: true,
                                skipped: false,
                                failure_message: None,
                                expected: None,
                                actual: None,
                                loc: None,
                            });
                        } else {
                            let failures = std::mem::take(&mut self.unit_nonfatal_failures);
                            let combined_msg = failures
                                .iter()
                                .map(|f| f.message.as_str())
                                .collect::<Vec<_>>()
                                .join("; ");
                            let first = &failures[0];
                            results.push(UnitMethodResult {
                                class_name: tcls.clone(),
                                method_name: mname,
                                passed: false,
                                skipped: false,
                                failure_message: Some(combined_msg),
                                expected: first.expected.clone(),
                                actual: first.actual.clone(),
                                loc: Some(first.loc.clone()),
                            });
                        }
                    }
                    Err(sig) => match *sig.0 {
                        VmSignalKind::UnitSkipped { message, loc } => {
                            results.push(UnitMethodResult {
                                class_name: tcls.clone(),
                                method_name: mname,
                                passed: true,
                                skipped: true,
                                failure_message: message,
                                expected: None,
                                actual: None,
                                loc: Some(loc),
                            });
                        }
                        VmSignalKind::UnitAssertFailed {
                            message,
                            expected,
                            actual,
                            loc,
                            quit,
                        } => {
                            let full_msg = if self.unit_nonfatal_failures.is_empty() {
                                message
                            } else {
                                let mut msgs: Vec<String> = self
                                    .unit_nonfatal_failures
                                    .drain(..)
                                    .map(|f| f.message)
                                    .collect();
                                msgs.push(message);
                                msgs.join("; ")
                            };
                            results.push(UnitMethodResult {
                                class_name: tcls.clone(),
                                method_name: mname,
                                passed: false,
                                skipped: false,
                                failure_message: Some(full_msg),
                                expected,
                                actual,
                                loc: Some(loc),
                            });
                            if quit == 2 {
                                quit_class = true;
                            } else if quit >= 3 {
                                quit_class = true;
                                quit_all_tests = true;
                            }
                        }
                        other => {
                            let rerr = self.signal_to_runtime_error(VmSignal::from(other));
                            results.push(UnitMethodResult {
                                class_name: tcls.clone(),
                                method_name: mname,
                                passed: false,
                                skipped: false,
                                failure_message: Some(format!(
                                    "{}: {}",
                                    rerr.exception_class, rerr.message
                                )),
                                expected: None,
                                actual: None,
                                loc: Some(rerr.loc),
                            });
                        }
                    },
                }
                self.unit_nonfatal_failures.clear();
                if quit_class {
                    break;
                }
            }

            if cdef.methods.contains_key("CLASS_TEARDOWN") {
                let _ = self.invoke_method(None, &tcls, &tcls, "CLASS_TEARDOWN", &[], &synth_loc);
            }
            self.active_test_injections.clear();
        }

        self.in_unit_test = false;
        self.active_test_injections.clear();
        results
    }

    pub(crate) fn consume_fuel(&mut self, loc: &SourceLoc) -> Result<(), VmSignal> {
        if self.fuel_left == 0 {
            return Err(VmSignalKind::Fatal(RuntimeError {
                exception_class: "CX_ABAP_PLAYGROUND_FUEL_LIMIT".into(),
                message: format!(
                    "Execution exceeded instruction limit ({} steps) — possible infinite loop.",
                    self.config.max_fuel
                ),
                loc: loc.clone(),
                stack_trace: self.capture_stack_trace(),
            })
            .into());
        }
        self.fuel_left -= 1;
        Ok(())
    }

    fn capture_stack_trace(&self) -> Vec<StackFrameInfo> {
        self.frames
            .iter()
            .rev()
            .map(|f| StackFrameInfo {
                class_name: f.class_name.clone(),
                method_name: f.method_name.clone(),
                loc: f.current_loc.clone(),
            })
            .collect()
    }

    pub(crate) fn signal_to_runtime_error(&self, sig: VmSignal) -> RuntimeError {
        match *sig.0 {
            VmSignalKind::AbapException {
                class_name,
                message,
                loc,
                stack_trace,
                ..
            } => RuntimeError {
                exception_class: class_name,
                message,
                loc,
                stack_trace,
            },
            VmSignalKind::UnitAssertFailed { message, loc, .. } => RuntimeError {
                exception_class: "CX_AUNIT_ASSERTION_FAILURE".into(),
                message,
                loc,
                stack_trace: self.capture_stack_trace(),
            },
            VmSignalKind::UnitSkipped { message, loc } => RuntimeError {
                exception_class: "CX_AUNIT_SKIPPED".into(),
                message: message.unwrap_or_else(|| "Unit test skipped".into()),
                loc,
                stack_trace: self.capture_stack_trace(),
            },
            VmSignalKind::BeforeUnwindDone { result, .. } => match result {
                Err(inner) => self.signal_to_runtime_error(inner),
                Ok(_) => RuntimeError {
                    exception_class: "CX_SY_ILLEGAL_HANDLER".into(),
                    message: "Unmatched BEFORE UNWIND handler".into(),
                    loc: SourceLoc::synthetic("VM"),
                    stack_trace: self.capture_stack_trace(),
                },
            },
            VmSignalKind::Fatal(err) => err,
        }
    }

    pub(crate) fn raise_system_exception(
        &mut self,
        exc_class: &str,
        message: impl Into<String>,
        loc: &SourceLoc,
    ) -> VmSignal {
        if let Some(frame) = self.frames.last_mut() {
            frame.current_loc.clone_from(loc);
        }
        let msg = message.into();
        let obj_id = self.alloc_exception_object(exc_class, &msg);
        VmSignalKind::AbapException {
            class_name: exc_class.to_ascii_uppercase(),
            message: msg,
            obj_id,
            loc: loc.clone(),
            stack_trace: self.capture_stack_trace(),
        }
        .into()
    }

    pub(crate) fn raise_value_error(&mut self, err: ValueError, loc: &SourceLoc) -> VmSignal {
        self.raise_system_exception(err.abap_exception_class(), err.to_string(), loc)
    }

    pub(crate) fn raise_itab_append_error(
        &mut self,
        err: ItabAppendError,
        loc: &SourceLoc,
    ) -> VmSignal {
        match err {
            ItabAppendError::Value(ve) => self.raise_value_error(ve, loc),
            ItabAppendError::HashedTableNotAllowed => self.raise_system_exception(
                "CX_SY_ITAB_DYN_LOOP",
                "APPEND is not allowed on a HASHED TABLE; use INSERT INTO TABLE instead",
                loc,
            ),
            ItabAppendError::SortOrderViolation => self.raise_system_exception(
                "CX_SY_ITAB_DYN_LOOP",
                "APPEND failed: new row key violates SORTED TABLE primary key order",
                loc,
            ),
            ItabAppendError::DuplicateKey => self.raise_system_exception(
                "CX_SY_ITAB_DUPLICATE_KEY",
                "APPEND failed: duplicate unique key in internal table",
                loc,
            ),
        }
    }

    pub(crate) fn raise_unit_assert_failed(
        &self,
        message: String,
        expected: Option<String>,
        actual: Option<String>,
        loc: &SourceLoc,
    ) -> VmSignal {
        VmSignalKind::UnitAssertFailed {
            message,
            expected,
            actual,
            loc: loc.clone(),
            quit: 1,
        }
        .into()
    }

    pub(crate) fn raise_exception_value(
        &mut self,
        exc_val: &AbapValue,
        loc: &SourceLoc,
    ) -> VmSignal {
        if let Some(frame) = self.frames.last_mut() {
            frame.current_loc.clone_from(loc);
        }
        match exc_val {
            AbapValue::ObjRef {
                class_name,
                target: Some(obj_id),
            } => {
                let actual_cls = self
                    .heap
                    .get(*obj_id)
                    .map_or_else(|| class_name.to_ascii_uppercase(), |o| o.class_name.clone());
                let msg = self
                    .heap
                    .get(*obj_id)
                    .and_then(|o| o.attrs.get("MV_TEXT"))
                    .map(AbapValue::to_abap_string)
                    .unwrap_or_else(|| actual_cls.clone());
                VmSignalKind::AbapException {
                    class_name: actual_cls,
                    message: msg,
                    obj_id: *obj_id,
                    loc: loc.clone(),
                    stack_trace: self.capture_stack_trace(),
                }
                .into()
            }
            other => {
                let cls = other.to_abap_string().trim().to_ascii_uppercase();
                let exc_cls = if cls.is_empty() {
                    "CX_STATIC_CHECK".to_string()
                } else {
                    cls
                };
                self.raise_system_exception(&exc_cls, format!("Exception `{exc_cls}` raised"), loc)
            }
        }
    }

    fn alloc_exception_object(&mut self, class_name: &str, msg: &str) -> HeapId {
        let mut attrs = HashMap::new();
        attrs.insert("MV_TEXT".into(), AbapValue::Str(Rc::from(msg)));
        let id = self.heap.len();
        self.heap.push(HeapObject {
            class_name: class_name.to_ascii_uppercase(),
            attrs,
        });
        id
    }

    pub(crate) fn ensure_class_initialized(
        &mut self,
        class_name: &str,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let up = class_name.to_ascii_uppercase();
        if self.initialized_classes.contains(&up) {
            return Ok(());
        }
        self.initialized_classes.insert(up.clone());

        let Some(cls) = self.program.classes.get(&up) else {
            // Also support initializing standalone interfaces (`zif_x=>sv_attr` / `zif_x=>c_const`)
            if let Some(intf) = self.program.interfaces.get(&up) {
                let parents = intf.interfaces.clone();
                let statics: Vec<_> = intf
                    .attributes
                    .iter()
                    .filter(|a| a.is_static)
                    .chain(intf.constants.iter())
                    .cloned()
                    .collect();
                for parent in parents {
                    self.ensure_class_initialized(&parent, loc)?;
                }
                for attr in statics {
                    let val = if let Some(init_e) = &attr.initial_expr {
                        let raw = self.eval_expr_standalone(init_e, Some(&attr.ty), loc)?;
                        raw.convert_to(&attr.ty)
                            .map_err(|e| self.raise_value_error(e, loc))?
                    } else {
                        AbapValue::initial_for(&attr.ty)
                    };
                    self.static_attrs.insert((up.clone(), attr.name), val);
                }
            }
            return Ok(());
        };
        if let Some(sup) = cls.superclass.clone() {
            self.ensure_class_initialized(&sup, loc)?;
        }
        let direct_intfs = cls.interfaces.clone();
        for iname in self.expand_transitive_interfaces(&direct_intfs) {
            self.ensure_class_initialized(&iname, loc)?;
        }
        let attrs = cls.attributes.clone();
        for attr in attrs {
            if attr.is_static {
                if let Some((iname, _)) = attr.name.split_once('~')
                    && self.program.interfaces.contains_key(iname)
                {
                    // Interface `CLASS-DATA` / `CONSTANTS` live on the interface itself so
                    // `zif_x=>sv_attr` and `zcl=>zif_x~sv_attr` share the exact same slot!
                    continue;
                }
                let val = if let Some(init_e) = &attr.initial_expr {
                    let raw = self.eval_expr_standalone(init_e, Some(&attr.ty), loc)?;
                    raw.convert_to(&attr.ty)
                        .map_err(|e| self.raise_value_error(e, loc))?
                } else {
                    AbapValue::initial_for(&attr.ty)
                };
                self.static_attrs.insert((up.clone(), attr.name), val);
            }
        }
        if self
            .program
            .classes
            .get(&up)
            .is_some_and(|c| c.methods.contains_key("CLASS_CONSTRUCTOR"))
        {
            let _ = self.invoke_method(None, &up, &up, "CLASS_CONSTRUCTOR", &[], loc)?;
        }
        Ok(())
    }

    fn eval_expr_standalone(
        &mut self,
        expr: &HirExpr,
        expected_ty: Option<&AbapType>,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        if self.frames.is_empty() {
            self.frames
                .push(CallFrame::new_host("__INIT", HashMap::new(), loc.clone()));
            let res = self.eval_expr(expr, expected_ty, loc);
            self.frames.pop();
            res
        } else {
            self.eval_expr(expr, expected_ty, loc)
        }
    }

    pub(crate) fn instantiate_object(
        &mut self,
        class_name: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<HeapId, VmSignal> {
        if self.heap.len() >= self.config.max_heap_objects {
            return Err(VmSignalKind::Fatal(RuntimeError {
                exception_class: "CX_ABAP_PLAYGROUND_MEMORY_LIMIT".into(),
                message: format!(
                    "Exceeded heap allocation limit ({} objects).",
                    self.config.max_heap_objects
                ),
                loc: loc.clone(),
                stack_trace: self.capture_stack_trace(),
            })
            .into());
        }

        let up = class_name.to_ascii_uppercase();
        if let Some(cdef) = self.program.classes.get(&up) {
            if cdef.is_abstract {
                return Err(self.raise_system_exception(
                    "CX_SY_CREATE_OBJECT_ERROR",
                    format!("Cannot instantiate ABSTRACT class `{up}`"),
                    loc,
                ));
            }
            self.check_member_visibility(
                &cdef.name,
                cdef.create_visibility,
                "CX_SY_CREATE_OBJECT_ERROR",
                &format!("instantiation of `{up}`"),
                loc,
            )?;
        }
        self.ensure_class_initialized(&up, loc)?;

        // Collect instance attributes across inheritance chain (base -> derived)
        let mut chain = Vec::new();
        let mut cur = Some(up.clone());
        while let Some(cname) = cur.take() {
            if let Some(cdef) = self.program.classes.get(&cname) {
                chain.push(cname);
                cur.clone_from(&cdef.superclass);
            } else {
                break;
            }
        }
        chain.reverse();

        let mut attrs = HashMap::new();
        for cname in &chain {
            if let Some(cdef) = self.program.classes.get(cname) {
                let c_attrs = cdef.attributes.clone();
                for attr in c_attrs {
                    if !attr.is_static {
                        let val = if let Some(ie) = &attr.initial_expr {
                            let raw = self.eval_expr_standalone(ie, Some(&attr.ty), loc)?;
                            raw.convert_to(&attr.ty)
                                .map_err(|e| self.raise_value_error(e, loc))?
                        } else {
                            AbapValue::initial_for(&attr.ty)
                        };
                        attrs.insert(attr.name, val);
                    }
                }
            }
        }

        // Standard `CX_*` exception `TEXTID` / `PREVIOUS` / `MV_TEXT` support if instantiated directly
        if up.starts_with("CX_") || self.inherits_from_cx_root(&up) {
            attrs
                .entry("MV_TEXT".into())
                .or_insert_with(|| AbapValue::Str(Rc::from(&*up)));
            for arg in args {
                if arg
                    .name
                    .as_deref()
                    .is_some_and(|n| matches!(n, "TEXT" | "MSG" | "MESSAGE"))
                {
                    let v = self.eval_expr(&arg.expr, Some(&AbapType::String), loc)?;
                    attrs.insert("MV_TEXT".into(), v);
                }
            }
        }

        // Standard `CL_ABAP_ZIP` initial `FILES` attribute table
        if up == "CL_ABAP_ZIP" {
            attrs.insert(
                "FILES".into(),
                crate::stdlib_classes::empty_zip_files_table(),
            );
        }

        let obj_id = self.heap.len();
        self.heap.push(HeapObject {
            class_name: up.clone(),
            attrs,
        });

        // Invoke `CONSTRUCTOR` if defined on `up` or any superclass
        if self.resolve_method(&up, &up, "CONSTRUCTOR").is_some() {
            let _ = self.invoke_method(Some(obj_id), &up, &up, "CONSTRUCTOR", args, loc)?;
        }

        Ok(obj_id)
    }

    fn inherits_from_cx_root(&self, cls_upper: &str) -> bool {
        let mut cur = Some(cls_upper.to_string());
        let mut seen = HashSet::new();
        while let Some(c) = cur {
            if c == "CX_ROOT" || std_exception_superclass(&c).is_some() {
                return true;
            }
            if !seen.insert(c.clone()) {
                break;
            }
            cur = self
                .program
                .classes
                .get(&c)
                .and_then(|d| d.superclass.clone());
        }
        false
    }

    fn exception_matches(&self, actual_cls: &str, catch_cls: &str) -> bool {
        let target = catch_cls.to_ascii_uppercase();
        let mut cur = Some(actual_cls.to_ascii_uppercase());
        let mut seen = HashSet::new();
        while let Some(c) = cur {
            if c == target {
                return true;
            }
            if !seen.insert(c.clone()) {
                break;
            }
            if let Some(cdef) = self.program.classes.get(&c)
                && let Some(sup) = &cdef.superclass
            {
                cur = Some(sup.clone());
            } else if let Some(std_sup) = std_exception_superclass(&c) {
                cur = Some(std_sup.to_string());
            } else {
                cur = None;
            }
        }
        false
    }

    fn is_friend_of(&self, caller: &str, target: &str) -> bool {
        let mut caller_ids = HashSet::new();
        let mut cur_c = Some(caller.to_ascii_uppercase());
        while let Some(c) = cur_c.take() {
            if !caller_ids.insert(c.clone()) {
                break;
            }
            if let Some(cd) = self.program.classes.get(&c) {
                for intf in &cd.interfaces {
                    caller_ids.insert(intf.clone());
                }
                cur_c.clone_from(&cd.superclass);
            }
        }
        let mut cur_t = Some(target.to_ascii_uppercase());
        let mut seen_t = HashSet::new();
        while let Some(t) = cur_t.take() {
            if !seen_t.insert(t.clone()) {
                break;
            }
            if let Some(td) = self.program.classes.get(&t) {
                if td.friends.iter().any(|f| caller_ids.contains(f)) {
                    return true;
                }
                cur_t.clone_from(&td.superclass);
            }
        }
        false
    }

    pub(crate) fn check_member_visibility(
        &mut self,
        declaring_cls: &str,
        vis: abap_cloud_hir::Visibility,
        exc_class: &str,
        member_desc: &str,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        use abap_cloud_hir::Visibility;
        if vis == Visibility::Public {
            return Ok(());
        }
        // Framework / harness invocations (no active ABAP caller frame) are always permitted
        let Some(caller_cls) = self.frames.last().map(|f| f.class_name.clone()) else {
            return Ok(());
        };
        let allowed = match vis {
            Visibility::Public => true,
            Visibility::Protected => {
                caller_cls.eq_ignore_ascii_case(declaring_cls)
                    || self.is_subtype_of(&caller_cls, declaring_cls)
                    || self.is_friend_of(&caller_cls, declaring_cls)
            }
            Visibility::Private => {
                caller_cls.eq_ignore_ascii_case(declaring_cls)
                    || self.is_friend_of(&caller_cls, declaring_cls)
            }
        };
        if allowed {
            Ok(())
        } else {
            let vlabel = match vis {
                Visibility::Private => "private",
                Visibility::Protected => "protected",
                Visibility::Public => "public",
            };
            Err(self.raise_system_exception(
                exc_class,
                format!(
                    "Cannot access {vlabel} {member_desc} of `{declaring_cls}` from `{caller_cls}`"
                ),
                loc,
            ))
        }
    }

    fn resolve_attr_decl(
        &self,
        target_cls: &str,
        attr: &str,
    ) -> Option<(String, &abap_cloud_hir::HirAttrDecl)> {
        let mut cur = Some(target_cls.to_ascii_uppercase());
        let mut seen = HashSet::new();
        while let Some(c) = cur.take() {
            if !seen.insert(c.clone()) {
                break;
            }
            if let Some(cd) = self.program.classes.get(&c) {
                if let Some(ad) = cd
                    .attributes
                    .iter()
                    .find(|a| a.name.eq_ignore_ascii_case(attr))
                {
                    return Some((c, ad));
                }
                cur.clone_from(&cd.superclass);
            }
        }
        None
    }

    fn check_attr_visibility(
        &mut self,
        target_cls: &str,
        attr: &str,
        is_write: bool,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some((decl_cls, vis, is_read_only, is_constant)) = self
            .resolve_attr_decl(target_cls, attr)
            .map(|(c, a)| (c, a.visibility, a.is_read_only, a.is_constant))
        else {
            return Ok(());
        };
        self.check_member_visibility(
            &decl_cls,
            vis,
            "CX_SY_DYN_CALL_ILLEGAL_TYPE",
            &format!("attribute `{attr}`"),
            loc,
        )?;
        if is_write && (is_read_only || is_constant) {
            let Some(caller_cls) = self.frames.last().map(|f| f.class_name.clone()) else {
                return Ok(());
            };
            let writable = !is_constant
                && (caller_cls.eq_ignore_ascii_case(&decl_cls)
                    || self.is_subtype_of(&caller_cls, &decl_cls)
                    || self.is_friend_of(&caller_cls, &decl_cls));
            if !writable {
                let label = if is_constant {
                    "constant"
                } else {
                    "READ-ONLY attribute"
                };
                return Err(self.raise_system_exception(
                    "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                    format!("Cannot modify {label} `{attr}` of `{decl_cls}` from `{caller_cls}`"),
                    loc,
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn resolve_method(
        &self,
        dynamic_cls: &str,
        static_ref_type: &str,
        method_name: &str,
    ) -> Option<(String, String)> {
        let m_up = method_name.to_ascii_uppercase();
        let mut cur = Some(dynamic_cls.to_ascii_uppercase());
        let mut seen = HashSet::new();

        while let Some(cname) = cur.take() {
            if !seen.insert(cname.clone()) {
                break;
            }
            if let Some(cdef) = self.program.classes.get(&cname) {
                // 0. Check `ALIASES <short> FOR <intf>~<member>`
                let effective = cdef
                    .aliases
                    .get(&m_up)
                    .cloned()
                    .unwrap_or_else(|| m_up.clone());
                // 1. Exact match (`M` or `ZIF_A~M`)
                if cdef.methods.contains_key(&effective) {
                    return Some((cname, effective));
                }
                // 2. Static reference is an interface (`lo_intf->m()` -> `ZIF_A~M`)
                if !effective.contains('~') {
                    let qual = format!("{}~{effective}", static_ref_type.to_ascii_uppercase());
                    if cdef.methods.contains_key(&qual) {
                        return Some((cname, qual));
                    }
                    // 3. Any implemented interface defining `~M`
                    let suffix = format!("~{effective}");
                    if let Some(found) = cdef.method_order.iter().find(|k| k.ends_with(&suffix)) {
                        return Some((cname, found.clone()));
                    }
                }
                cur.clone_from(&cdef.superclass);
            } else {
                break;
            }
        }
        None
    }

    pub(crate) fn invoke_method(
        &mut self,
        me_id: Option<HeapId>,
        dynamic_cls: &str,
        static_ref_type: &str,
        method_name: &str,
        args: &[HirCallArg],
        call_loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        self.consume_fuel(call_loc)?;
        let dyn_up = dynamic_cls.to_ascii_uppercase();
        let m_up = method_name.to_ascii_uppercase();

        // Built-in `CL_ABAP_BEHAVIOR_HANDLER` / `CL_ABAP_BEHAVIOR_SAVER` / `CL_ABAP_BEHV` / `IF_ABAP_BEHV_MESSAGE`
        // `NEW_MESSAGE_WITH_TEXT` & `NEW_MESSAGE`
        if (m_up == "NEW_MESSAGE_WITH_TEXT" || m_up == "NEW_MESSAGE")
            && (dyn_up == "CL_ABAP_BEHV"
                || dyn_up == "IF_ABAP_BEHV_MESSAGE"
                || self.is_subtype_of(&dyn_up, "CL_ABAP_BEHAVIOR_HANDLER")
                || self.is_subtype_of(&dyn_up, "CL_ABAP_BEHAVIOR_SAVER"))
        {
            let mut text_val: Option<String> = None;
            let mut id_val: Option<String> = None;
            let mut num_val: Option<String> = None;
            let mut vars: [Option<String>; 4] = [None, None, None, None];
            for a in args {
                let v = self.eval_expr(&a.expr, None, call_loc)?.to_abap_string();
                match a.name.as_deref() {
                    Some("TEXT") | None => text_val = Some(v),
                    Some("ID") => id_val = Some(v),
                    Some("NUMBER") => num_val = Some(v),
                    Some("V1") => vars[0] = Some(v),
                    Some("V2") => vars[1] = Some(v),
                    Some("V3") => vars[2] = Some(v),
                    Some("V4") => vars[3] = Some(v),
                    _ => {}
                }
            }
            let msg_txt = if let Some(t) = text_val {
                t
            } else if let Some(id) = id_val {
                let id_up = id.trim().to_ascii_uppercase();
                let num_str = num_val.as_deref().unwrap_or("").trim().to_string();
                let v_arr = [
                    vars[0].as_deref().unwrap_or(""),
                    vars[1].as_deref().unwrap_or(""),
                    vars[2].as_deref().unwrap_or(""),
                    vars[3].as_deref().unwrap_or(""),
                ];
                if let Some(resolved) = self.resolve_t100_message(&id_up, &num_str, &v_arr) {
                    resolved
                } else {
                    let mut parts = vec![id];
                    if let Some(n) = num_val {
                        parts.push(n);
                    }
                    for v in vars.into_iter().flatten() {
                        if !v.is_empty() {
                            parts.push(v);
                        }
                    }
                    parts.join(" ")
                }
            } else {
                String::from("Validation message")
            };
            return Ok(AbapValue::Str(Rc::from(msg_txt)));
        }

        // Built-in `IF_OO_ADT_CLASSRUN_OUT` (`out->write( ... )` / `out->get( )`)
        if dyn_up == "IF_OO_ADT_CLASSRUN_OUT" {
            return self.invoke_adt_console(me_id, &m_up, args, call_loc);
        }

        // Built-in `CL_ABAP_UNIT_ASSERT=>ASSERT_*`
        if dyn_up == "CL_ABAP_UNIT_ASSERT" {
            return self.invoke_unit_assert(&m_up, args, call_loc);
        }

        // RAP Custom Entity Query Pushdown (`IF_RAP_QUERY_REQUEST`, `IF_RAP_QUERY_FILTER`, `IF_RAP_QUERY_PAGING`)
        if let Some(res) = self.try_invoke_rap_query_pushdown(me_id, &dyn_up, &m_up) {
            return res;
        }

        // Released ABAP Cloud Standard Library classes (`/UI2/CL_JSON`, `XCO_CP_JSON`, `CL_SYSTEM_UUID`,
        // `CL_ABAP_TYPEDESCR`, `CL_ABAP_REGEX`, `CL_ABAP_RANDOM_INT`, `CL_ABAP_CONV_CODEPAGE`, `CL_ABAP_CONTEXT_INFO`, ...)
        if let Some(res) = self.try_invoke_stdlib_class(me_id, &dyn_up, &m_up, args, call_loc) {
            return res;
        }

        // Built-in `CX_ROOT` / `CX_STATIC_CHECK` / `CX_DYNAMIC_CHECK` / `CX_NO_CHECK` `super->constructor( )`
        if m_up == "CONSTRUCTOR"
            && (dyn_up == "CX_ROOT" || std_exception_superclass(&dyn_up).is_some())
            && self
                .resolve_method(&dyn_up, static_ref_type, &m_up)
                .is_none()
        {
            return Ok(AbapValue::Int4(0));
        }

        // Built-in `CX_ROOT->GET_TEXT( )` (when user didn't override `get_text`)
        if (m_up == "GET_TEXT" || m_up.ends_with("~GET_TEXT"))
            && self
                .resolve_method(&dyn_up, static_ref_type, &m_up)
                .is_none()
            && let Some(id) = me_id
            && let Some(obj) = self.heap.get(id)
        {
            let txt = obj
                .attrs
                .get("MV_TEXT")
                .map_or_else(|| obj.class_name.clone(), AbapValue::to_abap_string);
            return Ok(AbapValue::Str(Rc::from(txt)));
        }

        let Some((defining_cls, resolved_mname)) =
            self.resolve_method(&dyn_up, static_ref_type, &m_up)
        else {
            // Check unimplemented interface methods marked `DEFAULT IGNORE` or `DEFAULT FAIL`!
            if let Some(intf_sig) = self
                .find_unimplemented_intf_method_sig(&dyn_up, static_ref_type, &m_up)
                .cloned()
            {
                match intf_sig.default_behavior {
                    MethodDefault::Ignore => {
                        // Clear any caller-side EXPORTING / RECEIVING target places to initial value
                        for a in args {
                            if let Some(tp) = &a.target_place
                                && let Some(pname) = &a.name
                                && let Some(psig) = intf_sig
                                    .params
                                    .iter()
                                    .find(|p| p.name.eq_ignore_ascii_case(pname))
                                && psig.kind == ParamKind::Exporting
                            {
                                let rty = self.resolve_runtime_type(&psig.ty);
                                let _ = self.write_place_direct(
                                    tp,
                                    AbapValue::initial_for(&rty),
                                    call_loc,
                                );
                            }
                        }
                        if let Some(ret_p) = intf_sig
                            .params
                            .iter()
                            .find(|p| p.kind == ParamKind::Returning)
                        {
                            let rty = self.resolve_runtime_type(&ret_p.ty);
                            return Ok(AbapValue::initial_for(&rty));
                        }
                        return Ok(AbapValue::Int4(0));
                    }
                    MethodDefault::Fail => {
                        return Err(self.raise_system_exception(
                            "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                            format!(
                                "Unimplemented interface method `{m_up}` (DEFAULT FAIL) on `{dyn_up}`"
                            ),
                            call_loc,
                        ));
                    }
                    MethodDefault::None => {}
                }
            }
            return Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Method `{m_up}` not found on `{dyn_up}`"),
                call_loc,
            ));
        };

        self.ensure_class_initialized(&defining_cls, call_loc)?;

        let cmethod: &'p CompiledMethod = self
            .program
            .classes
            .get(&defining_cls)
            .and_then(|c| c.methods.get(&resolved_mname))
            .unwrap();

        // Enforce ABAP OO method visibility (`PRIVATE` / `PROTECTED` / `PUBLIC`);
        // `CONSTRUCTOR` instantiation access is governed by `CREATE PUBLIC|PROTECTED|PRIVATE` in `instantiate_object`,
        // RAP behavior handler methods (`FOR DETERMINE|VALIDATE|MODIFY|...`) are declared PRIVATE by convention,
        // and `CL_ABAP_BEHAVIOR_SAVER` hook methods (`SAVE`, `SAVE_MODIFIED`, `ADJUST_NUMBERS`, ...) are declared
        // PROTECTED and invoked by the RAP runtime framework.
        let is_rap_saver_hook = self.program.classes.get(&defining_cls).is_some_and(|c| {
            matches!(
                c.superclass.as_deref(),
                Some("CL_ABAP_BEHAVIOR_SAVER" | "CL_ABAP_BEHAVIOR_SAVER_FAILED")
            )
        }) && matches!(
            resolved_mname.as_str(),
            "SAVE"
                | "SAVE_MODIFIED"
                | "ADJUST_NUMBERS"
                | "FINALIZE"
                | "CHECK_BEFORE_SAVE"
                | "CLEANUP"
                | "CLEANUP_FINALIZE"
        );
        if resolved_mname != "CONSTRUCTOR"
            && cmethod.sig.rap_handler.is_none()
            && cmethod.sig.rap_event_handler.is_none()
            && !is_rap_saver_hook
        {
            self.check_member_visibility(
                &defining_cls,
                cmethod.sig.visibility,
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                &format!("method `{resolved_mname}`"),
                call_loc,
            )?;
        }

        if let Some(caller) = self.frames.last_mut() {
            caller.current_loc.clone_from(call_loc);
        }

        // Evaluate arguments in CALLER frame before pushing callee frame!
        let mut callee_frame = CallFrame::new_for_method(
            defining_cls,
            resolved_mname,
            me_id,
            cmethod,
            cmethod.loc.clone(),
        );
        let mut writebacks: Vec<(String, HirPlace)> = Vec::new();
        let mut returning_param = None;

        for p in &cmethod.sig.params {
            if p.kind == ParamKind::Returning {
                returning_param = Some(p.name.clone());
            }
            let init_v = if let Some(def_e) = &p.default_expr {
                self.eval_expr(def_e, Some(&p.ty), call_loc)?
                    .convert_to(&p.ty)
                    .map_err(|e| self.raise_value_error(e, call_loc))?
            } else {
                AbapValue::initial_for(&p.ty)
            };
            callee_frame.set_local(&p.name, init_v);
        }

        // Single positional argument shorthand -> PREFERRED PARAMETER (if declared), else first IMPORTING parameter
        let default_imp_param =
            cmethod
                .sig
                .preferred_param
                .as_deref()
                .and_then(|pref| {
                    cmethod.sig.params.iter().find(|p| {
                        p.kind == ParamKind::Importing && p.name.eq_ignore_ascii_case(pref)
                    })
                })
                .or_else(|| {
                    cmethod
                        .sig
                        .params
                        .iter()
                        .find(|p| p.kind == ParamKind::Importing)
                })
                .map(|p| (p.name.as_str(), &p.ty));

        for arg in args {
            if let Some(wb_place) = &arg.target_place {
                if let Some(pname) = &arg.name {
                    // For `CHANGING p = var`, also copy initial value from `var` into `callee_frame`!
                    let p_meta = cmethod
                        .sig
                        .params
                        .iter()
                        .find(|p| p.name.eq_ignore_ascii_case(pname));
                    if p_meta.is_some_and(|p| p.kind == ParamKind::Changing)
                        && let Ok(existing_val) = self.read_place(wb_place, call_loc)
                    {
                        let pty = &p_meta.unwrap().ty;
                        let coerced = existing_val
                            .convert_to(pty)
                            .map_err(|e| self.raise_value_error(e, call_loc))?;
                        callee_frame.set_local(&pname.to_ascii_uppercase(), coerced);
                    }
                    callee_frame
                        .supplied_params
                        .insert(pname.to_ascii_uppercase());
                    writebacks.push((pname.to_ascii_uppercase(), wb_place.clone()));
                }
                continue;
            }

            let (pname, expected_ty) = if let Some(explicit_name) = &arg.name {
                let up_p = explicit_name.to_ascii_uppercase();
                let ty = cmethod
                    .sig
                    .params
                    .iter()
                    .find(|p| p.name == up_p)
                    .map_or(AbapType::Any, |p| p.ty.clone());
                (up_p, ty)
            } else if let Some((imp_n, imp_ty)) = default_imp_param {
                (imp_n.to_string(), imp_ty.clone())
            } else {
                continue;
            };
            callee_frame.supplied_params.insert(pname.clone());

            let val = self.eval_expr(&arg.expr, Some(&expected_ty), call_loc)?;
            let coerced = val
                .convert_to(&expected_ty)
                .map_err(|e| self.raise_value_error(e, call_loc))?;
            callee_frame.set_local(&pname, coerced);
        }

        if let Some(id) = me_id {
            let inst_cls = self.heap[id].class_name.clone();
            callee_frame.set_local(
                "ME",
                AbapValue::ObjRef {
                    class_name: inst_cls,
                    target: Some(id),
                },
            );
        }

        self.frames.push(callee_frame);

        let exec_res = self.run_chunk(&cmethod.chunk);
        let finished_frame = self.frames.pop().unwrap();

        // Persist any `STATICS` local variables declared in this method across calls
        if !finished_frame.static_locals.is_empty() {
            let scope_key = format!(
                "__STATIC::{}::{}",
                finished_frame.class_name, finished_frame.method_name
            );
            for sname in &finished_frame.static_locals {
                if let Some(val) = finished_frame.get_local(sname) {
                    self.static_attrs
                        .insert((scope_key.clone(), sname.clone()), val.clone());
                }
            }
        }

        let explicit_ret = match exec_res {
            Ok(FlowOutcome::MethodReturn(v)) => v,
            Ok(_) => None,
            Err(sig) => return Err(sig),
        };

        let resolved_ret = if let Some(v) = explicit_ret {
            if let Some(rname) = &returning_param
                && let Some(rparam) = cmethod.sig.params.iter().find(|p| &p.name == rname)
            {
                Some(
                    v.convert_to(&rparam.ty)
                        .map_err(|e| self.raise_value_error(e, call_loc))?,
                )
            } else {
                Some(v)
            }
        } else if let Some(rname) = &returning_param {
            finished_frame.get_local(rname).cloned()
        } else {
            None
        };

        // Write back EXPORTING / CHANGING / RECEIVING parameters to caller frame!
        for (pname, caller_place) in writebacks {
            if returning_param.as_deref() == Some(pname.as_str())
                && let Some(rv) = &resolved_ret
            {
                self.write_place(&caller_place, AssignOp::Assign, rv.clone(), call_loc)?;
            } else if let Some(val) = finished_frame.get_local(&pname) {
                self.write_place(&caller_place, AssignOp::Assign, val.clone(), call_loc)?;
            }
        }

        Ok(resolved_ret.unwrap_or(AbapValue::Int4(0)))
    }

    fn invoke_adt_console(
        &mut self,
        me_id: Option<HeapId>,
        method_name: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let short = method_name.rsplit_once('~').map_or(method_name, |(_, m)| m);
        match short {
            "WRITE" => {
                let mut data_val = None;
                let mut label = None;
                for arg in args {
                    match arg.name.as_deref() {
                        Some("DATA") | None => {
                            data_val = Some(self.eval_expr(&arg.expr, None, loc)?);
                        }
                        Some("NAME") => {
                            label = Some(self.eval_expr(&arg.expr, None, loc)?.to_abap_string());
                        }
                        _ => {}
                    }
                }
                if let Some(v) = data_val {
                    self.console.write_value(&v, label);
                }
                Ok(AbapValue::ObjRef {
                    class_name: "IF_OO_ADT_CLASSRUN_OUT".into(),
                    target: me_id.or(Some(self.console_obj_id)),
                })
            }
            "GET" => Ok(AbapValue::Str(Rc::from(self.console.plain_text()))),
            _ => Ok(AbapValue::ObjRef {
                class_name: "IF_OO_ADT_CLASSRUN_OUT".into(),
                target: me_id.or(Some(self.console_obj_id)),
            }),
        }
    }

    fn handle_unit_assert_failure(
        &mut self,
        quit: u8,
        message: String,
        expected: Option<String>,
        actual: Option<String>,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        if quit == 0 {
            self.unit_nonfatal_failures.push(UnitFailureRecord {
                message,
                expected,
                actual,
                loc: loc.clone(),
            });
            Ok(AbapValue::Bool(true))
        } else {
            Err(VmSignalKind::UnitAssertFailed {
                message,
                expected,
                actual,
                loc: loc.clone(),
                quit,
            }
            .into())
        }
    }

    fn invoke_unit_assert(
        &mut self,
        method_name: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let mut evaled: HashMap<String, AbapValue> = HashMap::new();
        let mut positional = Vec::new();
        for a in args {
            let v = self.eval_expr(&a.expr, None, loc)?;
            if let Some(n) = &a.name {
                evaled.insert(n.to_ascii_uppercase(), v);
            } else {
                positional.push(v);
            }
        }
        let msg_opt = evaled.get("MSG").map(AbapValue::to_abap_string);
        let quit: u8 = evaled
            .get("QUIT")
            .and_then(|v| v.to_i64().ok())
            .map_or(1, |n| n.clamp(0, 3) as u8);

        match method_name {
            "ASSERT_EQUALS" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                let exp = evaled
                    .get("EXP")
                    .or_else(|| positional.get(1))
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                let equal = if let Some(tol_v) = evaled.get("TOL") {
                    if let (Ok(af), Ok(ef), Ok(tf)) = (act.to_f64(), exp.to_f64(), tol_v.to_f64()) {
                        !af.is_nan() && !ef.is_nan() && (af - ef).abs() <= tf.abs()
                    } else {
                        act.abap_eq(&exp)
                    }
                } else {
                    act.abap_eq(&exp)
                };
                if !equal {
                    let exp_s = exp.to_abap_string();
                    let act_s = act.to_abap_string();
                    let m =
                        msg_opt.unwrap_or_else(|| format!("Expected `{exp_s}`, but got `{act_s}`"));
                    return self.handle_unit_assert_failure(quit, m, Some(exp_s), Some(act_s), loc);
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_EQUALS_FLOAT" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Float(0.0));
                let exp = evaled
                    .get("EXP")
                    .or_else(|| positional.get(1))
                    .cloned()
                    .unwrap_or(AbapValue::Float(0.0));
                let rtol = evaled
                    .get("RTOL")
                    .and_then(|v| v.to_f64().ok())
                    .unwrap_or(1e-12_f64)
                    .abs();
                let equal = match (act.to_f64(), exp.to_f64()) {
                    (Ok(af), Ok(ef)) => {
                        if af.is_nan() || ef.is_nan() {
                            false
                        } else if af == ef {
                            true
                        } else {
                            let scale = af.abs().max(ef.abs()).max(1.0);
                            (af - ef).abs() <= rtol * scale
                        }
                    }
                    _ => act.abap_eq(&exp),
                };
                if !equal {
                    let exp_s = exp.to_abap_string();
                    let act_s = act.to_abap_string();
                    let m = msg_opt.unwrap_or_else(|| {
                        format!("Expected float `{exp_s}` (rtol {rtol}), but got `{act_s}`")
                    });
                    return self.handle_unit_assert_failure(quit, m, Some(exp_s), Some(act_s), loc);
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_DIFFERS" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                let exp = evaled
                    .get("EXP")
                    .or_else(|| positional.get(1))
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                if act.abap_eq(&exp) {
                    let s = act.to_abap_string();
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| format!("Expected values to differ, both `{s}`")),
                        Some(format!("<> {s}")),
                        Some(s),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_TRUE" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Bool(false));
                let truthy = match &act {
                    AbapValue::Bool(b) => *b,
                    other => other.to_abap_string() == "X",
                };
                if !truthy {
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| "Expected `abap_true` ('X')".into()),
                        Some("X".into()),
                        Some(act.to_abap_string()),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_FALSE" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Bool(false));
                let truthy = match &act {
                    AbapValue::Bool(b) => *b,
                    other => other.to_abap_string() == "X",
                };
                if truthy {
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| "Expected `abap_false` (' ')".into()),
                        Some(String::new()),
                        Some(act.to_abap_string()),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_INITIAL" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                if !act.is_initial() {
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| "Expected initial value".into()),
                        Some("<initial>".into()),
                        Some(act.to_abap_string()),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_NOT_INITIAL" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                if act.is_initial() {
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| "Expected non-initial value".into()),
                        Some("<not initial>".into()),
                        Some("<initial>".into()),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_BOUND" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                if !act.is_bound() {
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| "Expected bound reference".into()),
                        Some("<bound>".into()),
                        Some("<unbound>".into()),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_NOT_BOUND" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                if act.is_bound() {
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| "Expected unbound (initial) reference".into()),
                        Some("<unbound>".into()),
                        Some("<bound>".into()),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_CHAR_CP" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let exp = evaled
                    .get("EXP")
                    .or_else(|| positional.get(1))
                    .cloned()
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                if !act.covers_pattern(&exp) {
                    let act_s = act.to_abap_string();
                    let exp_s = exp.to_abap_string();
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| {
                            format!("Expected `{act_s}` to cover pattern `{exp_s}`")
                        }),
                        Some(exp_s),
                        Some(act_s),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_CHAR_NP" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                let exp = evaled
                    .get("EXP")
                    .or_else(|| positional.get(1))
                    .cloned()
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("")));
                if act.covers_pattern(&exp) {
                    let act_s = act.to_abap_string();
                    let exp_s = exp.to_abap_string();
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| {
                            format!("Expected `{act_s}` NOT to cover pattern `{exp_s}`")
                        }),
                        Some(format!("NP {exp_s}")),
                        Some(act_s),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_TABLE_CONTAINS" => {
                let line = evaled
                    .get("LINE")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                let table = evaled
                    .get("TABLE")
                    .or_else(|| positional.get(1))
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                let found = match &table {
                    AbapValue::Table(t) => t.rows.iter().any(|r| r.abap_eq(&line)),
                    _ => false,
                };
                if !found {
                    let line_s = line.to_abap_string();
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt
                            .unwrap_or_else(|| format!("Expected table to contain row `{line_s}`")),
                        Some(line_s),
                        Some("<not found in table>".into()),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_THAT" => {
                let act = evaled
                    .get("ACT")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                let exp = evaled
                    .get("EXP")
                    .or_else(|| positional.get(1))
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));
                let AbapValue::ObjRef {
                    class_name: static_ref,
                    target: Some(constraint_id),
                } = exp
                else {
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| {
                            "ASSERT_THAT expects a bound constraint object in `EXP`".into()
                        }),
                        Some("<constraint object>".into()),
                        Some(exp.to_abap_string()),
                        loc,
                    );
                };
                let dyn_cls = self.heap[constraint_id].class_name.clone();
                let is_valid_mname = if self
                    .resolve_method(&dyn_cls, &static_ref, "IF_CONSTRAINT~IS_VALID")
                    .is_some()
                {
                    "IF_CONSTRAINT~IS_VALID"
                } else {
                    "IS_VALID"
                };
                let has_data_object_param = self
                    .resolve_method(&dyn_cls, &static_ref, is_valid_mname)
                    .and_then(|(dcls, rm)| {
                        self.program
                            .classes
                            .get(&dcls)
                            .and_then(|c| c.methods.get(&rm))
                    })
                    .is_some_and(|cm| {
                        cm.sig
                            .params
                            .iter()
                            .any(|p| p.name.eq_ignore_ascii_case("DATA_OBJECT"))
                    });
                let call_args = vec![HirCallArg {
                    name: has_data_object_param.then(|| "DATA_OBJECT".to_string()),
                    expr: HirExpr::Literal(act.clone()),
                    target_place: None,
                }];
                let valid_val = self.invoke_method(
                    Some(constraint_id),
                    &dyn_cls,
                    &static_ref,
                    is_valid_mname,
                    &call_args,
                    loc,
                )?;
                if !is_truthy(&valid_val) {
                    let desc_mname = if self
                        .resolve_method(&dyn_cls, &static_ref, "IF_CONSTRAINT~GET_DESCRIPTION")
                        .is_some()
                    {
                        Some("IF_CONSTRAINT~GET_DESCRIPTION")
                    } else if self
                        .resolve_method(&dyn_cls, &static_ref, "GET_DESCRIPTION")
                        .is_some()
                    {
                        Some("GET_DESCRIPTION")
                    } else {
                        None
                    };
                    let constraint_desc = desc_mname
                        .and_then(|dm| {
                            self.invoke_method(
                                Some(constraint_id),
                                &dyn_cls,
                                &static_ref,
                                dm,
                                &[],
                                loc,
                            )
                            .ok()
                        })
                        .map(|v| v.to_abap_string())
                        .filter(|s| !s.is_empty());
                    let act_s = act.to_abap_string();
                    let default_msg = match &constraint_desc {
                        Some(d) => format!("Constraint `{d}` failed for actual value `{act_s}`"),
                        None => format!("Constraint `{dyn_cls}` failed for actual value `{act_s}`"),
                    };
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or(default_msg),
                        constraint_desc.or(Some(dyn_cls)),
                        Some(act_s),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "ASSERT_SUBRC" => {
                let exp = evaled.get("EXP").and_then(|v| v.to_i64().ok()).unwrap_or(0) as i32;
                let act = evaled
                    .get("ACT")
                    .and_then(|v| v.to_i64().ok())
                    .map_or(self.sy.subrc, |v| v as i32);
                if act != exp {
                    return self.handle_unit_assert_failure(
                        quit,
                        msg_opt.unwrap_or_else(|| format!("Expected sy-subrc = {exp}, got {act}")),
                        Some(exp.to_string()),
                        Some(act.to_string()),
                        loc,
                    );
                }
                Ok(AbapValue::Bool(false))
            }
            "SKIP" => {
                let detail_opt = evaled.get("DETAIL").map(AbapValue::to_abap_string);
                let combined = match (msg_opt, detail_opt) {
                    (Some(m), Some(d)) if !d.is_empty() => Some(format!("{m}: {d}")),
                    (Some(m), _) => Some(m),
                    (None, Some(d)) if !d.is_empty() => Some(d),
                    _ => None,
                };
                Err(VmSignalKind::UnitSkipped {
                    message: combined,
                    loc: loc.clone(),
                }
                .into())
            }
            "FAIL" => self.handle_unit_assert_failure(
                quit,
                msg_opt.unwrap_or_else(|| "Explicit cl_abap_unit_assert=>fail( )".into()),
                None,
                None,
                loc,
            ),
            other => Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Unknown method `{other}` on `CL_ABAP_UNIT_ASSERT`"),
                loc,
            )),
        }
    }

    fn run_chunk(&mut self, chunk: &Chunk) -> Result<FlowOutcome, VmSignal> {
        let mut saved_slots: Vec<(u16, Option<AbapValue>)> = Vec::new();
        let res = self.run_chunk_inner(chunk, &mut saved_slots);
        if res.is_err()
            && !saved_slots.is_empty()
            && let Some(frame) = self.frames.last_mut()
        {
            for (slot, prev) in saved_slots.into_iter().rev() {
                if let Some(target) = frame.slots.get_mut(slot as usize) {
                    *target = prev;
                }
            }
        }
        res
    }

    fn run_chunk_inner(
        &mut self,
        chunk: &Chunk,
        saved_slots: &mut Vec<(u16, Option<AbapValue>)>,
    ) -> Result<FlowOutcome, VmSignal> {
        let mut stack: Vec<AbapValue> = Vec::with_capacity(16);
        let mut ip: usize = 0;

        while ip < chunk.code.len() {
            let loc = &chunk.locs[ip];
            if self.fuel_left == 0 {
                if let Some(frame) = self.frames.last_mut() {
                    frame.current_loc.clone_from(loc);
                }
                return self.consume_fuel(loc).map(|()| FlowOutcome::Normal);
            }
            self.fuel_left -= 1;

            if self.debug_recorder.is_some()
                && !matches!(
                    chunk.code[ip],
                    Op::EnterCountLoop
                        | Op::LeaveCountLoop
                        | Op::Pop
                        | Op::SaveSlot(_)
                        | Op::RestoreSlot(_)
                )
            {
                if let Some(frame) = self.frames.last_mut() {
                    frame.current_loc.clone_from(loc);
                }
                let is_bp = matches!(
                    &chunk.code[ip],
                    Op::ExecStmt(sidx) if matches!(chunk.stmts[*sidx as usize], HirStmtKind::BreakPoint)
                );
                self.record_debug_snapshot(loc, is_bp, is_bp);
            }

            match &chunk.code[ip] {
                Op::LoadConst(cidx) => {
                    stack.push(chunk.constants[*cidx as usize].clone());
                    ip += 1;
                }
                Op::LoadSlot(slot) => {
                    let sidx = *slot as usize;
                    let frame = self.frames.last().unwrap();
                    if let Some(val) = frame.slots.get(sidx).and_then(Option::as_ref) {
                        stack.push(val.clone());
                    } else {
                        let name = frame.slot_names[sidx].clone();
                        let val = self.read_var_upper(&name, loc)?;
                        stack.push(val);
                    }
                    ip += 1;
                }
                Op::LoadVar(nidx) => {
                    let val = self.read_var_upper(&chunk.names[*nidx as usize], loc)?;
                    stack.push(val);
                    ip += 1;
                }
                Op::LoadSyField(sf) => {
                    stack.push(self.sy.get_known_field(*sf));
                    ip += 1;
                }
                Op::LoadField(fidx) => {
                    let field = &chunk.names[*fidx as usize];
                    let bval = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let val = self.extract_field_owned(bval, field, loc)?;
                    stack.push(val);
                    ip += 1;
                }
                Op::LoadSlotField { slot, field_idx } => {
                    let sidx = *slot as usize;
                    let field = &chunk.names[*field_idx as usize];
                    let fast_val = {
                        let frame = self.frames.last().unwrap();
                        match frame.slots.get(sidx).and_then(Option::as_ref) {
                            Some(AbapValue::Struct(s)) => s.get(field).cloned(),
                            _ => None,
                        }
                    };
                    let val = match fast_val {
                        Some(v) => v,
                        None => {
                            let bval = {
                                let frame = self.frames.last().unwrap();
                                if let Some(v) = frame.slots.get(sidx).and_then(Option::as_ref) {
                                    v.clone()
                                } else {
                                    let name = frame.slot_names[sidx].clone();
                                    self.read_var_upper(&name, loc)?
                                }
                            };
                            self.extract_field_owned(bval, field, loc)?
                        }
                    };
                    stack.push(val);
                    ip += 1;
                }
                Op::EvalExpr(eidx) => {
                    let val = self.eval_expr(&chunk.exprs[*eidx as usize], None, loc)?;
                    stack.push(val);
                    ip += 1;
                }
                Op::Pop => {
                    let _ = stack.pop();
                    ip += 1;
                }
                Op::DeclareLocalSlot {
                    slot,
                    ty_idx,
                    has_init,
                    is_static_local,
                    ..
                } => {
                    let raw_ty = &chunk.types[*ty_idx as usize];
                    let resolved_ty = self.resolve_runtime_type(raw_ty);
                    let init_val = if *has_init {
                        let raw = stack
                            .pop()
                            .unwrap_or_else(|| AbapValue::initial_for(&resolved_ty));
                        if resolved_ty == AbapType::Any {
                            raw
                        } else {
                            raw.convert_to(&resolved_ty)
                                .map_err(|e| self.raise_value_error(e, loc))?
                        }
                    } else {
                        AbapValue::initial_for(&resolved_ty)
                    };
                    let val = if *is_static_local {
                        let (scope_key, var_name) = {
                            let f = self.frames.last().unwrap();
                            (
                                format!("__STATIC::{}::{}", f.class_name, f.method_name),
                                f.slot_names[*slot as usize].clone(),
                            )
                        };
                        self.frames
                            .last_mut()
                            .unwrap()
                            .static_locals
                            .insert(var_name.clone());
                        self.static_attrs
                            .entry((scope_key, var_name))
                            .or_insert(init_val)
                            .clone()
                    } else {
                        init_val
                    };
                    let frame = self.frames.last_mut().unwrap();
                    frame.slots[*slot as usize] = Some(val);
                    if matches!(
                        resolved_ty,
                        AbapType::Int1 | AbapType::Int2 | AbapType::Hex(_)
                    ) {
                        frame.slot_types[*slot as usize] = Some(resolved_ty);
                    }
                    ip += 1;
                }
                Op::DeclareFs { name_idx, ty_idx } => {
                    let name = &chunk.names[*name_idx as usize];
                    let resolved_ty = self.resolve_runtime_type(&chunk.types[*ty_idx as usize]);
                    let frame = self.frames.last_mut().unwrap();
                    frame
                        .field_symbols
                        .insert(name.clone(), FsBinding::Unassigned);
                    if resolved_ty != AbapType::Any {
                        frame.field_symbol_types.insert(name.clone(), resolved_ty);
                    }
                    ip += 1;
                }
                Op::StoreSlot {
                    slot,
                    op,
                    inline_decl,
                } => {
                    let val = stack.pop().unwrap_or(AbapValue::Int4(0));
                    self.store_slot(*slot, *op, *inline_decl, val, loc)?;
                    ip += 1;
                }
                Op::StoreSlotField {
                    slot,
                    field_idx,
                    op,
                } => {
                    let val = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let field = &chunk.names[*field_idx as usize];
                    self.store_slot_field(*slot, field, *op, val, loc)?;
                    ip += 1;
                }
                Op::ClearSlot(slot) => {
                    let sidx = *slot as usize;
                    if let Some(existing) = self.frames.last_mut().unwrap().slots[sidx].as_mut() {
                        existing.clear();
                    } else {
                        let name = self.frames.last().unwrap().slot_names[sidx].clone();
                        self.clear_place(
                            &HirPlace::Ident {
                                name,
                                inline_decl: false,
                                is_final: false,
                            },
                            loc,
                        )?;
                    }
                    ip += 1;
                }
                Op::StorePlace { place_idx, op } => {
                    let val = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let place = &chunk.places[*place_idx as usize];
                    self.write_place(place, *op, val, loc)?;
                    ip += 1;
                }
                Op::ClearPlace(place_idx) => {
                    let place = &chunk.places[*place_idx as usize];
                    self.clear_place(place, loc)?;
                    ip += 1;
                }
                Op::AssignFs {
                    fs_name_idx,
                    place_idx,
                } => {
                    let fs_name = &chunk.names[*fs_name_idx as usize];
                    let place = &chunk.places[*place_idx as usize];
                    let binding = self.bind_fs_to_place(place, loc);
                    if !matches!(binding, FsBinding::Unassigned)
                        && let Some(fs_ty) = self
                            .frames
                            .last()
                            .and_then(|f| f.field_symbol_types.get(fs_name).cloned())
                        && let Ok(target_val) = self.read_place(place, loc)
                        && let Err(e) = target_val.convert_to(&fs_ty)
                    {
                        return Err(self.raise_value_error(e, loc));
                    }
                    let assigned = !matches!(binding, FsBinding::Unassigned);
                    self.frames
                        .last_mut()
                        .unwrap()
                        .field_symbols
                        .insert(fs_name.clone(), binding);
                    self.sy.subrc = if assigned { 0 } else { 4 };
                    ip += 1;
                }
                Op::UnassignFs(fs_name_idx) => {
                    let fs_name = &chunk.names[*fs_name_idx as usize];
                    self.frames
                        .last_mut()
                        .unwrap()
                        .field_symbols
                        .insert(fs_name.clone(), FsBinding::Unassigned);
                    ip += 1;
                }
                Op::Binary(op) => {
                    let rhs = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let lhs = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let res = self.eval_binary(*op, &lhs, &rhs, loc)?;
                    stack.push(res);
                    ip += 1;
                }
                Op::Unary(op) => {
                    let v = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let res = self.eval_unary(*op, &v, loc)?;
                    stack.push(res);
                    ip += 1;
                }
                Op::ToBool => {
                    let v = stack.pop().unwrap_or(AbapValue::Bool(false));
                    stack.push(AbapValue::Bool(is_truthy(&v)));
                    ip += 1;
                }
                Op::IsInitial { negated } => {
                    let v = stack.pop().unwrap_or(AbapValue::Int4(0));
                    stack.push(AbapValue::Bool(v.is_initial() ^ *negated));
                    ip += 1;
                }
                Op::IsBound { negated } => {
                    let v = stack.pop().unwrap_or(AbapValue::Int4(0));
                    stack.push(AbapValue::Bool(v.is_bound() ^ *negated));
                    ip += 1;
                }
                Op::IsAssigned {
                    fs_name_idx,
                    negated,
                } => {
                    let fs_name = &chunk.names[*fs_name_idx as usize];
                    let assigned = self
                        .frames
                        .last()
                        .and_then(|f| f.field_symbols.get(fs_name))
                        .is_some_and(|b| !matches!(b, FsBinding::Unassigned));
                    stack.push(AbapValue::Bool(assigned ^ *negated));
                    ip += 1;
                }
                Op::Between { negated } => {
                    let hv = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let lv = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let v = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let inside = v.abap_cmp(&lv).is_ge() && v.abap_cmp(&hv).is_le();
                    stack.push(AbapValue::Bool(inside ^ *negated));
                    ip += 1;
                }
                Op::ConvertTo(ty_idx) => {
                    let v = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let raw_ty = &chunk.types[*ty_idx as usize];
                    let coerced = match (&v, raw_ty) {
                        (AbapValue::Int4(_), AbapType::Int4)
                        | (AbapValue::Int8(_), AbapType::Int8)
                        | (AbapValue::Float(_), AbapType::Float)
                        | (AbapValue::Bool(_), AbapType::Bool)
                        | (AbapValue::Str(_), AbapType::String)
                        | (AbapValue::Date(_), AbapType::Date)
                        | (AbapValue::Time(_), AbapType::Time) => v,
                        (AbapValue::Int4(n), AbapType::Int8) => AbapValue::Int8(i64::from(*n)),
                        _ => {
                            let resolved = self.resolve_runtime_type(raw_ty);
                            v.convert_to(&resolved)
                                .map_err(|e| self.raise_value_error(e, loc))?
                        }
                    };
                    stack.push(coerced);
                    ip += 1;
                }
                Op::LoadInitial(ty_idx) => {
                    let resolved = self.resolve_runtime_type(&chunk.types[*ty_idx as usize]);
                    stack.push(AbapValue::initial_for(&resolved));
                    ip += 1;
                }
                Op::CallBuiltin(bidx) => {
                    let desc = &chunk.builtins[*bidx as usize];
                    let argc = desc.arg_names.len();
                    let base = stack.len().saturating_sub(argc);
                    let res = eval_pure_builtin_parts(
                        &desc.name,
                        &desc.arg_names,
                        &stack[base..],
                        &self.sy,
                    )
                    .map_err(|msg| self.raise_system_exception("CX_SY_DYN_CALL_ERROR", msg, loc))?;
                    stack.truncate(base);
                    stack.push(res);
                    ip += 1;
                }
                Op::FormatTemplate(tidx) => {
                    let desc = &chunk.templates[*tidx as usize];
                    let base = stack.len().saturating_sub(desc.embed_count);
                    let embeds = &stack[base..];
                    let mut out = String::with_capacity(desc.static_len + desc.embed_count * 12);
                    let mut ei = 0usize;
                    for seg in &desc.segments {
                        match seg {
                            TemplateSegment::Text(t) => out.push_str(t),
                            TemplateSegment::Embed {
                                width,
                                align,
                                pad,
                                case,
                                date,
                                time,
                                timestamp,
                                number,
                                xsd,
                                has_country,
                            } => {
                                let raw_val = &embeds[ei];
                                ei += 1;
                                let country_val = if *has_country {
                                    let c = embeds[ei].to_abap_string().trim().to_ascii_uppercase();
                                    ei += 1;
                                    Some(c)
                                } else {
                                    None
                                };
                                append_formatted_embed(
                                    &mut out,
                                    raw_val,
                                    *width,
                                    *align,
                                    *pad,
                                    *case,
                                    *date,
                                    *time,
                                    *timestamp,
                                    *number,
                                    *xsd,
                                    country_val.as_deref(),
                                    &self.sy.langu,
                                );
                            }
                        }
                    }
                    stack.truncate(base);
                    stack.push(AbapValue::Str(Rc::from(out)));
                    ip += 1;
                }
                Op::TableLookupIndex {
                    optional,
                    miss_jump,
                } => {
                    let idx_val = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let tval = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let AbapValue::Table(rc_tab) = tval else {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "Table expression base is not an internal table",
                            loc,
                        ));
                    };
                    let idx = idx_val
                        .to_i64()
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    if let Some(row) = rc_tab.get_1based(idx) {
                        stack.push(row.clone());
                        ip += 1;
                    } else if let Some(target) = miss_jump {
                        ip = *target as usize;
                    } else if *optional {
                        stack.push(AbapValue::initial_for(&rc_tab.ty.row_type));
                        ip += 1;
                    } else {
                        return Err(self.raise_system_exception(
                            "CX_SY_ITAB_LINE_NOT_FOUND",
                            "Table expression row not found",
                            loc,
                        ));
                    }
                }
                Op::TableLookupKeys {
                    desc_idx,
                    miss_jump,
                } => {
                    let desc = &chunk.table_lookups[*desc_idx as usize];
                    let klen = desc.keys.len();
                    let kbase = stack.len().saturating_sub(klen);
                    let t_idx = kbase.saturating_sub(1);
                    let found_or_miss = {
                        let AbapValue::Table(rc_tab) = &stack[t_idx] else {
                            return Err(self.raise_system_exception(
                                "CX_SY_MOVE_CAST_ERROR",
                                "Table expression base is not an internal table",
                                loc,
                            ));
                        };
                        if let Some((_, row)) =
                            rc_tab.find_by_key_slices(&desc.keys, &stack[kbase..])
                        {
                            Ok(Some(row.clone()))
                        } else if miss_jump.is_some() {
                            Ok(None)
                        } else if desc.optional {
                            Ok(Some(AbapValue::initial_for(&rc_tab.ty.row_type)))
                        } else {
                            Err(())
                        }
                    };
                    stack.truncate(t_idx);
                    match found_or_miss {
                        Ok(Some(row)) => {
                            stack.push(row);
                            ip += 1;
                        }
                        Ok(None) => {
                            ip = miss_jump.unwrap() as usize;
                        }
                        Err(()) => {
                            return Err(self.raise_system_exception(
                                "CX_SY_ITAB_LINE_NOT_FOUND",
                                "Table expression row not found",
                                loc,
                            ));
                        }
                    }
                }
                Op::SaveSlot(slot) => {
                    let prev = self.frames.last().unwrap().slots[*slot as usize].clone();
                    saved_slots.push((*slot, prev));
                    ip += 1;
                }
                Op::RestoreSlot(slot) => {
                    if let Some((saved_slot, prev)) = saved_slots.pop() {
                        debug_assert_eq!(saved_slot, *slot);
                        self.frames.last_mut().unwrap().slots[saved_slot as usize] = prev;
                    }
                    ip += 1;
                }
                Op::NewTable(ty_idx) => {
                    let resolved = self.resolve_runtime_type(&chunk.types[*ty_idx as usize]);
                    let AbapType::Table(tt) = resolved else {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "Expected internal table type",
                            loc,
                        ));
                    };
                    stack.push(AbapValue::Table(Rc::new(ItabData::new(tt))));
                    ip += 1;
                }
                Op::MakeStruct(didx) => {
                    let desc = &chunk.struct_builds[*didx as usize];
                    let AbapType::Struct(st) = &chunk.types[desc.ty_idx as usize] else {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "Expected structure type",
                            loc,
                        ));
                    };
                    let base = stack.len().saturating_sub(desc.field_indices.len());
                    let mut fields: Vec<AbapValue> = st
                        .fields
                        .iter()
                        .map(|f| AbapValue::initial_for(&f.ty))
                        .collect();
                    for (val_offset, &fidx) in desc.field_indices.iter().enumerate() {
                        let raw =
                            std::mem::replace(&mut stack[base + val_offset], AbapValue::Int4(0));
                        let fty = &st.fields[fidx].ty;
                        fields[fidx] =
                            convert_fast(raw, fty).map_err(|e| self.raise_value_error(e, loc))?;
                    }
                    stack.truncate(base);
                    stack.push(AbapValue::Struct(Box::new(StructValue {
                        ty: Rc::clone(st),
                        fields,
                    })));
                    ip += 1;
                }
                Op::TableAppendSlot { tab_slot, set_sy } => {
                    let new_row = stack.pop().unwrap_or(AbapValue::Int4(0));
                    let sidx = *tab_slot as usize;
                    let strict_append = *set_sy;
                    let tabix_res: Result<usize, Result<ItabAppendError, ()>> = {
                        let frame = self.frames.last_mut().unwrap();
                        if let Some(AbapValue::Table(rc_tab)) = frame.slots[sidx].as_mut() {
                            let tab_mut = Rc::make_mut(rc_tab);
                            if let AbapValue::Table(src_lines) = &new_row
                                && !matches!(tab_mut.ty.row_type, AbapType::Table(_))
                            {
                                let mut last_idx = tab_mut.len();
                                let mut err = None;
                                for r in &src_lines.rows {
                                    let step = if strict_append {
                                        tab_mut.append_checked(r.clone())
                                    } else {
                                        tab_mut.append(r.clone()).map_err(ItabAppendError::Value)
                                    };
                                    match step {
                                        Ok(ti) => last_idx = ti,
                                        Err(e) => {
                                            err = Some(e);
                                            break;
                                        }
                                    }
                                }
                                match err {
                                    Some(e) => Err(Ok(e)),
                                    None => Ok(last_idx),
                                }
                            } else if strict_append {
                                tab_mut.append_checked(new_row).map_err(Ok)
                            } else {
                                tab_mut
                                    .append(new_row)
                                    .map_err(|e| Ok(ItabAppendError::Value(e)))
                            }
                        } else {
                            Err(Err(()))
                        }
                    };
                    match tabix_res {
                        Ok(tabix) => {
                            if *set_sy {
                                self.sy.tabix = tabix as i32;
                                self.sy.subrc = 0;
                            }
                        }
                        Err(Ok(e)) => return Err(self.raise_itab_append_error(e, loc)),
                        Err(Err(())) => {
                            return Err(self.raise_system_exception(
                                "CX_SY_MOVE_CAST_ERROR",
                                "APPEND target is not an internal table",
                                loc,
                            ));
                        }
                    }
                    ip += 1;
                }
                Op::TableIterNext {
                    tab_slot,
                    idx_slot,
                    row_slot,
                    index_into_slot,
                    end_target,
                } => {
                    if self.fuel_left == 0 {
                        if let Some(frame) = self.frames.last_mut() {
                            frame.current_loc.clone_from(loc);
                        }
                        return self.consume_fuel(loc).map(|()| FlowOutcome::Normal);
                    }
                    self.fuel_left -= 1;

                    let frame = self.frames.last_mut().unwrap();
                    let cur_idx = match frame.slots[*idx_slot as usize] {
                        Some(AbapValue::Int8(n)) => n as usize,
                        Some(AbapValue::Int4(n)) => n as usize,
                        _ => 0,
                    };
                    let next_row = match frame.slots[*tab_slot as usize].as_ref() {
                        Some(AbapValue::Table(rc_tab)) => Ok(rc_tab.rows.get(cur_idx).cloned()),
                        _ => Err(()),
                    };
                    match next_row {
                        Ok(Some(row)) => {
                            frame.slots[*idx_slot as usize] =
                                Some(AbapValue::Int8((cur_idx + 1) as i64));
                            frame.slots[*row_slot as usize] = Some(row);
                            if let Some(is) = index_into_slot {
                                frame.slots[*is as usize] =
                                    Some(AbapValue::Int4((cur_idx + 1) as i32));
                            }
                            ip += 1;
                        }
                        Ok(None) => {
                            ip = *end_target as usize;
                        }
                        Err(()) => {
                            return Err(self.raise_system_exception(
                                "CX_SY_MOVE_CAST_ERROR",
                                "FOR ... IN requires an internal table",
                                loc,
                            ));
                        }
                    }
                }
                Op::CheckRowWhere {
                    row_slot,
                    cond_expr_idx,
                    skip_target,
                } => {
                    let row = self.frames.last().unwrap().slots[*row_slot as usize]
                        .clone()
                        .unwrap_or(AbapValue::Int4(0));
                    if self.eval_row_where_cond(&row, &chunk.exprs[*cond_expr_idx as usize], loc)? {
                        ip += 1;
                    } else {
                        ip = *skip_target as usize;
                    }
                }
                Op::Jump(target) => {
                    ip = *target as usize;
                }
                Op::JumpIfFalse(target) => {
                    let cond = stack.pop().unwrap_or(AbapValue::Bool(false));
                    if !is_truthy(&cond) {
                        ip = *target as usize;
                    } else {
                        ip += 1;
                    }
                }
                Op::JumpIfTrue(target) => {
                    let cond = stack.pop().unwrap_or(AbapValue::Bool(false));
                    if is_truthy(&cond) {
                        ip = *target as usize;
                    } else {
                        ip += 1;
                    }
                }
                Op::EnterCountLoop => {
                    let prev = self.sy.index;
                    self.frames.last_mut().unwrap().saved_sy_index.push(prev);
                    self.sy.index = 0;
                    ip += 1;
                }
                Op::LeaveCountLoop => {
                    let restored = self
                        .frames
                        .last_mut()
                        .unwrap()
                        .saved_sy_index
                        .pop()
                        .unwrap_or(0);
                    self.sy.index = restored;
                    ip += 1;
                }
                Op::LoopTick { bump_sy_index } => {
                    if self.fuel_left == 0 {
                        if let Some(frame) = self.frames.last_mut() {
                            frame.current_loc.clone_from(loc);
                        }
                        return self.consume_fuel(loc).map(|()| FlowOutcome::Normal);
                    }
                    self.fuel_left -= 1;
                    if *bump_sy_index {
                        self.sy.index = self.sy.index.saturating_add(1);
                    }
                    ip += 1;
                }
                Op::Return { has_val } => {
                    let v = if *has_val { stack.pop() } else { None };
                    return Ok(FlowOutcome::MethodReturn(v));
                }
                Op::ExecTry(tidx) => {
                    let outcome = self.exec_try(&chunk.tries[*tidx as usize])?;
                    if !matches!(outcome, FlowOutcome::Normal) {
                        return Ok(outcome);
                    }
                    ip += 1;
                }
                Op::ExecLoopAt(lidx) => {
                    let outcome = self.exec_loop_at(&chunk.loops[*lidx as usize], loc)?;
                    if matches!(
                        outcome,
                        FlowOutcome::MethodReturn(_) | FlowOutcome::Retry | FlowOutcome::Resume
                    ) {
                        return Ok(outcome);
                    }
                    ip += 1;
                }
                Op::CheckAtBreak(kind) => {
                    let matched = self.eval_at_break(kind);
                    stack.push(AbapValue::Bool(matched));
                    ip += 1;
                }
                Op::ExecSelect(sidx) => {
                    let outcome = self.exec_select(&chunk.selects[*sidx as usize], loc)?;
                    if matches!(outcome, FlowOutcome::MethodReturn(_)) {
                        return Ok(outcome);
                    }
                    ip += 1;
                }
                Op::ExecTestSeam(tidx) => {
                    let desc = &chunk.test_seams[*tidx as usize];
                    let outcome = if self.in_unit_test
                        && let Some(inj) = self.active_test_injections.get(&desc.name).cloned()
                    {
                        self.run_chunk(&inj)?
                    } else {
                        self.run_chunk(&desc.default_body)?
                    };
                    if !matches!(outcome, FlowOutcome::Normal) {
                        return Ok(outcome);
                    }
                    ip += 1;
                }
                Op::RegisterTestInjection(iidx) => {
                    let desc = &chunk.test_injections[*iidx as usize];
                    self.active_test_injections
                        .insert(desc.name.clone(), desc.body.clone());
                    ip += 1;
                }
                Op::ExecStmt(sidx) => {
                    let outcome = self.exec_high_stmt(&chunk.stmts[*sidx as usize], loc)?;
                    if !matches!(outcome, FlowOutcome::Normal) {
                        return Ok(outcome);
                    }
                    ip += 1;
                }
            }
        }

        // Record post-method snapshot at depth 1 (`if_oo_adt_classrun~main` or `FOR TESTING`)
        // so the debugger shows final variable & console state after the last statement runs!
        if self.debug_recorder.is_some()
            && self.frames.len() == 1
            && let Some(last_loc) = chunk.locs.last()
        {
            if let Some(frame) = self.frames.last_mut() {
                frame.current_loc.clone_from(last_loc);
            }
            self.record_debug_snapshot(last_loc, false, true);
        }

        Ok(FlowOutcome::Normal)
    }

    fn find_struct_group(
        &self,
        st: &StructType,
        field: &str,
    ) -> Option<&abap_cloud_hir::StructGroup> {
        let sname = st.name.as_deref()?;
        let cur_cls = self.frames.last().map(|f| f.class_name.as_str());
        let groups = cur_cls
            .and_then(|cls| self.program.struct_groups.get(&format!("{cls}=>{sname}")))
            .or_else(|| self.program.struct_groups.get(sname))?;
        groups.iter().find(|g| g.name.eq_ignore_ascii_case(field))
    }

    fn read_struct_group(&self, sv: &StructValue, field: &str) -> Option<AbapValue> {
        let grp = self.find_struct_group(&sv.ty, field)?;
        let end = grp.start_idx.saturating_add(grp.ty.fields.len());
        if end > sv.fields.len() {
            return None;
        }
        Some(AbapValue::Struct(Box::new(StructValue {
            ty: Rc::clone(&grp.ty),
            fields: sv.fields[grp.start_idx..end].to_vec(),
        })))
    }

    fn write_struct_group(
        &self,
        sv: &mut StructValue,
        field: &str,
        val: AbapValue,
    ) -> Result<bool, ValueError> {
        let Some(grp) = self.find_struct_group(&sv.ty, field) else {
            return Ok(false);
        };
        let end = grp.start_idx.saturating_add(grp.ty.fields.len());
        if end > sv.fields.len() {
            return Ok(false);
        }
        let target_ty = AbapType::Struct(Rc::clone(&grp.ty));
        let coerced = val.convert_to(&target_ty)?;
        if let AbapValue::Struct(sub) = coerced {
            for (offset, fval) in sub.fields.into_iter().enumerate() {
                if grp.start_idx + offset < sv.fields.len() {
                    let slot_ty = sv.fields[grp.start_idx + offset].abap_type();
                    sv.fields[grp.start_idx + offset] = fval.convert_to(&slot_ty)?;
                }
            }
        }
        Ok(true)
    }

    fn extract_field_owned(
        &mut self,
        bval: AbapValue,
        field: &str,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match bval {
            AbapValue::Struct(mut s) => {
                if let Some(idx) = s.ty.field_index(field) {
                    Ok(std::mem::replace(&mut s.fields[idx], AbapValue::Int4(0)))
                } else if let Some(gv) = self.read_struct_group(&s, field) {
                    Ok(gv)
                } else {
                    Err(self.raise_system_exception(
                        "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                        format!("Unknown structure component `{field}`"),
                        loc,
                    ))
                }
            }
            AbapValue::ObjRef {
                class_name: ref_cls,
                target: Some(id),
            } => self.read_obj_attr(id, &ref_cls, field, loc),
            AbapValue::ObjRef { target: None, .. } => Err(self.raise_system_exception(
                "CX_SY_REF_IS_INITIAL",
                format!("Dereferencing initial reference on `->{field}`"),
                loc,
            )),
            AbapValue::DataRef {
                target: Some(id), ..
            } => {
                let inner_val = self.read_data_ref(id);
                if field == "*" {
                    Ok(inner_val)
                } else if let Some(fv) = inner_val.field(field).cloned() {
                    Ok(fv)
                } else if let AbapValue::Struct(s) = &inner_val
                    && let Some(gv) = self.read_struct_group(s, field)
                {
                    Ok(gv)
                } else {
                    Err(self.raise_system_exception(
                        "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                        format!("Unknown data reference component `{field}`"),
                        loc,
                    ))
                }
            }
            AbapValue::DataRef { target: None, .. } => Err(self.raise_system_exception(
                "CX_SY_REF_IS_INITIAL",
                format!("Dereferencing initial data reference on `->{field}`"),
                loc,
            )),
            _ => Err(self.raise_system_exception(
                "CX_SY_MOVE_CAST_ERROR",
                format!("Cannot access component `{field}` on scalar value"),
                loc,
            )),
        }
    }

    fn store_slot(
        &mut self,
        slot: u16,
        op: AssignOp,
        inline_decl: bool,
        rhs: AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let sidx = slot as usize;
        if inline_decl && op == AssignOp::Assign {
            self.frames.last_mut().unwrap().slots[sidx] = Some(rhs);
            return Ok(());
        }

        // Enforce narrow/fixed declared types (`Int1`, `Int2`, `Hex(n)`) on slot writes!
        if op == AssignOp::Assign
            && let Some(narrow_ty) = self
                .frames
                .last()
                .and_then(|f| f.slot_types.get(sidx))
                .and_then(Option::as_ref)
                .cloned()
        {
            let coerced = rhs
                .convert_to(&narrow_ty)
                .map_err(|e| self.raise_value_error(e, loc))?;
            self.frames.last_mut().unwrap().slots[sidx] = Some(coerced);
            return Ok(());
        }

        // Fast-path compound integer assignment directly in-place!
        if op != AssignOp::Assign {
            let has_narrow = self
                .frames
                .last()
                .and_then(|f| f.slot_types.get(sidx))
                .is_some_and(Option::is_some);
            if !has_narrow
                && let Some(existing) = self.frames.last_mut().unwrap().slots[sidx].as_mut()
            {
                match (op, &mut *existing, &rhs) {
                    (AssignOp::AddAssign, AbapValue::Int4(a), AbapValue::Int4(b)) => {
                        if let Some(sum) = a.checked_add(*b) {
                            *a = sum;
                            return Ok(());
                        }
                    }
                    (AssignOp::SubAssign, AbapValue::Int4(a), AbapValue::Int4(b)) => {
                        if let Some(diff) = a.checked_sub(*b) {
                            *a = diff;
                            return Ok(());
                        }
                    }
                    (AssignOp::MulAssign, AbapValue::Int4(a), AbapValue::Int4(b)) => {
                        if let Some(prod) = a.checked_mul(*b) {
                            *a = prod;
                            return Ok(());
                        }
                    }
                    (AssignOp::AddAssign, AbapValue::Int8(a), AbapValue::Int8(b)) => {
                        if let Some(sum) = a.checked_add(*b) {
                            *a = sum;
                            return Ok(());
                        }
                    }
                    (AssignOp::AddAssign, AbapValue::Int8(a), AbapValue::Int4(b)) => {
                        if let Some(sum) = a.checked_add(i64::from(*b)) {
                            *a = sum;
                            return Ok(());
                        }
                    }
                    (AssignOp::SubAssign, AbapValue::Int8(a), AbapValue::Int8(b)) => {
                        if let Some(diff) = a.checked_sub(*b) {
                            *a = diff;
                            return Ok(());
                        }
                    }
                    (AssignOp::SubAssign, AbapValue::Int8(a), AbapValue::Int4(b)) => {
                        if let Some(diff) = a.checked_sub(i64::from(*b)) {
                            *a = diff;
                            return Ok(());
                        }
                    }
                    (AssignOp::MulAssign, AbapValue::Int8(a), AbapValue::Int8(b)) => {
                        if let Some(prod) = a.checked_mul(*b) {
                            *a = prod;
                            return Ok(());
                        }
                    }
                    (AssignOp::MulAssign, AbapValue::Int8(a), AbapValue::Int4(b)) => {
                        if let Some(prod) = a.checked_mul(i64::from(*b)) {
                            *a = prod;
                            return Ok(());
                        }
                    }
                    _ => {}
                }
            }
            let cur = {
                let frame = self.frames.last().unwrap();
                if let Some(v) = frame.slots[sidx].as_ref() {
                    v.clone()
                } else {
                    let name = frame.slot_names[sidx].clone();
                    self.read_var_upper(&name, loc)?
                }
            };
            let bin = match op {
                AssignOp::AddAssign => BinOp::Add,
                AssignOp::SubAssign => BinOp::Sub,
                AssignOp::MulAssign => BinOp::Mul,
                AssignOp::DivAssign => BinOp::Div,
                AssignOp::ConcatAssign => BinOp::Concat,
                AssignOp::Assign => unreachable!(),
            };
            let combined = self.eval_binary(bin, &cur, &rhs, loc)?;
            return self.store_slot(slot, AssignOp::Assign, inline_decl, combined, loc);
        }

        // Fast-path plain assignment into an already-active local slot
        if let Some(existing) = self.frames.last_mut().unwrap().slots[sidx].as_mut() {
            match (&mut *existing, rhs) {
                (AbapValue::Int4(d), AbapValue::Int4(v)) => {
                    *d = v;
                    return Ok(());
                }
                (AbapValue::Int8(d), AbapValue::Int8(v)) => {
                    *d = v;
                    return Ok(());
                }
                (AbapValue::Int8(d), AbapValue::Int4(v)) => {
                    *d = i64::from(v);
                    return Ok(());
                }
                (AbapValue::Float(d), AbapValue::Float(v)) => {
                    *d = v;
                    return Ok(());
                }
                (AbapValue::Bool(d), AbapValue::Bool(v)) => {
                    *d = v;
                    return Ok(());
                }
                (AbapValue::Str(d), AbapValue::Str(v)) => {
                    *d = v;
                    return Ok(());
                }
                (AbapValue::Date(d), AbapValue::Date(v)) => {
                    *d = v;
                    return Ok(());
                }
                (AbapValue::Time(d), AbapValue::Time(v)) => {
                    *d = v;
                    return Ok(());
                }
                (AbapValue::XString(d), AbapValue::XString(v)) => {
                    *d = v;
                    return Ok(());
                }
                (AbapValue::Packed(d), AbapValue::Packed(v))
                    if d.len == v.len && d.decimals == v.decimals =>
                {
                    *d = v;
                    return Ok(());
                }
                (AbapValue::Struct(d), AbapValue::Struct(v)) if Rc::ptr_eq(&d.ty, &v.ty) => {
                    *d = v;
                    return Ok(());
                }
                (existing_ref, val) => {
                    let target_ty = existing_ref.abap_type();
                    let coerced = val
                        .convert_to(&target_ty)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    self.frames.last_mut().unwrap().slots[sidx] = Some(coerced);
                    return Ok(());
                }
            }
        }

        // Slot not active yet -> fall back to full `write_place_direct` (checks `me` attr, static attr, or creates local)
        let name = self.frames.last().unwrap().slot_names[sidx].clone();
        self.write_place_direct(
            &HirPlace::Ident {
                name,
                inline_decl,
                is_final: false,
            },
            rhs,
            loc,
        )
    }

    fn store_slot_field(
        &mut self,
        slot: u16,
        field: &str,
        op: AssignOp,
        rhs: AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let sidx = slot as usize;
        // Fast path: active local slot holds a `StructValue` with a direct field
        let is_direct_struct_field = matches!(
            self.frames.last().unwrap().slots[sidx].as_ref(),
            Some(AbapValue::Struct(sv)) if sv.ty.field_index(field).is_some()
        );
        if is_direct_struct_field {
            let final_val = if op == AssignOp::Assign {
                rhs
            } else {
                let cur = {
                    let Some(AbapValue::Struct(sv)) =
                        self.frames.last().unwrap().slots[sidx].as_ref()
                    else {
                        unreachable!()
                    };
                    sv.get(field).cloned().ok_or_else(|| {
                        self.raise_system_exception(
                            "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                            format!("Unknown structure field `{field}`"),
                            loc,
                        )
                    })?
                };
                let bin = match op {
                    AssignOp::AddAssign => BinOp::Add,
                    AssignOp::SubAssign => BinOp::Sub,
                    AssignOp::MulAssign => BinOp::Mul,
                    AssignOp::DivAssign => BinOp::Div,
                    AssignOp::ConcatAssign => BinOp::Concat,
                    AssignOp::Assign => unreachable!(),
                };
                self.eval_binary(bin, &cur, &rhs, loc)?
            };

            let res: Result<(), Result<ValueError, ()>> = {
                let Some(AbapValue::Struct(sv)) =
                    self.frames.last_mut().unwrap().slots[sidx].as_mut()
                else {
                    unreachable!()
                };
                if let Some(fidx) = sv.ty.field_index(field) {
                    let fslot = &mut sv.fields[fidx];
                    match (&mut *fslot, final_val) {
                        (AbapValue::Int4(d), AbapValue::Int4(v)) => *d = v,
                        (AbapValue::Int8(d), AbapValue::Int8(v)) => *d = v,
                        (AbapValue::Int8(d), AbapValue::Int4(v)) => *d = i64::from(v),
                        (AbapValue::Float(d), AbapValue::Float(v)) => *d = v,
                        (AbapValue::Bool(d), AbapValue::Bool(v)) => *d = v,
                        (AbapValue::Str(d), AbapValue::Str(v)) => *d = v,
                        (AbapValue::Date(d), AbapValue::Date(v)) => *d = v,
                        (AbapValue::Time(d), AbapValue::Time(v)) => *d = v,
                        (existing_ref, val) => {
                            let fty = existing_ref.abap_type();
                            match val.convert_to(&fty) {
                                Ok(coerced) => *existing_ref = coerced,
                                Err(e) => return Err(self.raise_value_error(e, loc)),
                            }
                        }
                    }
                    if sv.ty.fields.iter().any(|f| f.name.starts_with('%')) {
                        sync_rap_struct_groups(sv, field);
                    }
                    Ok(())
                } else {
                    Err(Err(()))
                }
            };
            return match res {
                Ok(()) => Ok(()),
                Err(Ok(e)) => Err(self.raise_value_error(e, loc)),
                Err(Err(())) => Err(self.raise_system_exception(
                    "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                    format!("Unknown structure field `{field}`"),
                    loc,
                )),
            };
        }

        // Fallback if slot is `None` (e.g. instance/static attr) or non-struct
        let name = self.frames.last().unwrap().slot_names[sidx].clone();
        self.write_place(
            &HirPlace::Field {
                base: Box::new(HirPlace::Ident {
                    name,
                    inline_decl: false,
                    is_final: false,
                }),
                field: field.to_string(),
            },
            op,
            rhs,
            loc,
        )
    }

    fn record_debug_snapshot(
        &mut self,
        loc: &SourceLoc,
        is_explicit_breakpoint: bool,
        force: bool,
    ) {
        let depth = self.frames.len();
        let should = self
            .debug_recorder
            .as_mut()
            .is_some_and(|r| r.should_record(depth, loc, force));
        if !should {
            return;
        }

        let stack = self.capture_stack_trace();
        let heap_ref = &self.heap;
        let lookup_heap = |id: usize| -> Option<(String, Vec<(String, AbapValue)>)> {
            let obj = heap_ref.get(id)?;
            let mut pairs: Vec<(String, AbapValue)> = obj
                .attrs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            pairs.sort_by(|(a, _), (b, _)| a.cmp(b));
            Some((obj.class_name.clone(), pairs))
        };

        let mut variables = Vec::new();
        if let Some(frame) = self.frames.last() {
            let mut entries: Vec<(&str, &AbapValue)> = frame
                .iter_locals()
                .filter(|(k, _)| !k.starts_with("__") && *k != "OUT")
                .collect();
            entries.sort_by_key(|(a, _)| *a);

            for (name, val) in entries {
                variables.push((
                    name.to_ascii_lowercase(),
                    snapshot_abap_value(val, &lookup_heap, 0),
                ));
            }

            let mut fs_names: Vec<String> = frame.field_symbols.keys().cloned().collect();
            fs_names.sort();
            for fs_name in fs_names {
                if let Ok(resolved) = self.read_var(&fs_name, loc) {
                    variables.push((
                        fs_name.to_ascii_lowercase(),
                        snapshot_abap_value(&resolved, &lookup_heap, 0),
                    ));
                }
            }
        }

        let rap_events_snap: Vec<RapRaisedEvent> = self
            .rap_events
            .iter()
            .chain(&self.rap_pending_events)
            .cloned()
            .collect();
        let rap_snap = snapshot_rap_buffer(&self.rap_buffer, &rap_events_snap);
        let console_len = self.console.entries.len();

        if let Some(rec) = &mut self.debug_recorder {
            let idx = rec.steps.len();
            rec.steps.push(DebugStepSnapshot {
                step_index: idx,
                loc: loc.clone(),
                is_explicit_breakpoint,
                stack_depth: depth,
                stack,
                sy: self.sy.clone(),
                variables,
                rap_buffer: rap_snap,
                rap_events: rap_events_snap,
                console_entry_count: console_len,
            });
        }
    }

    fn exec_try(&mut self, desc: &crate::bytecode::TryDescriptor) -> Result<FlowOutcome, VmSignal> {
        let try_id = self.next_try_id;
        self.next_try_id = self.next_try_id.wrapping_add(1);
        let bu_catches: Vec<crate::bytecode::CatchDescriptor> = desc
            .catches
            .iter()
            .filter(|c| c.before_unwind)
            .cloned()
            .collect();
        let has_bu = !bu_catches.is_empty();

        loop {
            if has_bu {
                self.before_unwind_handlers.push(BeforeUnwindHandler {
                    try_id,
                    frame_depth: self.frames.len(),
                    catches: bu_catches.clone(),
                });
            }
            let body_res = self.run_chunk(&desc.body);
            if has_bu {
                self.before_unwind_handlers.retain(|h| h.try_id != try_id);
            }
            match body_res {
                Ok(outcome) => return Ok(outcome),
                Err(sig) => match *sig.0 {
                    VmSignalKind::BeforeUnwindDone {
                        try_id: done_id,
                        result,
                    } => {
                        if done_id == try_id {
                            match result {
                                Ok(FlowOutcome::Retry) => continue,
                                Ok(other) => return Ok(other),
                                Err(new_sig) => return Err(new_sig),
                            }
                        }
                        if !desc.cleanup.code.is_empty() {
                            let _ = self.run_chunk(&desc.cleanup)?;
                        }
                        return Err(VmSignalKind::BeforeUnwindDone {
                            try_id: done_id,
                            result,
                        }
                        .into());
                    }
                    VmSignalKind::AbapException {
                        class_name,
                        message,
                        obj_id,
                        loc,
                        stack_trace,
                    } => {
                        let mut caught_outcome = None;
                        for catch in &desc.catches {
                            let matched = catch
                                .exception_classes
                                .iter()
                                .any(|c| self.exception_matches(&class_name, c));
                            if matched {
                                let obj_val = AbapValue::ObjRef {
                                    class_name: class_name.clone(),
                                    target: Some(obj_id),
                                };
                                if let Some(slot) = catch.into_slot {
                                    self.frames.last_mut().unwrap().slots[slot as usize] =
                                        Some(obj_val);
                                } else if let Some((var_name, _)) = &catch.into_var {
                                    self.frames.last_mut().unwrap().set_local(var_name, obj_val);
                                }
                                caught_outcome = Some(self.run_chunk(&catch.body)?);
                                break;
                            }
                        }
                        if let Some(outcome) = caught_outcome {
                            match outcome {
                                FlowOutcome::Retry => {
                                    self.consume_fuel(&loc)?;
                                    continue;
                                }
                                FlowOutcome::Resume => return Ok(FlowOutcome::Normal),
                                other => return Ok(other),
                            }
                        }
                        // Uncaught in this TRY -> execute `CLEANUP` before re-propagating!
                        if !desc.cleanup.code.is_empty() {
                            let _ = self.run_chunk(&desc.cleanup)?;
                        }
                        return Err(VmSignalKind::AbapException {
                            class_name,
                            message,
                            obj_id,
                            loc,
                            stack_trace,
                        }
                        .into());
                    }
                    other => return Err(other.into()),
                },
            }
        }
    }

    fn dispatch_abap_exception(
        &mut self,
        class_name: String,
        message: String,
        obj_id: HeapId,
        is_resumable: bool,
        loc: &SourceLoc,
    ) -> Result<FlowOutcome, VmSignal> {
        self.heap[obj_id]
            .attrs
            .insert("IS_RESUMABLE".into(), AbapValue::Bool(is_resumable));

        // Check active `CATCH BEFORE UNWIND` handlers BEFORE unwinding the call stack!
        let mut matched_handler: Option<(usize, u64, usize, crate::bytecode::CatchDescriptor)> =
            None;
        for (h_idx, h) in self.before_unwind_handlers.iter().enumerate().rev() {
            if let Some(catch) = h.catches.iter().find(|c| {
                c.exception_classes
                    .iter()
                    .any(|ec| self.exception_matches(&class_name, ec))
            }) {
                matched_handler = Some((h_idx, h.try_id, h.frame_depth, catch.clone()));
                break;
            }
        }

        if let Some((h_idx, try_id, frame_depth, catch)) = matched_handler {
            let saved_handlers = self.before_unwind_handlers.split_off(h_idx);
            let saved_upper = self.frames.split_off(frame_depth);
            let obj_val = AbapValue::ObjRef {
                class_name: class_name.clone(),
                target: Some(obj_id),
            };
            if let Some(slot) = catch.into_slot {
                self.frames.last_mut().unwrap().slots[slot as usize] = Some(obj_val);
            } else if let Some((var_name, _)) = &catch.into_var {
                self.frames.last_mut().unwrap().set_local(var_name, obj_val);
            }
            let catch_res = self.run_chunk(&catch.body);
            self.frames.extend(saved_upper);
            self.before_unwind_handlers.extend(saved_handlers);

            return match catch_res {
                Ok(FlowOutcome::Resume) => {
                    if is_resumable {
                        Ok(FlowOutcome::Normal)
                    } else {
                        Err(self.raise_system_exception(
                            "CX_SY_ILLEGAL_HANDLER",
                            "RESUME is only permitted for RESUMABLE exceptions",
                            loc,
                        ))
                    }
                }
                other_res => Err(VmSignalKind::BeforeUnwindDone {
                    try_id,
                    result: other_res,
                }
                .into()),
            };
        }

        Err(VmSignalKind::AbapException {
            class_name,
            message,
            obj_id,
            loc: loc.clone(),
            stack_trace: self.capture_stack_trace(),
        }
        .into())
    }

    fn eval_at_break(&self, kind: &AtBreakKind) -> bool {
        let Some(ctx) = self.loop_break_stack.last() else {
            return false;
        };
        match kind {
            AtBreakKind::First => ctx.is_first,
            AtBreakKind::Last => ctx.is_last,
            AtBreakKind::New(field) => match &ctx.prev_row {
                None => true,
                Some(prev) => control_level_differs(prev, &ctx.cur_row, field),
            },
            AtBreakKind::EndOf(field) => match &ctx.next_row {
                None => true,
                Some(next) => control_level_differs(&ctx.cur_row, next, field),
            },
        }
    }

    fn exec_loop_at(
        &mut self,
        desc: &crate::bytecode::LoopAtDescriptor,
        loc: &SourceLoc,
    ) -> Result<FlowOutcome, VmSignal> {
        // `LOOP AT GROUP <grp> INTO ...` resolves `<grp>`'s synthetic `__GROUP_MEMBERS_<GRP>` table!
        if desc.spec.is_group_member_loop {
            let grp_name = match &desc.spec.table {
                HirExpr::Var(v) => v.to_ascii_uppercase(),
                _ => String::new(),
            };
            let members_var = format!("__GROUP_MEMBERS_{grp_name}");
            let mut rewritten = desc.clone();
            rewritten.spec.is_group_member_loop = false;
            rewritten.spec.table = HirExpr::Var(members_var);
            rewritten.table_slot = None;
            return self.exec_loop_at(&rewritten, loc);
        }

        if let Some(gb_spec) = &desc.spec.group_by {
            return self.exec_loop_at_group_by(desc, gb_spec, loc);
        }

        let saved_tabix = self.sy.tabix;

        // If looping `ASSIGNING <fs>` directly over a named table variable, track its name so `<fs>` mutates in-place!
        let direct_table_var = match &desc.spec.table {
            HirExpr::Var(v) => Some(v.clone()),
            _ => None,
        };
        // Also support in-place write-back for `LOOP AT <struct>-<field> ASSIGNING <fs>` (e.g. `mapped-travel`)
        // and `LOOP AT <class>=><static_itab> ASSIGNING <fs>` (e.g. unmanaged RAP `CLASS-DATA` buffers)!
        let writeback_table_place = if direct_table_var.is_none()
            && matches!(desc.spec.target, LoopTarget::Assigning { .. })
        {
            expr_to_place(&desc.spec.table)
        } else {
            None
        };

        let table_val = if let HirExpr::MeshPath { .. } = &desc.spec.table {
            self.eval_mesh_path_table(&desc.spec.table, loc)?
        } else if let Some(tslot) = desc.table_slot
            && let Some(v) = self.frames.last().unwrap().slots[tslot as usize].as_ref()
        {
            v.clone()
        } else {
            self.eval_expr(&desc.spec.table, None, loc)?
        };
        let AbapValue::Table(initial_rc) = table_val else {
            return Err(self.raise_system_exception(
                "CX_SY_MOVE_CAST_ERROR",
                "LOOP AT requires an internal table",
                loc,
            ));
        };

        let ordered = initial_rc.row_indices_for_key(desc.spec.using_key.as_deref());
        let row_count = ordered.len();
        let step_n = if let Some(se) = &desc.spec.step {
            self.eval_expr(se, None, loc)?
                .to_i64()
                .map_err(|e| self.raise_value_error(e, loc))?
        } else {
            1
        };
        if step_n == 0 {
            return Err(self.raise_system_exception(
                "CX_SY_ITAB_DYN_LOOP",
                "LOOP AT ... STEP 0 is not allowed",
                loc,
            ));
        }
        let from_opt = if let Some(fe) = &desc.spec.from_idx {
            Some(
                self.eval_expr(fe, None, loc)?
                    .to_i64()
                    .map_err(|e| self.raise_value_error(e, loc))?,
            )
        } else {
            None
        };
        let to_opt = if let Some(te) = &desc.spec.to_idx {
            Some(
                self.eval_expr(te, None, loc)?
                    .to_i64()
                    .map_err(|e| self.raise_value_error(e, loc))?,
            )
        } else {
            None
        };

        let positions = compute_step_positions(row_count, from_opt, to_opt, step_n);
        let mut matched_any = false;

        if !positions.is_empty() {
            // When `AT FIRST`/`NEW`/`END OF`/`LAST` is used in the loop body, pre-collect the matching
            // 1-based row indices so `is_first`, `is_last`, `prev_row`, and `next_row` are exact even with `WHERE`.
            let matching_indices: Vec<usize> = if desc.has_at_break {
                let mut acc = Vec::new();
                for &pos_1 in &positions {
                    let idx_1 = ordered[pos_1 - 1] + 1;
                    let Some(r) = initial_rc.get_1based(idx_1 as i64) else {
                        break;
                    };
                    if let Some(wcond) = &desc.spec.where_cond
                        && !self.eval_row_where_cond(r, wcond, loc)?
                    {
                        continue;
                    }
                    acc.push(idx_1);
                }
                acc
            } else {
                Vec::new()
            };

            let iter_len = if desc.has_at_break {
                matching_indices.len()
            } else {
                positions.len()
            };
            let mut prev_row_snapshot: Option<AbapValue> = None;

            for iter_pos in 0..iter_len {
                let idx_1 = if desc.has_at_break {
                    matching_indices[iter_pos]
                } else {
                    ordered[positions[iter_pos] - 1] + 1
                };
                self.consume_fuel(loc)?;

                // Re-fetch row if direct variable (supports mutations via `<fs>` or `REFERENCE INTO`!)
                let cur_row = if let Some(tslot) = desc.table_slot
                    && let Some(AbapValue::Table(cur_t)) =
                        self.frames.last().unwrap().slots[tslot as usize].as_ref()
                    && let Some(r) = cur_t.get_1based(idx_1 as i64)
                {
                    r.clone()
                } else if let Some(tvar) = &direct_table_var
                    && let Ok(AbapValue::Table(cur_t)) = self.read_var(tvar, loc)
                    && let Some(r) = cur_t.get_1based(idx_1 as i64)
                {
                    r.clone()
                } else if let Some(r) = initial_rc.get_1based(idx_1 as i64) {
                    r.clone()
                } else {
                    break;
                };

                if !desc.has_at_break
                    && let Some(wcond) = &desc.spec.where_cond
                    && !self.eval_row_where_cond(&cur_row, wcond, loc)?
                {
                    continue;
                }

                matched_any = true;
                self.sy.tabix = idx_1 as i32;

                match &desc.spec.target {
                    LoopTarget::Into { place, .. } => {
                        if let Some(islot) = desc.into_slot {
                            self.store_slot(
                                islot,
                                AssignOp::Assign,
                                desc.into_inline_decl,
                                cur_row.clone(),
                                loc,
                            )?;
                        } else {
                            self.write_place(place, AssignOp::Assign, cur_row.clone(), loc)?;
                        }
                    }
                    LoopTarget::Assigning { fs_name } => {
                        if let Some(tvar) = &direct_table_var {
                            self.frames.last_mut().unwrap().field_symbols.insert(
                                fs_name.clone(),
                                FsBinding::TableRow {
                                    base_var: tvar.clone(),
                                    row_1based: idx_1,
                                },
                            );
                        } else {
                            let tmp = format!("__FS_TMP_{fs_name}");
                            self.frames
                                .last_mut()
                                .unwrap()
                                .set_local(&tmp, cur_row.clone());
                            self.frames
                                .last_mut()
                                .unwrap()
                                .field_symbols
                                .insert(fs_name.clone(), FsBinding::LocalVar(tmp));
                        }
                    }
                    LoopTarget::ReferenceInto { place, .. } => {
                        let live_target =
                            self.resolve_table_row_target_from_expr(&desc.spec.table, idx_1, loc);
                        let dref = self.alloc_data_ref_with_target(
                            initial_rc.ty.row_type.clone(),
                            cur_row.clone(),
                            live_target,
                        );
                        self.write_place(place, AssignOp::Assign, dref, loc)?;
                    }
                    LoopTarget::TransportingNoFields => {}
                }

                if desc.has_at_break {
                    let next_row = matching_indices
                        .get(iter_pos + 1)
                        .and_then(|&next_idx| initial_rc.get_1based(next_idx as i64).cloned());
                    self.loop_break_stack.push(LoopBreakContext {
                        is_first: iter_pos == 0,
                        is_last: iter_pos + 1 == matching_indices.len(),
                        prev_row: prev_row_snapshot.clone(),
                        cur_row: cur_row.clone(),
                        next_row,
                    });
                }

                let body_res = self.run_chunk(&desc.body);

                if desc.has_at_break {
                    self.loop_break_stack.pop();
                    prev_row_snapshot = Some(cur_row);
                }

                let body_outcome = body_res?;

                // Write back mutations made through `ASSIGNING <fs>` on struct-field / static-attr tables
                if let (Some(tp), LoopTarget::Assigning { fs_name }) =
                    (&writeback_table_place, &desc.spec.target)
                {
                    let tmp = format!("__FS_TMP_{fs_name}");
                    if let Ok(updated_row) = self.read_var(&tmp, loc) {
                        let row_place = HirPlace::TableRow {
                            table: Box::new(tp.clone()),
                            lookup: TableLookup::Index {
                                index: Box::new(HirExpr::Literal(AbapValue::Int4(idx_1 as i32))),
                                using_key: None,
                            },
                        };
                        self.write_place(&row_place, AssignOp::Assign, updated_row, loc)?;
                    }
                }

                match body_outcome {
                    FlowOutcome::Normal | FlowOutcome::LoopContinue => {}
                    FlowOutcome::LoopExit => break,
                    other @ (FlowOutcome::MethodReturn(_)
                    | FlowOutcome::Retry
                    | FlowOutcome::Resume) => {
                        self.sy.tabix = saved_tabix;
                        return Ok(other);
                    }
                }
            }
        }

        self.sy.tabix = saved_tabix;
        self.sy.subrc = if matched_any { 0 } else { 4 };
        Ok(FlowOutcome::Normal)
    }

    fn exec_loop_at_group_by(
        &mut self,
        desc: &crate::bytecode::LoopAtDescriptor,
        gb_spec: &abap_cloud_hir::LoopGroupBySpec,
        loc: &SourceLoc,
    ) -> Result<FlowOutcome, VmSignal> {
        let saved_tabix = self.sy.tabix;
        let table_val = self.eval_expr(&desc.spec.table, None, loc)?;
        let AbapValue::Table(initial_rc) = table_val else {
            return Err(self.raise_system_exception(
                "CX_SY_MOVE_CAST_ERROR",
                "LOOP AT ... GROUP BY requires an internal table",
                loc,
            ));
        };

        let row_count = initial_rc.len();
        let step_n = if let Some(se) = &desc.spec.step {
            self.eval_expr(se, None, loc)?
                .to_i64()
                .map_err(|e| self.raise_value_error(e, loc))?
        } else {
            1
        };
        if step_n == 0 {
            return Err(self.raise_system_exception(
                "CX_SY_ITAB_DYN_LOOP",
                "LOOP AT ... STEP 0 is not allowed",
                loc,
            ));
        }
        let from_opt = if let Some(fe) = &desc.spec.from_idx {
            Some(
                self.eval_expr(fe, None, loc)?
                    .to_i64()
                    .map_err(|e| self.raise_value_error(e, loc))?,
            )
        } else {
            None
        };
        let to_opt = if let Some(te) = &desc.spec.to_idx {
            Some(
                self.eval_expr(te, None, loc)?
                    .to_i64()
                    .map_err(|e| self.raise_value_error(e, loc))?,
            )
        } else {
            None
        };
        let positions = compute_step_positions(row_count, from_opt, to_opt, step_n);

        // Phase 1: Partition matching rows into ordered groups!
        // `(non_meta_key_values, evaluated_all_key_pairs_template, member_rows)`
        #[allow(clippy::type_complexity)]
        let mut groups: Vec<(Vec<AbapValue>, Vec<(String, AbapValue)>, Vec<AbapValue>)> =
            Vec::new();

        for idx_1 in positions {
            self.consume_fuel(loc)?;
            let Some(cur_row) = initial_rc.get_1based(idx_1 as i64).cloned() else {
                break;
            };
            if let Some(wcond) = &desc.spec.where_cond
                && !self.eval_row_where_cond(&cur_row, wcond, loc)?
            {
                continue;
            }

            // Bind row target (`INTO DATA(wa)` or `ASSIGNING <fs>`) so key expressions like `wa-carrid` resolve!
            match &desc.spec.target {
                LoopTarget::Into { place, .. } => {
                    self.write_place(place, AssignOp::Assign, cur_row.clone(), loc)?;
                }
                LoopTarget::Assigning { fs_name } => {
                    let tmp = format!("__FS_GB_{fs_name}");
                    self.frames
                        .last_mut()
                        .unwrap()
                        .set_local(&tmp, cur_row.clone());
                    self.frames
                        .last_mut()
                        .unwrap()
                        .field_symbols
                        .insert(fs_name.clone(), FsBinding::LocalVar(tmp));
                }
                LoopTarget::ReferenceInto { place, .. } => {
                    let live_target =
                        self.resolve_table_row_target_from_expr(&desc.spec.table, idx_1, loc);
                    let dref = self.alloc_data_ref_with_target(
                        initial_rc.ty.row_type.clone(),
                        cur_row.clone(),
                        live_target,
                    );
                    self.write_place(place, AssignOp::Assign, dref, loc)?;
                }
                LoopTarget::TransportingNoFields => {}
            }

            let mut identity_vals = Vec::new();
            let mut key_pairs = Vec::with_capacity(gb_spec.key_fields.len());
            for (kname, kexpr) in &gb_spec.key_fields {
                if let HirExpr::Var(v) = kexpr
                    && (v == "__GROUP_SIZE" || v == "__GROUP_INDEX")
                {
                    key_pairs.push((kname.clone(), AbapValue::Str(Rc::from(v.as_str()))));
                } else {
                    let kv = self.eval_expr(kexpr, None, loc)?;
                    identity_vals.push(kv.clone());
                    key_pairs.push((kname.clone(), kv));
                }
            }

            if let Some((_, _, bucket)) = groups.iter_mut().find(|(ek, _, _)| {
                ek.len() == identity_vals.len()
                    && ek.iter().zip(&identity_vals).all(|(a, b)| a.abap_eq(b))
            }) {
                bucket.push(cur_row);
            } else {
                groups.push((identity_vals, key_pairs, vec![cur_row]));
            }
        }

        let matched_any = !groups.is_empty();
        let member_tt = Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: initial_rc.ty.row_type.clone(),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        });

        // Phase 2: Execute outer group loop body for each group!
        for (g_idx_0, (_, mut key_pairs, members)) in groups.into_iter().enumerate() {
            self.consume_fuel(loc)?;
            let group_index_1 = (g_idx_0 + 1) as i32;
            let group_size = members.len() as i32;
            self.sy.tabix = group_index_1;

            for (_, kv) in &mut key_pairs {
                if let AbapValue::Str(s) = kv {
                    if s.as_ref() == "__GROUP_SIZE" {
                        *kv = AbapValue::Int4(group_size);
                    } else if s.as_ref() == "__GROUP_INDEX" {
                        *kv = AbapValue::Int4(group_index_1);
                    }
                }
            }

            let group_key_val = if key_pairs.len() == 1 && key_pairs[0].0.is_empty() {
                key_pairs.pop().unwrap().1
            } else {
                let st = Rc::new(StructType {
                    name: None,
                    fields: key_pairs
                        .iter()
                        .map(|(n, v)| StructField {
                            name: n.clone(),
                            ty: v.abap_type(),
                        })
                        .collect(),
                });
                AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: key_pairs.into_iter().map(|(_, v)| v).collect(),
                }))
            };

            let mut bound_group_ident = None;
            if let Some(gplace) = &gb_spec.into_group {
                if let HirPlace::Ident { name, .. } = gplace {
                    bound_group_ident = Some(name.to_ascii_uppercase());
                }
                self.write_place(gplace, AssignOp::Assign, group_key_val, loc)?;
            } else if let Some(gfs) = &gb_spec.assigning_group_fs {
                let g_up = gfs.to_ascii_uppercase();
                let tmp = format!("__FS_GKEY_{g_up}");
                self.frames
                    .last_mut()
                    .unwrap()
                    .set_local(&tmp, group_key_val);
                self.frames
                    .last_mut()
                    .unwrap()
                    .field_symbols
                    .insert(g_up.clone(), FsBinding::LocalVar(tmp));
                bound_group_ident = Some(g_up);
            }

            if !gb_spec.without_members
                && let Some(gname) = &bound_group_ident
            {
                let mut mtab = ItabData::new(Rc::clone(&member_tt));
                mtab.rows = members;
                self.frames.last_mut().unwrap().set_local(
                    &format!("__GROUP_MEMBERS_{gname}"),
                    AbapValue::Table(Rc::new(mtab)),
                );
            }

            match self.run_chunk(&desc.body)? {
                FlowOutcome::Normal | FlowOutcome::LoopContinue => {}
                FlowOutcome::LoopExit => break,
                other @ (FlowOutcome::MethodReturn(_)
                | FlowOutcome::Retry
                | FlowOutcome::Resume) => {
                    self.sy.tabix = saved_tabix;
                    return Ok(other);
                }
            }
        }

        self.sy.tabix = saved_tabix;
        self.sy.subrc = if matched_any { 0 } else { 4 };
        Ok(FlowOutcome::Normal)
    }

    fn eval_row_where_cond(
        &mut self,
        row: &AbapValue,
        cond: &HirExpr,
        loc: &SourceLoc,
    ) -> Result<bool, VmSignal> {
        // Temporarily expose row's structure fields (and `TABLE_LINE`) for unqualified `WHERE price > 100`!
        let mut injected: Vec<(String, Option<AbapValue>)> = Vec::new();
        {
            let frame = self.frames.last_mut().unwrap();
            let prev_tl = frame.set_local("TABLE_LINE", row.clone());
            injected.push(("TABLE_LINE".into(), prev_tl));
            if let AbapValue::Struct(s) = row {
                for (f, fv) in s.ty.fields.iter().zip(&s.fields) {
                    let prev = frame.set_local(&f.name, fv.clone());
                    injected.push((f.name.clone(), prev));
                }
            }
        }

        let res = self.eval_expr(cond, Some(&AbapType::Bool), loc);

        {
            let frame = self.frames.last_mut().unwrap();
            for (k, prev) in injected.into_iter().rev() {
                frame.restore_local(&k, prev);
            }
        }

        Ok(is_truthy(&res?))
    }

    fn exec_high_stmt(
        &mut self,
        stmt: &HirStmtKind,
        loc: &SourceLoc,
    ) -> Result<FlowOutcome, VmSignal> {
        match stmt {
            HirStmtKind::Exit => Ok(FlowOutcome::LoopExit),
            HirStmtKind::Continue => Ok(FlowOutcome::LoopContinue),
            HirStmtKind::Assign { target, op, value } => {
                let expected_ty = self.infer_place_type(target);
                let val = self.eval_expr(value, expected_ty.as_ref(), loc)?;
                self.write_place(target, *op, val, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Assert(cond) => {
                let v = self.eval_expr(cond, Some(&AbapType::Bool), loc)?;
                if !is_truthy(&v) {
                    return Err(VmSignalKind::Fatal(RuntimeError {
                        exception_class: "ASSERTION_FAILED".into(),
                        message: "ABAP `ASSERT` statement failed.".into(),
                        loc: loc.clone(),
                        stack_trace: self.capture_stack_trace(),
                    })
                    .into());
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::RaiseException {
                class_name,
                args,
                instance,
                is_resumable,
                is_shortdump,
                message,
            } => {
                let (actual_cls, obj_id, mut msg) = if let Some(cname) = class_name {
                    let id = self.instantiate_object(cname, args, loc)?;
                    let m = self.heap[id]
                        .attrs
                        .get("MV_TEXT")
                        .map_or_else(|| cname.clone(), AbapValue::to_abap_string);
                    (cname.clone(), id, m)
                } else if let Some(inst_e) = instance {
                    let v = self.eval_expr(inst_e, None, loc)?;
                    if let AbapValue::ObjRef {
                        target: Some(id), ..
                    } = v
                    {
                        let cls = self.heap[id].class_name.clone();
                        let m = self.heap[id]
                            .attrs
                            .get("MV_TEXT")
                            .map_or_else(|| cls.clone(), AbapValue::to_abap_string);
                        (cls, id, m)
                    } else {
                        return Err(self.raise_system_exception(
                            "CX_SY_REF_IS_INITIAL",
                            "RAISE EXCEPTION with unbound object reference",
                            loc,
                        ));
                    }
                } else {
                    return Ok(FlowOutcome::Normal);
                };

                if let Some(mspec) = message.as_deref() {
                    msg = self.apply_raise_message_to_exception(obj_id, mspec, loc)?;
                }

                if *is_shortdump {
                    return Err(VmSignalKind::Fatal(RuntimeError {
                        exception_class: actual_cls,
                        message: msg,
                        loc: loc.clone(),
                        stack_trace: self.capture_stack_trace(),
                    })
                    .into());
                }

                self.dispatch_abap_exception(actual_cls, msg, obj_id, *is_resumable, loc)
            }
            HirStmtKind::Append {
                value,
                table,
                assigning_fs,
                reference_into,
            } => {
                let row_ty = match self.read_place(table, loc)? {
                    AbapValue::Table(t) => t.ty.row_type.clone(),
                    _ => {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "APPEND target is not an internal table",
                            loc,
                        ));
                    }
                };
                let new_row = if let Some(ve) = value {
                    self.eval_expr(ve, Some(&row_ty), loc)?
                } else {
                    AbapValue::initial_for(&row_ty)
                };
                // Take owned table out of local slot when possible so `Rc::make_mut` mutates in-place (O(1))!
                let taken_slot = self.try_take_local_table(table);
                let mut rc_tab = if let Some((_, rc)) = &taken_slot {
                    Rc::clone(rc)
                } else {
                    match self.read_place(table, loc)? {
                        AbapValue::Table(rc) => rc,
                        _ => unreachable!(),
                    }
                };
                // Drop extra Rc in `taken_slot` so refcount is 1 when unaliased!
                let slot_id = taken_slot.map(|(s, rc)| {
                    drop(rc);
                    s
                });
                let tabix_res: Result<usize, ItabAppendError> = {
                    let tab_mut = Rc::make_mut(&mut rc_tab);
                    if let AbapValue::Table(src_lines) = &new_row
                        && !matches!(row_ty, AbapType::Table(_))
                    {
                        let mut last_idx = tab_mut.len();
                        let mut err = None;
                        for r in &src_lines.rows {
                            match tab_mut.append_checked(r.clone()) {
                                Ok(ti) => last_idx = ti,
                                Err(e) => {
                                    err = Some(e);
                                    break;
                                }
                            }
                        }
                        match err {
                            Some(e) => Err(e),
                            None => Ok(last_idx),
                        }
                    } else {
                        tab_mut.append_checked(new_row)
                    }
                };
                let tabix = match tabix_res {
                    Ok(t) => t,
                    Err(e) => {
                        // Restore taken local table slot before propagating the exception!
                        if let Some(s) = slot_id {
                            self.frames.last_mut().unwrap().slots[s as usize] =
                                Some(AbapValue::Table(rc_tab));
                        }
                        return Err(self.raise_itab_append_error(e, loc));
                    }
                };
                let appended_row_snapshot = rc_tab.get_1based(tabix as i64).cloned();
                self.sy.tabix = tabix as i32;
                self.sy.subrc = 0;
                if let Some(s) = slot_id {
                    self.frames.last_mut().unwrap().slots[s as usize] =
                        Some(AbapValue::Table(rc_tab));
                } else {
                    self.write_place(table, AssignOp::Assign, AbapValue::Table(rc_tab), loc)?;
                }

                if let Some(fs_name) = assigning_fs
                    && let HirPlace::Ident { name: tvar, .. } = table
                    && tabix > 0
                {
                    self.frames.last_mut().unwrap().field_symbols.insert(
                        fs_name.clone(),
                        FsBinding::TableRow {
                            base_var: tvar.clone(),
                            row_1based: tabix,
                        },
                    );
                }
                if let Some(ref_place) = reference_into
                    && tabix > 0
                    && let Some(row_snap) = appended_row_snapshot
                {
                    let live_target = self.resolve_table_row_target_from_place(table, tabix, loc);
                    let dref = self.alloc_data_ref_with_target(row_ty, row_snap, live_target);
                    self.write_place(ref_place, AssignOp::Assign, dref, loc)?;
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::InsertTable {
                source,
                table,
                index,
                assigning_fs,
                reference_into,
            } => {
                let row_ty = match self.read_place(table, loc)? {
                    AbapValue::Table(t) => t.ty.row_type.clone(),
                    _ => {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "INSERT target is not an internal table",
                            loc,
                        ));
                    }
                };
                let pos_1_opt = if let Some(idx_e) = index {
                    Some(
                        self.eval_expr(idx_e, None, loc)?
                            .to_i64()
                            .map_err(|e| self.raise_value_error(e, loc))?,
                    )
                } else {
                    None
                };

                // Pre-evaluate source before taking local table slot
                enum EvalInsertSrc {
                    Single(AbapValue),
                    Many(Vec<AbapValue>),
                }
                let eval_src = match source {
                    InsertSource::InitialLine => {
                        EvalInsertSrc::Single(AbapValue::initial_for(&row_ty))
                    }
                    InsertSource::Row(ve) => {
                        let v = self
                            .eval_expr(ve, Some(&row_ty), loc)?
                            .convert_to(&row_ty)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        EvalInsertSrc::Single(v)
                    }
                    InsertSource::LinesOf {
                        source: src_e,
                        from_idx,
                        to_idx,
                    } => {
                        let tv = self.eval_expr(src_e, None, loc)?;
                        let AbapValue::Table(src_rc) = tv else {
                            return Err(self.raise_system_exception(
                                "CX_SY_MOVE_CAST_ERROR",
                                "INSERT LINES OF requires an internal table",
                                loc,
                            ));
                        };
                        let from_1 = if let Some(fe) = from_idx {
                            self.eval_expr(fe, None, loc)?
                                .to_i64()
                                .map_err(|e| self.raise_value_error(e, loc))?
                                .max(1) as usize
                        } else {
                            1
                        };
                        let to_1 = if let Some(te) = to_idx {
                            self.eval_expr(te, None, loc)?
                                .to_i64()
                                .map_err(|e| self.raise_value_error(e, loc))?
                                .max(0) as usize
                        } else {
                            src_rc.len()
                        };
                        let mut rows = Vec::new();
                        if from_1 <= to_1 && !src_rc.is_empty() {
                            for p in from_1..=to_1.min(src_rc.len()) {
                                let c = src_rc.rows[p - 1]
                                    .convert_to(&row_ty)
                                    .map_err(|e| self.raise_value_error(e, loc))?;
                                rows.push(c);
                            }
                        }
                        EvalInsertSrc::Many(rows)
                    }
                };

                let (slot_id, mut rc_tab) = if let Some((s, rc)) = self.try_take_local_table(table)
                {
                    (Some(s), rc)
                } else {
                    match self.read_place(table, loc)? {
                        AbapValue::Table(rc) => (None, rc),
                        _ => unreachable!(),
                    }
                };
                let tab_mut = Rc::make_mut(&mut rc_tab);
                let mut inserted_tabix: usize = 0;

                match eval_src {
                    EvalInsertSrc::Single(new_row) => {
                        if let Some(pos_1) = pos_1_opt {
                            if pos_1 < 1 || (pos_1 as usize) > tab_mut.len() + 1 {
                                self.sy.subrc = 4;
                            } else {
                                tab_mut.rows.insert((pos_1 - 1) as usize, new_row);
                                tab_mut.rebuild_hash_index();
                                inserted_tabix = pos_1 as usize;
                                self.sy.tabix = pos_1 as i32;
                                self.sy.subrc = 0;
                            }
                        } else {
                            match tab_mut
                                .insert_by_key(new_row)
                                .map_err(|e| self.raise_value_error(e, loc))?
                            {
                                Some(tabix) => {
                                    inserted_tabix = tabix;
                                    self.sy.tabix = tabix as i32;
                                    self.sy.subrc = 0;
                                }
                                None => {
                                    self.sy.subrc = 4;
                                }
                            }
                        }
                    }
                    EvalInsertSrc::Many(rows) => {
                        if let Some(pos_1) = pos_1_opt {
                            if pos_1 < 1 || (pos_1 as usize) > tab_mut.len() + 1 {
                                self.sy.subrc = 4;
                            } else {
                                let base = (pos_1 - 1) as usize;
                                for (k, r) in rows.into_iter().enumerate() {
                                    tab_mut.rows.insert(base + k, r);
                                    inserted_tabix = base + k + 1;
                                }
                                tab_mut.rebuild_hash_index();
                                self.sy.tabix = inserted_tabix as i32;
                                self.sy.subrc = 0;
                            }
                        } else {
                            let mut any_ok = false;
                            for r in rows {
                                if let Some(tbx) = tab_mut
                                    .insert_by_key(r)
                                    .map_err(|e| self.raise_value_error(e, loc))?
                                {
                                    inserted_tabix = tbx;
                                    any_ok = true;
                                }
                            }
                            self.sy.tabix = inserted_tabix as i32;
                            self.sy.subrc = if any_ok { 0 } else { 4 };
                        }
                    }
                }

                let inserted_snap = if self.sy.subrc == 0 && inserted_tabix > 0 {
                    tab_mut.get_1based(inserted_tabix as i64).cloned()
                } else {
                    None
                };

                if let Some(s) = slot_id {
                    self.frames.last_mut().unwrap().slots[s as usize] =
                        Some(AbapValue::Table(rc_tab));
                } else {
                    self.write_place(table, AssignOp::Assign, AbapValue::Table(rc_tab), loc)?;
                }

                if self.sy.subrc == 0 && inserted_tabix > 0 {
                    if let Some(fs_name) = assigning_fs
                        && let HirPlace::Ident { name: tvar, .. } = table
                    {
                        self.frames.last_mut().unwrap().field_symbols.insert(
                            fs_name.clone(),
                            FsBinding::TableRow {
                                base_var: tvar.clone(),
                                row_1based: inserted_tabix,
                            },
                        );
                    }
                    if let Some(ref_place) = reference_into
                        && let Some(row_snap) = inserted_snap
                    {
                        let live_target =
                            self.resolve_table_row_target_from_place(table, inserted_tabix, loc);
                        let dref = self.alloc_data_ref_with_target(row_ty, row_snap, live_target);
                        self.write_place(ref_place, AssignOp::Assign, dref, loc)?;
                    }
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::ReadTable {
                table,
                lookup,
                target,
            } => {
                let direct_var = match table {
                    HirExpr::Var(v) => Some(v.clone()),
                    _ => None,
                };
                let tab_val = self.eval_expr(table, None, loc)?;
                let AbapValue::Table(rc_tab) = tab_val else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "READ TABLE source is not an internal table",
                        loc,
                    ));
                };

                let found = self.lookup_in_table_with_tabix(&rc_tab, lookup, loc)?;
                if let Some((phys_tabix, key_tabix, row)) = found {
                    self.sy.subrc = 0;
                    self.sy.tabix = key_tabix as i32;
                    match target {
                        ReadTarget::Into { place, .. } => {
                            self.write_place(place, AssignOp::Assign, row, loc)?;
                        }
                        ReadTarget::Assigning { fs_name } => {
                            if let Some(tvar) = direct_var {
                                self.frames.last_mut().unwrap().field_symbols.insert(
                                    fs_name.clone(),
                                    FsBinding::TableRow {
                                        base_var: tvar,
                                        row_1based: phys_tabix,
                                    },
                                );
                            }
                        }
                        ReadTarget::ReferenceInto { place, .. } => {
                            let live_target =
                                self.resolve_table_row_target_from_expr(table, phys_tabix, loc);
                            let dref = self.alloc_data_ref_with_target(
                                rc_tab.ty.row_type.clone(),
                                row,
                                live_target,
                            );
                            self.write_place(place, AssignOp::Assign, dref, loc)?;
                        }
                        ReadTarget::TransportingNoFields => {}
                    }
                } else {
                    self.sy.subrc = 4;
                    self.sy.tabix = 0;
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::ModifyTable {
                table,
                index,
                value,
                transporting,
                where_cond,
                is_table_key,
            } => {
                let cur_tab = self.read_place(table, loc)?;
                let AbapValue::Table(mut rc_tab) = cur_tab else {
                    return Ok(FlowOutcome::Normal);
                };
                let row_ty = rc_tab.ty.row_type.clone();
                let new_row = self
                    .eval_expr(value, Some(&row_ty), loc)?
                    .convert_to(&row_ty)
                    .map_err(|e| self.raise_value_error(e, loc))?;

                if let Some(wcond) = where_cond {
                    let mut matched_idxs = Vec::new();
                    for (i, r) in rc_tab.rows.iter().enumerate() {
                        self.consume_fuel(loc)?;
                        if self.eval_row_where_cond(r, wcond, loc)? {
                            matched_idxs.push(i);
                        }
                    }
                    let tab_mut = Rc::make_mut(&mut rc_tab);
                    for i in &matched_idxs {
                        apply_row_transporting(&mut tab_mut.rows[*i], &new_row, transporting)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                    }
                    tab_mut.rebuild_hash_index();
                    self.sy.subrc = if matched_idxs.is_empty() { 4 } else { 0 };
                } else if let Some(ie) = index {
                    let idx = self
                        .eval_expr(ie, None, loc)?
                        .to_i64()
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    let tab_mut = Rc::make_mut(&mut rc_tab);
                    if let Some(slot) = tab_mut.get_1based_mut(idx) {
                        apply_row_transporting(slot, &new_row, transporting)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        tab_mut.rebuild_hash_index();
                        self.sy.subrc = 0;
                    } else {
                        self.sy.subrc = 4;
                    }
                } else if *is_table_key {
                    let key_fields = rc_tab.ty.key_fields.clone();
                    let found_pos = rc_tab.rows.iter().position(|r| {
                        if !key_fields.is_empty() {
                            key_fields
                                .iter()
                                .all(|kf| match (r.field(kf), new_row.field(kf)) {
                                    (Some(a), Some(b)) => a.abap_eq(b),
                                    _ => false,
                                })
                        } else if let (AbapValue::Struct(sr), AbapValue::Struct(sn)) = (r, &new_row)
                        {
                            let mut any_key = false;
                            let all_match = sr.ty.fields.iter().enumerate().all(|(fi, f)| {
                                if is_numeric_abap_type(&f.ty) {
                                    true
                                } else {
                                    any_key = true;
                                    sr.fields[fi].abap_eq(&sn.fields[fi])
                                }
                            });
                            any_key && all_match
                        } else {
                            r.abap_eq(&new_row)
                        }
                    });
                    let tab_mut = Rc::make_mut(&mut rc_tab);
                    if let Some(pos) = found_pos {
                        apply_row_transporting(&mut tab_mut.rows[pos], &new_row, transporting)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        tab_mut.rebuild_hash_index();
                        self.sy.tabix = (pos + 1) as i32;
                        self.sy.subrc = 0;
                    } else {
                        self.sy.subrc = 4;
                    }
                } else {
                    let idx = i64::from(self.sy.tabix);
                    let tab_mut = Rc::make_mut(&mut rc_tab);
                    if let Some(slot) = tab_mut.get_1based_mut(idx) {
                        apply_row_transporting(slot, &new_row, transporting)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        tab_mut.rebuild_hash_index();
                        self.sy.subrc = 0;
                    } else {
                        self.sy.subrc = 4;
                    }
                }
                self.write_place(table, AssignOp::Assign, AbapValue::Table(rc_tab), loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Collect {
                value,
                table,
                assigning_fs,
                reference_into,
            } => {
                let cur_tab = self.read_place(table, loc)?;
                let AbapValue::Table(mut rc_tab) = cur_tab else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "COLLECT target is not an internal table",
                        loc,
                    ));
                };
                let row_ty = rc_tab.ty.row_type.clone();
                let new_row = self
                    .eval_expr(value, Some(&row_ty), loc)?
                    .convert_to(&row_ty)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                let key_fields = rc_tab.ty.key_fields.clone();

                let match_pos = rc_tab.rows.iter().position(|existing| {
                    if !key_fields.is_empty() {
                        key_fields
                            .iter()
                            .all(|kf| match (existing.field(kf), new_row.field(kf)) {
                                (Some(a), Some(b)) => a.abap_eq(b),
                                _ => false,
                            })
                    } else if let (AbapValue::Struct(se), AbapValue::Struct(sn)) =
                        (existing, &new_row)
                    {
                        se.ty.fields.iter().enumerate().all(|(fi, f)| {
                            is_numeric_abap_type(&f.ty) || se.fields[fi].abap_eq(&sn.fields[fi])
                        })
                    } else {
                        existing.abap_eq(&new_row)
                    }
                });

                let tab_mut = Rc::make_mut(&mut rc_tab);
                let target_tabix = if let Some(pos) = match_pos {
                    if let (AbapValue::Struct(se), AbapValue::Struct(sn)) =
                        (&mut tab_mut.rows[pos], &new_row)
                    {
                        let fields_meta = se.ty.fields.clone();
                        for (fi, f) in fields_meta.iter().enumerate() {
                            let is_key = !key_fields.is_empty()
                                && key_fields.iter().any(|kf| kf.eq_ignore_ascii_case(&f.name));
                            if !is_key && is_numeric_abap_type(&f.ty) {
                                let sum = self.eval_binary(
                                    BinOp::Add,
                                    &se.fields[fi],
                                    &sn.fields[fi],
                                    loc,
                                )?;
                                se.fields[fi] = sum
                                    .convert_to(&f.ty)
                                    .map_err(|e| self.raise_value_error(e, loc))?;
                            }
                        }
                    }
                    pos + 1
                } else {
                    tab_mut
                        .insert_by_key(new_row)
                        .map_err(|e| self.raise_value_error(e, loc))?
                        .unwrap_or(0)
                };
                let row_snap = tab_mut.get_1based(target_tabix as i64).cloned();
                self.sy.tabix = target_tabix as i32;
                self.sy.subrc = if target_tabix > 0 { 0 } else { 4 };
                self.write_place(table, AssignOp::Assign, AbapValue::Table(rc_tab), loc)?;

                if target_tabix > 0 {
                    if let Some(fs_name) = assigning_fs
                        && let HirPlace::Ident { name: tvar, .. } = table
                    {
                        self.frames.last_mut().unwrap().field_symbols.insert(
                            fs_name.clone(),
                            FsBinding::TableRow {
                                base_var: tvar.clone(),
                                row_1based: target_tabix,
                            },
                        );
                    }
                    if let Some(ref_place) = reference_into
                        && let Some(snap) = row_snap
                    {
                        let live_target =
                            self.resolve_table_row_target_from_place(table, target_tabix, loc);
                        let dref = self.alloc_data_ref_with_target(row_ty, snap, live_target);
                        self.write_place(ref_place, AssignOp::Assign, dref, loc)?;
                    }
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::DeleteTable { table, selector } => {
                let cur_tab = self.read_place(table, loc)?;
                let AbapValue::Table(mut rc_tab) = cur_tab else {
                    return Ok(FlowOutcome::Normal);
                };
                let tab_mut = Rc::make_mut(&mut rc_tab);
                let before = tab_mut.len();
                match selector {
                    DeleteSelector::Index {
                        index: ie,
                        using_key,
                    } => {
                        let idx = self
                            .eval_expr(ie, None, loc)?
                            .to_i64()
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        if let Some(hit) = tab_mut.get_1based_using_key(idx, using_key.as_deref()) {
                            let phys0 = hit.physical_1based - 1;
                            tab_mut.rows.remove(phys0);
                        }
                    }
                    DeleteSelector::Range {
                        from,
                        to,
                        using_key,
                    } => {
                        let len = tab_mut.len() as i64;
                        let from_1 = if let Some(fe) = from {
                            self.eval_expr(fe, None, loc)?
                                .to_i64()
                                .map_err(|e| self.raise_value_error(e, loc))?
                                .max(1)
                        } else {
                            1
                        };
                        let to_1 = if let Some(te) = to {
                            self.eval_expr(te, None, loc)?
                                .to_i64()
                                .map_err(|e| self.raise_value_error(e, loc))?
                                .min(len)
                        } else {
                            len
                        };
                        if len > 0 && from_1 <= to_1 && from_1 <= len && to_1 >= 1 {
                            let start_0 = (from_1 - 1) as usize;
                            let end_0 = (to_1 - 1) as usize;
                            if using_key
                                .as_deref()
                                .is_some_and(|k| !k.eq_ignore_ascii_case("PRIMARY_KEY"))
                            {
                                let order = tab_mut.row_indices_for_key(using_key.as_deref());
                                let to_remove: HashSet<usize> =
                                    order[start_0..=end_0].iter().copied().collect();
                                let mut kept = Vec::with_capacity(tab_mut.len());
                                for (i, r) in tab_mut.rows.iter().enumerate() {
                                    if !to_remove.contains(&i) {
                                        kept.push(r.clone());
                                    }
                                }
                                tab_mut.rows = kept;
                            } else {
                                tab_mut.rows.drain(start_0..=end_0);
                            }
                        }
                    }
                    DeleteSelector::TableKey { keys, using_key } => {
                        let mut preds = Vec::with_capacity(keys.len());
                        for (k, ke) in keys {
                            let kv = self.eval_expr(ke, None, loc)?;
                            preds.push((k.clone(), kv));
                        }
                        if let Some(hit) =
                            tab_mut.find_by_predicates_using_key(&preds, using_key.as_deref())
                        {
                            let phys0 = hit.physical_1based - 1;
                            tab_mut.rows.remove(phys0);
                        }
                    }
                    DeleteSelector::Where { cond: wcond, .. } => {
                        let mut kept = Vec::with_capacity(tab_mut.len());
                        for r in &tab_mut.rows {
                            if !self.eval_row_where_cond(r, wcond, loc)? {
                                kept.push(r.clone());
                            }
                        }
                        tab_mut.rows = kept;
                    }
                    DeleteSelector::AdjacentDuplicates {
                        fields,
                        all_fields,
                        using_key,
                    } => {
                        let cmp_fields: Vec<String> = if *all_fields {
                            Vec::new()
                        } else if !fields.is_empty() {
                            fields.clone()
                        } else if let Some(kname) = using_key.as_deref()
                            && !kname.eq_ignore_ascii_case("PRIMARY_KEY")
                            && let Some(sk) = tab_mut.ty.secondary_key(kname)
                        {
                            sk.key_fields.clone()
                        } else {
                            Vec::new()
                        };
                        let order = tab_mut.row_indices_for_key(using_key.as_deref());
                        let mut to_remove: HashSet<usize> = HashSet::new();
                        let mut prev_phys: Option<usize> = None;
                        for phys in order {
                            let r = &tab_mut.rows[phys];
                            let is_dup = prev_phys.is_some_and(|pp| {
                                let prev = &tab_mut.rows[pp];
                                if cmp_fields.is_empty() {
                                    prev.abap_eq(r)
                                } else {
                                    cmp_fields.iter().all(|f| {
                                        if f.eq_ignore_ascii_case("TABLE_LINE") {
                                            prev.abap_eq(r)
                                        } else {
                                            match (prev.field(f), r.field(f)) {
                                                (Some(a), Some(b)) => a.abap_eq(b),
                                                _ => false,
                                            }
                                        }
                                    })
                                }
                            });
                            if is_dup {
                                to_remove.insert(phys);
                            } else {
                                prev_phys = Some(phys);
                            }
                        }
                        if !to_remove.is_empty() {
                            let mut kept =
                                Vec::with_capacity(tab_mut.len().saturating_sub(to_remove.len()));
                            for (i, r) in tab_mut.rows.iter().enumerate() {
                                if !to_remove.contains(&i) {
                                    kept.push(r.clone());
                                }
                            }
                            tab_mut.rows = kept;
                        }
                    }
                    DeleteSelector::Duplicates {
                        fields,
                        all_fields,
                        using_key,
                    } => {
                        // ABAP 2611 / 2027 `DELETE DUPLICATES FROM itab`: deduplicates across the ENTIRE
                        // internal table WITHOUT requiring prior sorting, preserving original encounter order!
                        let cmp_fields: Vec<String> = if *all_fields {
                            Vec::new()
                        } else if !fields.is_empty() {
                            fields.clone()
                        } else if let Some(kname) = using_key.as_deref()
                            && !kname.eq_ignore_ascii_case("PRIMARY_KEY")
                            && let Some(sk) = tab_mut.ty.secondary_key(kname)
                        {
                            sk.key_fields.clone()
                        } else {
                            tab_mut.ty.key_fields.clone()
                        };
                        let mut kept: Vec<AbapValue> = Vec::with_capacity(tab_mut.len());
                        for r in &tab_mut.rows {
                            let seen = kept.iter().any(|prev| {
                                if cmp_fields.is_empty() {
                                    prev.abap_eq(r)
                                } else {
                                    cmp_fields.iter().all(|f| {
                                        if f.eq_ignore_ascii_case("TABLE_LINE") {
                                            prev.abap_eq(r)
                                        } else {
                                            match (prev.field(f), r.field(f)) {
                                                (Some(a), Some(b)) => a.abap_eq(b),
                                                _ => false,
                                            }
                                        }
                                    })
                                }
                            });
                            if !seen {
                                kept.push(r.clone());
                            }
                        }
                        tab_mut.rows = kept;
                    }
                }
                if tab_mut.len() < before {
                    tab_mut.rebuild_hash_index();
                    self.sy.subrc = 0;
                } else {
                    self.sy.subrc = 4;
                }
                self.write_place(table, AssignOp::Assign, AbapValue::Table(rc_tab), loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::SortTable {
                table,
                specs,
                default_descending,
            } => {
                let cur_tab = self.read_place(table, loc)?;
                let AbapValue::Table(mut rc_tab) = cur_tab else {
                    return Ok(FlowOutcome::Normal);
                };
                let sort_specs: Vec<SortSpec> = specs
                    .iter()
                    .map(|(f, desc)| SortSpec {
                        field: f.clone(),
                        descending: *desc,
                    })
                    .collect();
                Rc::make_mut(&mut rc_tab).sort(&sort_specs, *default_descending);
                self.write_place(table, AssignOp::Assign, AbapValue::Table(rc_tab), loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Split {
                source,
                sep,
                into_table,
                into_vars,
            } => {
                let s = self.eval_expr(source, None, loc)?.to_abap_string();
                let d = self.eval_expr(sep, None, loc)?.to_abap_string();
                let parts: Vec<&str> = s.split(&d).collect();
                if let Some(tplace) = into_table {
                    let tt = Rc::new(TableType {
                        kind: TableKind::Standard,
                        row_type: AbapType::String,
                        key_fields: Vec::new(),
                        unique: false,
                        secondary_keys: Vec::new(),
                    });
                    let mut itab = ItabData::new(tt);
                    for p in parts {
                        itab.rows.push(AbapValue::Str(Rc::from(p)));
                    }
                    self.write_place(
                        tplace,
                        AssignOp::Assign,
                        AbapValue::Table(Rc::new(itab)),
                        loc,
                    )?;
                } else {
                    for (idx, vplace) in into_vars.iter().enumerate() {
                        let val = parts.get(idx).copied().unwrap_or("");
                        self.write_place(
                            vplace,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(val)),
                            loc,
                        )?;
                    }
                }
                self.sy.subrc = 0;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Concatenate { parts, target, sep } => {
                let s_sep = if let Some(se) = sep {
                    self.eval_expr(se, None, loc)?.to_abap_string()
                } else {
                    String::new()
                };
                let mut vals = Vec::with_capacity(parts.len());
                for p in parts {
                    vals.push(self.eval_expr(p, None, loc)?.to_abap_string());
                }
                self.write_place(
                    target,
                    AssignOp::Assign,
                    AbapValue::Str(Rc::from(vals.join(&s_sep))),
                    loc,
                )?;
                self.sy.subrc = 0;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Condense { target, no_gaps } => {
                let cur = self.read_place(target, loc)?.to_abap_string();
                let res = if *no_gaps {
                    cur.chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>()
                } else {
                    cur.split_whitespace().collect::<Vec<_>>().join(" ")
                };
                self.write_place(target, AssignOp::Assign, AbapValue::Str(Rc::from(res)), loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::ReplaceIn {
                pattern,
                with,
                target,
                all,
                is_regex,
                ignoring_case,
                in_table,
                replacement_count,
                replacement_offset,
                replacement_length,
                replacement_line,
            } => {
                let pat = self.eval_expr(pattern, None, loc)?.to_abap_string();
                let rep = self.eval_expr(with, None, loc)?.to_abap_string();
                let compiled_re = if *is_regex {
                    Some(
                        crate::stdlib::MiniRegex::compile(&pat, *ignoring_case).map_err(|msg| {
                            self.raise_system_exception("CX_SY_INVALID_REGEX", msg, loc)
                        })?,
                    )
                } else {
                    None
                };

                let mut total_count = 0usize;
                let mut last_off = 0usize;
                let mut last_len = 0usize;
                let mut last_line = 0usize;

                let cur_val = self.read_place(target, loc)?;
                if *in_table || matches!(cur_val, AbapValue::Table(_)) {
                    let AbapValue::Table(mut rc_tab) = cur_val else {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "REPLACE IN TABLE requires an internal table",
                            loc,
                        ));
                    };
                    let tab_mut = Rc::make_mut(&mut rc_tab);
                    let row_ty = tab_mut.ty.row_type.clone();
                    for (idx, row) in tab_mut.rows.iter_mut().enumerate() {
                        let line_str = row.to_abap_string();
                        let (next_s, cnt, off, len) = if let Some(re) = &compiled_re {
                            re.replace_with_info(&line_str, &rep, *all)
                        } else {
                            replace_substring_with_info(&line_str, &pat, &rep, *all, *ignoring_case)
                        };
                        if cnt > 0 {
                            *row = AbapValue::Str(Rc::from(next_s))
                                .convert_to(&row_ty)
                                .map_err(|e| self.raise_value_error(e, loc))?;
                            total_count += cnt;
                            last_off = off;
                            last_len = len;
                            last_line = idx + 1;
                            if !*all {
                                break;
                            }
                        }
                    }
                    self.write_place(target, AssignOp::Assign, AbapValue::Table(rc_tab), loc)?;
                } else {
                    let cur = cur_val.to_abap_string();
                    let (next_s, cnt, off, len) = if let Some(re) = &compiled_re {
                        re.replace_with_info(&cur, &rep, *all)
                    } else {
                        replace_substring_with_info(&cur, &pat, &rep, *all, *ignoring_case)
                    };
                    total_count = cnt;
                    last_off = off;
                    last_len = len;
                    self.write_place(
                        target,
                        AssignOp::Assign,
                        AbapValue::Str(Rc::from(next_s)),
                        loc,
                    )?;
                }

                self.sy.subrc = if total_count > 0 { 0 } else { 4 };
                if let Some(rc_p) = replacement_count {
                    self.write_place(
                        rc_p,
                        AssignOp::Assign,
                        AbapValue::Int4(total_count as i32),
                        loc,
                    )?;
                }
                if total_count > 0 {
                    if let Some(ro_p) = replacement_offset {
                        self.write_place(
                            ro_p,
                            AssignOp::Assign,
                            AbapValue::Int4(last_off as i32),
                            loc,
                        )?;
                    }
                    if let Some(rl_p) = replacement_length {
                        self.write_place(
                            rl_p,
                            AssignOp::Assign,
                            AbapValue::Int4(last_len as i32),
                            loc,
                        )?;
                    }
                    if let Some(rln_p) = replacement_line {
                        self.write_place(
                            rln_p,
                            AssignOp::Assign,
                            AbapValue::Int4(last_line as i32),
                            loc,
                        )?;
                    }
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::OpenCursor { cursor, select } => {
                self.exec_open_cursor(cursor, select, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::FetchNextCursor {
                cursor,
                target,
                package_size,
            } => {
                self.exec_fetch_next_cursor(cursor, target, package_size.as_ref(), loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::CloseCursor { cursor } => {
                self.exec_close_cursor(cursor, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::DbDml(dml) => {
                self.exec_db_dml(dml, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::EmlModify(eml) => {
                self.exec_eml_modify(eml, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::EmlRead(eml) => {
                self.exec_eml_read(eml, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::EmlCommit(eml) => {
                self.exec_eml_commit(eml, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::EmlRollback => {
                self.exec_eml_rollback();
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::EmlSetLocks(eml) => {
                self.exec_eml_set_locks(eml, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::EmlGetPermissions(eml) => {
                self.exec_eml_get_permissions(eml, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::RaiseEntityEvent {
                entity,
                event,
                from_expr,
            } => {
                self.exec_raise_entity_event(entity, event, from_expr, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Clear {
                target,
                with_val,
                byte_mode,
            } => {
                if let Some(we) = with_val {
                    let fill_v = self.eval_expr(we, None, loc)?;
                    let cur = self.read_place(target, loc)?;
                    let filled = fill_value_with(&cur, &fill_v, *byte_mode);
                    self.write_place_direct(target, filled, loc)?;
                } else {
                    self.clear_place(target, loc)?;
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::AssignFieldSymbol {
                fs_name,
                target,
                cast,
            } => {
                let base_binding = self.bind_fs_to_place(target, loc);
                if matches!(base_binding, FsBinding::Unassigned) {
                    self.frames
                        .last_mut()
                        .unwrap()
                        .field_symbols
                        .insert(fs_name.clone(), FsBinding::Unassigned);
                    self.sy.subrc = 4;
                    return Ok(FlowOutcome::Normal);
                }
                let final_binding = if let Some(cast_spec) = cast {
                    let cast_ty = match cast_spec {
                        AssignCast::Type(t) => self.resolve_runtime_type(t),
                        AssignCast::Like(e) => self.eval_expr(e, None, loc)?.abap_type(),
                        AssignCast::Implicit => self
                            .frames
                            .last()
                            .and_then(|f| f.field_symbol_types.get(fs_name).cloned())
                            .unwrap_or(AbapType::Any),
                    };
                    if cast_ty == AbapType::Any {
                        base_binding
                    } else {
                        FsBinding::CastView {
                            base: Box::new(base_binding),
                            cast_ty,
                        }
                    }
                } else {
                    base_binding
                };
                self.frames
                    .last_mut()
                    .unwrap()
                    .field_symbols
                    .insert(fs_name.clone(), final_binding);
                self.sy.subrc = 0;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::GetBit {
                pos,
                source,
                target,
            } => {
                let pos_i = self
                    .eval_expr(pos, None, loc)?
                    .to_i64()
                    .map_err(|e| self.raise_value_error(e, loc))?;
                if pos_i <= 0 {
                    return Err(self.raise_system_exception(
                        "CX_SY_BIT_NEG_POS",
                        format!("GET BIT position must be >= 1 (got {pos_i})"),
                        loc,
                    ));
                }
                let src_v = self.eval_expr(source, None, loc)?;
                let AbapValue::XString(bytes) = src_v
                    .convert_to(&AbapType::XString)
                    .map_err(|e| self.raise_value_error(e, loc))?
                else {
                    unreachable!()
                };
                let byte_idx = ((pos_i - 1) / 8) as usize;
                let bit_in_byte = ((pos_i - 1) % 8) as u32;
                if byte_idx < bytes.len() {
                    let mask = 0x80u8 >> bit_in_byte;
                    let bit = i32::from((bytes[byte_idx] & mask) != 0);
                    self.write_place_direct(target, AbapValue::Int4(bit), loc)?;
                    self.sy.subrc = 0;
                } else {
                    if let HirPlace::Ident {
                        inline_decl: true, ..
                    } = target
                    {
                        self.write_place_direct(target, AbapValue::Int4(0), loc)?;
                    }
                    self.sy.subrc = 4;
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::SetBit { pos, target, value } => {
                let pos_i = self
                    .eval_expr(pos, None, loc)?
                    .to_i64()
                    .map_err(|e| self.raise_value_error(e, loc))?;
                if pos_i <= 0 {
                    return Err(self.raise_system_exception(
                        "CX_SY_BIT_NEG_POS",
                        format!("SET BIT position must be >= 1 (got {pos_i})"),
                        loc,
                    ));
                }
                let bit_on = if let Some(ve) = value {
                    let v = self.eval_expr(ve, None, loc)?;
                    match v {
                        AbapValue::Bool(b) => b,
                        _ => v.to_i64().map_err(|e| self.raise_value_error(e, loc))? != 0,
                    }
                } else {
                    true
                };
                let cur_v = self.read_place(target, loc)?;
                let AbapValue::XString(mut bytes) = cur_v
                    .convert_to(&AbapType::XString)
                    .map_err(|e| self.raise_value_error(e, loc))?
                else {
                    unreachable!()
                };
                let byte_idx = ((pos_i - 1) / 8) as usize;
                let bit_in_byte = ((pos_i - 1) % 8) as u32;
                if byte_idx < bytes.len() {
                    let mask = 0x80u8 >> bit_in_byte;
                    if bit_on {
                        bytes[byte_idx] |= mask;
                    } else {
                        bytes[byte_idx] &= !mask;
                    }
                    self.write_place_direct(target, AbapValue::XString(bytes), loc)?;
                    self.sy.subrc = 0;
                } else {
                    self.sy.subrc = 4;
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Message { spec, into_target } => {
                let (_, _, _, _, _, _, _, text) = self.eval_message_spec(spec, loc)?;
                if let Some(t) = into_target {
                    self.write_place_direct(t, AbapValue::Str(Rc::from(text)), loc)?;
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Wait(secs_e) => {
                let _ = self.eval_expr(secs_e, None, loc)?;
                self.sy.subrc = 0;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::LogPoint => Ok(FlowOutcome::Normal),
            HirStmtKind::Retry => Ok(FlowOutcome::Retry),
            HirStmtKind::Resume => Ok(FlowOutcome::Resume),
            HirStmtKind::SetHandler {
                handlers,
                target,
                all_instances,
                activation,
            } => {
                let active = if let Some(act_e) = activation {
                    is_truthy(&self.eval_expr(act_e, None, loc)?)
                } else {
                    true
                };
                let sender_filter = if *all_instances {
                    None
                } else if let Some(t_e) = target {
                    match self.eval_expr(t_e, None, loc)? {
                        AbapValue::ObjRef { target: id, .. } => id,
                        _ => None,
                    }
                } else {
                    None
                };

                for (recv, meth) in handlers {
                    let (handler_obj, handler_class) = match recv {
                        CallReceiver::Static(cls) => (None, cls.clone()),
                        CallReceiver::ImplicitMe => {
                            let f = self.frames.last().unwrap();
                            let cls = f.me.map_or_else(
                                || f.class_name.clone(),
                                |id| self.heap[id].class_name.clone(),
                            );
                            (f.me, cls)
                        }
                        CallReceiver::Expr(e) => match self.eval_expr(e, None, loc)? {
                            AbapValue::ObjRef {
                                target: Some(id), ..
                            } => (Some(id), self.heap[id].class_name.clone()),
                            _ => continue,
                        },
                        CallReceiver::Super => continue,
                    };

                    let Some((def_cls, m_resolved)) =
                        self.resolve_method(&handler_class, &handler_class, meth)
                    else {
                        continue;
                    };
                    let Some((evt_name, src_cls)) = self
                        .program
                        .classes
                        .get(&def_cls)
                        .and_then(|c| c.methods.get(&m_resolved))
                        .and_then(|m| m.sig.event_handler.clone())
                    else {
                        continue;
                    };

                    if active {
                        let dup = self.event_handlers.iter().any(|s| {
                            s.event_name == evt_name
                                && s.source_class == src_cls
                                && s.sender_filter == sender_filter
                                && s.handler_obj == handler_obj
                                && s.handler_class == handler_class
                                && s.handler_method == m_resolved
                        });
                        if !dup {
                            self.event_handlers.push(EventSubscription {
                                event_name: evt_name,
                                source_class: src_cls,
                                sender_filter,
                                handler_obj,
                                handler_class,
                                handler_method: m_resolved,
                            });
                        }
                    } else {
                        self.event_handlers.retain(|s| {
                            !(s.event_name == evt_name
                                && s.handler_obj == handler_obj
                                && s.handler_class == handler_class
                                && s.handler_method == m_resolved
                                && (sender_filter.is_none() || s.sender_filter == sender_filter))
                        });
                    }
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::RaiseEvent { event_name, args } => {
                let (sender_id, sender_cls) = {
                    let f = self.frames.last().unwrap();
                    let cls = f.me.map_or_else(
                        || f.class_name.clone(),
                        |id| self.heap[id].class_name.clone(),
                    );
                    (f.me, cls)
                };
                // Evaluate event payload arguments once in raiser's frame
                let mut eval_args: Vec<abap_cloud_hir::HirCallArg> =
                    Vec::with_capacity(args.len() + 1);
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    eval_args.push(abap_cloud_hir::HirCallArg {
                        name: a.name.clone(),
                        expr: HirExpr::Literal(v),
                        target_place: None,
                    });
                }
                if let Some(sid) = sender_id {
                    eval_args.push(abap_cloud_hir::HirCallArg {
                        name: Some("SENDER".into()),
                        expr: HirExpr::Literal(AbapValue::ObjRef {
                            class_name: sender_cls.clone(),
                            target: Some(sid),
                        }),
                        target_place: None,
                    });
                }

                let matching: Vec<EventSubscription> = self
                    .event_handlers
                    .iter()
                    .filter(|s| {
                        let ev_match = s.event_name.eq_ignore_ascii_case(event_name)
                            || (!s.source_class.is_empty()
                                && format!("{}~{}", s.source_class, s.event_name)
                                    .eq_ignore_ascii_case(event_name))
                            || event_name.split_once('~').is_some_and(|(e_intf, e_short)| {
                                s.event_name.eq_ignore_ascii_case(e_short)
                                    && (s.source_class.is_empty()
                                        || s.source_class.eq_ignore_ascii_case(e_intf)
                                        || self.is_subtype_of(&sender_cls, &s.source_class))
                            })
                            || s.event_name.split_once('~').is_some_and(|(_, s_short)| {
                                s_short.eq_ignore_ascii_case(event_name)
                            });
                        ev_match
                            && (s.source_class.is_empty()
                                || self.is_subtype_of(&sender_cls, &s.source_class))
                            && (s.sender_filter.is_none() || s.sender_filter == sender_id)
                    })
                    .cloned()
                    .collect();

                for sub in matching {
                    let _ = self.invoke_method(
                        sub.handler_obj,
                        &sub.handler_class,
                        &sub.handler_class,
                        &sub.handler_method,
                        &eval_args,
                        loc,
                    )?;
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Shift {
                target,
                places,
                right,
                circular,
                deleting_leading,
                deleting_trailing,
                up_to,
            } => {
                let cur_val = self.read_place(target, loc)?;
                let mut s = cur_val.to_abap_string();
                if let Some(lead_e) = deleting_leading {
                    let pat = self.eval_expr(lead_e, None, loc)?.to_abap_string();
                    while !pat.is_empty() && s.starts_with(&pat) {
                        s = s[pat.len()..].to_string();
                    }
                    self.sy.subrc = 0;
                } else if let Some(trail_e) = deleting_trailing {
                    let pat = self.eval_expr(trail_e, None, loc)?.to_abap_string();
                    while !pat.is_empty() && s.ends_with(&pat) {
                        let new_len = s.len() - pat.len();
                        s.truncate(new_len);
                    }
                    self.sy.subrc = 0;
                } else if let Some(up_e) = up_to {
                    let pat = self.eval_expr(up_e, None, loc)?.to_abap_string();
                    if let Some(pos) = s.find(&pat) {
                        if *circular {
                            s = format!("{}{}", &s[pos..], &s[..pos]);
                        } else {
                            s = s[pos..].to_string();
                        }
                        self.sy.subrc = 0;
                    } else {
                        self.sy.subrc = 4;
                    }
                } else {
                    let n = if let Some(pe) = places {
                        self.eval_expr(pe, None, loc)?.to_i64().unwrap_or(1).max(0) as usize
                    } else {
                        1
                    };
                    let chars: Vec<char> = s.chars().collect();
                    let len = chars.len();
                    if len > 0 && n > 0 {
                        let shift = n % len;
                        if *circular {
                            if *right {
                                s = chars[len - shift..]
                                    .iter()
                                    .chain(&chars[..len - shift])
                                    .collect();
                            } else {
                                s = chars[shift..].iter().chain(&chars[..shift]).collect();
                            }
                        } else if *right {
                            let take = len.saturating_sub(n);
                            s = format!(
                                "{}{}",
                                " ".repeat(n.min(len)),
                                chars[..take].iter().collect::<String>()
                            );
                        } else {
                            let start = n.min(len);
                            s = chars[start..].iter().collect();
                        }
                    }
                    self.sy.subrc = 0;
                }
                self.write_place(target, AssignOp::Assign, AbapValue::Str(Rc::from(s)), loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Translate { target, to_upper } => {
                let cur = self.read_place(target, loc)?.to_abap_string();
                let next = if *to_upper {
                    cur.to_uppercase()
                } else {
                    cur.to_lowercase()
                };
                self.write_place(
                    target,
                    AssignOp::Assign,
                    AbapValue::Str(Rc::from(next)),
                    loc,
                )?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::Find {
                all_occurrences,
                is_regex,
                ignoring_case,
                in_table,
                pattern,
                source,
                results,
                submatches,
                match_line,
                match_offset,
                match_length,
                match_count,
            } => {
                let pat = self.eval_expr(pattern, None, loc)?.to_abap_string();
                let src_val = self.eval_expr(source, None, loc)?;
                let compiled_re = if *is_regex {
                    Some(
                        crate::stdlib::MiniRegex::compile(&pat, *ignoring_case).map_err(|msg| {
                            self.raise_system_exception("CX_SY_INVALID_REGEX", msg, loc)
                        })?,
                    )
                } else {
                    None
                };

                struct FoundItem {
                    line: usize,
                    offset: usize,
                    length: usize,
                    submatch_spans: Vec<Option<(usize, usize)>>,
                    submatch_texts: Vec<String>,
                }

                let collect_line =
                    |line_no: usize, text: &str, all_occ: bool, out: &mut Vec<FoundItem>| {
                        if let Some(re) = &compiled_re {
                            let chars: Vec<char> = text.chars().collect();
                            let ms = re.find_all(text);
                            for m in ms {
                                let mut spans = Vec::with_capacity(m.groups.len());
                                let mut texts = Vec::with_capacity(m.groups.len());
                                for g in &m.groups {
                                    if let Some((gs, ge)) = g {
                                        spans.push(Some((*gs, ge.saturating_sub(*gs))));
                                        texts.push(chars[*gs..*ge].iter().collect());
                                    } else {
                                        spans.push(None);
                                        texts.push(String::new());
                                    }
                                }
                                out.push(FoundItem {
                                    line: line_no,
                                    offset: m.start_char,
                                    length: m.end_char.saturating_sub(m.start_char),
                                    submatch_spans: spans,
                                    submatch_texts: texts,
                                });
                                if !all_occ {
                                    break;
                                }
                            }
                        } else if !pat.is_empty() {
                            let (hay, ndl) = if *ignoring_case {
                                (text.to_lowercase(), pat.to_lowercase())
                            } else {
                                (text.to_string(), pat.clone())
                            };
                            let mut search_from = 0usize;
                            while let Some(rel) = hay[search_from..].find(&ndl) {
                                let bpos = search_from + rel;
                                let char_off = hay[..bpos].chars().count();
                                let char_len = ndl.chars().count();
                                out.push(FoundItem {
                                    line: line_no,
                                    offset: char_off,
                                    length: char_len,
                                    submatch_spans: Vec::new(),
                                    submatch_texts: Vec::new(),
                                });
                                if !all_occ {
                                    break;
                                }
                                search_from = bpos + ndl.len().max(1);
                            }
                        }
                    };

                let mut found: Vec<FoundItem> = Vec::new();
                if *in_table || matches!(src_val, AbapValue::Table(_)) {
                    if let AbapValue::Table(rc_tab) = src_val {
                        for (idx, row) in rc_tab.rows.iter().enumerate() {
                            let text = row.to_abap_string();
                            collect_line(idx + 1, &text, *all_occurrences, &mut found);
                            if !*all_occurrences && !found.is_empty() {
                                break;
                            }
                        }
                    }
                } else {
                    let src = src_val.to_abap_string();
                    collect_line(0, &src, *all_occurrences, &mut found);
                }

                // Populate `RESULTS` (`MATCH_RESULT_TAB` for ALL or pre-declared table, `MATCH_RESULT` for FIRST)
                if let Some(res_place) = results {
                    let sub_st = match abap_cloud_hir::types_lower::submatch_result_type() {
                        AbapType::Struct(s) => s,
                        _ => unreachable!(),
                    };
                    let mr_ty = abap_cloud_hir::types_lower::match_result_type();
                    let mr_st = match &mr_ty {
                        AbapType::Struct(s) => Rc::clone(s),
                        _ => unreachable!(),
                    };
                    let sub_tt = Rc::new(TableType {
                        kind: TableKind::Standard,
                        row_type: AbapType::Struct(Rc::clone(&sub_st)),
                        key_fields: Vec::new(),
                        unique: false,
                        secondary_keys: Vec::new(),
                    });
                    let mr_tt = Rc::new(TableType {
                        kind: TableKind::Standard,
                        row_type: mr_ty,
                        key_fields: Vec::new(),
                        unique: false,
                        secondary_keys: Vec::new(),
                    });

                    let build_mr = |item: &FoundItem| -> AbapValue {
                        let sub_rows: Vec<AbapValue> = item
                            .submatch_spans
                            .iter()
                            .map(|sp| {
                                let (so, sl) = match sp {
                                    Some((o, l)) => (*o as i32, *l as i32),
                                    None => (-1, 0),
                                };
                                AbapValue::Struct(Box::new(StructValue {
                                    ty: Rc::clone(&sub_st),
                                    fields: vec![AbapValue::Int4(so), AbapValue::Int4(sl)],
                                }))
                            })
                            .collect();
                        AbapValue::Struct(Box::new(StructValue {
                            ty: Rc::clone(&mr_st),
                            fields: vec![
                                AbapValue::Int4(item.line as i32),
                                AbapValue::Int4(item.offset as i32),
                                AbapValue::Int4(item.length as i32),
                                AbapValue::Table(Rc::new(ItabData::from_rows(
                                    Rc::clone(&sub_tt),
                                    sub_rows,
                                ))),
                            ],
                        }))
                    };

                    let target_is_existing_table =
                        !matches!(
                            res_place,
                            HirPlace::Ident {
                                inline_decl: true,
                                ..
                            }
                        ) && matches!(self.read_place(res_place, loc), Ok(AbapValue::Table(_)));

                    if *all_occurrences || target_is_existing_table {
                        let rows: Vec<AbapValue> = found.iter().map(build_mr).collect();
                        self.write_place(
                            res_place,
                            AssignOp::Assign,
                            AbapValue::Table(Rc::new(ItabData::from_rows(mr_tt, rows))),
                            loc,
                        )?;
                    } else if let Some(first) = found.first() {
                        self.write_place(res_place, AssignOp::Assign, build_mr(first), loc)?;
                    } else {
                        let empty_mr = AbapValue::initial_for(&AbapType::Struct(mr_st));
                        self.write_place(res_place, AssignOp::Assign, empty_mr, loc)?;
                    }
                }

                if found.is_empty() {
                    self.sy.subrc = 4;
                    if let Some(mc) = match_count {
                        self.write_place(mc, AssignOp::Assign, AbapValue::Int4(0), loc)?;
                    }
                    for sm in submatches {
                        self.write_place(sm, AssignOp::Assign, AbapValue::Str(Rc::from("")), loc)?;
                    }
                } else {
                    self.sy.subrc = 0;
                    let picked = if *all_occurrences {
                        found.last().unwrap()
                    } else {
                        &found[0]
                    };
                    if let Some(mln) = match_line {
                        self.write_place(
                            mln,
                            AssignOp::Assign,
                            AbapValue::Int4(picked.line as i32),
                            loc,
                        )?;
                    }
                    if let Some(mo) = match_offset {
                        self.write_place(
                            mo,
                            AssignOp::Assign,
                            AbapValue::Int4(picked.offset as i32),
                            loc,
                        )?;
                    }
                    if let Some(ml) = match_length {
                        self.write_place(
                            ml,
                            AssignOp::Assign,
                            AbapValue::Int4(picked.length as i32),
                            loc,
                        )?;
                    }
                    if let Some(mc) = match_count {
                        self.write_place(
                            mc,
                            AssignOp::Assign,
                            AbapValue::Int4(found.len() as i32),
                            loc,
                        )?;
                    }
                    for (i, sm_place) in submatches.iter().enumerate() {
                        let txt = picked.submatch_texts.get(i).cloned().unwrap_or_default();
                        self.write_place(
                            sm_place,
                            AssignOp::Assign,
                            AbapValue::Str(Rc::from(txt)),
                            loc,
                        )?;
                    }
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::AssignDynamic {
                receiver,
                is_static,
                name_expr,
                fs_name,
            } => {
                let raw_name = self
                    .eval_expr(name_expr, None, loc)?
                    .to_abap_string()
                    .trim()
                    .to_ascii_uppercase();
                let binding = if let Some(recv_e) = receiver {
                    if *is_static {
                        let cls_name = self
                            .eval_expr(recv_e, None, loc)?
                            .to_abap_string()
                            .trim()
                            .to_ascii_uppercase();
                        let _ = self.ensure_class_initialized(&cls_name, loc);
                        if self
                            .static_attrs
                            .contains_key(&(cls_name.clone(), raw_name.clone()))
                        {
                            FsBinding::StaticAttr {
                                class_name: cls_name,
                                attr: raw_name,
                            }
                        } else {
                            FsBinding::Unassigned
                        }
                    } else {
                        match self.eval_expr(recv_e, None, loc)? {
                            AbapValue::ObjRef {
                                target: Some(obj_id),
                                ..
                            } => {
                                let obj_cls = self.heap[obj_id].class_name.clone();
                                if self.heap[obj_id].attrs.contains_key(&raw_name) {
                                    self.check_attr_visibility(&obj_cls, &raw_name, false, loc)?;
                                    FsBinding::HeapAttr {
                                        obj_id,
                                        attr: raw_name,
                                    }
                                } else {
                                    FsBinding::Unassigned
                                }
                            }
                            AbapValue::DataRef {
                                target: Some(id), ..
                            } => {
                                if raw_name == "*" {
                                    FsBinding::DataRefVal { obj_id: id }
                                } else if self.read_data_ref(id).field(&raw_name).is_some() {
                                    FsBinding::StructField {
                                        base: Box::new(FsBinding::DataRefVal { obj_id: id }),
                                        field: raw_name,
                                    }
                                } else {
                                    FsBinding::Unassigned
                                }
                            }
                            _ => FsBinding::Unassigned,
                        }
                    }
                } else {
                    self.resolve_dynamic_assign_name(&raw_name, loc)?
                };

                let ok = !matches!(binding, FsBinding::Unassigned);
                self.frames
                    .last_mut()
                    .unwrap()
                    .field_symbols
                    .insert(fs_name.clone(), binding);
                self.sy.subrc = if ok { 0 } else { 4 };
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::DynamicCallMethod {
                target,
                args,
                param_table,
                exception_table,
            } => {
                self.exec_dynamic_call_method(
                    target,
                    args,
                    param_table.as_ref(),
                    exception_table.as_ref(),
                    loc,
                )?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::CreateObjectDynamic {
                target,
                class_name,
                args,
                param_table,
                exception_table,
            } => {
                self.exec_create_object_dynamic(
                    target,
                    class_name,
                    args,
                    param_table.as_ref(),
                    exception_table.as_ref(),
                    loc,
                )?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::GetTimeStamp { target } => {
                let ts = format!("{}{}", self.sy.datum, self.sy.uzeit);
                self.write_place(target, AssignOp::Assign, AbapValue::Str(Rc::from(ts)), loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::ConvertTimeStamp {
                timestamp,
                time_zone,
                into_date,
                into_time,
            } => {
                let ts_str = self.eval_expr(timestamp, None, loc)?.to_abap_string();
                let tz_str = self.eval_expr(time_zone, None, loc)?.to_abap_string();
                let digits: String = ts_str.chars().filter(char::is_ascii_digit).collect();
                if digits.len() >= 14 {
                    let mut d_bytes = *b"00000000";
                    d_bytes.copy_from_slice(&digits.as_bytes()[0..8]);
                    let mut t_bytes = *b"000000";
                    t_bytes.copy_from_slice(&digits.as_bytes()[8..14]);
                    let offset_sec = tz_offset_seconds(&tz_str);
                    let total_sec = abap_cloud_value::datetime::dats_to_abap_int(&d_bytes) * 86_400
                        + abap_cloud_value::datetime::tims_to_seconds(&t_bytes)
                        + offset_sec;
                    let new_days = total_sec.div_euclid(86_400);
                    let new_secs = total_sec.rem_euclid(86_400);
                    let out_d = abap_cloud_value::datetime::abap_int_to_dats(new_days);
                    let out_t = abap_cloud_value::datetime::seconds_to_tims(new_secs);
                    if let Some(dp) = into_date {
                        self.write_place(dp, AssignOp::Assign, AbapValue::Date(out_d), loc)?;
                    }
                    if let Some(tp) = into_time {
                        self.write_place(tp, AssignOp::Assign, AbapValue::Time(out_t), loc)?;
                    }
                    self.sy.subrc = 0;
                } else {
                    self.sy.subrc = 12;
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::ConvertDateToTimeStamp {
                date,
                time,
                into_timestamp,
                time_zone,
            } => {
                let d_val = self
                    .eval_expr(date, Some(&AbapType::Date), loc)?
                    .convert_to(&AbapType::Date)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                let t_val = if let Some(te) = time {
                    self.eval_expr(te, Some(&AbapType::Time), loc)?
                        .convert_to(&AbapType::Time)
                        .map_err(|e| self.raise_value_error(e, loc))?
                } else {
                    AbapValue::Time(*b"000000")
                };
                let tz_str = self.eval_expr(time_zone, None, loc)?.to_abap_string();
                let (AbapValue::Date(db), AbapValue::Time(tb)) = (d_val, t_val) else {
                    unreachable!()
                };
                let offset_sec = tz_offset_seconds(&tz_str);
                let utc_sec = abap_cloud_value::datetime::dats_to_abap_int(&db) * 86_400
                    + abap_cloud_value::datetime::tims_to_seconds(&tb)
                    - offset_sec;
                let utc_days = utc_sec.div_euclid(86_400);
                let utc_rem = utc_sec.rem_euclid(86_400);
                let ud = abap_cloud_value::datetime::abap_int_to_dats(utc_days);
                let ut = abap_cloud_value::datetime::seconds_to_tims(utc_rem);
                let ts_out = format!(
                    "{}{}",
                    std::str::from_utf8(&ud).unwrap_or("00000000"),
                    std::str::from_utf8(&ut).unwrap_or("000000")
                );
                self.write_place(
                    into_timestamp,
                    AssignOp::Assign,
                    AbapValue::Str(Rc::from(ts_out)),
                    loc,
                )?;
                self.sy.subrc = 0;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::CaseTypeOf {
                operand,
                arms,
                others_body,
            } => {
                let op_val = self.eval_expr(operand, None, loc)?;
                if let AbapValue::ObjRef {
                    target: Some(obj_id),
                    ..
                } = op_val
                {
                    let actual_cls = self.heap[obj_id].class_name.clone();
                    for arm in arms {
                        if arm.class_name == "OBJECT"
                            || self.is_subtype_of(&actual_cls, &arm.class_name)
                        {
                            if let Some((vname, _)) = &arm.into_var {
                                self.frames.last_mut().unwrap().set_local(
                                    vname,
                                    AbapValue::ObjRef {
                                        class_name: arm.class_name.clone(),
                                        target: Some(obj_id),
                                    },
                                );
                            }
                            let sub_chunk = self.compile_stmts_for_current_frame(&arm.body);
                            return self.run_chunk(&sub_chunk);
                        }
                    }
                }
                if !others_body.is_empty() {
                    let sub_chunk = self.compile_stmts_for_current_frame(others_body);
                    return self.run_chunk(&sub_chunk);
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::AssignComponent {
                component,
                structure,
                fs_name,
            } => {
                let comp_val = self.eval_expr(component, None, loc)?;
                let st_val = self.read_place(structure, loc)?;
                let field_name = if let AbapValue::Struct(sv) = &st_val {
                    match &comp_val {
                        AbapValue::Int4(n) if *n > 0 => {
                            sv.ty.fields.get((*n - 1) as usize).map(|f| f.name.clone())
                        }
                        AbapValue::Int8(n) if *n > 0 => {
                            sv.ty.fields.get((*n - 1) as usize).map(|f| f.name.clone())
                        }
                        other => {
                            let s = other.to_abap_string();
                            let trimmed = s.trim();
                            if let Ok(idx_1) = trimmed.parse::<usize>()
                                && idx_1 > 0
                                && !matches!(other, AbapValue::Str(_) | AbapValue::Char { .. })
                            {
                                sv.ty.fields.get(idx_1 - 1).map(|f| f.name.clone())
                            } else {
                                sv.ty
                                    .field_index(trimmed)
                                    .map(|idx| sv.ty.fields[idx].name.clone())
                            }
                        }
                    }
                } else {
                    None
                };

                let fs_up = fs_name.to_ascii_uppercase();
                if let Some(fname) = field_name {
                    let base_binding = self.bind_fs_to_place(structure, loc);
                    let binding = if matches!(base_binding, FsBinding::Unassigned) {
                        FsBinding::Unassigned
                    } else {
                        FsBinding::StructField {
                            base: Box::new(base_binding),
                            field: fname,
                        }
                    };
                    if matches!(binding, FsBinding::Unassigned) {
                        self.frames
                            .last_mut()
                            .unwrap()
                            .field_symbols
                            .insert(fs_up, FsBinding::Unassigned);
                        self.sy.subrc = 4;
                    } else {
                        self.frames
                            .last_mut()
                            .unwrap()
                            .field_symbols
                            .insert(fs_up, binding);
                        self.sy.subrc = 0;
                    }
                } else {
                    self.frames
                        .last_mut()
                        .unwrap()
                        .field_symbols
                        .insert(fs_up, FsBinding::Unassigned);
                    self.sy.subrc = 4;
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::CreateData {
                target,
                type_spec,
                handle,
            } => {
                let target_dref_ty = if let Some(h_expr) = handle {
                    match self.eval_expr(h_expr, None, loc)? {
                        AbapValue::ObjRef {
                            target: Some(id), ..
                        } => self.rtti_types.get(&id).cloned().unwrap_or(AbapType::Any),
                        _ => AbapType::Any,
                    }
                } else if let Some(ts) = type_spec {
                    self.resolve_runtime_type(ts)
                } else {
                    match self.infer_place_type(target) {
                        Some(AbapType::DataRef(inner)) => self.resolve_runtime_type(&inner),
                        _ => AbapType::Any,
                    }
                };
                let init_val = AbapValue::initial_for(&target_dref_ty);
                let dref = self.alloc_data_ref(target_dref_ty, init_val);
                self.write_place(target, AssignOp::Assign, dref, loc)?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::CallTransformation {
                name,
                options,
                source_raw,
                sources,
                result_is_json,
                result_raw,
                results,
            } => {
                self.exec_call_transformation(
                    name,
                    options,
                    source_raw.as_ref(),
                    sources,
                    *result_is_json,
                    result_raw.as_ref(),
                    results,
                    loc,
                )?;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::CaseDataTypeOf {
                operand,
                arms,
                others_body,
            } => {
                let op_val = self.eval_expr(operand, None, loc)?;
                let mut matched_body: Option<(&[abap_cloud_hir::HirStmt], Option<&str>)> = None;
                for (compat_target, opt_fs, body) in arms {
                    if self.eval_is_compatible(&op_val, compat_target, loc)? {
                        matched_body = Some((body, opt_fs.as_deref()));
                        break;
                    }
                }
                if let Some((body_stmts, opt_fs)) = matched_body {
                    if let Some(fs_name) = opt_fs {
                        let binding = self.bind_fs_for_expr(operand, &op_val);
                        self.frames
                            .last_mut()
                            .unwrap()
                            .field_symbols
                            .insert(fs_name.to_string(), binding);
                    }
                    let sub_chunk = self.compile_stmts_for_current_frame(body_stmts);
                    return self.run_chunk(&sub_chunk);
                }
                if !others_body.is_empty() {
                    let sub_chunk = self.compile_stmts_for_current_frame(others_body);
                    return self.run_chunk(&sub_chunk);
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::TestSeam { body, .. } => {
                if !body.is_empty() {
                    let sub_chunk = self.compile_stmts_for_current_frame(body);
                    return self.run_chunk(&sub_chunk);
                }
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::CommitWork => {
                self.db_committed_snapshot = Some(self.db.clone());
                self.sy.subrc = 0;
                Ok(FlowOutcome::Normal)
            }
            HirStmtKind::RollbackWork => {
                if let Some(snap) = &self.db_committed_snapshot {
                    self.db = snap.clone();
                }
                self.sy.subrc = 0;
                Ok(FlowOutcome::Normal)
            }
            _ => Ok(FlowOutcome::Normal),
        }
    }

    fn exec_select(
        &mut self,
        desc: &SelectDescriptor,
        loc: &SourceLoc,
    ) -> Result<FlowOutcome, VmSignal> {
        let rel = self.eval_query_plan(&desc.spec.query, &HashMap::new(), loc, 0)?;
        let count = rel.rows.len();
        self.sy.dbcnt = count as i32;
        self.sy.subrc = if count > 0 { 0 } else { 4 };

        // Case 1a: `SELECT ... INTO TABLE <itab> PACKAGE SIZE <n> ... ENDSELECT.`
        if !desc.loop_body.code.is_empty()
            && matches!(desc.spec.target, SelectIntoTarget::Table { .. })
        {
            let pkg_size = if let Some(pkg_expr) = &desc.spec.package_size {
                let v = self.eval_sql_expr_scalar(pkg_expr, loc)?;
                let n = v.to_i64().unwrap_or(0);
                if n <= 0 {
                    rel.rows.len().max(1)
                } else {
                    n as usize
                }
            } else {
                rel.rows.len().max(1)
            };

            let mut cumulative = 0usize;
            let mut offset = 0usize;
            while offset < rel.rows.len() {
                let end = (offset + pkg_size).min(rel.rows.len());
                let batch_rows = &rel.rows[offset..end];
                let batch_nulls: &[Vec<bool>] = if end <= rel.null_flags.len() {
                    &rel.null_flags[offset..end]
                } else {
                    &[]
                };
                cumulative += batch_rows.len();
                self.sy.dbcnt = cumulative as i32;
                self.sy.subrc = 0;

                self.write_select_table_batch(desc, &rel.row_type, batch_rows, batch_nulls, loc)?;
                match self.run_chunk(&desc.loop_body)? {
                    FlowOutcome::Normal | FlowOutcome::LoopContinue => {}
                    FlowOutcome::LoopExit => break,
                    other @ (FlowOutcome::MethodReturn(_)
                    | FlowOutcome::Retry
                    | FlowOutcome::Resume) => return Ok(other),
                }
                offset = end;
            }
            return Ok(FlowOutcome::Normal);
        }

        // Case 1b: `SELECT ... ENDSELECT` row-by-row loop!
        if !desc.loop_body.code.is_empty() {
            for (ridx, r) in rel.rows.into_iter().enumerate() {
                let row_nulls = rel.null_flags.get(ridx).map(Vec::as_slice).unwrap_or(&[]);
                let row_val = AbapValue::Struct(Box::new(r));
                self.write_select_row(desc, &rel.row_type, row_val, row_nulls, loc)?;
                match self.run_chunk(&desc.loop_body)? {
                    FlowOutcome::Normal | FlowOutcome::LoopContinue => {}
                    FlowOutcome::LoopExit => break,
                    other @ (FlowOutcome::MethodReturn(_)
                    | FlowOutcome::Retry
                    | FlowOutcome::Resume) => return Ok(other),
                }
            }
            return Ok(FlowOutcome::Normal);
        }

        // Case 2: `INTO [APPENDING] TABLE`
        match &desc.spec.target {
            SelectIntoTarget::Table { .. } => {
                self.write_select_table_batch(
                    desc,
                    &rel.row_type,
                    &rel.rows,
                    &rel.null_flags,
                    loc,
                )?;
            }
            _ => {
                // `SELECT SINGLE` (or non-table `INTO @ls` / `INTO NEW @DATA(lr)` / `INTO (@lv_a, @lv_b)`)
                if let Some(first_row) = rel.rows.into_iter().next() {
                    self.sy.dbcnt = 1;
                    let row_nulls = rel.null_flags.first().map(Vec::as_slice).unwrap_or(&[]);
                    self.write_select_row(
                        desc,
                        &rel.row_type,
                        AbapValue::Struct(Box::new(first_row)),
                        row_nulls,
                        loc,
                    )?;
                } else if let SelectIntoTarget::WorkArea {
                    place,
                    into_new: true,
                    ..
                } = &desc.spec.target
                {
                    let unbound = AbapValue::DataRef {
                        target_type: AbapType::Any,
                        target: None,
                    };
                    self.write_place(place, AssignOp::Assign, unbound, loc)?;
                }
            }
        }

        Ok(FlowOutcome::Normal)
    }

    fn exec_open_cursor(
        &mut self,
        cursor: &HirPlace,
        select: &abap_cloud_hir::HirSelect,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let rel = self.eval_query_plan(&select.query, &HashMap::new(), loc, 0)?;
        let handle = self.next_sql_cursor_id.max(1);
        self.next_sql_cursor_id = handle.saturating_add(1);
        let single_scalar_proj = select.query.projections.len() == 1
            && matches!(select.query.projections[0], SelectItem::Expr { .. });
        self.sql_cursors.insert(
            handle,
            SqlCursorState {
                rel,
                offset: 0,
                single_scalar_proj,
            },
        );
        self.write_place(cursor, AssignOp::Assign, AbapValue::Int4(handle), loc)?;
        self.sy.subrc = 0;
        self.sy.dbcnt = 0;
        Ok(())
    }

    fn exec_fetch_next_cursor(
        &mut self,
        cursor_expr: &HirExpr,
        target: &SelectIntoTarget,
        package_size: Option<&abap_cloud_hir::SqlExpr>,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let handle_val = self.eval_expr(cursor_expr, None, loc)?;
        let handle = handle_val.to_i64().unwrap_or(0) as i32;

        let Some(cur_state) = self.sql_cursors.get(&handle).cloned() else {
            return Err(self.raise_system_exception(
                "CX_SY_OPEN_SQL_DB",
                format!("Invalid or closed database cursor handle `{handle}`"),
                loc,
            ));
        };

        let total_rows = cur_state.rel.rows.len();
        let start = cur_state.offset;

        match target {
            SelectIntoTarget::Table { appending, .. } => {
                let pkg_n = if let Some(pkg_expr) = package_size {
                    let v = match pkg_expr {
                        abap_cloud_hir::SqlExpr::ColumnPath { segments } if segments.len() == 1 => {
                            self.eval_expr(&HirExpr::Var(segments[0].name.clone()), None, loc)
                                .unwrap_or(AbapValue::Int4(0))
                        }
                        other => self.eval_sql_expr_scalar(other, loc)?,
                    };
                    let n = v.to_i64().unwrap_or(0);
                    if n <= 0 {
                        total_rows.saturating_sub(start)
                    } else {
                        n as usize
                    }
                } else {
                    total_rows.saturating_sub(start)
                };

                if start >= total_rows {
                    // Exhausted: clear non-appending table target (or initialize inline target as empty)
                    if !*appending {
                        self.write_target_table_batch(
                            target,
                            None,
                            &cur_state.rel.row_type,
                            &[],
                            &[],
                            loc,
                        )?;
                    }
                    self.sy.subrc = 4;
                    self.sy.dbcnt = start as i32;
                    return Ok(());
                }

                let end = (start + pkg_n).min(total_rows);
                let batch_rows = &cur_state.rel.rows[start..end];
                let batch_nulls = if end <= cur_state.rel.null_flags.len() {
                    &cur_state.rel.null_flags[start..end]
                } else {
                    &[]
                };
                self.write_target_table_batch(
                    target,
                    None,
                    &cur_state.rel.row_type,
                    batch_rows,
                    batch_nulls,
                    loc,
                )?;
                if let Some(st) = self.sql_cursors.get_mut(&handle) {
                    st.offset = end;
                }
                self.sy.subrc = 0;
                self.sy.dbcnt = end as i32;
            }
            SelectIntoTarget::WorkArea { .. } | SelectIntoTarget::ScalarList(_) => {
                if start >= total_rows {
                    self.sy.subrc = 4;
                    self.sy.dbcnt = start as i32;
                    return Ok(());
                }
                let row = cur_state.rel.rows[start].clone();
                let row_nulls = cur_state
                    .rel
                    .null_flags
                    .get(start)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                self.write_target_row(
                    target,
                    None,
                    cur_state.single_scalar_proj,
                    &cur_state.rel.row_type,
                    AbapValue::Struct(Box::new(row)),
                    row_nulls,
                    loc,
                )?;
                let next_offset = start + 1;
                if let Some(st) = self.sql_cursors.get_mut(&handle) {
                    st.offset = next_offset;
                }
                self.sy.subrc = 0;
                self.sy.dbcnt = next_offset as i32;
            }
        }

        Ok(())
    }

    fn exec_close_cursor(
        &mut self,
        cursor_expr: &HirExpr,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let handle_val = self.eval_expr(cursor_expr, None, loc)?;
        let handle = handle_val.to_i64().unwrap_or(0) as i32;
        self.sql_cursors.remove(&handle);
        if let Some(place) = expr_to_assignable_place(cursor_expr) {
            self.write_place(&place, AssignOp::Assign, AbapValue::Int4(0), loc)?;
        }
        self.sy.subrc = 0;
        Ok(())
    }

    fn write_select_table_batch(
        &mut self,
        desc: &SelectDescriptor,
        src_row_ty: &Rc<StructType>,
        batch_rows: &[StructValue],
        batch_nulls: &[Vec<bool>],
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        self.write_target_table_batch(
            &desc.spec.target,
            desc.spec.indicators.as_ref(),
            src_row_ty,
            batch_rows,
            batch_nulls,
            loc,
        )
    }

    fn write_target_table_batch(
        &mut self,
        target: &SelectIntoTarget,
        indicators: Option<&SqlIndicatorsSpec>,
        src_row_ty: &Rc<StructType>,
        batch_rows: &[StructValue],
        batch_nulls: &[Vec<bool>],
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let SelectIntoTarget::Table {
            place,
            corresponding,
            appending,
            into_new,
        } = target
        else {
            return Ok(());
        };
        let is_inline = matches!(
            place,
            HirPlace::Ident {
                inline_decl: true,
                ..
            }
        );
        if *into_new {
            // `SELECT ... INTO [CORRESPONDING FIELDS OF] TABLE NEW @DATA(lr)` / `@lr`
            let existing_tab_ty = if !is_inline
                && let Ok(AbapValue::DataRef {
                    target_type: AbapType::Table(tt),
                    ..
                }) = self.read_place(place, loc)
            {
                Some(tt)
            } else {
                None
            };
            let tt = existing_tab_ty.unwrap_or_else(|| {
                Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: AbapType::Struct(Rc::clone(src_row_ty)),
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                })
            });
            let target_row_ty = tt.row_type.clone();
            let mut itab = ItabData::new(Rc::clone(&tt));
            for (ridx, r) in batch_rows.iter().enumerate() {
                let src_val = AbapValue::Struct(Box::new(r.clone()));
                let mut coerced = if is_inline && !*corresponding {
                    src_val
                } else if *corresponding || matches!(target_row_ty, AbapType::Struct(_)) {
                    let mut dst_row = AbapValue::initial_for(&target_row_ty);
                    if dst_row.move_corresponding_from(&src_val, &[]).is_ok() {
                        dst_row
                    } else {
                        src_val
                            .convert_to(&target_row_ty)
                            .map_err(|e| self.raise_value_error(e, loc))?
                    }
                } else {
                    let first_col = match &src_val {
                        AbapValue::Struct(s) => {
                            s.fields.first().cloned().unwrap_or(AbapValue::Int4(0))
                        }
                        other => other.clone(),
                    };
                    first_col
                        .convert_to(&target_row_ty)
                        .map_err(|e| self.raise_value_error(e, loc))?
                };
                if let Some(ind_spec) = indicators {
                    let row_nulls = batch_nulls.get(ridx).map(Vec::as_slice).unwrap_or(&[]);
                    apply_indicators(&mut coerced, src_row_ty, row_nulls, ind_spec);
                }
                let _ = itab
                    .append(coerced)
                    .map_err(|e| self.raise_value_error(e, loc))?;
            }
            let tab_ty = AbapType::Table(tt);
            let dref = self.alloc_data_ref(tab_ty, AbapValue::Table(Rc::new(itab)));
            self.write_place(place, AssignOp::Assign, dref, loc)?;
            return Ok(());
        }
        let inline_append_existing = is_inline
            && *appending
            && matches!(self.read_place(place, loc), Ok(AbapValue::Table(_)));
        if is_inline && !inline_append_existing {
            let tt = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(Rc::clone(src_row_ty)),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });
            let mut itab = ItabData::new(tt);
            for (ridx, r) in batch_rows.iter().enumerate() {
                let mut row_val = AbapValue::Struct(Box::new(r.clone()));
                if let Some(ind_spec) = indicators {
                    let row_nulls = batch_nulls.get(ridx).map(Vec::as_slice).unwrap_or(&[]);
                    apply_indicators(&mut row_val, src_row_ty, row_nulls, ind_spec);
                }
                itab.rows.push(row_val);
            }
            self.write_place(
                place,
                AssignOp::Assign,
                AbapValue::Table(Rc::new(itab)),
                loc,
            )?;
        } else {
            let existing = self.read_place(place, loc)?;
            let AbapValue::Table(mut rc_tab) = existing else {
                return Err(self.raise_system_exception(
                    "CX_SY_OPEN_SQL_DB",
                    "INTO TABLE target is not an internal table",
                    loc,
                ));
            };
            let tab_mut = Rc::make_mut(&mut rc_tab);
            if !*appending {
                tab_mut.rows.clear();
            }
            let target_row_ty = tab_mut.ty.row_type.clone();
            for (ridx, r) in batch_rows.iter().enumerate() {
                let src_val = AbapValue::Struct(Box::new(r.clone()));
                let mut coerced = if *corresponding || matches!(target_row_ty, AbapType::Struct(_))
                {
                    let mut dst_row = AbapValue::initial_for(&target_row_ty);
                    if dst_row.move_corresponding_from(&src_val, &[]).is_ok() {
                        dst_row
                    } else {
                        src_val
                            .convert_to(&target_row_ty)
                            .map_err(|e| self.raise_value_error(e, loc))?
                    }
                } else {
                    // Single-column select into scalar table (`TABLE OF string` / `TABLE OF i`)!
                    let first_col = match &src_val {
                        AbapValue::Struct(s) => {
                            s.fields.first().cloned().unwrap_or(AbapValue::Int4(0))
                        }
                        other => other.clone(),
                    };
                    first_col
                        .convert_to(&target_row_ty)
                        .map_err(|e| self.raise_value_error(e, loc))?
                };
                if let Some(ind_spec) = indicators {
                    let row_nulls = batch_nulls.get(ridx).map(Vec::as_slice).unwrap_or(&[]);
                    apply_indicators(&mut coerced, src_row_ty, row_nulls, ind_spec);
                }
                let _ = tab_mut
                    .append(coerced)
                    .map_err(|e| self.raise_value_error(e, loc))?;
            }
            self.write_place(place, AssignOp::Assign, AbapValue::Table(rc_tab), loc)?;
        }
        Ok(())
    }

    fn write_select_row(
        &mut self,
        desc: &SelectDescriptor,
        src_row_ty: &StructType,
        src_row: AbapValue,
        row_nulls: &[bool],
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let single_scalar_proj = desc.spec.query.projections.len() == 1
            && matches!(desc.spec.query.projections[0], SelectItem::Expr { .. });
        self.write_target_row(
            &desc.spec.target,
            desc.spec.indicators.as_ref(),
            single_scalar_proj,
            src_row_ty,
            src_row,
            row_nulls,
            loc,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn write_target_row(
        &mut self,
        target: &SelectIntoTarget,
        indicators: Option<&SqlIndicatorsSpec>,
        single_scalar_proj: bool,
        src_row_ty: &StructType,
        src_row: AbapValue,
        row_nulls: &[bool],
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        match target {
            SelectIntoTarget::WorkArea {
                place,
                corresponding,
                into_new,
            } => {
                let is_inline = matches!(
                    place,
                    HirPlace::Ident {
                        inline_decl: true,
                        ..
                    }
                );
                if *into_new {
                    // `SELECT ... INTO [CORRESPONDING FIELDS OF] NEW @DATA(lr)` / `@lr`
                    let target_inner_ty = if !is_inline
                        && let Ok(AbapValue::DataRef { target_type, .. }) =
                            self.read_place(place, loc)
                        && target_type != AbapType::Any
                    {
                        Some(target_type)
                    } else {
                        None
                    };
                    let boxed_val = if let Some(inner_ty) = target_inner_ty {
                        if matches!(inner_ty, AbapType::Struct(_)) {
                            let mut dst = AbapValue::initial_for(&inner_ty);
                            if *corresponding || dst.move_corresponding_from(&src_row, &[]).is_ok()
                            {
                                let _ = dst.move_corresponding_from(&src_row, &[]);
                                if let Some(ind_spec) = indicators {
                                    apply_indicators(&mut dst, src_row_ty, row_nulls, ind_spec);
                                }
                                dst
                            } else {
                                let mut out_val = src_row;
                                if let Some(ind_spec) = indicators {
                                    apply_indicators(&mut out_val, src_row_ty, row_nulls, ind_spec);
                                }
                                out_val
                            }
                        } else if let AbapValue::Struct(s) = &src_row
                            && let Some(first_field) = s.fields.first()
                        {
                            first_field
                                .convert_to(&inner_ty)
                                .map_err(|e| self.raise_value_error(e, loc))?
                        } else {
                            src_row
                                .convert_to(&inner_ty)
                                .map_err(|e| self.raise_value_error(e, loc))?
                        }
                    } else if single_scalar_proj
                        && let AbapValue::Struct(s) = &src_row
                        && s.fields.len() == 1
                    {
                        s.fields[0].clone()
                    } else {
                        let mut out_val = src_row;
                        if let Some(ind_spec) = indicators {
                            apply_indicators(&mut out_val, src_row_ty, row_nulls, ind_spec);
                        }
                        out_val
                    };
                    let dref = self.alloc_data_ref(boxed_val.abap_type(), boxed_val);
                    self.write_place(place, AssignOp::Assign, dref, loc)?;
                } else if is_inline {
                    if single_scalar_proj
                        && let AbapValue::Struct(s) = &src_row
                        && s.fields.len() == 1
                    {
                        self.write_place(place, AssignOp::Assign, s.fields[0].clone(), loc)?;
                    } else {
                        let mut out_val = src_row;
                        if let Some(ind_spec) = indicators {
                            apply_indicators(&mut out_val, src_row_ty, row_nulls, ind_spec);
                        }
                        self.write_place(place, AssignOp::Assign, out_val, loc)?;
                    }
                } else {
                    let cur = self.read_place(place, loc)?;
                    if matches!(cur, AbapValue::Struct(_)) {
                        let mut dst = AbapValue::initial_for(&cur.abap_type());
                        if *corresponding || dst.move_corresponding_from(&src_row, &[]).is_ok() {
                            let _ = dst.move_corresponding_from(&src_row, &[]);
                            if let Some(ind_spec) = indicators {
                                apply_indicators(&mut dst, src_row_ty, row_nulls, ind_spec);
                            }
                            self.write_place(place, AssignOp::Assign, dst, loc)?;
                        } else {
                            let mut out_val = src_row;
                            if let Some(ind_spec) = indicators {
                                apply_indicators(&mut out_val, src_row_ty, row_nulls, ind_spec);
                            }
                            self.write_place(place, AssignOp::Assign, out_val, loc)?;
                        }
                    } else if let AbapValue::Struct(s) = &src_row
                        && let Some(first_field) = s.fields.first()
                    {
                        self.write_place(place, AssignOp::Assign, first_field.clone(), loc)?;
                    }
                }
            }
            SelectIntoTarget::ScalarList(places) => {
                if let AbapValue::Struct(s) = &src_row {
                    for (idx, p) in places.iter().enumerate() {
                        if let Some(v) = s.fields.get(idx) {
                            self.write_place(p, AssignOp::Assign, v.clone(), loc)?;
                        }
                    }
                }
            }
            SelectIntoTarget::Table { .. } => {}
        }
        Ok(())
    }

    fn exec_db_dml(&mut self, dml: &DbDmlKind, loc: &SourceLoc) -> Result<(), VmSignal> {
        if self.db_committed_snapshot.is_none() {
            self.db_committed_snapshot = Some(self.db.clone());
        }
        match dml {
            DbDmlKind::InsertSubquery { table, query } => {
                let rel = self.eval_query_plan(query, &HashMap::new(), loc, 0)?;
                let Some(store) = self.db.get_table_mut(table) else {
                    return Err(self.raise_system_exception(
                        "CX_SY_DYNAMIC_OSQL_SEMANTICS",
                        format!("Unknown database table `{table}`"),
                        loc,
                    ));
                };
                let target_st = Rc::clone(&store.schema.row_type);
                let keys = store.schema.key_fields.clone();
                let mut affected = 0i32;
                let mut had_dup = false;
                let mut hit_row_limit = false;

                for src_row in rel.rows {
                    let mut dst_row =
                        match AbapValue::initial_for(&AbapType::Struct(Rc::clone(&target_st))) {
                            AbapValue::Struct(s) => *s,
                            _ => unreachable!(),
                        };
                    for (sf, slot) in target_st.fields.iter().zip(&mut dst_row.fields) {
                        if let Some(val) = src_row.get(&sf.name) {
                            *slot = val.convert_to(&sf.ty).unwrap_or_else(|_| val.clone());
                        } else {
                            let norm: String = sf
                                .name
                                .chars()
                                .filter(|c| *c != '_')
                                .map(|c| c.to_ascii_uppercase())
                                .collect();
                            if let Some((_, val)) = src_row
                                .ty
                                .fields
                                .iter()
                                .zip(&src_row.fields)
                                .find(|(f, _)| {
                                    f.name
                                        .chars()
                                        .filter(|c| *c != '_')
                                        .map(|c| c.to_ascii_uppercase())
                                        .collect::<String>()
                                        == norm
                                })
                            {
                                *slot = val.convert_to(&sf.ty).unwrap_or_else(|_| val.clone());
                            }
                        }
                    }

                    let dup_idx = store.rows.iter().position(|ex| {
                        !keys.is_empty()
                            && keys.iter().all(|k| match (ex.get(k), dst_row.get(k)) {
                                (Some(a), Some(b)) => a.abap_eq(b),
                                _ => false,
                            })
                    });
                    if dup_idx.is_some() {
                        had_dup = true;
                    } else {
                        if store.rows.len() >= MAX_DB_TABLE_ROWS {
                            hit_row_limit = true;
                            break;
                        }
                        store.rows.push(dst_row);
                        affected += 1;
                    }
                }
                if hit_row_limit {
                    return Err(VmSignalKind::Fatal(RuntimeError {
                        exception_class: "CX_ABAP_PLAYGROUND_DB_LIMIT".into(),
                        message: format!(
                            "In-memory table `{table}` reached the educational playground ceiling of {MAX_DB_TABLE_ROWS} rows."
                        ),
                        loc: loc.clone(),
                        stack_trace: self.capture_stack_trace(),
                    })
                    .into());
                }
                self.sy.dbcnt = affected;
                self.sy.subrc = if had_dup || affected == 0 { 4 } else { 0 };
            }
            DbDmlKind::Insert {
                table,
                source,
                accepting_duplicate_keys: _,
            }
            | DbDmlKind::Modify { table, source } => {
                let is_modify = matches!(dml, DbDmlKind::Modify { .. });
                let val = self.eval_expr(source, None, loc)?;
                let Some(store) = self.db.get_table_mut(table) else {
                    return Err(self.raise_system_exception(
                        "CX_SY_DYNAMIC_OSQL_SEMANTICS",
                        format!("Unknown database table `{table}`"),
                        loc,
                    ));
                };
                let row_ty = AbapType::Struct(Rc::clone(&store.schema.row_type));
                let keys = store.schema.key_fields.clone();
                let incoming = extract_dml_rows(&val, &row_ty);
                let mut affected = 0i32;
                let mut had_dup = false;
                let mut hit_row_limit = false;

                for r in incoming {
                    let dup_idx = store.rows.iter().position(|ex| {
                        !keys.is_empty()
                            && keys.iter().all(|k| match (ex.get(k), r.get(k)) {
                                (Some(a), Some(b)) => a.abap_eq(b),
                                _ => false,
                            })
                    });
                    if let Some(idx) = dup_idx {
                        if is_modify {
                            store.rows[idx] = r;
                            affected += 1;
                        } else {
                            had_dup = true;
                        }
                    } else {
                        if store.rows.len() >= MAX_DB_TABLE_ROWS {
                            hit_row_limit = true;
                            break;
                        }
                        store.rows.push(r);
                        affected += 1;
                    }
                }
                if hit_row_limit {
                    return Err(VmSignalKind::Fatal(RuntimeError {
                        exception_class: "CX_ABAP_PLAYGROUND_DB_LIMIT".into(),
                        message: format!(
                            "In-memory table `{table}` reached the educational playground ceiling of {MAX_DB_TABLE_ROWS} rows."
                        ),
                        loc: loc.clone(),
                        stack_trace: self.capture_stack_trace(),
                    })
                    .into());
                }
                self.sy.dbcnt = affected;
                self.sy.subrc = if had_dup { 4 } else { 0 };
            }
            DbDmlKind::Update { table, source } => {
                let val = self.eval_expr(source, None, loc)?;
                let Some(store) = self.db.get_table_mut(table) else {
                    return Ok(());
                };
                let row_ty = AbapType::Struct(Rc::clone(&store.schema.row_type));
                let keys = store.schema.key_fields.clone();
                let incoming = extract_dml_rows(&val, &row_ty);
                let mut updated = 0i32;
                for r in incoming {
                    if let Some(slot) = store.rows.iter_mut().find(|ex| {
                        !keys.is_empty()
                            && keys.iter().all(|k| match (ex.get(k), r.get(k)) {
                                (Some(a), Some(b)) => a.abap_eq(b),
                                _ => false,
                            })
                    }) {
                        *slot = r;
                        updated += 1;
                    }
                }
                self.sy.dbcnt = updated;
                self.sy.subrc = if updated > 0 { 0 } else { 4 };
            }
            DbDmlKind::UpdateSet {
                table,
                assignments,
                where_cond,
            } => {
                self.exec_update_set(table, assignments, where_cond.as_deref(), loc)?;
            }
            DbDmlKind::DeleteWhere {
                table,
                where_cond,
                source,
            } => {
                if let Some(src_e) = source {
                    let val = self.eval_expr(src_e, None, loc)?;
                    let Some(store) = self.db.get_table_mut(table) else {
                        return Ok(());
                    };
                    let row_ty = AbapType::Struct(Rc::clone(&store.schema.row_type));
                    let keys = store.schema.key_fields.clone();
                    let to_del = extract_dml_rows(&val, &row_ty);
                    let before = store.rows.len();
                    store.rows.retain(|ex| {
                        !to_del.iter().any(|d| {
                            !keys.is_empty()
                                && keys.iter().all(|k| match (ex.get(k), d.get(k)) {
                                    (Some(a), Some(b)) => a.abap_eq(b),
                                    _ => false,
                                })
                        })
                    });
                    let removed = (before - store.rows.len()) as i32;
                    self.sy.dbcnt = removed;
                    self.sy.subrc = if removed > 0 { 0 } else { 4 };
                } else if let Some(wcond) = where_cond {
                    let plan = QueryPlan {
                        ctes: Vec::new(),
                        distinct: false,
                        from: SqlSource {
                            kind: SqlSourceKind::NamedEntity {
                                name: table.clone(),
                                args: Vec::new(),
                            },
                            alias: table.clone(),
                        },
                        joins: Vec::new(),
                        associations: Vec::new(),
                        for_all_entries: None,
                        projections: vec![SelectItem::AllColumns],
                        where_clause: Some((**wcond).clone()),
                        group_by: Vec::new(),
                        grouping_sets: Vec::new(),
                        having: None,
                        order_by: Vec::new(),
                        up_to_rows: None,
                        offset: None,
                        unions: Vec::new(),
                        privileged_access: false,
                    };
                    let matched = self.eval_query_plan(&plan, &HashMap::new(), loc, 0)?;
                    if let Some(store) = self.db.get_table_mut(table) {
                        let keys = store.schema.key_fields.clone();
                        let before = store.rows.len();
                        store.rows.retain(|ex| {
                            !matched.rows.iter().any(|m| {
                                keys.iter().all(|k| match (ex.get(k), m.get(k)) {
                                    (Some(a), Some(b)) => a.abap_eq(b),
                                    _ => false,
                                })
                            })
                        });
                        let removed = (before - store.rows.len()) as i32;
                        self.sy.dbcnt = removed;
                        self.sy.subrc = if removed > 0 { 0 } else { 4 };
                    }
                } else if let Some(store) = self.db.get_table_mut(table) {
                    let removed = store.rows.len() as i32;
                    store.rows.clear();
                    self.sy.dbcnt = removed;
                    self.sy.subrc = if removed > 0 { 0 } else { 4 };
                }
            }
        }
        Ok(())
    }

    pub(crate) fn eval_expr(
        &mut self,
        expr: &HirExpr,
        expected_ty: Option<&AbapType>,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match expr {
            HirExpr::Literal(v) => Ok(v.clone()),
            HirExpr::Template(parts) => {
                let mut out = String::new();
                for part in parts {
                    match part {
                        HirTemplatePart::Text(t) => out.push_str(t),
                        HirTemplatePart::Embed {
                            expr: inner,
                            width,
                            align,
                            pad,
                            case,
                            date,
                            time,
                            timestamp,
                            number,
                            xsd,
                            country,
                            extra,
                        } => {
                            let val = self.eval_expr(inner, None, loc)?;
                            let country_val = if let Some(c_expr) = country {
                                Some(
                                    self.eval_expr(c_expr, None, loc)?
                                        .to_abap_string()
                                        .trim()
                                        .to_ascii_uppercase(),
                                )
                            } else {
                                None
                            };
                            let decimals = extra.as_ref().and_then(|ex| ex.decimals);
                            let sign = extra.as_ref().and_then(|ex| ex.sign);
                            let zero = extra.as_ref().and_then(|ex| ex.zero);
                            let alpha = extra.as_ref().and_then(|ex| ex.alpha);
                            if let Some(ex) = extra {
                                if let Some(cur_expr) = &ex.currency {
                                    let _ = self.eval_expr(cur_expr, None, loc)?;
                                }
                                if let Some(tz_expr) = &ex.timezone {
                                    let _ = self.eval_expr(tz_expr, None, loc)?;
                                }
                            }
                            let mut s = if zero == Some(false)
                                && val.abap_type().is_numeric()
                                && val.is_initial()
                            {
                                String::new()
                            } else if let Some(dec) = decimals
                                && val.abap_type().is_numeric()
                                && let Ok(p) = val.to_packed(16, dec.min(14) as u8)
                            {
                                format_template_value(
                                    &AbapValue::Packed(p),
                                    *date,
                                    *time,
                                    *timestamp,
                                    *number,
                                    *xsd,
                                    country_val.as_deref(),
                                    &self.sy.langu,
                                )
                            } else {
                                format_template_value(
                                    &val,
                                    *date,
                                    *time,
                                    *timestamp,
                                    *number,
                                    *xsd,
                                    country_val.as_deref(),
                                    &self.sy.langu,
                                )
                            };
                            if let Some(sign_opt) = sign
                                && val.abap_type().is_numeric()
                                && !s.is_empty()
                            {
                                let is_neg = s.starts_with('-');
                                let body = s.strip_prefix('-').unwrap_or(s.as_str()).to_string();
                                s = match sign_opt {
                                    TemplateSign::Left => {
                                        if is_neg {
                                            format!("-{body}")
                                        } else {
                                            body
                                        }
                                    }
                                    TemplateSign::LeftPlus => {
                                        if is_neg {
                                            format!("-{body}")
                                        } else {
                                            format!("+{body}")
                                        }
                                    }
                                    TemplateSign::LeftSpace => {
                                        if is_neg {
                                            format!("-{body}")
                                        } else {
                                            format!(" {body}")
                                        }
                                    }
                                    TemplateSign::Right => {
                                        if is_neg {
                                            format!("{body}-")
                                        } else {
                                            body
                                        }
                                    }
                                    TemplateSign::RightPlus => {
                                        if is_neg {
                                            format!("{body}-")
                                        } else {
                                            format!("{body}+")
                                        }
                                    }
                                    TemplateSign::RightSpace => {
                                        if is_neg {
                                            format!("{body}-")
                                        } else {
                                            format!("{body} ")
                                        }
                                    }
                                };
                            }
                            if let Some(alpha_opt) = alpha {
                                match alpha_opt {
                                    TemplateAlpha::Out => {
                                        let trimmed = s.trim();
                                        if !trimmed.is_empty()
                                            && trimmed.bytes().all(|b| b.is_ascii_digit())
                                        {
                                            let stripped = trimmed.trim_start_matches('0');
                                            s = if stripped.is_empty() {
                                                "0".into()
                                            } else {
                                                stripped.into()
                                            };
                                        }
                                    }
                                    TemplateAlpha::In => {
                                        let trimmed = s.trim();
                                        let target_len = width.unwrap_or(match &val {
                                            AbapValue::Char { len, .. }
                                            | AbapValue::Numc { len, .. } => *len,
                                            _ => trimmed.len(),
                                        });
                                        if !trimmed.is_empty()
                                            && trimmed.bytes().all(|b| b.is_ascii_digit())
                                            && trimmed.len() < target_len
                                        {
                                            s = format!("{trimmed:0>target_len$}");
                                        }
                                    }
                                    TemplateAlpha::Raw => {}
                                }
                            }
                            let ignore_case =
                                *xsd == Some(true) && matches!(val, AbapValue::XString(_));
                            if !ignore_case {
                                match case {
                                    Some(TemplateCase::Upper) => s = s.to_uppercase(),
                                    Some(TemplateCase::Lower) => s = s.to_lowercase(),
                                    None => {}
                                }
                            }
                            if let Some(w) = width {
                                let char_len = s.chars().count();
                                if char_len < *w {
                                    let diff = *w - char_len;
                                    let pad_s = pad.to_string().repeat(diff);
                                    s = match align {
                                        TemplateAlign::Left => format!("{s}{pad_s}"),
                                        TemplateAlign::Right => format!("{pad_s}{s}"),
                                        TemplateAlign::Center => {
                                            let left = diff / 2;
                                            let right = diff - left;
                                            format!(
                                                "{}{s}{}",
                                                pad.to_string().repeat(left),
                                                pad.to_string().repeat(right)
                                            )
                                        }
                                    };
                                }
                            }
                            out.push_str(&s);
                        }
                    }
                }
                Ok(AbapValue::Str(Rc::from(out)))
            }
            HirExpr::Var(name) => self.read_var(name, loc),
            HirExpr::Substring {
                base,
                offset,
                length,
            } => {
                let bval = self.eval_expr(base, None, loc)?;
                let off_i = if let Some(oe) = offset {
                    self.eval_expr(oe, None, loc)?
                        .to_i64()
                        .map_err(|e| self.raise_value_error(e, loc))?
                } else {
                    0
                };
                let len_opt = if let Some(le) = length {
                    Some(
                        self.eval_expr(le, None, loc)?
                            .to_i64()
                            .map_err(|e| self.raise_value_error(e, loc))?,
                    )
                } else {
                    None
                };
                if off_i < 0 || len_opt.is_some_and(|l| l < 0) {
                    return Err(self.raise_system_exception(
                        "CX_SY_RANGE_OUT_OF_BOUNDS",
                        "Negative offset or length in substring access",
                        loc,
                    ));
                }
                let off = off_i as usize;
                match bval {
                    AbapValue::XString(bytes) => {
                        if off > bytes.len() {
                            return Err(self.raise_system_exception(
                                "CX_SY_RANGE_OUT_OF_BOUNDS",
                                format!("Byte offset {off} exceeds xstring length {}", bytes.len()),
                                loc,
                            ));
                        }
                        let end = match len_opt {
                            Some(l) => {
                                let e = off.saturating_add(l as usize);
                                if e > bytes.len() {
                                    return Err(self.raise_system_exception(
                                        "CX_SY_RANGE_OUT_OF_BOUNDS",
                                        format!(
                                            "Byte slice +{off}({l}) exceeds xstring length {}",
                                            bytes.len()
                                        ),
                                        loc,
                                    ));
                                }
                                e
                            }
                            None => bytes.len(),
                        };
                        Ok(AbapValue::XString(bytes[off..end].to_vec()))
                    }
                    other => {
                        let s = match &other {
                            AbapValue::Char { value, len } => {
                                let mut padded = value.clone();
                                while padded.chars().count() < *len {
                                    padded.push(' ');
                                }
                                padded
                            }
                            _ => other.to_abap_string(),
                        };
                        let chars: Vec<char> = s.chars().collect();
                        if off > chars.len() {
                            return Err(self.raise_system_exception(
                                "CX_SY_RANGE_OUT_OF_BOUNDS",
                                format!("Offset {off} exceeds string length {}", chars.len()),
                                loc,
                            ));
                        }
                        let end = match len_opt {
                            Some(l) => {
                                let e = off.saturating_add(l as usize);
                                if e > chars.len() {
                                    return Err(self.raise_system_exception(
                                        "CX_SY_RANGE_OUT_OF_BOUNDS",
                                        format!(
                                            "Slice +{off}({l}) exceeds string length {}",
                                            chars.len()
                                        ),
                                        loc,
                                    ));
                                }
                                e
                            }
                            None => chars.len(),
                        };
                        let sliced: String = chars[off..end].iter().collect();
                        Ok(AbapValue::Str(Rc::from(sliced)))
                    }
                }
            }
            HirExpr::Field { base, field } => {
                if let HirExpr::Var(v) = base.as_ref()
                    && (v == "SY" || v == "SYST")
                {
                    return Ok(self.sy.get_field(field));
                }
                let bval = self.eval_expr(base, None, loc)?;
                match bval {
                    AbapValue::Struct(s) => s
                        .get(field)
                        .cloned()
                        .or_else(|| self.read_struct_group(&s, field))
                        .ok_or_else(|| {
                            self.raise_system_exception(
                                "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                                format!("Unknown structure component `{field}`"),
                                loc,
                            )
                        }),
                    AbapValue::ObjRef {
                        class_name: ref_cls,
                        target: Some(id),
                    } => self.read_obj_attr(id, &ref_cls, field, loc),
                    AbapValue::ObjRef { target: None, .. } => Err(self.raise_system_exception(
                        "CX_SY_REF_IS_INITIAL",
                        format!("Dereferencing initial reference on `->{field}`"),
                        loc,
                    )),
                    AbapValue::DataRef {
                        target: Some(id), ..
                    } => {
                        let inner_val = self.read_data_ref(id);
                        if field == "*" {
                            Ok(inner_val)
                        } else if let Some(fv) = inner_val.field(field).cloned() {
                            Ok(fv)
                        } else if let AbapValue::Struct(s) = &inner_val
                            && let Some(gv) = self.read_struct_group(s, field)
                        {
                            Ok(gv)
                        } else {
                            Err(self.raise_system_exception(
                                "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                                format!("Unknown data reference component `{field}`"),
                                loc,
                            ))
                        }
                    }
                    AbapValue::DataRef { target: None, .. } => Err(self.raise_system_exception(
                        "CX_SY_REF_IS_INITIAL",
                        format!("Dereferencing initial data reference on `->{field}`"),
                        loc,
                    )),
                    _ => Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        format!("Cannot access component `{field}` on scalar value"),
                        loc,
                    )),
                }
            }
            HirExpr::StaticMember { class_name, member } => {
                if let Some(std_v) = self.try_eval_stdlib_static_member(class_name, member) {
                    return Ok(std_v);
                }
                self.check_attr_visibility(class_name, member, false, loc)?;
                let (canon_cls, canon_attr) = self.canonical_static_attr_key(class_name, member);
                self.ensure_class_initialized(&canon_cls, loc)?;
                if let Some(v) = self
                    .static_attrs
                    .get(&(canon_cls.clone(), canon_attr.clone()))
                {
                    return Ok(v.clone());
                }
                self.ensure_class_initialized(class_name, loc)?;
                if let Some(v) = self.static_attrs.get(&(class_name.clone(), member.clone())) {
                    return Ok(v.clone());
                }
                // Check superclass static attributes
                let mut cur = self
                    .program
                    .classes
                    .get(class_name)
                    .and_then(|c| c.superclass.clone());
                while let Some(sup) = cur {
                    self.ensure_class_initialized(&sup, loc)?;
                    if let Some(v) = self.static_attrs.get(&(sup.clone(), member.clone())) {
                        return Ok(v.clone());
                    }
                    cur = self
                        .program
                        .classes
                        .get(&sup)
                        .and_then(|c| c.superclass.clone());
                }
                Ok(AbapValue::Int4(0))
            }
            HirExpr::Binary { op, lhs, rhs } => {
                if *op == BinOp::And {
                    let lv = self.eval_expr(lhs, Some(&AbapType::Bool), loc)?;
                    if !is_truthy(&lv) {
                        return Ok(AbapValue::Bool(false));
                    }
                    let rv = self.eval_expr(rhs, Some(&AbapType::Bool), loc)?;
                    return Ok(AbapValue::Bool(is_truthy(&rv)));
                }
                if *op == BinOp::Or {
                    let lv = self.eval_expr(lhs, Some(&AbapType::Bool), loc)?;
                    if is_truthy(&lv) {
                        return Ok(AbapValue::Bool(true));
                    }
                    let rv = self.eval_expr(rhs, Some(&AbapType::Bool), loc)?;
                    return Ok(AbapValue::Bool(is_truthy(&rv)));
                }
                let lv = self.eval_expr(lhs, None, loc)?;
                let rv = self.eval_expr(rhs, None, loc)?;
                self.eval_binary(*op, &lv, &rv, loc)
            }
            HirExpr::Unary { op, expr: inner } => {
                let v = self.eval_expr(inner, None, loc)?;
                self.eval_unary(*op, &v, loc)
            }
            HirExpr::IsInitial {
                expr: inner,
                negated,
            } => {
                let v = self.eval_expr(inner, None, loc)?;
                let r = v.is_initial() ^ *negated;
                Ok(AbapValue::Bool(r))
            }
            HirExpr::IsBound {
                expr: inner,
                negated,
            } => {
                let v = self.eval_expr(inner, None, loc)?;
                let r = v.is_bound() ^ *negated;
                Ok(AbapValue::Bool(r))
            }
            HirExpr::IsAssigned { fs_name, negated } => {
                let assigned = self
                    .frames
                    .last()
                    .and_then(|f| f.field_symbols.get(fs_name))
                    .is_some_and(|b| !matches!(b, FsBinding::Unassigned));
                Ok(AbapValue::Bool(assigned ^ *negated))
            }
            HirExpr::IsCompatibleWith {
                expr: inner,
                target,
                negated,
            } => {
                let v = self.eval_expr(inner, None, loc)?;
                let ok = self.eval_is_compatible(&v, target, loc)?;
                Ok(AbapValue::Bool(ok ^ *negated))
            }
            HirExpr::IsSupplied {
                param_name,
                negated,
            } => {
                let supplied = self
                    .frames
                    .last()
                    .is_some_and(|f| f.supplied_params.contains(&param_name.to_ascii_uppercase()));
                Ok(AbapValue::Bool(supplied ^ *negated))
            }
            HirExpr::IsInstanceOf {
                expr: inner,
                class_name,
                negated,
            } => {
                let v = self.eval_expr(inner, None, loc)?;
                let is_inst = match v {
                    AbapValue::ObjRef {
                        target: Some(id), ..
                    } => {
                        let actual = self.heap[id].class_name.clone();
                        class_name == "OBJECT" || self.is_subtype_of(&actual, class_name)
                    }
                    _ => false,
                };
                Ok(AbapValue::Bool(is_inst ^ *negated))
            }
            HirExpr::Between {
                expr: inner,
                low,
                high,
                negated,
            } => {
                let v = self.eval_expr(inner, None, loc)?;
                let lv = self.eval_expr(low, None, loc)?;
                let hv = self.eval_expr(high, None, loc)?;
                let inside = v.abap_cmp(&lv).is_ge() && v.abap_cmp(&hv).is_le();
                Ok(AbapValue::Bool(inside ^ *negated))
            }
            HirExpr::TableExpr {
                table,
                lookup,
                optional,
                default,
            } => {
                let tval = self.eval_expr(table, None, loc)?;
                let AbapValue::Table(rc_tab) = tval else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "Table expression base is not an internal table",
                        loc,
                    ));
                };
                if let Some((_, row)) = self.lookup_in_table(&rc_tab, lookup, loc)? {
                    Ok(row)
                } else if let Some(def_e) = default {
                    self.eval_expr(def_e, Some(&rc_tab.ty.row_type), loc)
                } else if *optional {
                    Ok(AbapValue::initial_for(&rc_tab.ty.row_type))
                } else {
                    Err(self.raise_system_exception(
                        "CX_SY_ITAB_LINE_NOT_FOUND",
                        "Table expression row not found",
                        loc,
                    ))
                }
            }
            HirExpr::MethodCall {
                receiver,
                method,
                args,
            } => match receiver {
                CallReceiver::Static(cls) => self.invoke_method(None, cls, cls, method, args, loc),
                CallReceiver::ImplicitMe => {
                    let (cur_cls, cur_me) = {
                        let f = self.frames.last().unwrap();
                        (f.class_name.clone(), f.me)
                    };
                    let dyn_cls = cur_me
                        .map_or_else(|| cur_cls.clone(), |id| self.heap[id].class_name.clone());
                    self.invoke_method(cur_me, &dyn_cls, &cur_cls, method, args, loc)
                }
                CallReceiver::Super => {
                    let (cur_cls, cur_me) = {
                        let f = self.frames.last().unwrap();
                        (f.class_name.clone(), f.me)
                    };
                    let sup_cls = self
                        .program
                        .classes
                        .get(&cur_cls)
                        .and_then(|c| c.superclass.clone())
                        .unwrap_or(cur_cls);
                    self.invoke_method(cur_me, &sup_cls, &sup_cls, method, args, loc)
                }
                CallReceiver::Expr(recv_e) => {
                    let rv = self.eval_expr(recv_e, None, loc)?;
                    match rv {
                        AbapValue::ObjRef {
                            class_name: static_ref,
                            target: Some(id),
                        } => {
                            let dyn_cls = self.heap[id].class_name.clone();
                            self.invoke_method(Some(id), &dyn_cls, &static_ref, method, args, loc)
                        }
                        AbapValue::ObjRef { target: None, .. } => Err(self.raise_system_exception(
                            "CX_SY_REF_IS_INITIAL",
                            format!("Method call `->{method}( )` on initial object reference"),
                            loc,
                        )),
                        _ => Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            format!("Method call `->{method}( )` on non-object value"),
                            loc,
                        )),
                    }
                }
            },
            HirExpr::BuiltinCall { name, args } => self.eval_builtin_call(name, args, loc),
            HirExpr::ConstructorNew { type_name, args } => {
                // Built-in `/DMO/CM_FLIGHT_MESSAGES` RAP message class -> formatted text string for `%msg`!
                if type_name
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("/DMO/CM_FLIGHT_MESSAGES"))
                {
                    return self.construct_dmo_flight_message(args, loc);
                }

                // Support BOTH OO `NEW zcl_foo( ... )` AND Data Reference `NEW ty_struc( data = 1 next = ... )` / `NEW #( ... )`!
                let maybe_data_ty = if let Some(tname) = type_name {
                    if self.program.classes.contains_key(tname)
                        || tname.starts_with("CX_")
                        || tname.starts_with("CL_")
                    {
                        None
                    } else {
                        self.resolve_named_data_type(tname)
                    }
                } else if let Some(AbapType::DataRef(inner)) = expected_ty {
                    Some(self.resolve_runtime_type(inner))
                } else {
                    None
                };

                if let Some(dty) = maybe_data_ty {
                    return self.construct_new_data_ref(&dty, args, loc);
                }

                let target_cls = type_name
                    .clone()
                    .or_else(|| match expected_ty {
                        Some(AbapType::ObjRef(c)) => Some(c.clone()),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "Cannot infer class or data type for `NEW #( ... )` without target type",
                            loc,
                        )
                    })?;
                let obj_id = self.instantiate_object(&target_cls, args, loc)?;
                Ok(AbapValue::ObjRef {
                    class_name: target_cls,
                    target: Some(obj_id),
                })
            }
            HirExpr::ConstructorRef {
                type_spec,
                type_name,
                expr: inner,
            } => {
                let v = self.eval_expr(inner, None, loc)?;
                let target_ty = self
                    .resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), None)
                    .map(|t| self.resolve_runtime_type(&t))
                    .unwrap_or_else(|| v.abap_type());
                let coerced = v
                    .convert_to(&target_ty)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                let live_target = self.resolve_data_ref_target_from_expr(inner, loc);
                Ok(self.alloc_data_ref_with_target(target_ty, coerced, live_target))
            }
            HirExpr::ConstructorConv {
                type_spec,
                type_name,
                expr: inner,
            } => {
                let v = self.eval_expr(inner, None, loc)?;
                let ty =
                    self.resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), expected_ty);
                if let Some(t) = ty {
                    v.convert_to(&t).map_err(|e| self.raise_value_error(e, loc))
                } else {
                    Ok(v)
                }
            }
            HirExpr::ConstructorExact {
                type_spec,
                type_name,
                expr: inner,
            } => {
                let v = self.eval_expr(inner, None, loc)?;
                let ty =
                    self.resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), expected_ty);
                let Some(t) = ty else {
                    return Ok(v);
                };
                let converted = v
                    .convert_to(&t)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                // Lossless validation: check truncation for Char/Numc and rounding for numeric targets
                match (&v, &t) {
                    (AbapValue::Str(s), AbapType::Char(n))
                        if s.trim_end_matches(' ').chars().count() > *n =>
                    {
                        return Err(self.raise_system_exception(
                            "CX_SY_CONVERSION_DATA_LOSS",
                            format!("EXACT conversion truncated string `{s}` to c({n})"),
                            loc,
                        ));
                    }
                    (AbapValue::Char { value: s, .. }, AbapType::Char(n))
                        if s.trim_end_matches(' ').chars().count() > *n =>
                    {
                        return Err(self.raise_system_exception(
                            "CX_SY_CONVERSION_DATA_LOSS",
                            format!("EXACT conversion truncated string `{s}` to c({n})"),
                            loc,
                        ));
                    }
                    _ if t.is_numeric() && v.abap_type().is_numeric() && !v.abap_eq(&converted) => {
                        return Err(self.raise_system_exception(
                            "CX_SY_CONVERSION_ROUNDING",
                            format!(
                                "EXACT conversion lost precision converting `{}` to `{}` (`{}`)",
                                v.to_abap_string(),
                                t.label(),
                                converted.to_abap_string()
                            ),
                            loc,
                        ));
                    }
                    _ => {}
                }
                Ok(converted)
            }
            HirExpr::Cast {
                type_name,
                type_spec,
                expr: inner,
            } => {
                let v = self.eval_expr(inner, None, loc)?;
                match v {
                    AbapValue::ObjRef {
                        target: Some(id), ..
                    } => {
                        let target_cls = if type_name == "#" || type_name.is_empty() {
                            match expected_ty {
                                Some(AbapType::ObjRef(cls)) => cls.clone(),
                                _ => "OBJECT".into(),
                            }
                        } else if let Some(AbapType::ObjRef(cls)) = type_spec {
                            cls.clone()
                        } else {
                            type_name.clone()
                        };
                        let actual = self.heap[id].class_name.clone();
                        if target_cls != "OBJECT" && !self.is_subtype_of(&actual, &target_cls) {
                            return Err(self.raise_system_exception(
                                "CX_SY_MOVE_CAST_ERROR",
                                format!("Dynamic CAST failed: `{actual}` is not compatible with `{target_cls}`"),
                                loc,
                            ));
                        }
                        Ok(AbapValue::ObjRef {
                            class_name: target_cls,
                            target: Some(id),
                        })
                    }
                    AbapValue::ObjRef { target: None, .. } => {
                        let target_cls = if type_name == "#" || type_name.is_empty() {
                            match expected_ty {
                                Some(AbapType::ObjRef(cls)) => cls.clone(),
                                _ => "OBJECT".into(),
                            }
                        } else if let Some(AbapType::ObjRef(cls)) = type_spec {
                            cls.clone()
                        } else {
                            type_name.clone()
                        };
                        Ok(AbapValue::ObjRef {
                            class_name: target_cls,
                            target: None,
                        })
                    }
                    AbapValue::DataRef { target, .. } => {
                        // Resolve target referenced data type (unwrapping `REF TO <t>` if specified)
                        let raw_target_ty = if type_name == "#" || type_name.is_empty() {
                            match expected_ty {
                                Some(AbapType::DataRef(inner_ty)) => (**inner_ty).clone(),
                                Some(other) => other.clone(),
                                None => AbapType::Any,
                            }
                        } else if let Some(ts) = type_spec {
                            match ts {
                                AbapType::DataRef(inner_ty) => (**inner_ty).clone(),
                                other => other.clone(),
                            }
                        } else if let Some(resolved) =
                            self.resolve_ctor_type(None, Some(type_name.as_str()), expected_ty)
                        {
                            match resolved {
                                AbapType::DataRef(inner_ty) => *inner_ty,
                                other => other,
                            }
                        } else {
                            abap_cloud_hir::types_lower::builtin_type_by_name(
                                &type_name.to_ascii_uppercase(),
                            )
                            .unwrap_or_else(|| AbapType::NamedDataType(type_name.clone()))
                        };
                        let target_inner_ty = self.resolve_runtime_type(&raw_target_ty);

                        let Some(id) = target else {
                            return Ok(AbapValue::DataRef {
                                target_type: target_inner_ty,
                                target: None,
                            });
                        };

                        let actual_val = self.read_data_ref(id);
                        let actual_ty = self.resolve_runtime_type(&actual_val.abap_type());
                        if !actual_ty.is_compatible_with(&target_inner_ty) {
                            return Err(self.raise_system_exception(
                                "CX_SY_MOVE_CAST_ERROR",
                                format!(
                                    "Dynamic data-ref CAST failed: `{}` is not compatible with `{}`",
                                    actual_ty.label(),
                                    target_inner_ty.label()
                                ),
                                loc,
                            ));
                        }
                        Ok(AbapValue::DataRef {
                            target_type: target_inner_ty,
                            target: Some(id),
                        })
                    }
                    other => Ok(other),
                }
            }
            HirExpr::ConstructorCond {
                type_spec,
                type_name,
                branches,
                else_expr,
            } => {
                let ty =
                    self.resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), expected_ty);
                for (cond, res_e) in branches {
                    let cv = self.eval_expr(cond, Some(&AbapType::Bool), loc)?;
                    if is_truthy(&cv) {
                        let rv = self.eval_expr(res_e, ty.as_ref(), loc)?;
                        return match ty {
                            Some(t) => rv
                                .convert_to(&t)
                                .map_err(|e| self.raise_value_error(e, loc)),
                            None => Ok(rv),
                        };
                    }
                }
                if let Some(ee) = else_expr {
                    let rv = self.eval_expr(ee, ty.as_ref(), loc)?;
                    match ty {
                        Some(t) => rv
                            .convert_to(&t)
                            .map_err(|e| self.raise_value_error(e, loc)),
                        None => Ok(rv),
                    }
                } else {
                    Ok(AbapValue::initial_for(&ty.unwrap_or(AbapType::String)))
                }
            }
            HirExpr::ConstructorSwitch {
                type_spec,
                type_name,
                operand,
                branches,
                else_expr,
            } => {
                let ty =
                    self.resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), expected_ty);
                let op_v = self.eval_expr(operand, None, loc)?;
                for (match_e, res_e) in branches {
                    let mv = self.eval_expr(match_e, None, loc)?;
                    if op_v.abap_eq(&mv) {
                        let rv = self.eval_expr(res_e, ty.as_ref(), loc)?;
                        return match ty {
                            Some(t) => rv
                                .convert_to(&t)
                                .map_err(|e| self.raise_value_error(e, loc)),
                            None => Ok(rv),
                        };
                    }
                }
                if let Some(ee) = else_expr {
                    let rv = self.eval_expr(ee, ty.as_ref(), loc)?;
                    match ty {
                        Some(t) => rv
                            .convert_to(&t)
                            .map_err(|e| self.raise_value_error(e, loc)),
                        None => Ok(rv),
                    }
                } else {
                    Ok(AbapValue::initial_for(&ty.unwrap_or(AbapType::String)))
                }
            }
            HirExpr::ConstructorCorresponding {
                type_spec,
                type_name,
                base,
                source,
                lookup_from,
                using_keys,
                mappings,
                except_all,
                except_fields,
                discarding_duplicates,
                is_deep,
            } => {
                let src_v = self.eval_expr(source, None, loc)?;
                let ty = self
                    .resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), expected_ty)
                    .unwrap_or_else(|| src_v.abap_type());
                if let Some(lf_expr) = lookup_from {
                    let lookup_v = self.eval_expr(lf_expr, None, loc)?;
                    let (AbapValue::Table(src_rc), AbapValue::Table(lkp_rc)) = (&src_v, &lookup_v)
                    else {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "CORRESPONDING ... FROM ... USING requires internal tables",
                            loc,
                        ));
                    };
                    let AbapType::Table(out_tt) = ty else {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "CORRESPONDING lookup target type must be an internal table",
                            loc,
                        ));
                    };
                    let mut out = ItabData::new(Rc::clone(&out_tt));
                    for a_row in &src_rc.rows {
                        self.consume_fuel(loc)?;
                        let mut drow = AbapValue::initial_for(&out_tt.row_type);
                        drow.move_corresponding_impl(a_row, &[], false, &[], false, *is_deep)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        let matched_b = lkp_rc.rows.iter().find(|b_row| {
                            using_keys.iter().all(|(k1, k2)| {
                                if let (Some(bv), Some(av)) = (b_row.field(k1), a_row.field(k2)) {
                                    bv.abap_eq(av)
                                } else if let (Some(av), Some(bv)) =
                                    (a_row.field(k1), b_row.field(k2))
                                {
                                    av.abap_eq(bv)
                                } else {
                                    false
                                }
                            })
                        });
                        if let Some(b_row) = matched_b {
                            self.apply_corresponding_value(
                                &mut drow,
                                b_row,
                                mappings,
                                *except_all,
                                except_fields,
                                false,
                                *is_deep,
                                loc,
                            )?;
                        }
                        let _ = out
                            .insert_by_key(drow)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                    }
                    return Ok(AbapValue::Table(Rc::new(out)));
                }

                let mut dst_v = if let Some(be) = base {
                    self.eval_expr(be, Some(&ty), loc)?
                        .convert_to(&ty)
                        .map_err(|e| self.raise_value_error(e, loc))?
                } else {
                    AbapValue::initial_for(&ty)
                };
                self.apply_corresponding_value(
                    &mut dst_v,
                    &src_v,
                    mappings,
                    *except_all,
                    except_fields,
                    *discarding_duplicates,
                    *is_deep,
                    loc,
                )?;
                Ok(dst_v)
            }
            HirExpr::ConstructorFilter {
                type_spec,
                type_name,
                table,
                except,
                filter_table,
                where_cond,
            } => {
                let src_t = self.eval_expr(table, None, loc)?;
                let AbapValue::Table(src_rc) = src_t else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "FILTER requires an internal table",
                        loc,
                    ));
                };
                let target_ty = self
                    .resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), expected_ty)
                    .unwrap_or_else(|| AbapType::Table(Rc::clone(&src_rc.ty)));
                let AbapType::Table(out_tt) = target_ty else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "FILTER target type must be an internal table",
                        loc,
                    ));
                };
                let filter_rc_opt = if let Some(ft_e) = filter_table {
                    let ft_v = self.eval_expr(ft_e, None, loc)?;
                    let AbapValue::Table(frc) = ft_v else {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "FILTER ... IN requires an internal filter table",
                            loc,
                        ));
                    };
                    Some(frc)
                } else {
                    None
                };

                let mut out = ItabData::new(out_tt);
                for row in &src_rc.rows {
                    self.consume_fuel(loc)?;
                    let matched = if let Some(frc) = &filter_rc_opt {
                        let mut any_hit = false;
                        for frow in &frc.rows {
                            self.consume_fuel(loc)?;
                            if self.eval_two_table_filter_cond(row, frow, where_cond, loc)? {
                                any_hit = true;
                                break;
                            }
                        }
                        any_hit
                    } else {
                        self.eval_row_where_cond(row, where_cond, loc)?
                    };
                    if matched ^ *except {
                        let _ = out
                            .append(row.clone())
                            .map_err(|e| self.raise_value_error(e, loc))?;
                    }
                }
                Ok(AbapValue::Table(Rc::new(out)))
            }
            HirExpr::Throw {
                class_name,
                args,
                is_shortdump,
                is_resumable,
                message,
            } => {
                let obj_id = self.instantiate_object(class_name, args, loc)?;
                let mut msg = self.heap[obj_id]
                    .attrs
                    .get("MV_TEXT")
                    .map_or_else(|| class_name.clone(), AbapValue::to_abap_string);
                if let Some(mspec) = message.as_deref() {
                    msg = self.apply_raise_message_to_exception(obj_id, mspec, loc)?;
                }
                if *is_shortdump {
                    return Err(VmSignalKind::Fatal(RuntimeError {
                        exception_class: class_name.clone(),
                        message: msg,
                        loc: loc.clone(),
                        stack_trace: self.capture_stack_trace(),
                    })
                    .into());
                }
                self.dispatch_abap_exception(class_name.clone(), msg, obj_id, *is_resumable, loc)?;
                Ok(AbapValue::Int4(0))
            }
            HirExpr::ConstructorReduce {
                type_spec,
                type_name,
                inits,
                for_clauses,
                nexts,
            } => {
                let res_ty =
                    self.resolve_ctor_type(type_spec.as_ref(), type_name.as_deref(), expected_ty);
                let mut saved: Vec<(String, Option<AbapValue>)> = Vec::new();
                let first_acc_name = inits.first().map(|(n, _, _)| n.clone()).unwrap_or_default();

                for (idx, (acc_name, acc_explicit_ty, init_e)) in inits.iter().enumerate() {
                    let target_acc_ty =
                        acc_explicit_ty
                            .as_ref()
                            .or(if idx == 0 { res_ty.as_ref() } else { None });
                    let raw = self.eval_expr(init_e, target_acc_ty, loc)?;
                    let coerced = if let Some(t) = target_acc_ty
                        && *t != AbapType::Any
                    {
                        raw.convert_to(t)
                            .map_err(|e| self.raise_value_error(e, loc))?
                    } else {
                        raw
                    };
                    let prev = self.frames.last_mut().unwrap().set_local(acc_name, coerced);
                    saved.push((acc_name.clone(), prev));
                }

                let run_res = self.exec_for_clauses(for_clauses, 0, loc, &mut |vm| {
                    let mut updates = Vec::with_capacity(nexts.len());
                    for (acc_name, next_e) in nexts {
                        let cur_ty = vm
                            .frames
                            .last()
                            .and_then(|f| f.get_local(acc_name))
                            .map(AbapValue::abap_type);
                        let nv = vm.eval_expr(next_e, cur_ty.as_ref(), loc)?;
                        let coerced = if let Some(t) = cur_ty
                            && t != AbapType::Any
                        {
                            nv.convert_to(&t)
                                .map_err(|e| vm.raise_value_error(e, loc))?
                        } else {
                            nv
                        };
                        updates.push((acc_name.clone(), coerced));
                    }
                    let frame = vm.frames.last_mut().unwrap();
                    for (k, v) in updates {
                        frame.set_local(&k, v);
                    }
                    Ok(())
                });

                let final_val = self
                    .frames
                    .last()
                    .and_then(|f| f.get_local(&first_acc_name))
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0));

                let frame = self.frames.last_mut().unwrap();
                for (k, prev) in saved.into_iter().rev() {
                    frame.restore_local(&k, prev);
                }
                run_res?;
                if let Some(t) = res_ty
                    && t != AbapType::Any
                {
                    final_val
                        .convert_to(&t)
                        .map_err(|e| self.raise_value_error(e, loc))
                } else {
                    Ok(final_val)
                }
            }
            HirExpr::ConstructorValue {
                type_spec,
                type_name,
                base,
                fields,
                rows,
                for_clauses,
            } => self.eval_value_constructor(
                type_spec.as_ref(),
                type_name.as_deref(),
                expected_ty,
                base.as_deref(),
                fields,
                rows,
                for_clauses,
                loc,
            ),
            HirExpr::Let { bindings, body } => {
                let mut saved = Vec::with_capacity(bindings.len());
                for (vname, rhs) in bindings {
                    let val = self.eval_expr(rhs, None, loc)?;
                    let prev = self.frames.last_mut().unwrap().set_local(vname, val);
                    saved.push((vname.clone(), prev));
                }
                let res = self.eval_expr(body, expected_ty, loc);
                let frame = self.frames.last_mut().unwrap();
                for (k, prev) in saved.into_iter().rev() {
                    frame.restore_local(&k, prev);
                }
                res
            }
            HirExpr::MeshPath {
                optional, default, ..
            } => {
                let tab_val = self.eval_mesh_path_table(expr, loc)?;
                let AbapValue::Table(rc_tab) = tab_val else {
                    unreachable!()
                };
                if let Some(first) = rc_tab.rows.first() {
                    Ok(first.clone())
                } else if let Some(def_e) = default {
                    self.eval_expr(def_e, Some(&rc_tab.ty.row_type), loc)
                } else if *optional {
                    Ok(AbapValue::initial_for(&rc_tab.ty.row_type))
                } else {
                    Err(self.raise_system_exception(
                        "CX_SY_ITAB_LINE_NOT_FOUND",
                        "Mesh path expression matched no row",
                        loc,
                    ))
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_value_constructor(
        &mut self,
        type_spec: Option<&AbapType>,
        type_name: Option<&str>,
        expected_ty: Option<&AbapType>,
        base: Option<&HirExpr>,
        fields: &[(String, HirExpr)],
        rows: &[HirValueRow],
        for_clauses: &[HirForClause],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let mut resolved_ty = self.resolve_ctor_type(type_spec, type_name, expected_ty);

        let base_val = if let Some(be) = base {
            let bv = self.eval_expr(be, resolved_ty.as_ref(), loc)?;
            if resolved_ty.is_none() || resolved_ty == Some(AbapType::Any) {
                resolved_ty = Some(bv.abap_type());
            }
            Some(bv)
        } else {
            None
        };

        // Case 1: Table construction (either target type is `Table`, OR `rows` / `for_clauses` is non-empty!)
        if matches!(resolved_ty, Some(AbapType::Table(_)))
            || !rows.is_empty()
            || !for_clauses.is_empty()
        {
            let tt = match &resolved_ty {
                Some(AbapType::Table(t)) => Rc::clone(t),
                _ => {
                    // Infer anonymous table type from first row!
                    let row_ty = self.infer_anonymous_row_type(rows.first(), loc)?;
                    Rc::new(TableType {
                        kind: TableKind::Standard,
                        row_type: row_ty,
                        key_fields: Vec::new(),
                        unique: false,
                        secondary_keys: Vec::new(),
                    })
                }
            };

            let mut rc_tab = if let Some(AbapValue::Table(b_rc)) = base_val {
                b_rc
            } else {
                Rc::new(ItabData::new(Rc::clone(&tt)))
            };

            let mut append_rows = |vm: &mut Self| -> Result<(), VmSignal> {
                for rspec in rows {
                    if let HirValueRow::LinesOf {
                        source,
                        from_idx,
                        to_idx,
                    } = rspec
                    {
                        let src_v = vm.eval_expr(source, None, loc)?;
                        let AbapValue::Table(src_rc) = src_v else {
                            return Err(vm.raise_system_exception(
                                "CX_SY_MOVE_CAST_ERROR",
                                "VALUE ( LINES OF ... ) requires an internal table",
                                loc,
                            ));
                        };
                        let from_1 = if let Some(fe) = from_idx {
                            vm.eval_expr(fe, None, loc)?
                                .to_i64()
                                .map_err(|e| vm.raise_value_error(e, loc))?
                                .max(1) as usize
                        } else {
                            1
                        };
                        let to_1 = if let Some(te) = to_idx {
                            vm.eval_expr(te, None, loc)?
                                .to_i64()
                                .map_err(|e| vm.raise_value_error(e, loc))?
                                .max(0) as usize
                        } else {
                            src_rc.len()
                        };
                        if from_1 <= to_1 && !src_rc.is_empty() {
                            let tab_mut = Rc::make_mut(&mut rc_tab);
                            for p in from_1..=to_1.min(src_rc.len()) {
                                let coerced = src_rc.rows[p - 1]
                                    .convert_to(&tt.row_type)
                                    .map_err(|e| vm.raise_value_error(e, loc))?;
                                tab_mut
                                    .append(coerced)
                                    .map_err(|e| vm.raise_value_error(e, loc))?;
                            }
                        }
                    } else {
                        let row_val = vm.build_value_row(rspec, &tt.row_type, loc)?;
                        Rc::make_mut(&mut rc_tab)
                            .append(row_val)
                            .map_err(|e| vm.raise_value_error(e, loc))?;
                    }
                }
                Ok(())
            };

            if for_clauses.is_empty() {
                append_rows(self)?;
            } else {
                self.exec_for_clauses(for_clauses, 0, loc, &mut append_rows)?;
            }

            return Ok(AbapValue::Table(rc_tab));
        }

        // Case 2: Structure construction (`VALUE ty_s( a = 1 b = 'x' )` or `VALUE #( a = 1 b = 'x' )`)
        if !fields.is_empty() || matches!(resolved_ty, Some(AbapType::Struct(_))) {
            let st = match &resolved_ty {
                Some(AbapType::Struct(s)) => Rc::clone(s),
                _ => {
                    // Infer ad-hoc structure layout from named assignments!
                    let mut sfields = Vec::with_capacity(fields.len());
                    for (fname, fexpr) in fields {
                        let fv = self.eval_expr(fexpr, None, loc)?;
                        sfields.push(StructField {
                            name: fname.clone(),
                            ty: fv.abap_type(),
                        });
                    }
                    Rc::new(StructType {
                        name: None,
                        fields: sfields,
                    })
                }
            };

            let mut sval = if let Some(AbapValue::Struct(bs)) = base_val {
                *bs
            } else {
                match AbapValue::initial_for(&AbapType::Struct(Rc::clone(&st))) {
                    AbapValue::Struct(s) => *s,
                    _ => unreachable!(),
                }
            };

            for (fname, fexpr) in fields {
                let fty = lookup_struct_field_path_type(&st, fname, &self.program.struct_groups);
                let fv = self.eval_expr(fexpr, fty.as_ref(), loc)?;
                assign_struct_field_path(&mut sval, fname, fv, &self.program.struct_groups)
                    .map_err(|e| self.raise_value_error(e, loc))?;
            }
            return Ok(AbapValue::Struct(Box::new(sval)));
        }

        // Case 3: Empty `VALUE ty( )` -> initial value for `ty`!
        Ok(AbapValue::initial_for(
            &resolved_ty.unwrap_or(AbapType::String),
        ))
    }

    fn build_value_row(
        &mut self,
        rspec: &HirValueRow,
        row_ty: &AbapType,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match rspec {
            HirValueRow::Expr(e) => {
                let v = self.eval_expr(e, Some(row_ty), loc)?;
                v.convert_to(row_ty)
                    .map_err(|e| self.raise_value_error(e, loc))
            }
            HirValueRow::Fields(fassigns) => {
                let st = match row_ty {
                    AbapType::Struct(s) => Rc::clone(s),
                    _ => {
                        let mut sf = Vec::with_capacity(fassigns.len());
                        for (k, fe) in fassigns {
                            let fv = self.eval_expr(fe, None, loc)?;
                            sf.push(StructField {
                                name: k.clone(),
                                ty: fv.abap_type(),
                            });
                        }
                        Rc::new(StructType {
                            name: None,
                            fields: sf,
                        })
                    }
                };
                let mut sval = match AbapValue::initial_for(&AbapType::Struct(Rc::clone(&st))) {
                    AbapValue::Struct(s) => *s,
                    _ => unreachable!(),
                };
                for (fname, fe) in fassigns {
                    let fty =
                        lookup_struct_field_path_type(&st, fname, &self.program.struct_groups);
                    let fv = self.eval_expr(fe, fty.as_ref(), loc)?;
                    assign_struct_field_path(&mut sval, fname, fv, &self.program.struct_groups)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                }
                Ok(AbapValue::Struct(Box::new(sval)))
            }
            HirValueRow::LinesOf { .. } => Ok(AbapValue::initial_for(row_ty)),
        }
    }

    fn infer_anonymous_row_type(
        &mut self,
        first_row: Option<&HirValueRow>,
        loc: &SourceLoc,
    ) -> Result<AbapType, VmSignal> {
        let Some(r) = first_row else {
            return Ok(AbapType::String);
        };
        match r {
            HirValueRow::Expr(e) => Ok(self.eval_expr(e, None, loc)?.abap_type()),
            HirValueRow::LinesOf { source, .. } => match self.eval_expr(source, None, loc)? {
                AbapValue::Table(src_rc) => Ok(src_rc.ty.row_type.clone()),
                other => Ok(other.abap_type()),
            },
            HirValueRow::Fields(fassigns) => {
                let mut sf = Vec::with_capacity(fassigns.len());
                for (k, fe) in fassigns {
                    let fv = self.eval_expr(fe, None, loc)?;
                    sf.push(StructField {
                        name: k.clone(),
                        ty: fv.abap_type(),
                    });
                }
                Ok(AbapType::Struct(Rc::new(StructType {
                    name: None,
                    fields: sf,
                })))
            }
        }
    }

    fn exec_for_clauses<F>(
        &mut self,
        clauses: &[HirForClause],
        depth: usize,
        loc: &SourceLoc,
        leaf: &mut F,
    ) -> Result<(), VmSignal>
    where
        F: FnMut(&mut Self) -> Result<(), VmSignal>,
    {
        if depth >= clauses.len() {
            return leaf(self);
        }

        match &clauses[depth] {
            HirForClause::InTable {
                var_name,
                index_into,
                table_expr,
                from_idx,
                to_idx,
                step,
                where_cond,
            } => {
                let tv = self.eval_expr(table_expr, None, loc)?;
                let AbapValue::Table(rc_tab) = tv else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "FOR ... IN requires an internal table",
                        loc,
                    ));
                };
                let step_n = if let Some(se) = step {
                    self.eval_expr(se, None, loc)?
                        .to_i64()
                        .map_err(|e| self.raise_value_error(e, loc))?
                } else {
                    1
                };
                if step_n == 0 {
                    return Err(self.raise_system_exception(
                        "CX_SY_ITAB_DYN_LOOP",
                        "FOR ... IN ... STEP 0 is not allowed",
                        loc,
                    ));
                }
                let from_opt = if let Some(fe) = from_idx {
                    Some(
                        self.eval_expr(fe, None, loc)?
                            .to_i64()
                            .map_err(|e| self.raise_value_error(e, loc))?,
                    )
                } else {
                    None
                };
                let to_opt = if let Some(te) = to_idx {
                    Some(
                        self.eval_expr(te, None, loc)?
                            .to_i64()
                            .map_err(|e| self.raise_value_error(e, loc))?,
                    )
                } else {
                    None
                };
                let positions = compute_step_positions(rc_tab.rows.len(), from_opt, to_opt, step_n);

                let is_fs = var_name.starts_with('<');
                let prev_var = self.frames.last().unwrap().get_local(var_name).cloned();
                let prev_fs = if is_fs {
                    self.frames
                        .last()
                        .unwrap()
                        .field_symbols
                        .get(var_name)
                        .cloned()
                } else {
                    None
                };
                let prev_idx = index_into
                    .as_ref()
                    .and_then(|iv| self.frames.last().unwrap().get_local(iv).cloned());

                let mut loop_res = Ok(());
                for pos_1 in positions {
                    let row = &rc_tab.rows[pos_1 - 1];
                    if let Err(sig) = self.consume_fuel(loc) {
                        loop_res = Err(sig);
                        break;
                    }
                    if let Some(wc) = where_cond {
                        match self.eval_row_where_cond(row, wc, loc) {
                            Ok(true) => {}
                            Ok(false) => continue,
                            Err(sig) => {
                                loop_res = Err(sig);
                                break;
                            }
                        }
                    }
                    {
                        let frame = self.frames.last_mut().unwrap();
                        if is_fs {
                            let tmp = format!("__FOR_FS_{var_name}");
                            frame.set_local(&tmp, row.clone());
                            frame
                                .field_symbols
                                .insert(var_name.clone(), FsBinding::LocalVar(tmp));
                        } else {
                            frame.set_local(var_name, row.clone());
                        }
                        if let Some(iv) = index_into {
                            frame.set_local(iv, AbapValue::Int4(pos_1 as i32));
                        }
                    }
                    if let Err(sig) = self.exec_for_clauses(clauses, depth + 1, loc, leaf) {
                        loop_res = Err(sig);
                        break;
                    }
                }

                let frame = self.frames.last_mut().unwrap();
                if is_fs {
                    if let Some(old_fs) = prev_fs {
                        frame.field_symbols.insert(var_name.clone(), old_fs);
                    } else {
                        frame.field_symbols.remove(var_name);
                    }
                } else {
                    frame.restore_local(var_name, prev_var);
                }
                if let Some(iv) = index_into {
                    frame.restore_local(iv, prev_idx);
                }
                loop_res
            }
            HirForClause::Groups {
                group_var,
                row_var,
                table_expr,
                index_into,
                where_cond,
                key_fields,
                without_members,
            } => {
                let tv = self.eval_expr(table_expr, None, loc)?;
                let AbapValue::Table(rc_tab) = tv else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "FOR GROUPS ... IN requires an internal table",
                        loc,
                    ));
                };

                let row_is_fs = row_var.starts_with('<');
                let grp_is_fs = group_var.starts_with('<');
                let members_key = format!("__GROUP_MEMBERS_{}", group_var.to_ascii_uppercase());

                let prev_row_var = self.frames.last().unwrap().get_local(row_var).cloned();
                let prev_row_fs = if row_is_fs {
                    self.frames
                        .last()
                        .unwrap()
                        .field_symbols
                        .get(row_var)
                        .cloned()
                } else {
                    None
                };
                let prev_grp_var = self.frames.last().unwrap().get_local(group_var).cloned();
                let prev_grp_fs = if grp_is_fs {
                    self.frames
                        .last()
                        .unwrap()
                        .field_symbols
                        .get(group_var)
                        .cloned()
                } else {
                    None
                };
                let prev_idx = index_into
                    .as_ref()
                    .and_then(|iv| self.frames.last().unwrap().get_local(iv).cloned());
                let prev_members = self.frames.last().unwrap().get_local(&members_key).cloned();

                // Phase 1: Partition matching rows into ordered groups
                #[allow(clippy::type_complexity)]
                let mut groups: Vec<(
                    Vec<AbapValue>,
                    Vec<(String, AbapValue)>,
                    Vec<AbapValue>,
                )> = Vec::new();
                let mut partition_res = Ok(());

                for cur_row in &rc_tab.rows {
                    if let Err(sig) = self.consume_fuel(loc) {
                        partition_res = Err(sig);
                        break;
                    }
                    if let Some(wc) = where_cond {
                        match self.eval_row_where_cond(cur_row, wc, loc) {
                            Ok(true) => {}
                            Ok(false) => continue,
                            Err(sig) => {
                                partition_res = Err(sig);
                                break;
                            }
                        }
                    }
                    {
                        let frame = self.frames.last_mut().unwrap();
                        if row_is_fs {
                            let tmp = format!("__FOR_GB_ROW_{row_var}");
                            frame.set_local(&tmp, cur_row.clone());
                            frame
                                .field_symbols
                                .insert(row_var.clone(), FsBinding::LocalVar(tmp));
                        } else {
                            frame.set_local(row_var, cur_row.clone());
                        }
                    }

                    let mut identity_vals = Vec::new();
                    let mut key_pairs = Vec::with_capacity(key_fields.len());
                    for (kname, kexpr) in key_fields {
                        if let HirExpr::Var(v) = kexpr
                            && (v == "__GROUP_SIZE" || v == "__GROUP_INDEX")
                        {
                            key_pairs.push((kname.clone(), AbapValue::Str(Rc::from(v.as_str()))));
                        } else {
                            match self.eval_expr(kexpr, None, loc) {
                                Ok(kv) => {
                                    identity_vals.push(kv.clone());
                                    key_pairs.push((kname.clone(), kv));
                                }
                                Err(sig) => {
                                    partition_res = Err(sig);
                                    break;
                                }
                            }
                        }
                    }
                    if partition_res.is_err() {
                        break;
                    }

                    if let Some((_, _, bucket)) = groups.iter_mut().find(|(ek, _, _)| {
                        ek.len() == identity_vals.len()
                            && ek.iter().zip(&identity_vals).all(|(a, b)| a.abap_eq(b))
                    }) {
                        bucket.push(cur_row.clone());
                    } else {
                        groups.push((identity_vals, key_pairs, vec![cur_row.clone()]));
                    }
                }

                // Phase 2: Iterate over groups
                let mut loop_res = partition_res;
                if loop_res.is_ok() {
                    let member_tt = Rc::new(TableType {
                        kind: TableKind::Standard,
                        row_type: rc_tab.ty.row_type.clone(),
                        key_fields: Vec::new(),
                        unique: false,
                        secondary_keys: Vec::new(),
                    });

                    for (g_idx_0, (_, mut key_pairs, members)) in groups.into_iter().enumerate() {
                        if let Err(sig) = self.consume_fuel(loc) {
                            loop_res = Err(sig);
                            break;
                        }
                        let group_index_1 = (g_idx_0 + 1) as i32;
                        let group_size = members.len() as i32;
                        for (_, kv) in &mut key_pairs {
                            if let AbapValue::Str(s) = kv {
                                if s.as_ref() == "__GROUP_SIZE" {
                                    *kv = AbapValue::Int4(group_size);
                                } else if s.as_ref() == "__GROUP_INDEX" {
                                    *kv = AbapValue::Int4(group_index_1);
                                }
                            }
                        }
                        let group_key_val = if key_pairs.len() == 1 && key_pairs[0].0.is_empty() {
                            key_pairs.pop().unwrap().1
                        } else {
                            let st = Rc::new(StructType {
                                name: None,
                                fields: key_pairs
                                    .iter()
                                    .map(|(n, v)| StructField {
                                        name: n.clone(),
                                        ty: v.abap_type(),
                                    })
                                    .collect(),
                            });
                            AbapValue::Struct(Box::new(StructValue {
                                ty: st,
                                fields: key_pairs.into_iter().map(|(_, v)| v).collect(),
                            }))
                        };

                        {
                            let frame = self.frames.last_mut().unwrap();
                            if grp_is_fs {
                                let tmp = format!("__FOR_GB_KEY_{group_var}");
                                frame.set_local(&tmp, group_key_val);
                                frame
                                    .field_symbols
                                    .insert(group_var.clone(), FsBinding::LocalVar(tmp));
                            } else {
                                frame.set_local(group_var, group_key_val);
                            }
                            if let Some(iv) = index_into {
                                frame.set_local(iv, AbapValue::Int4(group_index_1));
                            }
                            if !*without_members {
                                let mut mtab = ItabData::new(Rc::clone(&member_tt));
                                mtab.rows = members;
                                frame.set_local(&members_key, AbapValue::Table(Rc::new(mtab)));
                            }
                        }

                        if let Err(sig) = self.exec_for_clauses(clauses, depth + 1, loc, leaf) {
                            loop_res = Err(sig);
                            break;
                        }
                    }
                }

                // Restore all lexical variables
                let frame = self.frames.last_mut().unwrap();
                if row_is_fs {
                    if let Some(old) = prev_row_fs {
                        frame.field_symbols.insert(row_var.clone(), old);
                    } else {
                        frame.field_symbols.remove(row_var);
                    }
                } else {
                    frame.restore_local(row_var, prev_row_var);
                }
                if grp_is_fs {
                    if let Some(old) = prev_grp_fs {
                        frame.field_symbols.insert(group_var.clone(), old);
                    } else {
                        frame.field_symbols.remove(group_var);
                    }
                } else {
                    frame.restore_local(group_var, prev_grp_var);
                }
                if let Some(iv) = index_into {
                    frame.restore_local(iv, prev_idx);
                }
                frame.restore_local(&members_key, prev_members);
                loop_res
            }
            HirForClause::IterCond {
                var_name,
                init_expr,
                step_expr,
                until,
                cond_expr,
            } => {
                let init_v = self.eval_expr(init_expr, None, loc)?;
                let prev_var = self.frames.last_mut().unwrap().set_local(var_name, init_v);

                let mut loop_res = Ok(());
                loop {
                    if let Err(sig) = self.consume_fuel(loc) {
                        loop_res = Err(sig);
                        break;
                    }
                    let cv = match self.eval_expr(cond_expr, Some(&AbapType::Bool), loc) {
                        Ok(v) => is_truthy(&v),
                        Err(sig) => {
                            loop_res = Err(sig);
                            break;
                        }
                    };
                    if (*until && cv) || (!*until && !cv) {
                        break;
                    }
                    if let Err(sig) = self.exec_for_clauses(clauses, depth + 1, loc, leaf) {
                        loop_res = Err(sig);
                        break;
                    }
                    let next_v = if let Some(se) = step_expr {
                        match self.eval_expr(se, None, loc) {
                            Ok(v) => v,
                            Err(sig) => {
                                loop_res = Err(sig);
                                break;
                            }
                        }
                    } else {
                        let cur = self
                            .frames
                            .last()
                            .unwrap()
                            .get_local(var_name)
                            .and_then(|v| v.to_i64().ok())
                            .unwrap_or(0);
                        AbapValue::Int8(cur + 1)
                    };
                    self.frames.last_mut().unwrap().set_local(var_name, next_v);
                }

                self.frames
                    .last_mut()
                    .unwrap()
                    .restore_local(var_name, prev_var);
                loop_res
            }
        }
    }

    fn eval_builtin_call(
        &mut self,
        name: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        // Table-inspection built-ins (`line_exists( itab[ ... ] )` & `line_index( itab[ ... ] )`)
        if name == "LINE_EXISTS" || name == "LINE_INDEX" {
            let Some(first) = args.first() else {
                return Ok(if name == "LINE_EXISTS" {
                    AbapValue::Bool(false)
                } else {
                    AbapValue::Int4(0)
                });
            };
            if let HirExpr::TableExpr { table, lookup, .. } = &first.expr {
                let tval = self.eval_expr(table, None, loc)?;
                if let AbapValue::Table(rc_tab) = tval
                    && let Some((_, key_tabix, _)) =
                        self.lookup_in_table_with_tabix(&rc_tab, lookup, loc)?
                {
                    return Ok(if name == "LINE_EXISTS" {
                        AbapValue::Bool(true)
                    } else {
                        AbapValue::Int4(key_tabix as i32)
                    });
                }
                return Ok(if name == "LINE_EXISTS" {
                    AbapValue::Bool(false)
                } else {
                    AbapValue::Int4(0)
                });
            }
        }

        let mut evaled = Vec::with_capacity(args.len());
        for a in args {
            let v = self.eval_expr(&a.expr, None, loc)?;
            evaled.push((a.name.clone(), v));
        }
        eval_pure_builtin(name, &evaled, &self.sy)
            .map_err(|msg| self.raise_system_exception("CX_SY_DYN_CALL_ERROR", msg, loc))
    }

    fn lookup_in_table(
        &mut self,
        tab: &ItabData,
        lookup: &TableLookup,
        loc: &SourceLoc,
    ) -> Result<Option<(usize, AbapValue)>, VmSignal> {
        Ok(self
            .lookup_in_table_with_tabix(tab, lookup, loc)?
            .map(|(phys, _, row)| (phys, row)))
    }

    fn lookup_in_table_with_tabix(
        &mut self,
        tab: &ItabData,
        lookup: &TableLookup,
        loc: &SourceLoc,
    ) -> Result<Option<(usize, usize, AbapValue)>, VmSignal> {
        match lookup {
            TableLookup::Index {
                index: ie,
                using_key,
            } => {
                let idx = self
                    .eval_expr(ie, None, loc)?
                    .to_i64()
                    .map_err(|e| self.raise_value_error(e, loc))?;
                Ok(tab
                    .get_1based_using_key(idx, using_key.as_deref())
                    .map(|hit| (hit.physical_1based, hit.key_tabix, hit.row.clone())))
            }
            TableLookup::Keys {
                keys: kexprs,
                using_key,
            } => {
                let mut preds = Vec::with_capacity(kexprs.len());
                for (k, ke) in kexprs {
                    let kv = self.eval_expr(ke, None, loc)?;
                    preds.push((k.clone(), kv));
                }
                Ok(tab
                    .find_by_predicates_using_key(&preds, using_key.as_deref())
                    .map(|hit| (hit.physical_1based, hit.key_tabix, hit.row.clone())))
            }
        }
    }

    #[inline]
    fn eval_binary(
        &mut self,
        op: BinOp,
        lhs: &AbapValue,
        rhs: &AbapValue,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        // Fast path for pure integer arithmetic & comparisons (most frequent ops in tight loops).
        match (lhs, rhs) {
            (AbapValue::Int4(a), AbapValue::Int4(b)) => match op {
                BinOp::Add => {
                    return Ok(match a.checked_add(*b) {
                        Some(v) => AbapValue::Int4(v),
                        None => AbapValue::Int8(i64::from(*a) + i64::from(*b)),
                    });
                }
                BinOp::Sub => {
                    return Ok(match a.checked_sub(*b) {
                        Some(v) => AbapValue::Int4(v),
                        None => AbapValue::Int8(i64::from(*a) - i64::from(*b)),
                    });
                }
                BinOp::Mul => {
                    return Ok(match a.checked_mul(*b) {
                        Some(v) => AbapValue::Int4(v),
                        None => AbapValue::Int8(i64::from(*a) * i64::from(*b)),
                    });
                }
                BinOp::IntDiv => {
                    if *b == 0 {
                        return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                    }
                    return Ok(AbapValue::Int8(i64::from(*a).div_euclid(i64::from(*b))));
                }
                BinOp::Mod => {
                    if *b == 0 {
                        return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                    }
                    return Ok(AbapValue::Int8(i64::from(*a).rem_euclid(i64::from(*b))));
                }
                BinOp::Eq => return Ok(AbapValue::Bool(a == b)),
                BinOp::Ne => return Ok(AbapValue::Bool(a != b)),
                BinOp::Lt => return Ok(AbapValue::Bool(a < b)),
                BinOp::Le => return Ok(AbapValue::Bool(a <= b)),
                BinOp::Gt => return Ok(AbapValue::Bool(a > b)),
                BinOp::Ge => return Ok(AbapValue::Bool(a >= b)),
                _ => {}
            },
            (AbapValue::Int8(a), AbapValue::Int8(b)) => match op {
                BinOp::Add => {
                    return a.checked_add(*b).map(AbapValue::Int8).ok_or_else(|| {
                        self.raise_value_error(ValueError::ArithmeticOverflow, loc)
                    });
                }
                BinOp::Sub => {
                    return a.checked_sub(*b).map(AbapValue::Int8).ok_or_else(|| {
                        self.raise_value_error(ValueError::ArithmeticOverflow, loc)
                    });
                }
                BinOp::Mul => {
                    return a.checked_mul(*b).map(AbapValue::Int8).ok_or_else(|| {
                        self.raise_value_error(ValueError::ArithmeticOverflow, loc)
                    });
                }
                BinOp::IntDiv => {
                    if *b == 0 {
                        return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                    }
                    return Ok(AbapValue::Int8(a.div_euclid(*b)));
                }
                BinOp::Mod => {
                    if *b == 0 {
                        return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                    }
                    return Ok(AbapValue::Int8(a.rem_euclid(*b)));
                }
                BinOp::Eq => return Ok(AbapValue::Bool(a == b)),
                BinOp::Ne => return Ok(AbapValue::Bool(a != b)),
                BinOp::Lt => return Ok(AbapValue::Bool(a < b)),
                BinOp::Le => return Ok(AbapValue::Bool(a <= b)),
                BinOp::Gt => return Ok(AbapValue::Bool(a > b)),
                BinOp::Ge => return Ok(AbapValue::Bool(a >= b)),
                _ => {}
            },
            (AbapValue::Int8(a), AbapValue::Int4(b)) => {
                let b64 = i64::from(*b);
                match op {
                    BinOp::Add => {
                        return a.checked_add(b64).map(AbapValue::Int8).ok_or_else(|| {
                            self.raise_value_error(ValueError::ArithmeticOverflow, loc)
                        });
                    }
                    BinOp::Sub => {
                        return a.checked_sub(b64).map(AbapValue::Int8).ok_or_else(|| {
                            self.raise_value_error(ValueError::ArithmeticOverflow, loc)
                        });
                    }
                    BinOp::Mul => {
                        return a.checked_mul(b64).map(AbapValue::Int8).ok_or_else(|| {
                            self.raise_value_error(ValueError::ArithmeticOverflow, loc)
                        });
                    }
                    BinOp::IntDiv => {
                        if b64 == 0 {
                            return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                        }
                        return Ok(AbapValue::Int8(a.div_euclid(b64)));
                    }
                    BinOp::Mod => {
                        if b64 == 0 {
                            return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                        }
                        return Ok(AbapValue::Int8(a.rem_euclid(b64)));
                    }
                    BinOp::Eq => return Ok(AbapValue::Bool(*a == b64)),
                    BinOp::Ne => return Ok(AbapValue::Bool(*a != b64)),
                    BinOp::Lt => return Ok(AbapValue::Bool(*a < b64)),
                    BinOp::Le => return Ok(AbapValue::Bool(*a <= b64)),
                    BinOp::Gt => return Ok(AbapValue::Bool(*a > b64)),
                    BinOp::Ge => return Ok(AbapValue::Bool(*a >= b64)),
                    _ => {}
                }
            }
            (AbapValue::Int4(a), AbapValue::Int8(b)) => {
                let a64 = i64::from(*a);
                match op {
                    BinOp::Add => {
                        return a64.checked_add(*b).map(AbapValue::Int8).ok_or_else(|| {
                            self.raise_value_error(ValueError::ArithmeticOverflow, loc)
                        });
                    }
                    BinOp::Sub => {
                        return a64.checked_sub(*b).map(AbapValue::Int8).ok_or_else(|| {
                            self.raise_value_error(ValueError::ArithmeticOverflow, loc)
                        });
                    }
                    BinOp::Mul => {
                        return a64.checked_mul(*b).map(AbapValue::Int8).ok_or_else(|| {
                            self.raise_value_error(ValueError::ArithmeticOverflow, loc)
                        });
                    }
                    BinOp::IntDiv => {
                        if *b == 0 {
                            return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                        }
                        return Ok(AbapValue::Int8(a64.div_euclid(*b)));
                    }
                    BinOp::Mod => {
                        if *b == 0 {
                            return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                        }
                        return Ok(AbapValue::Int8(a64.rem_euclid(*b)));
                    }
                    BinOp::Eq => return Ok(AbapValue::Bool(a64 == *b)),
                    BinOp::Ne => return Ok(AbapValue::Bool(a64 != *b)),
                    BinOp::Lt => return Ok(AbapValue::Bool(a64 < *b)),
                    BinOp::Le => return Ok(AbapValue::Bool(a64 <= *b)),
                    BinOp::Gt => return Ok(AbapValue::Bool(a64 > *b)),
                    BinOp::Ge => return Ok(AbapValue::Bool(a64 >= *b)),
                    _ => {}
                }
            }
            _ => {}
        }

        match op {
            BinOp::Concat => Ok(AbapValue::Str(Rc::from(format!(
                "{}{}",
                lhs.to_abap_string(),
                rhs.to_abap_string()
            )))),
            BinOp::Eq => Ok(AbapValue::Bool(lhs.abap_eq(rhs))),
            BinOp::Ne => Ok(AbapValue::Bool(!lhs.abap_eq(rhs))),
            BinOp::Lt => Ok(AbapValue::Bool(lhs.abap_cmp(rhs).is_lt())),
            BinOp::Le => Ok(AbapValue::Bool(lhs.abap_cmp(rhs).is_le())),
            BinOp::Gt => Ok(AbapValue::Bool(lhs.abap_cmp(rhs).is_gt())),
            BinOp::Ge => Ok(AbapValue::Bool(lhs.abap_cmp(rhs).is_ge())),
            BinOp::Co | BinOp::Cn => {
                let s: Vec<char> = to_abap_padded_string(lhs).chars().collect();
                let set: Vec<char> = to_abap_padded_string(rhs).chars().collect();
                let mismatch = s.iter().position(|c| !set.contains(c));
                let fdpos = mismatch.unwrap_or(s.len()) as i32;
                self.sy.fdpos = fdpos;
                let co = mismatch.is_none();
                Ok(AbapValue::Bool(if op == BinOp::Co { co } else { !co }))
            }
            BinOp::Ca | BinOp::Na => {
                let s: Vec<char> = to_abap_padded_string(lhs).chars().collect();
                let set: Vec<char> = to_abap_padded_string(rhs).chars().collect();
                let found = s.iter().position(|c| set.contains(c));
                let fdpos = found.unwrap_or(s.len()) as i32;
                self.sy.fdpos = fdpos;
                let ca = found.is_some();
                Ok(AbapValue::Bool(if op == BinOp::Ca { ca } else { !ca }))
            }
            BinOp::Cs | BinOp::Ns => {
                let hay: Vec<char> = lhs.to_abap_string().chars().collect();
                let sub: Vec<char> = rhs.to_abap_string().chars().collect();
                let found = if sub.is_empty() {
                    Some(0)
                } else if sub.len() > hay.len() {
                    None
                } else {
                    (0..=hay.len() - sub.len()).find(|&i| {
                        hay[i..i + sub.len()]
                            .iter()
                            .zip(&sub)
                            .all(|(a, b)| a.to_lowercase().eq(b.to_lowercase()))
                    })
                };
                let fdpos = found.unwrap_or(hay.len()) as i32;
                self.sy.fdpos = fdpos;
                let cs = found.is_some();
                Ok(AbapValue::Bool(if op == BinOp::Cs { cs } else { !cs }))
            }
            BinOp::Cp | BinOp::Np => {
                let hay: Vec<char> = lhs.to_abap_string().chars().collect();
                let pat: Vec<char> = rhs.to_abap_string().chars().collect();
                let found = cp_match_with_offset(&hay, &pat);
                let fdpos = found.unwrap_or(hay.len()) as i32;
                self.sy.fdpos = fdpos;
                let cp = found.is_some();
                Ok(AbapValue::Bool(if op == BinOp::Cp { cp } else { !cp }))
            }
            BinOp::ByteCo
            | BinOp::ByteCn
            | BinOp::ByteCa
            | BinOp::ByteNa
            | BinOp::ByteCs
            | BinOp::ByteNs => {
                let AbapValue::XString(a) = lhs
                    .convert_to(&AbapType::XString)
                    .map_err(|e| self.raise_value_error(e, loc))?
                else {
                    unreachable!()
                };
                let AbapValue::XString(b) = rhs
                    .convert_to(&AbapType::XString)
                    .map_err(|e| self.raise_value_error(e, loc))?
                else {
                    unreachable!()
                };
                match op {
                    BinOp::ByteCo | BinOp::ByteCn => {
                        let mismatch = a.iter().position(|x| !b.contains(x));
                        self.sy.fdpos = mismatch.unwrap_or(a.len()) as i32;
                        let co = mismatch.is_none();
                        Ok(AbapValue::Bool(if op == BinOp::ByteCo { co } else { !co }))
                    }
                    BinOp::ByteCa | BinOp::ByteNa => {
                        let found = a.iter().position(|x| b.contains(x));
                        self.sy.fdpos = found.unwrap_or(a.len()) as i32;
                        let ca = found.is_some();
                        Ok(AbapValue::Bool(if op == BinOp::ByteCa { ca } else { !ca }))
                    }
                    BinOp::ByteCs | BinOp::ByteNs => {
                        let found = if b.is_empty() {
                            Some(0)
                        } else {
                            a.windows(b.len()).position(|w| w == b.as_slice())
                        };
                        self.sy.fdpos = found.unwrap_or(a.len()) as i32;
                        let cs = found.is_some();
                        Ok(AbapValue::Bool(if op == BinOp::ByteCs { cs } else { !cs }))
                    }
                    _ => unreachable!(),
                }
            }
            BinOp::BitO | BinOp::BitZ | BinOp::BitM => {
                let AbapValue::XString(a) = lhs
                    .convert_to(&AbapType::XString)
                    .map_err(|e| self.raise_value_error(e, loc))?
                else {
                    unreachable!()
                };
                let AbapValue::XString(b) = rhs
                    .convert_to(&AbapType::XString)
                    .map_err(|e| self.raise_value_error(e, loc))?
                else {
                    unreachable!()
                };
                let n = a.len().max(b.len());
                let mut any_one = false;
                let mut any_zero = false;
                for i in 0..n {
                    let ba = a.get(i).copied().unwrap_or(0);
                    let bb = b.get(i).copied().unwrap_or(0);
                    if (ba & bb) != 0 {
                        any_one = true;
                    }
                    if (ba & bb) != bb {
                        any_zero = true;
                    }
                }
                let res = match op {
                    BinOp::BitO => !any_zero,
                    BinOp::BitZ => !any_one,
                    BinOp::BitM => any_one && any_zero,
                    _ => unreachable!(),
                };
                Ok(AbapValue::Bool(res))
            }
            BinOp::InRange | BinOp::NotInRange => {
                let AbapValue::Table(rc_tab) = rhs else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "`IN` operator requires a RANGE internal table",
                        loc,
                    ));
                };
                let hit = eval_in_range_table(lhs, rc_tab);
                Ok(AbapValue::Bool(if op == BinOp::NotInRange {
                    !hit
                } else {
                    hit
                }))
            }
            BinOp::And => Ok(AbapValue::Bool(is_truthy(lhs) && is_truthy(rhs))),
            BinOp::Or => Ok(AbapValue::Bool(is_truthy(lhs) || is_truthy(rhs))),
            BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor => {
                let AbapValue::XString(a) = lhs
                    .convert_to(&AbapType::XString)
                    .map_err(|e| self.raise_value_error(e, loc))?
                else {
                    unreachable!()
                };
                let AbapValue::XString(b) = rhs
                    .convert_to(&AbapType::XString)
                    .map_err(|e| self.raise_value_error(e, loc))?
                else {
                    unreachable!()
                };
                let n = a.len().max(b.len());
                let mut out = Vec::with_capacity(n);
                for i in 0..n {
                    let ba = a.get(i).copied().unwrap_or(0);
                    let bb = b.get(i).copied().unwrap_or(0);
                    out.push(match op {
                        BinOp::BitAnd => ba & bb,
                        BinOp::BitOr => ba | bb,
                        BinOp::BitXor => ba ^ bb,
                        _ => unreachable!(),
                    });
                }
                Ok(AbapValue::XString(out))
            }
            BinOp::Pow => {
                let a = lhs.to_f64().map_err(|e| self.raise_value_error(e, loc))?;
                let b = rhs.to_f64().map_err(|e| self.raise_value_error(e, loc))?;
                Ok(AbapValue::Float(a.powf(b)))
            }
            BinOp::IntDiv | BinOp::Mod => {
                let a = lhs.to_i64().map_err(|e| self.raise_value_error(e, loc))?;
                let b = rhs.to_i64().map_err(|e| self.raise_value_error(e, loc))?;
                if b == 0 {
                    return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                }
                if op == BinOp::IntDiv {
                    Ok(AbapValue::Int8(a.div_euclid(b)))
                } else {
                    Ok(AbapValue::Int8(a.rem_euclid(b)))
                }
            }
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                // Date + Int -> Date, Date - Date -> Int!
                if matches!(lhs, AbapValue::Date(_)) && op == BinOp::Add {
                    let days = lhs.to_i64().unwrap_or(0)
                        + rhs.to_i64().map_err(|e| self.raise_value_error(e, loc))?;
                    return AbapValue::Int8(days)
                        .convert_to(&AbapType::Date)
                        .map_err(|e| self.raise_value_error(e, loc));
                }
                if matches!(lhs, AbapValue::Date(_))
                    && matches!(rhs, AbapValue::Date(_))
                    && op == BinOp::Sub
                {
                    let diff = lhs.to_i64().unwrap_or(0) - rhs.to_i64().unwrap_or(0);
                    return Ok(AbapValue::Int4(diff as i32));
                }
                if matches!(lhs, AbapValue::Date(_)) && op == BinOp::Sub {
                    let days = lhs.to_i64().unwrap_or(0)
                        - rhs.to_i64().map_err(|e| self.raise_value_error(e, loc))?;
                    return AbapValue::Int8(days)
                        .convert_to(&AbapType::Date)
                        .map_err(|e| self.raise_value_error(e, loc));
                }

                // Float calculation type if either operand is Float
                if matches!(lhs, AbapValue::Float(_)) || matches!(rhs, AbapValue::Float(_)) {
                    let a = lhs.to_f64().map_err(|e| self.raise_value_error(e, loc))?;
                    let b = rhs.to_f64().map_err(|e| self.raise_value_error(e, loc))?;
                    if op == BinOp::Div && b == 0.0 {
                        return Err(self.raise_value_error(ValueError::ZeroDivide, loc));
                    }
                    let r = match op {
                        BinOp::Add => a + b,
                        BinOp::Sub => a - b,
                        BinOp::Mul => a * b,
                        BinOp::Div => a / b,
                        _ => unreachable!(),
                    };
                    return Ok(AbapValue::Float(r));
                }

                // DecFloat calculation type if either operand is DecFloat (and neither is binary Float `f`)
                if matches!(lhs, AbapValue::DecFloat(_)) || matches!(rhs, AbapValue::DecFloat(_)) {
                    let kind = match (lhs, rhs) {
                        (AbapValue::DecFloat(a), AbapValue::DecFloat(b)) => a.kind.common(b.kind),
                        (AbapValue::DecFloat(a), _) | (_, AbapValue::DecFloat(a)) => a.kind,
                        _ => abap_cloud_value::DecFloatKind::DecFloat34,
                    };
                    let da = lhs
                        .to_decfloat(kind)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    let db = rhs
                        .to_decfloat(kind)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    let res = match op {
                        BinOp::Add => da.checked_add(db),
                        BinOp::Sub => da.checked_sub(db),
                        BinOp::Mul => da.checked_mul(db),
                        BinOp::Div => da.checked_div(db),
                        _ => unreachable!(),
                    }
                    .map_err(|e| self.raise_value_error(e, loc))?;
                    return Ok(AbapValue::DecFloat(res));
                }

                // Packed calculation type (or `/` division with fraction!)
                if matches!(lhs, AbapValue::Packed(_))
                    || matches!(rhs, AbapValue::Packed(_))
                    || op == BinOp::Div
                {
                    let dec_a = match lhs {
                        AbapValue::Packed(p) => p.decimals,
                        _ => 0,
                    };
                    let dec_b = match rhs {
                        AbapValue::Packed(p) => p.decimals,
                        _ => 0,
                    };
                    let pa = lhs
                        .to_packed(16, dec_a)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    let pb = rhs
                        .to_packed(16, dec_b)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    let res = match op {
                        BinOp::Add => pa.add_common(pb),
                        BinOp::Sub => pa.sub_common(pb),
                        BinOp::Mul => pa.mul_common(pb),
                        BinOp::Div => {
                            let scale = dec_a.max(dec_b).max(6);
                            pa.div_to_scale(pb, scale)
                        }
                        _ => unreachable!(),
                    }
                    .map_err(|e| self.raise_value_error(e, loc))?;

                    // If integer division `/` had exact integer result and neither operand was Packed, keep Packed(6) so assignment to `p` rounds commercially and assignment to `i` rounds half-away (exact ABAP `/` semantics!)
                    return Ok(AbapValue::Packed(res));
                }

                // Pure integer arithmetic (`i` / `int8`)
                let a = lhs.to_i64().map_err(|e| self.raise_value_error(e, loc))?;
                let b = rhs.to_i64().map_err(|e| self.raise_value_error(e, loc))?;
                let r = match op {
                    BinOp::Add => a.checked_add(b),
                    BinOp::Sub => a.checked_sub(b),
                    BinOp::Mul => a.checked_mul(b),
                    _ => unreachable!(),
                }
                .ok_or_else(|| self.raise_value_error(ValueError::ArithmeticOverflow, loc))?;

                if let Ok(i32_v) = i32::try_from(r)
                    && !matches!(lhs, AbapValue::Int8(_))
                    && !matches!(rhs, AbapValue::Int8(_))
                {
                    Ok(AbapValue::Int4(i32_v))
                } else {
                    Ok(AbapValue::Int8(r))
                }
            }
        }
    }

    fn eval_unary(
        &mut self,
        op: UnaryOp,
        v: &AbapValue,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match op {
            UnaryOp::Not => Ok(AbapValue::Bool(!is_truthy(v))),
            UnaryOp::BitNot => {
                let AbapValue::XString(bytes) = v
                    .convert_to(&AbapType::XString)
                    .map_err(|e| self.raise_value_error(e, loc))?
                else {
                    unreachable!()
                };
                Ok(AbapValue::XString(bytes.into_iter().map(|b| !b).collect()))
            }
            UnaryOp::Neg => match v {
                AbapValue::Int4(n) => Ok(AbapValue::Int4(-n)),
                AbapValue::Int8(n) => Ok(AbapValue::Int8(-n)),
                AbapValue::Float(n) => Ok(AbapValue::Float(-n)),
                AbapValue::DecFloat(d) => Ok(AbapValue::DecFloat(d.neg())),
                AbapValue::Packed(p) => Ok(AbapValue::Packed(PackedDecimal {
                    raw: -p.raw,
                    len: p.len,
                    decimals: p.decimals,
                })),
                other => {
                    let n = other.to_i64().map_err(|e| self.raise_value_error(e, loc))?;
                    Ok(AbapValue::Int8(-n))
                }
            },
        }
    }

    fn read_var(&self, name: &str, loc: &SourceLoc) -> Result<AbapValue, VmSignal> {
        let up = name.to_ascii_uppercase();
        self.read_var_upper(&up, loc)
    }

    fn read_var_upper(&self, up: &str, loc: &SourceLoc) -> Result<AbapValue, VmSignal> {
        if up == "SY" || up == "SYST" {
            return Ok(self.sy.to_struct_value());
        }
        let frame = self.frames.last().unwrap();

        // Field-symbol `<FS>`
        if up.starts_with('<') {
            let Some(binding) = frame.field_symbols.get(up) else {
                return Err(VmSignalKind::Fatal(RuntimeError {
                    exception_class: "CX_SY_ASSIGN_ERROR".into(),
                    message: format!("Field-symbol `{up}` is not assigned"),
                    loc: loc.clone(),
                    stack_trace: self.capture_stack_trace(),
                })
                .into());
            };
            return match binding {
                FsBinding::Unassigned => Err(VmSignalKind::Fatal(RuntimeError {
                    exception_class: "CX_SY_ASSIGN_ERROR".into(),
                    message: format!("GETWA_NOT_ASSIGNED: Field-symbol `{up}` is unassigned"),
                    loc: loc.clone(),
                    stack_trace: self.capture_stack_trace(),
                })
                .into()),
                FsBinding::LocalVar(v) => self.read_var(v, loc),
                FsBinding::TableRow {
                    base_var,
                    row_1based,
                } => {
                    let tv = self.read_var(base_var, loc)?;
                    if let AbapValue::Table(t) = tv
                        && let Some(r) = t.get_1based(*row_1based as i64)
                    {
                        Ok(r.clone())
                    } else {
                        Err(VmSignalKind::Fatal(RuntimeError {
                            exception_class: "CX_SY_ITAB_LINE_NOT_FOUND".into(),
                            message: format!("Field-symbol `{up}` row no longer exists"),
                            loc: loc.clone(),
                            stack_trace: self.capture_stack_trace(),
                        })
                        .into())
                    }
                }
                FsBinding::HeapAttr { obj_id, attr } => Ok(self.heap[*obj_id]
                    .attrs
                    .get(attr)
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0))),
                FsBinding::StaticAttr { class_name, attr } => Ok(self
                    .static_attrs
                    .get(&(class_name.clone(), attr.clone()))
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0))),
                FsBinding::DataRefVal { obj_id } => Ok(self.read_data_ref(*obj_id)),
                FsBinding::StructField { base, field } => {
                    let bval = self.read_fs_binding(base, loc)?;
                    Ok(bval.field(field).cloned().unwrap_or(AbapValue::Int4(0)))
                }
                FsBinding::CastView { base, cast_ty } => {
                    let bval = self.read_fs_binding(base, loc)?;
                    Ok(reinterpret_cast_value(&bval, cast_ty))
                }
            };
        }

        if let Some(v) = frame.get_local(up) {
            return Ok(v.clone());
        }
        if up == "TRUE" {
            return Ok(AbapValue::Bool(true));
        }
        if up == "FALSE" {
            return Ok(AbapValue::Bool(false));
        }
        if let Some(me_id) = frame.me
            && let Some(v) = self.heap[me_id].attrs.get(up)
        {
            return Ok(v.clone());
        }
        // Interface-qualified static attribute inside implementing class (`ZIF_X~SV_ATTR`)
        if let Some((iname, short)) = up.split_once('~')
            && self.program.interfaces.contains_key(iname)
            && let Some(v) = self
                .static_attrs
                .get(&(iname.to_string(), short.to_string()))
        {
            return Ok(v.clone());
        }
        if let Some(v) = self
            .static_attrs
            .get(&(frame.class_name.clone(), up.to_string()))
        {
            return Ok(v.clone());
        }
        // Check inherited static attributes / constants
        let mut cur = self
            .program
            .classes
            .get(&frame.class_name)
            .and_then(|c| c.superclass.clone());
        while let Some(sup) = cur {
            if let Some(v) = self.static_attrs.get(&(sup.clone(), up.to_string())) {
                return Ok(v.clone());
            }
            cur = self
                .program
                .classes
                .get(&sup)
                .and_then(|c| c.superclass.clone());
        }
        // Check class own uninstalled constant if class not yet initialized
        if let Some(cdef) = self.program.classes.get(&frame.class_name)
            && let Some(attr) = cdef.attributes.iter().find(|a| a.name == up)
        {
            return Ok(AbapValue::initial_for(&attr.ty));
        }

        Ok(AbapValue::Int4(0))
    }

    pub(crate) fn read_place(
        &mut self,
        place: &HirPlace,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match place {
            HirPlace::Ident { name, .. } => self.read_var(name, loc),
            HirPlace::Field { base, field } => {
                if let HirPlace::Ident { name, .. } = base.as_ref()
                    && (name == "SY" || name == "SYST")
                {
                    return Ok(self.sy.get_field(field));
                }
                let bv = self.read_place(base, loc)?;
                if let Some(fv) = bv.field(field).cloned() {
                    Ok(fv)
                } else if let AbapValue::Struct(s) = &bv
                    && let Some(gv) = self.read_struct_group(s, field)
                {
                    Ok(gv)
                } else {
                    Err(self.raise_system_exception(
                        "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                        format!("Unknown component `{field}`"),
                        loc,
                    ))
                }
            }
            HirPlace::Attr { receiver, attr } => {
                let rv = self.eval_expr(receiver, None, loc)?;
                match rv {
                    AbapValue::ObjRef {
                        class_name: ref_cls,
                        target: Some(id),
                    } => self.read_obj_attr(id, &ref_cls, attr, loc),
                    AbapValue::DataRef {
                        target: Some(id), ..
                    } => {
                        let inner = self.read_data_ref(id);
                        if attr == "*" {
                            Ok(inner)
                        } else if let Some(fv) = inner.field(attr).cloned() {
                            Ok(fv)
                        } else if let AbapValue::Struct(s) = &inner
                            && let Some(gv) = self.read_struct_group(s, attr)
                        {
                            Ok(gv)
                        } else {
                            Err(self.raise_system_exception(
                                "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                                format!("Unknown data reference component `{attr}`"),
                                loc,
                            ))
                        }
                    }
                    _ => Err(self.raise_system_exception(
                        "CX_SY_REF_IS_INITIAL",
                        format!("Reading `->{attr}` on initial reference"),
                        loc,
                    )),
                }
            }
            HirPlace::StaticAttr { class_name, attr } => {
                self.check_attr_visibility(class_name, attr, false, loc)?;
                let (canon_cls, canon_attr) = self.canonical_static_attr_key(class_name, attr);
                self.ensure_class_initialized(&canon_cls, loc)?;
                if let Some(v) = self.static_attrs.get(&(canon_cls, canon_attr)) {
                    return Ok(v.clone());
                }
                self.ensure_class_initialized(class_name, loc)?;
                Ok(self
                    .static_attrs
                    .get(&(class_name.clone(), attr.clone()))
                    .cloned()
                    .unwrap_or(AbapValue::Int4(0)))
            }
            HirPlace::TableRow { table, lookup } => {
                let tv = self.read_place(table, loc)?;
                let AbapValue::Table(rc_tab) = tv else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "Not an internal table",
                        loc,
                    ));
                };
                self.lookup_in_table(&rc_tab, lookup, loc)?
                    .map(|(_, r)| r)
                    .ok_or_else(|| {
                        self.raise_system_exception(
                            "CX_SY_ITAB_LINE_NOT_FOUND",
                            "Table expression row not found",
                            loc,
                        )
                    })
            }
        }
    }

    pub(crate) fn write_place(
        &mut self,
        place: &HirPlace,
        op: AssignOp,
        rhs: AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let final_val = if op == AssignOp::Assign {
            rhs
        } else {
            let cur = self.read_place(place, loc)?;
            let bin = match op {
                AssignOp::AddAssign => BinOp::Add,
                AssignOp::SubAssign => BinOp::Sub,
                AssignOp::MulAssign => BinOp::Mul,
                AssignOp::DivAssign => BinOp::Div,
                AssignOp::ConcatAssign => BinOp::Concat,
                AssignOp::Assign => unreachable!(),
            };
            self.eval_binary(bin, &cur, &rhs, loc)?
        };

        self.write_place_direct(place, final_val, loc)
    }

    fn write_place_direct(
        &mut self,
        place: &HirPlace,
        val: AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        match place {
            HirPlace::Ident {
                name, inline_decl, ..
            } => {
                let up = name.to_ascii_uppercase();

                // Field-symbol write-through!
                if up.starts_with('<') {
                    let binding = self
                        .frames
                        .last()
                        .and_then(|f| f.field_symbols.get(&up))
                        .cloned()
                        .unwrap_or(FsBinding::Unassigned);
                    return match binding {
                        FsBinding::Unassigned => Err(self.raise_system_exception(
                            "CX_SY_ASSIGN_ERROR",
                            format!("Field-symbol `{up}` is unassigned"),
                            loc,
                        )),
                        FsBinding::LocalVar(v) => self.write_place_direct(
                            &HirPlace::Ident {
                                name: v,
                                inline_decl: false,
                                is_final: false,
                            },
                            val,
                            loc,
                        ),
                        FsBinding::TableRow {
                            base_var,
                            row_1based,
                        } => {
                            let base_place = HirPlace::Ident {
                                name: base_var,
                                inline_decl: false,
                                is_final: false,
                            };
                            let mut tv = self.read_place(&base_place, loc)?;
                            if let AbapValue::Table(rc_t) = &mut tv
                                && let Some(slot) =
                                    Rc::make_mut(rc_t).get_1based_mut(row_1based as i64)
                            {
                                let rty = slot.abap_type();
                                *slot = val
                                    .convert_to(&rty)
                                    .map_err(|e| self.raise_value_error(e, loc))?;
                            }
                            self.write_place_direct(&base_place, tv, loc)
                        }
                        FsBinding::HeapAttr { obj_id, attr } => {
                            let existing_ty = self.heap[obj_id]
                                .attrs
                                .get(&attr)
                                .map_or(AbapType::Any, AbapValue::abap_type);
                            let coerced = val
                                .convert_to(&existing_ty)
                                .map_err(|e| self.raise_value_error(e, loc))?;
                            self.heap[obj_id].attrs.insert(attr, coerced);
                            Ok(())
                        }
                        FsBinding::StaticAttr { class_name, attr } => {
                            let key = (class_name, attr);
                            let existing_ty = self
                                .static_attrs
                                .get(&key)
                                .map_or(AbapType::Any, AbapValue::abap_type);
                            let coerced = val
                                .convert_to(&existing_ty)
                                .map_err(|e| self.raise_value_error(e, loc))?;
                            self.static_attrs.insert(key, coerced);
                            Ok(())
                        }
                        FsBinding::DataRefVal { obj_id } => self.write_data_ref(obj_id, val, loc),
                        FsBinding::StructField { base, field } => {
                            self.write_fs_struct_field(&base, &field, val, loc)
                        }
                        FsBinding::CastView { base, cast_ty } => {
                            let cast_val = reinterpret_cast_value(&val, &cast_ty);
                            let orig_ty = self.read_fs_binding(&base, loc)?.abap_type();
                            let back = reinterpret_cast_value(&cast_val, &orig_ty);
                            self.write_fs_binding_direct(&base, back, loc)
                        }
                    };
                }

                if *inline_decl {
                    // `DATA(lv_x) = ...` — note: in ABAP, Packed division `10 / 3` into `DATA(lv)` yields type depends on expression; preserve `val`'s type!
                    self.frames.last_mut().unwrap().set_local(&up, val);
                    return Ok(());
                }

                if let Some(existing) = self.frames.last().unwrap().get_local(&up) {
                    let target_ty = existing.abap_type();
                    let coerced = val
                        .convert_to(&target_ty)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    self.frames.last_mut().unwrap().set_local(&up, coerced);
                    return Ok(());
                }

                if let Some(me_id) = self.frames.last().unwrap().me
                    && let Some(existing) = self.heap[me_id].attrs.get(&up)
                {
                    let target_ty = existing.abap_type();
                    let coerced = val
                        .convert_to(&target_ty)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    self.heap[me_id].attrs.insert(up, coerced);
                    return Ok(());
                }

                // Interface-qualified static attribute inside implementing class (`ZIF_X~SV_ATTR`)
                if let Some((iname, short)) = up.split_once('~')
                    && self.program.interfaces.contains_key(iname)
                {
                    self.ensure_class_initialized(iname, loc)?;
                    let key = (iname.to_string(), short.to_string());
                    if let Some(existing) = self.static_attrs.get(&key) {
                        let target_ty = existing.abap_type();
                        let coerced = val
                            .convert_to(&target_ty)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        self.static_attrs.insert(key, coerced);
                        return Ok(());
                    }
                }

                let cur_cls = self.frames.last().unwrap().class_name.clone();
                if let Some(existing) = self.static_attrs.get(&(cur_cls.clone(), up.clone())) {
                    let target_ty = existing.abap_type();
                    let coerced = val
                        .convert_to(&target_ty)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    self.static_attrs.insert((cur_cls, up), coerced);
                    return Ok(());
                }

                // Fallback: create local slot
                self.frames.last_mut().unwrap().set_local(&up, val);
                Ok(())
            }
            HirPlace::Attr { receiver, attr } => {
                let rv = self.eval_expr(receiver, None, loc)?;
                match rv {
                    AbapValue::ObjRef {
                        class_name: ref_cls,
                        target: Some(id),
                    } => self.write_obj_attr(id, &ref_cls, attr, val, loc),
                    AbapValue::DataRef {
                        target: Some(id), ..
                    } => {
                        if attr == "*" {
                            return self.write_data_ref(id, val, loc);
                        }
                        let mut cur_val = self.read_data_ref(id);
                        let Some(fslot) = cur_val.field_mut(attr) else {
                            return Err(self.raise_system_exception(
                                "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                                format!("Unknown data reference component `{attr}`"),
                                loc,
                            ));
                        };
                        let fty = fslot.abap_type();
                        *fslot = val
                            .convert_to(&fty)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        if let AbapValue::Struct(sv) = &mut cur_val {
                            sync_rap_struct_groups(sv, attr);
                        }
                        self.write_data_ref(id, cur_val, loc)
                    }
                    _ => Err(self.raise_system_exception(
                        "CX_SY_REF_IS_INITIAL",
                        format!("Writing `->{attr}` on initial reference"),
                        loc,
                    )),
                }
            }
            HirPlace::StaticAttr { class_name, attr } => {
                self.check_attr_visibility(class_name, attr, true, loc)?;
                let (canon_cls, canon_attr) = self.canonical_static_attr_key(class_name, attr);
                self.ensure_class_initialized(&canon_cls, loc)?;
                let key = (canon_cls, canon_attr);
                let target_ty = self
                    .static_attrs
                    .get(&key)
                    .map_or(AbapType::Any, AbapValue::abap_type);
                let coerced = val
                    .convert_to(&target_ty)
                    .map_err(|e| self.raise_value_error(e, loc))?;
                self.static_attrs.insert(key, coerced);
                Ok(())
            }
            HirPlace::Field { base, field } => {
                if let HirPlace::Ident { name, .. } = base.as_ref()
                    && (name.eq_ignore_ascii_case("SY") || name.eq_ignore_ascii_case("SYST"))
                {
                    self.sy.set_field(field, &val);
                    return Ok(());
                }
                let mut base_val = self.read_place(base, loc)?;
                if let Some(fslot) = base_val.field_mut(field) {
                    let fty = fslot.abap_type();
                    *fslot = val
                        .convert_to(&fty)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                    if let AbapValue::Struct(sv) = &mut base_val {
                        sync_rap_struct_groups(sv, field);
                    }
                    self.write_place_direct(base, base_val, loc)
                } else if let AbapValue::Struct(sv) = &mut base_val
                    && self
                        .write_struct_group(sv, field, val)
                        .map_err(|e| self.raise_value_error(e, loc))?
                {
                    self.write_place_direct(base, base_val, loc)
                } else {
                    Err(self.raise_system_exception(
                        "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                        format!("Unknown structure field `{field}`"),
                        loc,
                    ))
                }
            }
            HirPlace::TableRow { table, lookup } => {
                let mut tval = self.read_place(table, loc)?;
                let AbapValue::Table(rc_tab) = &mut tval else {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "Not an internal table",
                        loc,
                    ));
                };
                let found_idx = self.lookup_in_table(rc_tab, lookup, loc)?.map(|(i, _)| i);
                let Some(idx_1) = found_idx else {
                    return Err(self.raise_system_exception(
                        "CX_SY_ITAB_LINE_NOT_FOUND",
                        "Table expression row not found",
                        loc,
                    ));
                };
                if let Some(slot) = Rc::make_mut(rc_tab).get_1based_mut(idx_1 as i64) {
                    let rty = slot.abap_type();
                    *slot = val
                        .convert_to(&rty)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                }
                self.write_place_direct(table, tval, loc)
            }
        }
    }

    fn clear_place(&mut self, place: &HirPlace, loc: &SourceLoc) -> Result<(), VmSignal> {
        let mut cur = self.read_place(place, loc)?;
        cur.clear();
        self.write_place_direct(place, cur, loc)
    }

    fn read_fs_binding(&self, binding: &FsBinding, loc: &SourceLoc) -> Result<AbapValue, VmSignal> {
        match binding {
            FsBinding::Unassigned => Err(VmSignalKind::Fatal(RuntimeError {
                exception_class: "CX_SY_ASSIGN_OUT_OF_RANGE".into(),
                message: "Field symbol is not assigned".into(),
                loc: loc.clone(),
                stack_trace: self.capture_stack_trace(),
            })
            .into()),
            FsBinding::LocalVar(v) => self.read_var(v, loc),
            FsBinding::TableRow {
                base_var,
                row_1based,
            } => {
                let tv = self.read_var(base_var, loc)?;
                if let AbapValue::Table(t) = tv
                    && let Some(row) = t.get_1based(*row_1based as i64)
                {
                    Ok(row.clone())
                } else {
                    Err(VmSignalKind::Fatal(RuntimeError {
                        exception_class: "CX_SY_ITAB_LINE_NOT_FOUND".into(),
                        message: format!("Table row {row_1based} no longer exists"),
                        loc: loc.clone(),
                        stack_trace: self.capture_stack_trace(),
                    })
                    .into())
                }
            }
            FsBinding::HeapAttr { obj_id, attr } => Ok(self.heap[*obj_id]
                .attrs
                .get(attr)
                .cloned()
                .unwrap_or(AbapValue::Int4(0))),
            FsBinding::StaticAttr { class_name, attr } => Ok(self
                .static_attrs
                .get(&(class_name.clone(), attr.clone()))
                .cloned()
                .unwrap_or(AbapValue::Int4(0))),
            FsBinding::DataRefVal { obj_id } => Ok(self.read_data_ref(*obj_id)),
            FsBinding::StructField { base, field } => {
                let bval = self.read_fs_binding(base, loc)?;
                Ok(bval.field(field).cloned().unwrap_or(AbapValue::Int4(0)))
            }
            FsBinding::CastView { base, cast_ty } => {
                let bval = self.read_fs_binding(base, loc)?;
                Ok(reinterpret_cast_value(&bval, cast_ty))
            }
        }
    }

    fn write_fs_binding_direct(
        &mut self,
        binding: &FsBinding,
        val: AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        match binding {
            FsBinding::LocalVar(v) => self.write_place_direct(
                &HirPlace::Ident {
                    name: v.clone(),
                    inline_decl: false,
                    is_final: false,
                },
                val,
                loc,
            ),
            FsBinding::TableRow {
                base_var,
                row_1based,
            } => {
                let mut tv = self.read_var(base_var, loc)?;
                if let AbapValue::Table(rc_tab) = &mut tv {
                    let tab = Rc::make_mut(rc_tab);
                    if let Some(slot) = tab.get_1based_mut(*row_1based as i64) {
                        *slot = val;
                    }
                    tab.rebuild_hash_index();
                }
                self.write_place_direct(
                    &HirPlace::Ident {
                        name: base_var.clone(),
                        inline_decl: false,
                        is_final: false,
                    },
                    tv,
                    loc,
                )
            }
            FsBinding::HeapAttr { obj_id, attr } => {
                self.heap[*obj_id].attrs.insert(attr.clone(), val);
                Ok(())
            }
            FsBinding::StaticAttr { class_name, attr } => {
                self.static_attrs
                    .insert((class_name.clone(), attr.clone()), val);
                Ok(())
            }
            FsBinding::DataRefVal { obj_id } => self.write_data_ref(*obj_id, val, loc),
            FsBinding::StructField {
                base: inner_base,
                field: inner_field,
            } => self.write_fs_struct_field(inner_base, inner_field, val, loc),
            FsBinding::CastView {
                base: inner_base, ..
            } => {
                let orig_ty = self.read_fs_binding(inner_base, loc)?.abap_type();
                let back = reinterpret_cast_value(&val, &orig_ty);
                self.write_fs_binding_direct(inner_base, back, loc)
            }
            FsBinding::Unassigned => Err(self.raise_system_exception(
                "CX_SY_ASSIGN_OUT_OF_RANGE",
                "Field symbol is not assigned",
                loc,
            )),
        }
    }

    fn write_fs_struct_field(
        &mut self,
        base: &FsBinding,
        field: &str,
        val: AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let mut st_val = self.read_fs_binding(base, loc)?;
        let Some(fslot) = st_val.field_mut(field) else {
            return Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_TYPE",
                format!("Unknown structure component `{field}`"),
                loc,
            ));
        };
        let fty = fslot.abap_type();
        *fslot = val
            .convert_to(&fty)
            .map_err(|e| self.raise_value_error(e, loc))?;
        self.write_fs_binding_direct(base, st_val, loc)
    }

    fn bind_fs_to_place(&mut self, place: &HirPlace, loc: &SourceLoc) -> FsBinding {
        match place {
            HirPlace::Ident { name, .. } => {
                let up = name.to_ascii_uppercase();
                if up.starts_with('<') {
                    return self
                        .frames
                        .last()
                        .unwrap()
                        .field_symbols
                        .get(&up)
                        .cloned()
                        .unwrap_or(FsBinding::Unassigned);
                }
                if self.frames.last().unwrap().contains_local(&up) {
                    return FsBinding::LocalVar(up);
                }
                if let Some(me_id) = self.frames.last().unwrap().me
                    && self.heap[me_id].attrs.contains_key(&up)
                {
                    return FsBinding::HeapAttr {
                        obj_id: me_id,
                        attr: up,
                    };
                }
                FsBinding::Unassigned
            }
            HirPlace::Field { base, field } => {
                let inner = self.bind_fs_to_place(base, loc);
                if matches!(inner, FsBinding::Unassigned) {
                    FsBinding::Unassigned
                } else {
                    FsBinding::StructField {
                        base: Box::new(inner),
                        field: field.clone(),
                    }
                }
            }
            HirPlace::TableRow { table, lookup } => {
                if let HirPlace::Ident { name: tvar, .. } = table.as_ref()
                    && let Ok(AbapValue::Table(rc_t)) = self.read_var(tvar, loc)
                    && let Ok(Some((idx, _))) = self.lookup_in_table(&rc_t, lookup, loc)
                {
                    return FsBinding::TableRow {
                        base_var: tvar.clone(),
                        row_1based: idx,
                    };
                }
                FsBinding::Unassigned
            }
            HirPlace::Attr { receiver, attr } if attr == "*" => {
                if let Ok(AbapValue::DataRef {
                    target: Some(id), ..
                }) = self.eval_expr(receiver, None, loc)
                {
                    return FsBinding::DataRefVal { obj_id: id };
                }
                FsBinding::Unassigned
            }
            _ => FsBinding::Unassigned,
        }
    }

    pub(crate) fn alloc_data_ref(&mut self, target_type: AbapType, val: AbapValue) -> AbapValue {
        self.alloc_data_ref_with_target(target_type, val, None)
    }

    fn alloc_data_ref_with_target(
        &mut self,
        target_type: AbapType,
        val: AbapValue,
        live_target: Option<DataRefTarget>,
    ) -> AbapValue {
        let mut attrs = HashMap::new();
        attrs.insert("__VAL".into(), val);
        let id = self.alloc_stdlib_object("__DATA_REF", attrs);
        if let Some(t) = live_target {
            self.data_ref_targets.insert(id, t);
        }
        AbapValue::DataRef {
            target_type,
            target: Some(id),
        }
    }

    pub(crate) fn read_data_ref(&self, id: HeapId) -> AbapValue {
        if let Some(target) = self.data_ref_targets.get(&id) {
            match target {
                DataRefTarget::LocalVar {
                    frame_idx,
                    var_name,
                } => {
                    if let Some(v) = self
                        .frames
                        .get(*frame_idx)
                        .and_then(|f| f.get_local(var_name))
                    {
                        return v.clone();
                    }
                }
                DataRefTarget::HeapAttr { obj_id, attr } => {
                    if let Some(v) = self.heap.get(*obj_id).and_then(|o| o.attrs.get(attr)) {
                        return v.clone();
                    }
                }
                DataRefTarget::LocalTableRow {
                    frame_idx,
                    var_name,
                    row_1based,
                } => {
                    if let Some(AbapValue::Table(t)) = self
                        .frames
                        .get(*frame_idx)
                        .and_then(|f| f.get_local(var_name))
                        && let Some(row) = t.get_1based(*row_1based as i64)
                    {
                        return row.clone();
                    }
                }
                DataRefTarget::AttrTableRow {
                    obj_id,
                    attr,
                    row_1based,
                } => {
                    if let Some(AbapValue::Table(t)) =
                        self.heap.get(*obj_id).and_then(|o| o.attrs.get(attr))
                        && let Some(row) = t.get_1based(*row_1based as i64)
                    {
                        return row.clone();
                    }
                }
            }
        }
        self.heap[id]
            .attrs
            .get("__VAL")
            .cloned()
            .unwrap_or(AbapValue::Int4(0))
    }

    pub(crate) fn write_data_ref(
        &mut self,
        id: HeapId,
        val: AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let target_opt = self.data_ref_targets.get(&id).cloned();
        if let Some(target) = target_opt {
            match target {
                DataRefTarget::LocalVar {
                    frame_idx,
                    var_name,
                } => {
                    if let Some(frame) = self.frames.get(frame_idx)
                        && let Some(existing) = frame.get_local(&var_name)
                    {
                        let rty = existing.abap_type();
                        let coerced = val
                            .convert_to(&rty)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        self.frames[frame_idx].set_local(&var_name, coerced.clone());
                        self.heap[id].attrs.insert("__VAL".into(), coerced);
                        return Ok(());
                    }
                }
                DataRefTarget::HeapAttr { obj_id, attr } => {
                    if let Some(existing) = self.heap.get(obj_id).and_then(|o| o.attrs.get(&attr)) {
                        let rty = existing.abap_type();
                        let coerced = val
                            .convert_to(&rty)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                        self.heap[obj_id].attrs.insert(attr, coerced.clone());
                        self.heap[id].attrs.insert("__VAL".into(), coerced);
                        return Ok(());
                    }
                }
                DataRefTarget::LocalTableRow {
                    frame_idx,
                    var_name,
                    row_1based,
                } => {
                    if let Some(AbapValue::Table(rc_t)) = self
                        .frames
                        .get(frame_idx)
                        .and_then(|f| f.get_local(&var_name))
                        .cloned()
                    {
                        let mut rc_t = rc_t;
                        let tab = Rc::make_mut(&mut rc_t);
                        if let Some(slot) = tab.get_1based_mut(row_1based as i64) {
                            let rty = slot.abap_type();
                            let coerced = val
                                .convert_to(&rty)
                                .map_err(|e| self.raise_value_error(e, loc))?;
                            *slot = coerced.clone();
                            tab.rebuild_hash_index();
                            self.frames[frame_idx].set_local(&var_name, AbapValue::Table(rc_t));
                            self.heap[id].attrs.insert("__VAL".into(), coerced);
                            return Ok(());
                        }
                    }
                }
                DataRefTarget::AttrTableRow {
                    obj_id,
                    attr,
                    row_1based,
                } => {
                    if let Some(AbapValue::Table(rc_t)) = self
                        .heap
                        .get(obj_id)
                        .and_then(|o| o.attrs.get(&attr))
                        .cloned()
                    {
                        let mut rc_t = rc_t;
                        let tab = Rc::make_mut(&mut rc_t);
                        if let Some(slot) = tab.get_1based_mut(row_1based as i64) {
                            let rty = slot.abap_type();
                            let coerced = val
                                .convert_to(&rty)
                                .map_err(|e| self.raise_value_error(e, loc))?;
                            *slot = coerced.clone();
                            tab.rebuild_hash_index();
                            self.heap[obj_id].attrs.insert(attr, AbapValue::Table(rc_t));
                            self.heap[id].attrs.insert("__VAL".into(), coerced);
                            return Ok(());
                        }
                    }
                }
            }
        }
        let target_ty = self.heap[id]
            .attrs
            .get("__VAL")
            .map_or(AbapType::Any, AbapValue::abap_type);
        let coerced = val
            .convert_to(&target_ty)
            .map_err(|e| self.raise_value_error(e, loc))?;
        self.heap[id].attrs.insert("__VAL".into(), coerced);
        Ok(())
    }

    fn resolve_table_row_target_from_name(
        &self,
        name: &str,
        row_1based: usize,
    ) -> Option<DataRefTarget> {
        let up = name.to_ascii_uppercase();
        let frame_idx = self.frames.len().checked_sub(1)?;
        let frame = &self.frames[frame_idx];
        if up.starts_with('<') {
            return match frame.field_symbols.get(&up)? {
                FsBinding::LocalVar(v) => Some(DataRefTarget::LocalTableRow {
                    frame_idx,
                    var_name: v.clone(),
                    row_1based,
                }),
                FsBinding::HeapAttr { obj_id, attr } => Some(DataRefTarget::AttrTableRow {
                    obj_id: *obj_id,
                    attr: attr.clone(),
                    row_1based,
                }),
                _ => None,
            };
        }
        if frame.contains_local(&up) {
            return Some(DataRefTarget::LocalTableRow {
                frame_idx,
                var_name: up,
                row_1based,
            });
        }
        if let Some(me_id) = frame.me
            && self.heap[me_id].attrs.contains_key(&up)
        {
            return Some(DataRefTarget::AttrTableRow {
                obj_id: me_id,
                attr: up,
                row_1based,
            });
        }
        None
    }

    fn resolve_table_row_target_from_place(
        &mut self,
        place: &HirPlace,
        row_1based: usize,
        loc: &SourceLoc,
    ) -> Option<DataRefTarget> {
        match place {
            HirPlace::Ident { name, .. } => {
                self.resolve_table_row_target_from_name(name, row_1based)
            }
            HirPlace::Attr { receiver, attr } => {
                if let Ok(AbapValue::ObjRef {
                    target: Some(obj_id),
                    ..
                }) = self.eval_expr(receiver, None, loc)
                {
                    Some(DataRefTarget::AttrTableRow {
                        obj_id,
                        attr: attr.clone(),
                        row_1based,
                    })
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn resolve_table_row_target_from_expr(
        &mut self,
        expr: &HirExpr,
        row_1based: usize,
        loc: &SourceLoc,
    ) -> Option<DataRefTarget> {
        match expr {
            HirExpr::Var(name) => self.resolve_table_row_target_from_name(name, row_1based),
            HirExpr::Field { base, field } => {
                if let Ok(AbapValue::ObjRef {
                    target: Some(obj_id),
                    ..
                }) = self.eval_expr(base, None, loc)
                {
                    Some(DataRefTarget::AttrTableRow {
                        obj_id,
                        attr: field.clone(),
                        row_1based,
                    })
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn resolve_data_ref_target_from_expr(
        &mut self,
        expr: &HirExpr,
        loc: &SourceLoc,
    ) -> Option<DataRefTarget> {
        let frame_idx = self.frames.len().checked_sub(1)?;
        match expr {
            HirExpr::Var(name) => {
                let up = name.to_ascii_uppercase();
                let frame = &self.frames[frame_idx];
                if up.starts_with('<') {
                    return match frame.field_symbols.get(&up)? {
                        FsBinding::LocalVar(v) => Some(DataRefTarget::LocalVar {
                            frame_idx,
                            var_name: v.clone(),
                        }),
                        FsBinding::HeapAttr { obj_id, attr } => Some(DataRefTarget::HeapAttr {
                            obj_id: *obj_id,
                            attr: attr.clone(),
                        }),
                        FsBinding::TableRow {
                            base_var,
                            row_1based,
                        } => self.resolve_table_row_target_from_name(base_var, *row_1based),
                        _ => None,
                    };
                }
                if frame.contains_local(&up) {
                    return Some(DataRefTarget::LocalVar {
                        frame_idx,
                        var_name: up,
                    });
                }
                if let Some(me_id) = frame.me
                    && self.heap[me_id].attrs.contains_key(&up)
                {
                    return Some(DataRefTarget::HeapAttr {
                        obj_id: me_id,
                        attr: up,
                    });
                }
                None
            }
            HirExpr::Field { base, field } => {
                if let Ok(AbapValue::ObjRef {
                    target: Some(obj_id),
                    ..
                }) = self.eval_expr(base, None, loc)
                {
                    Some(DataRefTarget::HeapAttr {
                        obj_id,
                        attr: field.clone(),
                    })
                } else {
                    None
                }
            }
            HirExpr::TableExpr { table, lookup, .. } => {
                if let Ok(AbapValue::Table(rc_t)) = self.eval_expr(table, None, loc)
                    && let Ok(Some((tabix, _))) = self.lookup_in_table(&rc_t, lookup, loc)
                {
                    self.resolve_table_row_target_from_expr(table, tabix, loc)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn construct_new_data_ref(
        &mut self,
        data_ty: &AbapType,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let resolved = self.resolve_runtime_type(data_ty);
        let mut dval = AbapValue::initial_for(&resolved);

        if args.len() == 1 && args[0].name.is_none() {
            let v = self.eval_expr(&args[0].expr, Some(&resolved), loc)?;
            dval = v
                .convert_to(&resolved)
                .map_err(|e| self.raise_value_error(e, loc))?;
        } else if let AbapValue::Struct(sval) = &mut dval {
            let st_clone = Rc::clone(&sval.ty);
            for arg in args {
                if let Some(fname) = &arg.name {
                    let raw_fty = st_clone.field_type(fname).cloned();
                    let resolved_fty = raw_fty.as_ref().map(|t| self.resolve_runtime_type(t));
                    let fv = self.eval_expr(&arg.expr, resolved_fty.as_ref(), loc)?;
                    if let Some(slot) = sval.get_mut(fname) {
                        let target_fty = resolved_fty.unwrap_or(AbapType::Any);
                        *slot = fv
                            .convert_to(&target_fty)
                            .map_err(|e| self.raise_value_error(e, loc))?;
                    }
                }
            }
        } else if let AbapValue::Table(rc_tab) = &mut dval {
            let tab_mut = Rc::make_mut(rc_tab);
            let row_ty = tab_mut.ty.row_type.clone();
            for arg in args {
                let rv = self.eval_expr(&arg.expr, Some(&row_ty), loc)?;
                let _ = tab_mut
                    .insert_by_key(rv)
                    .map_err(|e| self.raise_value_error(e, loc))?;
            }
        }

        Ok(self.alloc_data_ref(resolved, dval))
    }

    fn resolve_named_data_type(&self, raw_name: &str) -> Option<AbapType> {
        let up = raw_name.to_ascii_uppercase();
        if let Some(t) = abap_cloud_hir::types_lower::builtin_type_by_name(&up) {
            return Some(t);
        }
        // Support superordinate / nested structure component path (`S_TY_1-S_TY_2-S_TY_3`)!
        let mut parts = up.split('-');
        let root = parts.next()?;

        let mut cur_ty = self
            .frames
            .last()
            .and_then(|f| self.program.classes.get(&f.class_name))
            .and_then(|cls| cls.types.get(root).cloned())
            .or_else(|| self.program.global_types.get(root).cloned())?;

        for seg in parts {
            cur_ty = match cur_ty {
                AbapType::Struct(st) | AbapType::PolymorphicStruct(st) => {
                    st.field_type(seg)?.clone()
                }
                _ => return None,
            };
        }
        Some(cur_ty)
    }

    pub(crate) fn resolve_runtime_type(&self, ty: &AbapType) -> AbapType {
        match ty {
            AbapType::NamedDataType(n) => self
                .resolve_named_data_type(n)
                .unwrap_or_else(|| AbapType::NamedDataType(n.clone())),
            // Note: DO NOT eagerly expand `DataRef(NamedDataType)` into a recursive `Struct` tree —
            // keep `DataRef(NamedDataType)` cycle-free and expand only one level when dereferenced/allocated!
            other => other.clone(),
        }
    }

    fn normalize_type_for_compat(&self, ty: &AbapType, depth: usize) -> AbapType {
        if depth > 4 {
            return ty.clone();
        }
        match ty {
            AbapType::NamedDataType(n) => self
                .resolve_named_data_type(n)
                .map(|t| self.normalize_type_for_compat(&t, depth + 1))
                .unwrap_or_else(|| ty.clone()),
            AbapType::Struct(st) => {
                let fields = st
                    .fields
                    .iter()
                    .map(|f| StructField {
                        name: f.name.clone(),
                        ty: self.normalize_type_for_compat(&f.ty, depth + 1),
                    })
                    .collect();
                AbapType::Struct(Rc::new(StructType {
                    name: st.name.clone(),
                    fields,
                }))
            }
            AbapType::PolymorphicStruct(st) => {
                let fields = st
                    .fields
                    .iter()
                    .map(|f| StructField {
                        name: f.name.clone(),
                        ty: self.normalize_type_for_compat(&f.ty, depth + 1),
                    })
                    .collect();
                AbapType::PolymorphicStruct(Rc::new(StructType {
                    name: st.name.clone(),
                    fields,
                }))
            }
            AbapType::Table(tt) => AbapType::Table(Rc::new(TableType {
                kind: tt.kind.clone(),
                row_type: self.normalize_type_for_compat(&tt.row_type, depth + 1),
                key_fields: tt.key_fields.clone(),
                unique: tt.unique,
                secondary_keys: tt.secondary_keys.clone(),
            })),
            AbapType::DataRef(inner) => match inner.as_ref() {
                AbapType::NamedDataType(_) => ty.clone(),
                other => {
                    AbapType::DataRef(Box::new(self.normalize_type_for_compat(other, depth + 1)))
                }
            },
            other => other.clone(),
        }
    }

    fn eval_is_compatible(
        &mut self,
        actual_val: &AbapValue,
        target: &CompatibleTarget,
        loc: &SourceLoc,
    ) -> Result<bool, VmSignal> {
        let expected_raw = match target {
            CompatibleTarget::Type(ty) => ty.clone(),
            CompatibleTarget::Named(name) => self
                .resolve_named_data_type(name)
                .unwrap_or_else(|| AbapType::ObjRef(name.clone())),
            CompatibleTarget::TypeOf(expr) => self.eval_expr(expr, None, loc)?.abap_type(),
            CompatibleTarget::LineTypeOf(expr) => match self.eval_expr(expr, None, loc)? {
                AbapValue::Table(t) => t.ty.row_type.clone(),
                _ => return Ok(false),
            },
            CompatibleTarget::RefTypeOf(expr) => {
                AbapType::DataRef(Box::new(self.eval_expr(expr, None, loc)?.abap_type()))
            }
            CompatibleTarget::LineOf(tname) => match self.resolve_named_data_type(tname) {
                Some(AbapType::Table(tt)) => tt.row_type.clone(),
                _ => return Ok(false),
            },
        };

        let actual_ty = self.normalize_type_for_compat(&actual_val.abap_type(), 0);
        let expected_ty = self.normalize_type_for_compat(&expected_raw, 0);

        if let (AbapType::ObjRef(act_cls), AbapType::ObjRef(exp_cls)) = (&actual_ty, &expected_ty) {
            if exp_cls == "OBJECT" {
                return Ok(true);
            }
            return Ok(self.is_subtype_of(act_cls, exp_cls));
        }

        Ok(actual_ty.is_compatible_with(&expected_ty))
    }

    fn bind_fs_for_expr(&mut self, expr: &HirExpr, evaluated: &AbapValue) -> FsBinding {
        match expr {
            HirExpr::Var(v) => {
                let up = v.to_ascii_uppercase();
                if self.frames.last().unwrap().contains_local(&up) {
                    return FsBinding::LocalVar(up);
                }
            }
            HirExpr::Field { base, field } if field == "*" => {
                if let HirExpr::Var(v) = base.as_ref()
                    && let Some(AbapValue::DataRef {
                        target: Some(id), ..
                    }) = self
                        .frames
                        .last()
                        .unwrap()
                        .get_local(&v.to_ascii_uppercase())
                {
                    return FsBinding::DataRefVal { obj_id: *id };
                }
            }
            _ => {}
        }
        let tmp = format!("__CASE_DT_FS_{}", self.heap.len());
        self.frames
            .last_mut()
            .unwrap()
            .set_local(&tmp, evaluated.clone());
        FsBinding::LocalVar(tmp)
    }

    fn try_take_local_table(&mut self, place: &HirPlace) -> Option<(u16, Rc<ItabData>)> {
        let HirPlace::Ident { name, .. } = place else {
            return None;
        };
        if name.starts_with('<') {
            return None;
        }
        let up = name.to_ascii_uppercase();
        let frame = self.frames.last_mut()?;
        let slot = *frame.slot_map.get(&up)?;
        if matches!(frame.slots[slot as usize], Some(AbapValue::Table(_))) {
            let Some(AbapValue::Table(rc)) = frame.slots[slot as usize].take() else {
                unreachable!()
            };
            Some((slot, rc))
        } else {
            None
        }
    }

    fn compile_stmts_for_current_frame(&mut self, stmts: &[abap_cloud_hir::HirStmt]) -> Chunk {
        let frame = self.frames.last_mut().unwrap();
        let (chunk, new_names, new_map) = crate::compiler::compile_stmts_with_existing_slots(
            stmts,
            &frame.slot_names,
            &frame.slot_map,
        );
        if new_names.len() > frame.slots.len() {
            frame.slots.resize(new_names.len(), None);
            frame.slot_names = Rc::new(new_names);
            frame.slot_map = Rc::new(new_map);
        }
        chunk
    }

    fn infer_place_type(&self, place: &HirPlace) -> Option<AbapType> {
        match place {
            HirPlace::Ident {
                name, inline_decl, ..
            } => {
                if *inline_decl {
                    return None;
                }
                let f = self.frames.last()?;
                if let Some(v) = f.get_local(name) {
                    return Some(v.abap_type());
                }
                if let Some(me_id) = f.me
                    && let Some(v) = self.heap[me_id].attrs.get(name)
                {
                    return Some(v.abap_type());
                }
                self.static_attrs
                    .get(&(f.class_name.clone(), name.clone()))
                    .map(AbapValue::abap_type)
            }
            HirPlace::Field { base, field } => match self.infer_place_type(base)? {
                AbapType::Struct(s) => s.field_type(field).cloned(),
                _ => None,
            },
            _ => None,
        }
    }

    fn resolve_ctor_type(
        &self,
        type_spec: Option<&AbapType>,
        type_name: Option<&str>,
        expected_ty: Option<&AbapType>,
    ) -> Option<AbapType> {
        if let Some(ts) = type_spec
            && *ts != AbapType::Any
        {
            return Some(ts.clone());
        }
        if let Some(tname) = type_name {
            if let Some(f) = self.frames.last()
                && let Some(cls) = self.program.classes.get(&f.class_name)
                && let Some(t) = cls.types.get(tname)
            {
                return Some(t.clone());
            }
            if let Some(t) = self.program.global_types.get(tname) {
                return Some(t.clone());
            }
            if let Some(t) = abap_cloud_hir::types_lower::builtin_type_by_name(tname) {
                return Some(t);
            }
        }
        expected_ty.cloned().filter(|t| *t != AbapType::Any)
    }

    fn expand_transitive_interfaces(&self, direct: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut stack: Vec<String> = direct.iter().rev().cloned().collect();
        while let Some(iname) = stack.pop() {
            let up = iname.to_ascii_uppercase();
            if !seen.insert(up.clone()) {
                continue;
            }
            out.push(up.clone());
            if let Some(idef) = self.program.interfaces.get(&up) {
                for parent in idef.interfaces.iter().rev() {
                    let pup = parent.to_ascii_uppercase();
                    if !seen.contains(&pup) {
                        stack.push(pup);
                    }
                }
            }
        }
        out
    }

    fn find_unimplemented_intf_method_sig(
        &self,
        dyn_cls: &str,
        static_ref_type: &str,
        method_name: &str,
    ) -> Option<&abap_cloud_hir::HirMethodSig> {
        let m_up = method_name.to_ascii_uppercase();
        let mut cur = Some(dyn_cls.to_ascii_uppercase());
        let mut seen = HashSet::new();
        let mut all_intfs = Vec::new();
        while let Some(cname) = cur.take() {
            if !seen.insert(cname.clone()) {
                break;
            }
            if let Some(cdef) = self.program.classes.get(&cname) {
                all_intfs.extend(self.expand_transitive_interfaces(&cdef.interfaces));
                cur.clone_from(&cdef.superclass);
            }
        }
        // Check qualified `INTF~METH` first
        if let Some((iname, short)) = m_up.split_once('~') {
            if all_intfs.iter().any(|i| i == iname)
                && let Some(idef) = self.program.interfaces.get(iname)
                && let Some(sig) = idef.methods.iter().find(|m| m.name == short)
            {
                return Some(sig);
            }
            return None;
        }
        // Check via `static_ref_type` interface (and its parents) first
        let sref_up = static_ref_type.to_ascii_uppercase();
        if self.program.interfaces.contains_key(&sref_up) {
            for iname in self.expand_transitive_interfaces(&[sref_up]) {
                if let Some(idef) = self.program.interfaces.get(&iname)
                    && let Some(sig) = idef.methods.iter().find(|m| m.name == m_up)
                {
                    return Some(sig);
                }
            }
        }
        // Fallback: any transitively implemented interface declaring `m_up`
        for iname in all_intfs {
            if let Some(idef) = self.program.interfaces.get(&iname)
                && let Some(sig) = idef.methods.iter().find(|m| m.name == m_up)
            {
                return Some(sig);
            }
        }
        None
    }

    fn canonical_static_attr_key(&self, class_name: &str, attr: &str) -> (String, String) {
        let cls_up = class_name.to_ascii_uppercase();
        let attr_up = attr.to_ascii_uppercase();
        if let Some((iname, short)) = attr_up.split_once('~')
            && self.program.interfaces.contains_key(iname)
        {
            return (iname.to_string(), short.to_string());
        }
        if self.program.interfaces.contains_key(&cls_up) {
            for iname in self.expand_transitive_interfaces(std::slice::from_ref(&cls_up)) {
                if let Some(idef) = self.program.interfaces.get(&iname)
                    && idef
                        .attributes
                        .iter()
                        .filter(|a| a.is_static)
                        .chain(idef.constants.iter())
                        .any(|a| a.name == attr_up)
                {
                    return (iname, attr_up);
                }
            }
        }
        (cls_up, attr_up)
    }

    fn resolve_obj_instance_attr_key(
        &self,
        obj_id: HeapId,
        ref_cls: &str,
        field: &str,
    ) -> Option<String> {
        let f_up = field.to_ascii_uppercase();
        if self.heap[obj_id].attrs.contains_key(&f_up) {
            return Some(f_up);
        }
        let obj_cls = self.heap[obj_id].class_name.clone();
        if let Some(cdef) = self.program.classes.get(&obj_cls)
            && let Some(aliased) = cdef.aliases.get(&f_up)
            && self.heap[obj_id].attrs.contains_key(aliased)
        {
            return Some(aliased.clone());
        }
        if !f_up.contains('~') {
            let ref_up = ref_cls.to_ascii_uppercase();
            if self.program.interfaces.contains_key(&ref_up) {
                for iname in self.expand_transitive_interfaces(&[ref_up]) {
                    let qual = format!("{iname}~{f_up}");
                    if self.heap[obj_id].attrs.contains_key(&qual) {
                        return Some(qual);
                    }
                }
            }
            if let Some(cdef) = self.program.classes.get(&obj_cls) {
                for iname in self.expand_transitive_interfaces(&cdef.interfaces) {
                    let qual = format!("{iname}~{f_up}");
                    if self.heap[obj_id].attrs.contains_key(&qual) {
                        return Some(qual);
                    }
                }
            }
        }
        None
    }

    fn read_obj_attr(
        &mut self,
        obj_id: HeapId,
        ref_cls: &str,
        field: &str,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let obj_cls = self.heap[obj_id].class_name.clone();
        self.check_attr_visibility(&obj_cls, field, false, loc)?;
        if let Some(k) = self.resolve_obj_instance_attr_key(obj_id, ref_cls, field) {
            return Ok(self.heap[obj_id].attrs[&k].clone());
        }
        // Also allow accessing static attributes via instance ref (`lo->zif_x~sv_attr` / `lo_intf->sv_attr`)
        let (canon_cls, canon_attr) = self.canonical_static_attr_key(ref_cls, field);
        self.ensure_class_initialized(&canon_cls, loc)?;
        if let Some(v) = self.static_attrs.get(&(canon_cls, canon_attr)) {
            return Ok(v.clone());
        }
        let (cls_c, cls_a) = self.canonical_static_attr_key(&obj_cls, field);
        self.ensure_class_initialized(&cls_c, loc)?;
        if let Some(v) = self.static_attrs.get(&(cls_c, cls_a)) {
            return Ok(v.clone());
        }
        Err(self.raise_system_exception(
            "CX_SY_DYN_CALL_ILLEGAL_TYPE",
            format!("Unknown object attribute `{field}`"),
            loc,
        ))
    }

    fn write_obj_attr(
        &mut self,
        obj_id: HeapId,
        ref_cls: &str,
        attr: &str,
        val: AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let obj_cls = self.heap[obj_id].class_name.clone();
        self.check_attr_visibility(&obj_cls, attr, true, loc)?;
        if let Some(k) = self.resolve_obj_instance_attr_key(obj_id, ref_cls, attr) {
            let target_ty = self.heap[obj_id]
                .attrs
                .get(&k)
                .map_or(AbapType::Any, AbapValue::abap_type);
            let coerced = val
                .convert_to(&target_ty)
                .map_err(|e| self.raise_value_error(e, loc))?;
            self.heap[obj_id].attrs.insert(k, coerced);
            return Ok(());
        }
        // Static attribute write via instance ref (`lo->zif_x~sv_attr = ...`)
        let (canon_cls, canon_attr) = self.canonical_static_attr_key(ref_cls, attr);
        self.ensure_class_initialized(&canon_cls, loc)?;
        let key = (canon_cls, canon_attr);
        if let Some(existing) = self.static_attrs.get(&key) {
            let target_ty = existing.abap_type();
            let coerced = val
                .convert_to(&target_ty)
                .map_err(|e| self.raise_value_error(e, loc))?;
            self.static_attrs.insert(key, coerced);
            return Ok(());
        }
        let target_ty = self.heap[obj_id]
            .attrs
            .get(attr)
            .map_or(AbapType::Any, AbapValue::abap_type);
        let coerced = val
            .convert_to(&target_ty)
            .map_err(|e| self.raise_value_error(e, loc))?;
        self.heap[obj_id]
            .attrs
            .insert(attr.to_ascii_uppercase(), coerced);
        Ok(())
    }

    pub(crate) fn is_subtype_of(&self, actual_cls: &str, target_type: &str) -> bool {
        let actual_up = actual_cls.to_ascii_uppercase();
        let target = target_type.to_ascii_uppercase();
        if let Some(mocked) = actual_up.strip_prefix("__TESTDOUBLE_") {
            return mocked == target || target == "OBJECT" || self.is_subtype_of(mocked, &target);
        }
        if actual_up == target {
            return true;
        }
        if matches!(
            (actual_up.as_str(), target.as_str()),
            ("CL_SXML_STRING_WRITER", "IF_SXML_WRITER" | "IF_SXML")
                | ("CL_SXML_STRING_READER", "IF_SXML_READER" | "IF_SXML")
                | ("IF_SXML_WRITER" | "IF_SXML_READER", "IF_SXML")
                | ("CL_ABAP_RUNTIME", "IF_ABAP_RUNTIME")
        ) {
            return true;
        }
        // Interface-to-parent-interface transitive inclusion
        if self.program.interfaces.contains_key(&actual_up)
            && self
                .expand_transitive_interfaces(std::slice::from_ref(&actual_up))
                .iter()
                .any(|i| i == &target)
        {
            return true;
        }
        let mut cur = Some(actual_up);
        let mut seen = HashSet::new();
        while let Some(c) = cur.take() {
            if c == target {
                return true;
            }
            if !seen.insert(c.clone()) {
                break;
            }
            if let Some(cdef) = self.program.classes.get(&c) {
                if self
                    .expand_transitive_interfaces(&cdef.interfaces)
                    .iter()
                    .any(|i| i == &target)
                {
                    return true;
                }
                cur.clone_from(&cdef.superclass);
            } else if let Some(std_sup) = std_exception_superclass(&c) {
                cur = Some(std_sup.to_string());
            } else if let Some(rtti_sup) = std_rtti_superclass(&c) {
                cur = Some(rtti_sup.to_string());
            } else {
                cur = None;
            }
        }
        false
    }

    #[allow(clippy::type_complexity)]
    fn eval_message_spec(
        &mut self,
        spec: &RaiseMessageSpec,
        loc: &SourceLoc,
    ) -> Result<
        (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
        ),
        VmSignal,
    > {
        let (msgid, msgty, msgno, v1, v2, v3, v4) = match spec {
            RaiseMessageSpec::Explicit {
                msg_id,
                msg_ty,
                msg_no,
                with_args,
            } => {
                let id = self
                    .eval_expr(msg_id, None, loc)?
                    .to_abap_string()
                    .trim()
                    .to_ascii_uppercase();
                let ty = self
                    .eval_expr(msg_ty, None, loc)?
                    .to_abap_string()
                    .trim()
                    .to_ascii_uppercase();
                let no = self
                    .eval_expr(msg_no, None, loc)?
                    .to_abap_string()
                    .trim()
                    .to_string();
                let mut vs = [String::new(), String::new(), String::new(), String::new()];
                for (i, we) in with_args.iter().take(4).enumerate() {
                    vs[i] = self.eval_expr(we, None, loc)?.to_abap_string();
                }
                self.sy.msgid.clone_from(&id);
                self.sy.msgty.clone_from(&ty);
                self.sy.msgno.clone_from(&no);
                self.sy.msgv1.clone_from(&vs[0]);
                self.sy.msgv2.clone_from(&vs[1]);
                self.sy.msgv3.clone_from(&vs[2]);
                self.sy.msgv4.clone_from(&vs[3]);
                let [a, b, c, d] = vs;
                (id, ty, no, a, b, c, d)
            }
            RaiseMessageSpec::UsingMessage => (
                self.sy.msgid.clone(),
                self.sy.msgty.clone(),
                self.sy.msgno.clone(),
                self.sy.msgv1.clone(),
                self.sy.msgv2.clone(),
                self.sy.msgv3.clone(),
                self.sy.msgv4.clone(),
            ),
        };

        let non_empty: Vec<&str> = [v1.as_str(), v2.as_str(), v3.as_str(), v4.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        let text = if let Some(resolved) =
            self.resolve_t100_message(&msgid, &msgno, &[&v1, &v2, &v3, &v4])
        {
            resolved
        } else if msgid.is_empty() && !non_empty.is_empty() {
            non_empty.join(" ")
        } else {
            let base = format!("{msgty}{msgno}({msgid})");
            if non_empty.is_empty() {
                base
            } else {
                format!("{base}: {}", non_empty.join(" "))
            }
        };
        Ok((msgid, msgty, msgno, v1, v2, v3, v4, text))
    }

    pub(crate) fn resolve_t100_message(
        &self,
        msgid: &str,
        msgno: &str,
        vars: &[&str; 4],
    ) -> Option<String> {
        let id_up = msgid.trim().to_ascii_uppercase();
        if id_up.is_empty() {
            return None;
        }
        let no_trim = msgno.trim();
        let no_padded = format!("{no_trim:0>3}");
        let tmpl = self
            .program
            .message_classes
            .get(&(id_up.clone(), no_padded))
            .or_else(|| self.program.message_classes.get(&(id_up, no_trim.into())))?;
        Some(format_t100_template(tmpl, vars))
    }

    fn apply_raise_message_to_exception(
        &mut self,
        obj_id: HeapId,
        spec: &RaiseMessageSpec,
        loc: &SourceLoc,
    ) -> Result<String, VmSignal> {
        let (msgid, msgty, msgno, v1, v2, v3, v4, text) = self.eval_message_spec(spec, loc)?;

        let t100_st = Rc::new(StructType {
            name: Some("SCX_T100KEY".into()),
            fields: vec![
                StructField {
                    name: "MSGID".into(),
                    ty: AbapType::Char(20),
                },
                StructField {
                    name: "MSGNO".into(),
                    ty: AbapType::Numc(3),
                },
                StructField {
                    name: "ATTR1".into(),
                    ty: AbapType::String,
                },
                StructField {
                    name: "ATTR2".into(),
                    ty: AbapType::String,
                },
                StructField {
                    name: "ATTR3".into(),
                    ty: AbapType::String,
                },
                StructField {
                    name: "ATTR4".into(),
                    ty: AbapType::String,
                },
            ],
        });
        let t100_val = AbapValue::Struct(Box::new(StructValue {
            ty: t100_st,
            fields: vec![
                AbapValue::Char {
                    value: msgid,
                    len: 20,
                },
                AbapValue::Numc {
                    digits: msgno,
                    len: 3,
                },
                AbapValue::Str(Rc::from(v1.as_str())),
                AbapValue::Str(Rc::from(v2.as_str())),
                AbapValue::Str(Rc::from(v3.as_str())),
                AbapValue::Str(Rc::from(v4.as_str())),
            ],
        }));

        let attrs = &mut self.heap[obj_id].attrs;
        attrs.insert("MV_TEXT".into(), AbapValue::Str(Rc::from(text.as_str())));
        attrs.insert(
            "IF_T100_DYN_MSG~MSGTY".into(),
            AbapValue::Char {
                value: msgty,
                len: 1,
            },
        );
        attrs.insert("IF_T100_DYN_MSG~MSGV1".into(), AbapValue::Str(Rc::from(v1)));
        attrs.insert("IF_T100_DYN_MSG~MSGV2".into(), AbapValue::Str(Rc::from(v2)));
        attrs.insert("IF_T100_DYN_MSG~MSGV3".into(), AbapValue::Str(Rc::from(v3)));
        attrs.insert("IF_T100_DYN_MSG~MSGV4".into(), AbapValue::Str(Rc::from(v4)));
        attrs.insert("IF_T100_MESSAGE~T100KEY".into(), t100_val);
        Ok(text)
    }

    fn resolve_dynamic_assign_name(
        &mut self,
        raw_name: &str,
        loc: &SourceLoc,
    ) -> Result<FsBinding, VmSignal> {
        if raw_name.is_empty() {
            return Ok(FsBinding::Unassigned);
        }
        // Support `LO_OBJ->ATTR` inside dynamic string name
        if let Some((lhs, rhs)) = raw_name.split_once("->") {
            let lhs_t = lhs.trim();
            let rhs_t = rhs.trim();
            if let Ok(AbapValue::ObjRef {
                target: Some(obj_id),
                ..
            }) = self.read_var(lhs_t, loc)
                && self.heap[obj_id].attrs.contains_key(rhs_t)
            {
                let obj_cls = self.heap[obj_id].class_name.clone();
                self.check_attr_visibility(&obj_cls, rhs_t, false, loc)?;
                return Ok(FsBinding::HeapAttr {
                    obj_id,
                    attr: rhs_t.to_string(),
                });
            }
            return Ok(FsBinding::Unassigned);
        }
        // Support `LS_STRUCT-FIELD` inside dynamic string name
        if let Some((lhs, rhs)) = raw_name.split_once('-') {
            let lhs_t = lhs.trim();
            let rhs_t = rhs.trim();
            let base = self.resolve_dynamic_assign_name(lhs_t, loc)?;
            if !matches!(base, FsBinding::Unassigned)
                && let Ok(bv) = self.read_fs_binding(&base, loc)
                && bv.field(rhs_t).is_some()
            {
                return Ok(FsBinding::StructField {
                    base: Box::new(base),
                    field: rhs_t.to_string(),
                });
            }
            return Ok(FsBinding::Unassigned);
        }

        let frame = self.frames.last().unwrap();
        if frame.contains_local(raw_name) {
            return Ok(FsBinding::LocalVar(raw_name.to_string()));
        }
        if let Some(me_id) = frame.me
            && self.heap[me_id].attrs.contains_key(raw_name)
        {
            return Ok(FsBinding::HeapAttr {
                obj_id: me_id,
                attr: raw_name.to_string(),
            });
        }
        let cur_cls = frame.class_name.clone();
        if self
            .static_attrs
            .contains_key(&(cur_cls.clone(), raw_name.to_string()))
        {
            return Ok(FsBinding::StaticAttr {
                class_name: cur_cls,
                attr: raw_name.to_string(),
            });
        }
        Ok(FsBinding::Unassigned)
    }

    fn resolve_dynamic_name(
        &mut self,
        dn: &DynamicName,
        loc: &SourceLoc,
    ) -> Result<String, VmSignal> {
        match dn {
            DynamicName::Static(s) => Ok(s.to_ascii_uppercase()),
            DynamicName::Dynamic(e) => Ok(self
                .eval_expr(e, None, loc)?
                .to_abap_string()
                .trim()
                .to_ascii_uppercase()),
        }
    }

    #[allow(clippy::type_complexity)]
    fn extract_param_table_args(
        &mut self,
        base_args: &[HirCallArg],
        param_table: Option<&HirExpr>,
        loc: &SourceLoc,
    ) -> Result<(Vec<HirCallArg>, Vec<(String, HeapId)>, Option<HeapId>), VmSignal> {
        let mut eff_args: Vec<HirCallArg> = base_args.to_vec();
        let mut writebacks: Vec<(String, HeapId)> = Vec::new();
        let mut receiving_ref: Option<HeapId> = None;

        if let Some(pt_e) = param_table {
            let pt_v = self.eval_expr(pt_e, None, loc)?;
            let AbapValue::Table(pt_rc) = pt_v else {
                return Err(self.raise_system_exception(
                    "CX_SY_DYN_CALL_PARAM_MISSING",
                    "PARAMETER-TABLE must be an internal table",
                    loc,
                ));
            };
            for (idx, row) in pt_rc.rows.iter().enumerate() {
                let pname = row
                    .field("NAME")
                    .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                    .unwrap_or_default();
                let kind = row
                    .field("KIND")
                    .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                    .unwrap_or_else(|| "E".into());
                let ref_id = match row.field("VALUE") {
                    Some(AbapValue::DataRef {
                        target: Some(id), ..
                    }) => *id,
                    _ => continue,
                };
                match kind.as_str() {
                    "R" => {
                        receiving_ref = Some(ref_id);
                    }
                    "I" => {
                        let tmp = format!("__DYN_PTAB_{idx}_{pname}");
                        eff_args.push(HirCallArg {
                            name: Some(pname),
                            expr: HirExpr::Literal(AbapValue::Int4(0)),
                            target_place: Some(HirPlace::Ident {
                                name: tmp.clone(),
                                inline_decl: true,
                                is_final: false,
                            }),
                        });
                        writebacks.push((tmp, ref_id));
                    }
                    "C" => {
                        let cur = self.read_data_ref(ref_id);
                        let tmp = format!("__DYN_PTAB_{idx}_{pname}");
                        self.frames.last_mut().unwrap().set_local(&tmp, cur);
                        eff_args.push(HirCallArg {
                            name: Some(pname),
                            expr: HirExpr::Literal(AbapValue::Int4(0)),
                            target_place: Some(HirPlace::Ident {
                                name: tmp.clone(),
                                inline_decl: false,
                                is_final: false,
                            }),
                        });
                        writebacks.push((tmp, ref_id));
                    }
                    _ => {
                        let cur = self.read_data_ref(ref_id);
                        eff_args.push(HirCallArg {
                            name: Some(pname),
                            expr: HirExpr::Literal(cur),
                            target_place: None,
                        });
                    }
                }
            }
        }

        Ok((eff_args, writebacks, receiving_ref))
    }

    fn apply_param_table_writebacks(
        &mut self,
        ret_val: AbapValue,
        writebacks: Vec<(String, HeapId)>,
        receiving_ref: Option<HeapId>,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        if let Some(r_id) = receiving_ref {
            self.write_data_ref(r_id, ret_val, loc)?;
        }
        for (tmp, ref_id) in writebacks {
            if let Some(v) = self.frames.last_mut().unwrap().remove_local(&tmp) {
                self.write_data_ref(ref_id, v, loc)?;
            }
        }
        Ok(())
    }

    fn try_handle_exception_table(
        &mut self,
        sig: VmSignal,
        exception_table: Option<&HirExpr>,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        if let Some(et_e) = exception_table
            && let VmSignalKind::AbapException { class_name, .. } = sig.0.as_ref()
            && let Ok(AbapValue::Table(et_rc)) = self.eval_expr(et_e, None, loc)
        {
            let mut others_rc = None;
            for row in &et_rc.rows {
                let ename = row
                    .field("NAME")
                    .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                    .unwrap_or_default();
                let rc = row
                    .field("VALUE")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(1) as i32;
                if ename == *class_name || self.exception_matches(class_name, &ename) {
                    self.sy.subrc = rc;
                    return Ok(());
                }
                if ename == "OTHERS" {
                    others_rc = Some(rc);
                }
            }
            if let Some(rc) = others_rc {
                self.sy.subrc = rc;
                return Ok(());
            }
        }
        Err(sig)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_corresponding_value(
        &mut self,
        dst: &mut AbapValue,
        src: &AbapValue,
        mappings: &[CorrespondingMapping],
        except_all: bool,
        except_fields: &[String],
        discarding_duplicates: bool,
        is_deep: bool,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        match (dst, src) {
            (AbapValue::Table(dst_rc), AbapValue::Table(src_rc)) => {
                let dtab = Rc::make_mut(dst_rc);
                let row_ty = dtab.ty.row_type.clone();
                for srow in &src_rc.rows {
                    self.consume_fuel(loc)?;
                    let mut drow = AbapValue::initial_for(&row_ty);
                    self.apply_corresponding_value(
                        &mut drow,
                        srow,
                        mappings,
                        except_all,
                        except_fields,
                        false,
                        is_deep,
                        loc,
                    )?;
                    if discarding_duplicates {
                        let is_dup = if dtab.ty.key_fields.is_empty() {
                            dtab.rows.iter().any(|ex| ex.abap_eq(&drow))
                        } else {
                            dtab.rows.iter().any(|ex| {
                                dtab.ty.key_fields.iter().all(|kf| {
                                    match (ex.field(kf), drow.field(kf)) {
                                        (Some(a), Some(b)) => a.abap_eq(b),
                                        _ => false,
                                    }
                                })
                            })
                        };
                        if is_dup {
                            continue;
                        }
                    }
                    let _ = dtab
                        .insert_by_key(drow)
                        .map_err(|e| self.raise_value_error(e, loc))?;
                }
                Ok(())
            }
            (AbapValue::Struct(dst_sv), AbapValue::Struct(src_sv)) => {
                let explicit_targets: HashSet<String> = mappings
                    .iter()
                    .map(|m| m.target_field.to_ascii_uppercase())
                    .collect();

                if !except_all {
                    for idx in 0..dst_sv.ty.fields.len() {
                        let fname = dst_sv.ty.fields[idx].name.clone();
                        let fty = dst_sv.ty.fields[idx].ty.clone();
                        if except_fields
                            .iter()
                            .any(|ef| ef.eq_ignore_ascii_case(&fname))
                            || explicit_targets.contains(&fname)
                        {
                            continue;
                        }
                        if let Some(sv) = src_sv.get(&fname) {
                            if is_deep {
                                match (&mut dst_sv.fields[idx], sv) {
                                    (AbapValue::Struct(_), AbapValue::Struct(_)) => {
                                        self.apply_corresponding_value(
                                            &mut dst_sv.fields[idx],
                                            sv,
                                            &[],
                                            false,
                                            &[],
                                            false,
                                            true,
                                            loc,
                                        )?;
                                    }
                                    (AbapValue::Table(nested_dst), AbapValue::Table(_)) => {
                                        Rc::make_mut(nested_dst).clear();
                                        self.apply_corresponding_value(
                                            &mut dst_sv.fields[idx],
                                            sv,
                                            &[],
                                            false,
                                            &[],
                                            false,
                                            true,
                                            loc,
                                        )?;
                                    }
                                    _ => {
                                        dst_sv.fields[idx] = sv
                                            .convert_to(&fty)
                                            .map_err(|e| self.raise_value_error(e, loc))?;
                                    }
                                }
                            } else {
                                dst_sv.fields[idx] = sv
                                    .convert_to(&fty)
                                    .map_err(|e| self.raise_value_error(e, loc))?;
                            }
                        }
                    }
                }

                for m in mappings {
                    let Some(dst_idx) = dst_sv.ty.field_index(&m.target_field) else {
                        continue;
                    };
                    let dst_fty = dst_sv.ty.fields[dst_idx].ty.clone();
                    if !m.nested.is_empty() {
                        let src_sub_name =
                            m.source_field.as_deref().unwrap_or(m.target_field.as_str());
                        if let Some(src_sub) = src_sv.get(src_sub_name) {
                            if let AbapValue::Table(nested_dst) = &mut dst_sv.fields[dst_idx] {
                                Rc::make_mut(nested_dst).clear();
                            }
                            self.apply_corresponding_value(
                                &mut dst_sv.fields[dst_idx],
                                src_sub,
                                &m.nested,
                                m.nested_except_all,
                                &m.nested_except_fields,
                                false,
                                is_deep,
                                loc,
                            )?;
                        }
                    } else {
                        let src_val_opt = m.source_field.as_deref().and_then(|sf| src_sv.get(sf));
                        if let Some(sv) = src_val_opt
                            && !sv.is_initial()
                        {
                            if is_deep
                                && ((matches!(dst_sv.fields[dst_idx], AbapValue::Struct(_))
                                    && matches!(sv, AbapValue::Struct(_)))
                                    || (matches!(dst_sv.fields[dst_idx], AbapValue::Table(_))
                                        && matches!(sv, AbapValue::Table(_))))
                            {
                                if let AbapValue::Table(nested_dst) = &mut dst_sv.fields[dst_idx] {
                                    Rc::make_mut(nested_dst).clear();
                                }
                                self.apply_corresponding_value(
                                    &mut dst_sv.fields[dst_idx],
                                    sv,
                                    &[],
                                    false,
                                    &[],
                                    false,
                                    true,
                                    loc,
                                )?;
                            } else {
                                dst_sv.fields[dst_idx] = sv
                                    .convert_to(&dst_fty)
                                    .map_err(|e| self.raise_value_error(e, loc))?;
                            }
                        } else if let Some(def_e) = &m.default_expr {
                            let dv = self.eval_expr(def_e, Some(&dst_fty), loc)?;
                            dst_sv.fields[dst_idx] = dv
                                .convert_to(&dst_fty)
                                .map_err(|e| self.raise_value_error(e, loc))?;
                        } else if let Some(sv) = src_val_opt {
                            dst_sv.fields[dst_idx] = sv
                                .convert_to(&dst_fty)
                                .map_err(|e| self.raise_value_error(e, loc))?;
                        }
                    }
                }
                Ok(())
            }
            (d, s) => d
                .move_corresponding_impl(s, &[], false, &[], false, is_deep)
                .map_err(|e| self.raise_value_error(e, loc)),
        }
    }

    fn eval_mesh_path_table(
        &mut self,
        expr: &HirExpr,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let (_, _, tab) = self.eval_mesh_path_step(expr, loc)?;
        Ok(tab)
    }

    fn eval_mesh_path_step(
        &mut self,
        expr: &HirExpr,
        loc: &SourceLoc,
    ) -> Result<(Box<StructValue>, String, AbapValue), VmSignal> {
        let HirExpr::MeshPath {
            base,
            assoc,
            source_row,
            extra_keys,
            ..
        } = expr
        else {
            return Err(self.raise_system_exception(
                "CX_SY_MOVE_CAST_ERROR",
                "Expected mesh path expression",
                loc,
            ));
        };

        let (mesh_sv, src_node, src_rows): (Box<StructValue>, String, Vec<AbapValue>) =
            match base.as_ref() {
                HirExpr::Field {
                    base: mesh_expr,
                    field,
                } => {
                    let mv = self.eval_expr(mesh_expr, None, loc)?;
                    let AbapValue::Struct(sv) = mv else {
                        return Err(self.raise_system_exception(
                            "CX_SY_MOVE_CAST_ERROR",
                            "Mesh path base must be a MESH structure",
                            loc,
                        ));
                    };
                    let rows = if let Some(sr_e) = source_row {
                        vec![self.eval_expr(sr_e, None, loc)?]
                    } else {
                        Vec::new()
                    };
                    (sv, field.to_ascii_uppercase(), rows)
                }
                HirExpr::MeshPath { .. } => {
                    let (sv, prev_target, prev_tab) = self.eval_mesh_path_step(base, loc)?;
                    let rows = match prev_tab {
                        AbapValue::Table(t) => t.rows.clone(),
                        _ => Vec::new(),
                    };
                    (sv, prev_target, rows)
                }
                _ => {
                    return Err(self.raise_system_exception(
                        "CX_SY_MOVE_CAST_ERROR",
                        "Invalid mesh path root expression",
                        loc,
                    ));
                }
            };

        let mesh_name = mesh_sv.ty.name.as_deref().unwrap_or("");
        let caller_cls = self
            .frames
            .last()
            .map(|f| f.class_name.as_str())
            .unwrap_or("");
        let qual_key = format!("{caller_cls}=>{mesh_name}");
        let ma = self
            .program
            .mesh_associations
            .get(&qual_key)
            .or_else(|| self.program.mesh_associations.get(mesh_name))
            .and_then(|list| {
                list.iter().find(|a| {
                    a.source_node.eq_ignore_ascii_case(&src_node)
                        && a.name.eq_ignore_ascii_case(assoc)
                })
            })
            .cloned()
            .ok_or_else(|| {
                self.raise_system_exception(
                    "CX_SY_ITAB_LINE_NOT_FOUND",
                    format!("Unknown mesh association `{src_node}\\{assoc}` on `{mesh_name}`"),
                    loc,
                )
            })?;

        let Some(AbapValue::Table(target_tab_rc)) = mesh_sv.get(&ma.target_node) else {
            return Err(self.raise_system_exception(
                "CX_SY_MOVE_CAST_ERROR",
                format!(
                    "Mesh target node `{}` is not an internal table",
                    ma.target_node
                ),
                loc,
            ));
        };

        let mut eval_extra = Vec::with_capacity(extra_keys.len());
        for (ek, ev_e) in extra_keys {
            let ev = self.eval_expr(ev_e, None, loc)?;
            eval_extra.push((ek.clone(), ev));
        }

        let mut out_tab = ItabData::new(Rc::clone(&target_tab_rc.ty));
        let row_matches_extra = |trow: &AbapValue| -> bool {
            eval_extra
                .iter()
                .all(|(ek, ev)| trow.field(ek).is_some_and(|tv| tv.abap_eq(ev)))
        };

        if src_rows.is_empty() {
            for trow in &target_tab_rc.rows {
                self.consume_fuel(loc)?;
                if row_matches_extra(trow) {
                    let _ = out_tab.append(trow.clone());
                }
            }
        } else {
            for srow in &src_rows {
                for trow in &target_tab_rc.rows {
                    self.consume_fuel(loc)?;
                    let on_ok = ma.on_conditions.iter().all(|(k1, k2)| {
                        if let (Some(tv), Some(sv)) = (trow.field(k1), srow.field(k2)) {
                            tv.abap_eq(sv)
                        } else if let (Some(sv), Some(tv)) = (srow.field(k1), trow.field(k2)) {
                            sv.abap_eq(tv)
                        } else {
                            false
                        }
                    });
                    if on_ok && row_matches_extra(trow) {
                        let _ = out_tab.append(trow.clone());
                    }
                }
            }
        }

        let target_node = ma.target_node;
        Ok((mesh_sv, target_node, AbapValue::Table(Rc::new(out_tab))))
    }

    fn exec_dynamic_call_method(
        &mut self,
        target: &DynamicCallTarget,
        args: &[HirCallArg],
        param_table: Option<&HirExpr>,
        exception_table: Option<&HirExpr>,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let (me_id, dyn_cls, static_cls, method_name) = match target {
            DynamicCallTarget::Instance { receiver, method } => {
                let mname = self.resolve_dynamic_name(method, loc)?;
                let rv = self.eval_expr(receiver, None, loc)?;
                match rv {
                    AbapValue::ObjRef {
                        class_name,
                        target: Some(id),
                    } => {
                        let actual_cls = self.heap[id].class_name.clone();
                        (Some(id), actual_cls, class_name, mname)
                    }
                    _ => {
                        return Err(self.raise_system_exception(
                            "CX_SY_REF_IS_INITIAL",
                            format!("Dynamic call to `->({mname})` on initial object reference"),
                            loc,
                        ));
                    }
                }
            }
            DynamicCallTarget::Static { class_name, method } => {
                let cname = self.resolve_dynamic_name(class_name, loc)?;
                let mname = self.resolve_dynamic_name(method, loc)?;
                (None, cname.clone(), cname, mname)
            }
            DynamicCallTarget::ImplicitMe { method } => {
                let mname = self.resolve_dynamic_name(method, loc)?;
                let f = self.frames.last().unwrap();
                let cls = f.me.map_or_else(
                    || f.class_name.clone(),
                    |id| self.heap[id].class_name.clone(),
                );
                (f.me, cls.clone(), cls, mname)
            }
        };

        let (eff_args, writebacks, receiving_ref) =
            self.extract_param_table_args(args, param_table, loc)?;

        match self.invoke_method(me_id, &dyn_cls, &static_cls, &method_name, &eff_args, loc) {
            Ok(ret_val) => {
                // Also handle static `RECEIVING r = lv_out` written via `args`
                self.sy.subrc = 0;
                self.apply_param_table_writebacks(ret_val, writebacks, receiving_ref, loc)
            }
            Err(sig) => {
                // Clean up synthetic temp locals before propagating/handling
                let frame = self.frames.last_mut().unwrap();
                for (tmp, _) in writebacks {
                    frame.remove_local(&tmp);
                }
                self.try_handle_exception_table(sig, exception_table, loc)
            }
        }
    }

    fn exec_create_object_dynamic(
        &mut self,
        target: &HirPlace,
        class_name: &DynamicName,
        args: &[HirCallArg],
        param_table: Option<&HirExpr>,
        exception_table: Option<&HirExpr>,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let cls_up = self.resolve_dynamic_name(class_name, loc)?;
        let cls_name = if cls_up.is_empty() {
            match self.infer_place_type(target) {
                Some(AbapType::ObjRef(c)) => c,
                _ => {
                    return Err(self.raise_system_exception(
                        "CX_SY_CREATE_OBJECT_ERROR",
                        "CREATE OBJECT could not determine target class",
                        loc,
                    ));
                }
            }
        } else {
            cls_up
        };

        // Ensure the class actually exists (either user-defined or known stdlib/exception)
        if !self.program.classes.contains_key(&cls_name)
            && !cls_name.starts_with("CX_")
            && std_exception_superclass(&cls_name).is_none()
        {
            return Err(self.raise_system_exception(
                "CX_SY_CREATE_OBJECT_ERROR",
                format!("Class `{cls_name}` not found"),
                loc,
            ));
        }

        let (eff_args, writebacks, receiving_ref) =
            self.extract_param_table_args(args, param_table, loc)?;

        match self.instantiate_object(&cls_name, &eff_args, loc) {
            Ok(obj_id) => {
                self.sy.subrc = 0;
                self.apply_param_table_writebacks(
                    AbapValue::Int4(0),
                    writebacks,
                    receiving_ref,
                    loc,
                )?;
                let obj_ref = AbapValue::ObjRef {
                    class_name: cls_name,
                    target: Some(obj_id),
                };
                self.write_place(target, AssignOp::Assign, obj_ref, loc)
            }
            Err(sig) => {
                let frame = self.frames.last_mut().unwrap();
                for (tmp, _) in writebacks {
                    frame.remove_local(&tmp);
                }
                self.try_handle_exception_table(sig, exception_table, loc)
            }
        }
    }

    fn eval_two_table_filter_cond(
        &mut self,
        src_row: &AbapValue,
        filter_row: &AbapValue,
        cond: &HirExpr,
        loc: &SourceLoc,
    ) -> Result<bool, VmSignal> {
        match cond {
            HirExpr::Binary {
                op: BinOp::And,
                lhs,
                rhs,
            } => Ok(
                self.eval_two_table_filter_cond(src_row, filter_row, lhs, loc)?
                    && self.eval_two_table_filter_cond(src_row, filter_row, rhs, loc)?,
            ),
            HirExpr::Binary {
                op: BinOp::Or,
                lhs,
                rhs,
            } => Ok(
                self.eval_two_table_filter_cond(src_row, filter_row, lhs, loc)?
                    || self.eval_two_table_filter_cond(src_row, filter_row, rhs, loc)?,
            ),
            HirExpr::Unary {
                op: UnaryOp::Not,
                expr,
            } => Ok(!self.eval_two_table_filter_cond(src_row, filter_row, expr, loc)?),
            HirExpr::Binary { op, lhs, rhs } => {
                let lv = self.eval_expr_with_row_scope(src_row, lhs, loc)?;
                let rv = self.eval_expr_with_row_scope(filter_row, rhs, loc)?;
                let cmp = self.eval_binary(*op, &lv, &rv, loc)?;
                Ok(is_truthy(&cmp))
            }
            _ => self.eval_row_where_cond(src_row, cond, loc),
        }
    }

    fn eval_expr_with_row_scope(
        &mut self,
        row: &AbapValue,
        expr: &HirExpr,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let mut injected: Vec<(String, Option<AbapValue>)> = Vec::new();
        {
            let frame = self.frames.last_mut().unwrap();
            let prev_tl = frame.set_local("TABLE_LINE", row.clone());
            injected.push(("TABLE_LINE".into(), prev_tl));
            if let AbapValue::Struct(s) = row {
                for (f, fv) in s.ty.fields.iter().zip(&s.fields) {
                    let prev = frame.set_local(&f.name, fv.clone());
                    injected.push((f.name.clone(), prev));
                }
            }
        }
        let res = self.eval_expr(expr, None, loc);
        {
            let frame = self.frames.last_mut().unwrap();
            for (k, prev) in injected.into_iter().rev() {
                frame.restore_local(&k, prev);
            }
        }
        res
    }
}

fn control_level_differs(a: &AbapValue, b: &AbapValue, field: &str) -> bool {
    match (a, b) {
        (AbapValue::Struct(sa), AbapValue::Struct(sb)) => {
            let Some(target_idx) = sa.ty.field_index(field) else {
                return false;
            };
            for i in 0..=target_idx {
                match (sa.fields.get(i), sb.fields.get(i)) {
                    (Some(va), Some(vb)) if va.abap_eq(vb) => {}
                    _ => return true,
                }
            }
            false
        }
        _ => !a.abap_eq(b),
    }
}

fn is_numeric_abap_type(ty: &AbapType) -> bool {
    matches!(
        ty,
        AbapType::Int1
            | AbapType::Int2
            | AbapType::Int4
            | AbapType::Int8
            | AbapType::Packed { .. }
            | AbapType::Float
            | AbapType::DecFloat16
            | AbapType::DecFloat34
    )
}

fn apply_row_transporting(
    existing: &mut AbapValue,
    new_row: &AbapValue,
    transporting: &[String],
) -> Result<(), ValueError> {
    if transporting.is_empty() {
        *existing = new_row.clone();
        return Ok(());
    }
    for fname in transporting {
        if let Some(nv) = new_row.field(fname)
            && let Some(slot) = existing.field_mut(fname)
        {
            let fty = slot.abap_type();
            *slot = nv.convert_to(&fty)?;
        }
    }
    Ok(())
}

fn replace_substring_with_info(
    text: &str,
    pat: &str,
    rep: &str,
    all: bool,
    ignore_case: bool,
) -> (String, usize, usize, usize) {
    if pat.is_empty() {
        return (text.to_string(), 0, 0, 0);
    }
    let rep_char_len = rep.chars().count();
    let orig_chars: Vec<char> = text.chars().collect();
    let pat_chars: Vec<char> = pat.chars().collect();
    let pat_len = pat_chars.len();
    if pat_len > orig_chars.len() {
        return (text.to_string(), 0, 0, 0);
    }

    let mut out = String::with_capacity(text.len());
    let mut out_chars = 0usize;
    let mut count = 0usize;
    let mut last_off = 0usize;
    let mut last_len = 0usize;
    let mut i = 0usize;

    while i < orig_chars.len() {
        let can_match = i + pat_len <= orig_chars.len()
            && orig_chars[i..i + pat_len]
                .iter()
                .zip(&pat_chars)
                .all(|(a, b)| {
                    if ignore_case {
                        a.eq_ignore_ascii_case(b) || a.to_lowercase().eq(b.to_lowercase())
                    } else {
                        a == b
                    }
                });
        if can_match {
            last_off = out_chars;
            last_len = rep_char_len;
            out.push_str(rep);
            out_chars += rep_char_len;
            count += 1;
            i += pat_len;
            if !all {
                out.extend(&orig_chars[i..]);
                break;
            }
        } else {
            out.push(orig_chars[i]);
            out_chars += 1;
            i += 1;
        }
    }
    (out, count, last_off, last_len)
}

fn expr_to_assignable_place(expr: &HirExpr) -> Option<HirPlace> {
    match expr {
        HirExpr::Var(name) => Some(HirPlace::Ident {
            name: name.clone(),
            inline_decl: false,
            is_final: false,
        }),
        HirExpr::Field { base, field } => Some(HirPlace::Field {
            base: Box::new(expr_to_assignable_place(base)?),
            field: field.clone(),
        }),
        _ => None,
    }
}

fn apply_indicators(
    dst_row: &mut AbapValue,
    src_row_ty: &StructType,
    row_nulls: &[bool],
    spec: &SqlIndicatorsSpec,
) {
    let AbapValue::Struct(dst_sv) = dst_row else {
        return;
    };
    let Some(ind_idx) = dst_sv.ty.field_index(&spec.field_name) else {
        return;
    };
    let Some(AbapValue::Struct(ind_sv)) = dst_sv.fields.get_mut(ind_idx) else {
        return;
    };

    for (fidx, fdef) in ind_sv.ty.fields.iter().enumerate() {
        let src_idx = src_row_ty.field_index(&fdef.name).or_else(|| {
            let norm: String = fdef
                .name
                .chars()
                .filter(|c| *c != '_')
                .map(|c| c.to_ascii_uppercase())
                .collect();
            src_row_ty.fields.iter().position(|sf| {
                let sfn: String = sf
                    .name
                    .chars()
                    .filter(|c| *c != '_')
                    .map(|c| c.to_ascii_uppercase())
                    .collect();
                sfn == norm
            })
        });
        let is_selected = src_idx.is_some();
        let is_null = src_idx.is_none_or(|si| row_nulls.get(si).copied().unwrap_or(false));
        let flag = match spec.mode {
            IndicatorMode::Set => is_selected && !is_null,
            IndicatorMode::NotSet => !is_selected || is_null,
            IndicatorMode::Null => is_selected && is_null,
        };
        ind_sv.fields[fidx] = if flag {
            match &fdef.ty {
                AbapType::Hex(n) => {
                    let mut bytes = vec![0u8; (*n).max(1)];
                    bytes[0] = 1;
                    AbapValue::XString(bytes)
                }
                AbapType::XString => AbapValue::XString(vec![1]),
                AbapType::Int1 | AbapType::Int2 | AbapType::Int4 => AbapValue::Int4(1),
                AbapType::Int8 => AbapValue::Int8(1),
                AbapType::Bool => AbapValue::Bool(true),
                AbapType::Char(n) => AbapValue::Char {
                    value: "X".into(),
                    len: (*n).max(1),
                },
                AbapType::String => AbapValue::Str(Rc::from("X")),
                AbapType::Numc(n) => {
                    let width = (*n).max(1);
                    AbapValue::Numc {
                        digits: format!("{:0>width$}", "1", width = width),
                        len: width,
                    }
                }
                other => AbapValue::Int4(1)
                    .convert_to(other)
                    .unwrap_or_else(|_| AbapValue::initial_for(other)),
            }
        } else {
            AbapValue::initial_for(&fdef.ty)
        };
    }
}

fn expr_to_place(expr: &HirExpr) -> Option<HirPlace> {
    match expr {
        HirExpr::Var(v) => Some(HirPlace::Ident {
            name: v.clone(),
            inline_decl: false,
            is_final: false,
        }),
        HirExpr::Field { base, field } => Some(HirPlace::Field {
            base: Box::new(expr_to_place(base)?),
            field: field.clone(),
        }),
        HirExpr::StaticMember { class_name, member } => Some(HirPlace::StaticAttr {
            class_name: class_name.clone(),
            attr: member.clone(),
        }),
        _ => None,
    }
}

fn is_truthy(v: &AbapValue) -> bool {
    match v {
        AbapValue::Bool(b) => *b,
        _ => !v.is_initial(),
    }
}

/// Returns the character representation respecting fixed-length trailing blanks on `Char` fields
/// (used by ABAP `CO` / `CN` / `CA` / `NA` where trailing blanks in `c` fields are significant).
fn to_abap_padded_string(v: &AbapValue) -> String {
    match v {
        AbapValue::Char { value, len } => {
            let cur = value.chars().count();
            if cur < *len {
                let mut s = value.clone();
                for _ in cur..*len {
                    s.push(' ');
                }
                s
            } else {
                value.clone()
            }
        }
        _ => v.to_abap_string(),
    }
}

fn cp_match_slice(text: &[char], pat: &[char]) -> bool {
    if pat.is_empty() {
        return text.is_empty();
    }
    if pat[0] == '*' {
        for skip in 0..=text.len() {
            if cp_match_slice(&text[skip..], &pat[1..]) {
                return true;
            }
        }
        return false;
    }
    if pat[0] == '#' {
        if pat.len() < 2 || text.is_empty() {
            return false;
        }
        return text[0] == pat[1] && cp_match_slice(&text[1..], &pat[2..]);
    }
    if text.is_empty() {
        return false;
    }
    if pat[0] == '+' || text[0].to_lowercase().eq(pat[0].to_lowercase()) {
        return cp_match_slice(&text[1..], &pat[1..]);
    }
    false
}

/// ABAP `CP`/`NP` matcher returning the 0-based `sy-fdpos` offset of the first matched char
/// after any leading `*` wildcards (or `None` on mismatch).
fn cp_match_with_offset(text: &[char], pat: &[char]) -> Option<usize> {
    let first_non_star = pat.iter().position(|&c| c != '*');
    match first_non_star {
        None => Some(0), // empty or all `*`
        Some(0) => cp_match_slice(text, pat).then_some(0),
        Some(idx) => {
            let rest = &pat[idx..];
            (0..=text.len()).find(|&skip| cp_match_slice(&text[skip..], rest))
        }
    }
}

/// ABAP `CLEAR <place> WITH <val> [IN CHARACTER|BYTE MODE]`.
fn fill_value_with(cur: &AbapValue, fill_v: &AbapValue, byte_mode: bool) -> AbapValue {
    match cur {
        AbapValue::Char { len, .. } => {
            let ch = fill_v.to_abap_string().chars().next().unwrap_or(' ');
            let filled: String = std::iter::repeat_n(ch, *len).collect();
            AbapValue::Char {
                value: filled.trim_end_matches(' ').to_string(),
                len: *len,
            }
        }
        AbapValue::Numc { len, .. } => {
            let ch = fill_v.to_abap_string().chars().next().unwrap_or('0');
            AbapValue::Numc {
                digits: std::iter::repeat_n(ch, *len).collect(),
                len: *len,
            }
        }
        AbapValue::Str(s) => {
            let ch = fill_v.to_abap_string().chars().next().unwrap_or(' ');
            let count = s.chars().count();
            let filled: String = std::iter::repeat_n(ch, count).collect();
            AbapValue::Str(Rc::from(filled))
        }
        AbapValue::XString(bytes) => {
            let fill_byte = if byte_mode || matches!(fill_v, AbapValue::XString(_)) {
                fill_v
                    .convert_to(&AbapType::XString)
                    .ok()
                    .and_then(|v| match v {
                        AbapValue::XString(b) => b.first().copied(),
                        _ => None,
                    })
                    .unwrap_or(0)
            } else {
                fill_v
                    .convert_to(&AbapType::XString)
                    .ok()
                    .and_then(|v| match v {
                        AbapValue::XString(b) => b.first().copied(),
                        _ => None,
                    })
                    .unwrap_or_else(|| {
                        fill_v
                            .to_abap_string()
                            .as_bytes()
                            .first()
                            .copied()
                            .unwrap_or(0)
                    })
            };
            AbapValue::XString(vec![fill_byte; bytes.len()])
        }
        AbapValue::Bool(_) => {
            let s = fill_v.to_abap_string();
            AbapValue::Bool(s.starts_with('X') || s.starts_with('x'))
        }
        AbapValue::Struct(sv) => {
            let new_fields = sv
                .fields
                .iter()
                .map(|f| fill_value_with(f, fill_v, byte_mode))
                .collect();
            AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(&sv.ty),
                fields: new_fields,
            }))
        }
        other => AbapValue::initial_for(&other.abap_type()),
    }
}

/// Flatten an `AbapValue` into a fixed-width character buffer for `ASSIGN ... CASTING`.
fn flatten_to_char_buf(val: &AbapValue) -> String {
    match val {
        AbapValue::Struct(sv) => sv.fields.iter().map(flatten_to_char_buf).collect(),
        AbapValue::Char { value, len } => {
            let mut s = value.clone();
            let cur = s.chars().count();
            if cur < *len {
                for _ in cur..*len {
                    s.push(' ');
                }
            }
            s.chars().take(*len).collect()
        }
        AbapValue::Numc { digits, len } => {
            format!("{digits:0>len$}")
        }
        AbapValue::Bool(b) => if *b { "X" } else { " " }.to_string(),
        AbapValue::XString(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        other => other.to_abap_string(),
    }
}

/// Flatten an `AbapValue` into raw bytes for binary `ASSIGN ... CASTING`.
fn flatten_to_byte_buf(val: &AbapValue) -> Vec<u8> {
    match val {
        AbapValue::XString(bytes) => bytes.clone(),
        AbapValue::Int4(n) => n.to_be_bytes().to_vec(),
        AbapValue::Int8(n) => n.to_be_bytes().to_vec(),
        AbapValue::Struct(sv) => sv.fields.iter().flat_map(flatten_to_byte_buf).collect(),
        AbapValue::Char { .. } | AbapValue::Str(_) | AbapValue::Numc { .. } => {
            flatten_to_char_buf(val).into_bytes()
        }
        other => other.to_abap_string().into_bytes(),
    }
}

fn char_width_of_type(ty: &AbapType) -> usize {
    match ty {
        AbapType::Char(n) | AbapType::Numc(n) => (*n).max(1),
        AbapType::Date => 8,
        AbapType::Time => 6,
        AbapType::Bool => 1,
        AbapType::Struct(st) => st.fields.iter().map(|f| char_width_of_type(&f.ty)).sum(),
        _ => 1,
    }
}

fn byte_width_of_type(ty: &AbapType) -> usize {
    match ty {
        AbapType::Hex(n) | AbapType::Char(n) | AbapType::Numc(n) => (*n).max(1),
        AbapType::Int1 | AbapType::Bool => 1,
        AbapType::Int2 => 2,
        AbapType::Int4 => 4,
        AbapType::Int8 => 8,
        AbapType::Date => 8,
        AbapType::Time => 6,
        AbapType::Struct(st) => st.fields.iter().map(|f| byte_width_of_type(&f.ty)).sum(),
        _ => 1,
    }
}

fn slice_char_buf_into_type(chars: &[char], pos: &mut usize, ty: &AbapType) -> AbapValue {
    match ty {
        AbapType::Struct(st) => {
            let fields = st
                .fields
                .iter()
                .map(|f| slice_char_buf_into_type(chars, pos, &f.ty))
                .collect();
            AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(st),
                fields,
            }))
        }
        AbapType::Char(n) => {
            let w = (*n).max(1);
            let end = (*pos + w).min(chars.len());
            let slice: String = if *pos < chars.len() {
                chars[*pos..end].iter().collect()
            } else {
                String::new()
            };
            *pos += w;
            AbapValue::Char {
                value: slice.trim_end_matches(' ').to_string(),
                len: w,
            }
        }
        AbapType::Numc(n) => {
            let w = (*n).max(1);
            let end = (*pos + w).min(chars.len());
            let slice: String = if *pos < chars.len() {
                chars[*pos..end].iter().collect()
            } else {
                String::new()
            };
            *pos += w;
            AbapValue::Str(Rc::from(slice))
                .convert_to(ty)
                .unwrap_or_else(|_| AbapValue::initial_for(ty))
        }
        AbapType::Date => {
            let end = (*pos + 8).min(chars.len());
            let slice: String = if *pos < chars.len() {
                chars[*pos..end].iter().collect()
            } else {
                String::new()
            };
            *pos += 8;
            AbapValue::Str(Rc::from(slice))
                .convert_to(ty)
                .unwrap_or_else(|_| AbapValue::initial_for(ty))
        }
        AbapType::Time => {
            let end = (*pos + 6).min(chars.len());
            let slice: String = if *pos < chars.len() {
                chars[*pos..end].iter().collect()
            } else {
                String::new()
            };
            *pos += 6;
            AbapValue::Str(Rc::from(slice))
                .convert_to(ty)
                .unwrap_or_else(|_| AbapValue::initial_for(ty))
        }
        AbapType::Bool => {
            let ch = chars.get(*pos).copied().unwrap_or(' ');
            *pos += 1;
            AbapValue::Bool(ch == 'X' || ch == 'x')
        }
        AbapType::String => {
            let rest: String = if *pos < chars.len() {
                chars[*pos..].iter().collect()
            } else {
                String::new()
            };
            *pos = chars.len();
            AbapValue::Str(Rc::from(rest))
        }
        _ => {
            let w = char_width_of_type(ty);
            let end = (*pos + w).min(chars.len());
            let slice: String = if *pos < chars.len() {
                chars[*pos..end].iter().collect()
            } else {
                String::new()
            };
            *pos += w;
            AbapValue::Str(Rc::from(slice))
                .convert_to(ty)
                .unwrap_or_else(|_| AbapValue::initial_for(ty))
        }
    }
}

fn slice_byte_buf_into_type(bytes: &[u8], pos: &mut usize, ty: &AbapType) -> AbapValue {
    match ty {
        AbapType::Struct(st) => {
            let fields = st
                .fields
                .iter()
                .map(|f| slice_byte_buf_into_type(bytes, pos, &f.ty))
                .collect();
            AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(st),
                fields,
            }))
        }
        AbapType::Hex(n) => {
            let w = (*n).max(1);
            let mut out = vec![0u8; w];
            for (i, slot) in out.iter_mut().enumerate() {
                if let Some(&b) = bytes.get(*pos + i) {
                    *slot = b;
                }
            }
            *pos += w;
            AbapValue::XString(out)
        }
        AbapType::XString => {
            let out = if *pos < bytes.len() {
                bytes[*pos..].to_vec()
            } else {
                Vec::new()
            };
            *pos = bytes.len();
            AbapValue::XString(out)
        }
        AbapType::Int1 => {
            let b = bytes.get(*pos).copied().unwrap_or(0);
            *pos += 1;
            AbapValue::Int4(i32::from(b))
        }
        AbapType::Int2 => {
            let b0 = bytes.get(*pos).copied().unwrap_or(0);
            let b1 = bytes.get(*pos + 1).copied().unwrap_or(0);
            *pos += 2;
            AbapValue::Int4(i32::from(i16::from_be_bytes([b0, b1])))
        }
        AbapType::Int4 => {
            let mut arr = [0u8; 4];
            for (i, slot) in arr.iter_mut().enumerate() {
                if let Some(&b) = bytes.get(*pos + i) {
                    *slot = b;
                }
            }
            *pos += 4;
            AbapValue::Int4(i32::from_be_bytes(arr))
        }
        AbapType::Int8 => {
            let mut arr = [0u8; 8];
            for (i, slot) in arr.iter_mut().enumerate() {
                if let Some(&b) = bytes.get(*pos + i) {
                    *slot = b;
                }
            }
            *pos += 8;
            AbapValue::Int8(i64::from_be_bytes(arr))
        }
        AbapType::Char(n) => {
            let w = (*n).max(1);
            let end = (*pos + w).min(bytes.len());
            let s = if *pos < bytes.len() {
                String::from_utf8_lossy(&bytes[*pos..end]).into_owned()
            } else {
                String::new()
            };
            *pos += w;
            AbapValue::Char {
                value: s.trim_end_matches(' ').to_string(),
                len: w,
            }
        }
        _ => {
            let w = byte_width_of_type(ty);
            let end = (*pos + w).min(bytes.len());
            let slice = if *pos < bytes.len() {
                bytes[*pos..end].to_vec()
            } else {
                Vec::new()
            };
            *pos += w;
            AbapValue::XString(slice)
                .convert_to(ty)
                .unwrap_or_else(|_| AbapValue::initial_for(ty))
        }
    }
}

/// Reinterpret/convert `val` to `cast_ty` for `ASSIGN <src> TO <fs> CASTING [TYPE <ty> | LIKE <var>]`.
fn reinterpret_cast_value(val: &AbapValue, cast_ty: &AbapType) -> AbapValue {
    let is_binary_src = matches!(val, AbapValue::XString(_));
    let is_binary_dst = matches!(cast_ty, AbapType::Hex(_) | AbapType::XString);
    match (val, cast_ty) {
        (_, AbapType::Any) => val.clone(),
        // Binary -> Int4 / Int8 / Int1 / Int2 (big-endian bytes)
        (AbapValue::XString(bytes), AbapType::Int4) => {
            if bytes.len() == 4 {
                AbapValue::Int4(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            } else {
                val.convert_to(cast_ty)
                    .unwrap_or_else(|_| AbapValue::initial_for(cast_ty))
            }
        }
        (AbapValue::XString(bytes), AbapType::Int8) => {
            if bytes.len() == 8 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(bytes);
                AbapValue::Int8(i64::from_be_bytes(arr))
            } else {
                val.convert_to(cast_ty)
                    .unwrap_or_else(|_| AbapValue::initial_for(cast_ty))
            }
        }
        // Int4/Int8 -> Hex / XString (raw big-endian bytes)
        (AbapValue::Int4(n), AbapType::Hex(len)) => {
            let be = n.to_be_bytes();
            let mut out = vec![0u8; (*len).max(1)];
            let take = out.len().min(4);
            let src_start = 4 - take;
            let dst_start = out.len() - take;
            out[dst_start..].copy_from_slice(&be[src_start..]);
            AbapValue::XString(out)
        }
        (AbapValue::Int4(n), AbapType::XString) => AbapValue::XString(n.to_be_bytes().to_vec()),
        // Char/String/Struct -> Hex/XString (raw UTF-8/ASCII bytes)
        (_, AbapType::Hex(len)) => {
            let raw = flatten_to_byte_buf(val);
            let mut out = vec![0u8; (*len).max(1)];
            let copy_len = out.len().min(raw.len());
            out[..copy_len].copy_from_slice(&raw[..copy_len]);
            AbapValue::XString(out)
        }
        (_, AbapType::XString) => AbapValue::XString(flatten_to_byte_buf(val)),
        // Binary -> Char / String (raw bytes as text)
        (AbapValue::XString(bytes), AbapType::Char(len)) => {
            let s = String::from_utf8_lossy(bytes).into_owned();
            let clipped: String = s.chars().take((*len).max(1)).collect();
            AbapValue::Char {
                value: clipped.trim_end_matches(' ').to_string(),
                len: (*len).max(1),
            }
        }
        (AbapValue::XString(bytes), AbapType::String) => {
            AbapValue::Str(Rc::from(String::from_utf8_lossy(bytes).into_owned()))
        }
        // Struct -> Char / String (flatten all flat fields!)
        (AbapValue::Struct(_), AbapType::Char(len)) => {
            let flat = flatten_to_char_buf(val);
            let clipped: String = flat.chars().take((*len).max(1)).collect();
            AbapValue::Char {
                value: clipped.trim_end_matches(' ').to_string(),
                len: (*len).max(1),
            }
        }
        (AbapValue::Struct(_), AbapType::String) => {
            AbapValue::Str(Rc::from(flatten_to_char_buf(val)))
        }
        // Anything -> Struct
        (_, AbapType::Struct(st)) => {
            let struct_has_binary = st.fields.iter().any(|f| {
                matches!(
                    f.ty,
                    AbapType::Hex(_)
                        | AbapType::XString
                        | AbapType::Int1
                        | AbapType::Int2
                        | AbapType::Int4
                        | AbapType::Int8
                )
            });
            if is_binary_src
                || (is_binary_dst && struct_has_binary)
                || (struct_has_binary && matches!(val, AbapValue::XString(_)))
            {
                let bytes = flatten_to_byte_buf(val);
                let mut pos = 0;
                slice_byte_buf_into_type(&bytes, &mut pos, cast_ty)
            } else {
                let chars: Vec<char> = flatten_to_char_buf(val).chars().collect();
                let mut pos = 0;
                slice_char_buf_into_type(&chars, &mut pos, cast_ty)
            }
        }
        _ => val
            .convert_to(cast_ty)
            .unwrap_or_else(|_| AbapValue::initial_for(cast_ty)),
    }
}

#[inline]
fn convert_fast(val: AbapValue, target: &AbapType) -> Result<AbapValue, ValueError> {
    match (&val, target) {
        (AbapValue::Int4(_), AbapType::Int4)
        | (AbapValue::Int8(_), AbapType::Int8)
        | (AbapValue::Float(_), AbapType::Float)
        | (AbapValue::Bool(_), AbapType::Bool)
        | (AbapValue::Str(_), AbapType::String)
        | (AbapValue::Date(_), AbapType::Date)
        | (AbapValue::Time(_), AbapType::Time)
        | (_, AbapType::Any) => Ok(val),
        (AbapValue::Int4(n), AbapType::Int8) => Ok(AbapValue::Int8(i64::from(*n))),
        _ => val.convert_to(target),
    }
}

#[allow(clippy::too_many_arguments)]
fn append_formatted_embed(
    out: &mut String,
    val: &AbapValue,
    width: Option<usize>,
    align: TemplateAlign,
    pad: char,
    case: Option<TemplateCase>,
    date: Option<TemplateDateFormat>,
    time: Option<TemplateTimeFormat>,
    timestamp: Option<TemplateTimestampFormat>,
    number: Option<TemplateNumberFormat>,
    xsd: Option<bool>,
    country: Option<&str>,
    sy_langu: &str,
) {
    let has_fmt_opts = date.is_some()
        || time.is_some()
        || timestamp.is_some()
        || number.is_some()
        || xsd.is_some()
        || country.is_some();

    // Fast path for unformatted strings/ints without padding, case, or locale/XSD options
    if !has_fmt_opts && width.is_none() && case.is_none() {
        match val {
            AbapValue::Str(s) => {
                out.push_str(s);
                return;
            }
            AbapValue::Int4(n) => {
                use std::fmt::Write as _;
                let _ = write!(out, "{n}");
                return;
            }
            AbapValue::Int8(n) => {
                use std::fmt::Write as _;
                let _ = write!(out, "{n}");
                return;
            }
            _ => {}
        }
    }

    let mut s = if has_fmt_opts {
        format_template_value(val, date, time, timestamp, number, xsd, country, sy_langu)
    } else {
        val.to_abap_string()
    };
    let ignore_case = xsd == Some(true) && matches!(val, AbapValue::XString(_));
    if !ignore_case {
        match case {
            Some(TemplateCase::Upper) => s = s.to_uppercase(),
            Some(TemplateCase::Lower) => s = s.to_lowercase(),
            None => {}
        }
    }
    if let Some(w) = width {
        let char_len = if s.is_ascii() {
            s.len()
        } else {
            s.chars().count()
        };
        if char_len < w {
            let diff = w - char_len;
            match align {
                TemplateAlign::Left => {
                    out.push_str(&s);
                    for _ in 0..diff {
                        out.push(pad);
                    }
                }
                TemplateAlign::Right => {
                    for _ in 0..diff {
                        out.push(pad);
                    }
                    out.push_str(&s);
                }
                TemplateAlign::Center => {
                    let left = diff / 2;
                    let right = diff - left;
                    for _ in 0..left {
                        out.push(pad);
                    }
                    out.push_str(&s);
                    for _ in 0..right {
                        out.push(pad);
                    }
                }
            }
            return;
        }
    }
    out.push_str(&s);
}

/// Standard SAP T100 message placeholder formatter (`&1`..`&4` and positional `&`).
fn format_t100_template(template: &str, vars: &[&str; 4]) -> String {
    let mut out = String::with_capacity(template.len() + 32);
    let chars: Vec<char> = template.chars().collect();
    let mut i = 0;
    let mut pos_var = 0usize;
    while i < chars.len() {
        if chars[i] == '&' {
            if i + 1 < chars.len() {
                match chars[i + 1] {
                    '1' => {
                        out.push_str(vars[0].trim());
                        i += 2;
                        continue;
                    }
                    '2' => {
                        out.push_str(vars[1].trim());
                        i += 2;
                        continue;
                    }
                    '3' => {
                        out.push_str(vars[2].trim());
                        i += 2;
                        continue;
                    }
                    '4' => {
                        out.push_str(vars[3].trim());
                        i += 2;
                        continue;
                    }
                    '&' => {
                        out.push('&');
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
            }
            if pos_var < 4 {
                out.push_str(vars[pos_var].trim());
                pos_var += 1;
            }
            i += 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Standard SAP / IANA timezone offset in seconds from UTC.
fn tz_offset_seconds(tz: &str) -> i64 {
    let up = tz.trim().to_ascii_uppercase();
    match up.as_str() {
        "" | "UTC" | "GMT" | "Z" => 0,
        "CET" | "EUROPE/BERLIN" | "EUROPE/PARIS" | "EUROPE/ZURICH" => 3_600,
        "CEST" => 7_200,
        "EST" | "AMERICA/NEW_YORK" => -5 * 3_600,
        "EDT" => -4 * 3_600,
        "CST" | "AMERICA/CHICAGO" => -6 * 3_600,
        "MST" | "AMERICA/DENVER" => -7 * 3_600,
        "PST" | "AMERICA/LOS_ANGELES" => -8 * 3_600,
        "IST" | "ASIA/KOLKATA" | "INDIA" => 5 * 3_600 + 1_800,
        "JST" | "ASIA/TOKYO" => 9 * 3_600,
        _ => {
            if let Some(rest) = up.strip_prefix("UTC+") {
                rest.parse::<i64>().unwrap_or(0) * 3_600
            } else if let Some(rest) = up.strip_prefix("UTC-") {
                -rest.parse::<i64>().unwrap_or(0) * 3_600
            } else {
                0
            }
        }
    }
}

fn extract_dml_rows(val: &AbapValue, target_row_ty: &AbapType) -> Vec<StructValue> {
    let to_sv = |v: &AbapValue| -> Option<StructValue> {
        let mut dst = AbapValue::initial_for(target_row_ty);
        if dst.move_corresponding_from(v, &[]).is_ok()
            && let AbapValue::Struct(s) = dst
        {
            return Some(*s);
        }
        if let Ok(AbapValue::Struct(s)) = v.convert_to(target_row_ty) {
            return Some(*s);
        }
        None
    };

    match val {
        AbapValue::Table(rc_t) => rc_t.rows.iter().filter_map(to_sv).collect(),
        single => to_sv(single).into_iter().collect(),
    }
}

/// Compute 1-based positions for `LOOP AT ... [FROM i] [TO j] [STEP n]` and `FOR ... IN ... [STEP n]`.
/// Caller must verify `step != 0` (raising `CX_SY_ITAB_DYN_LOOP`).
fn compute_step_positions(
    row_count: usize,
    from_opt: Option<i64>,
    to_opt: Option<i64>,
    step: i64,
) -> Vec<usize> {
    if row_count == 0 || step == 0 {
        return Vec::new();
    }
    let len = row_count as i64;
    let mut out = Vec::new();
    if step > 0 {
        let from = from_opt.unwrap_or(1).max(1);
        let to = to_opt.unwrap_or(len).min(len);
        let mut pos = from;
        while pos <= to {
            out.push(pos as usize);
            match pos.checked_add(step) {
                Some(next) if next > pos => pos = next,
                _ => break,
            }
        }
    } else {
        let from = from_opt.unwrap_or(len).min(len);
        let to = to_opt.unwrap_or(1).max(1);
        let mut pos = from;
        while pos >= to {
            out.push(pos as usize);
            match pos.checked_add(step) {
                Some(next) if next < pos => pos = next,
                _ => break,
            }
        }
    }
    out
}

fn find_struct_group_in_map<'a>(
    st: &StructType,
    field: &str,
    struct_groups: &'a HashMap<String, Vec<abap_cloud_hir::StructGroup>>,
) -> Option<&'a abap_cloud_hir::StructGroup> {
    let sname = st.name.as_deref()?;
    let groups = struct_groups.get(sname)?;
    groups.iter().find(|g| g.name.eq_ignore_ascii_case(field))
}

/// Resolve the `AbapType` of a flat or dash-separated nested field path (`%PARAM-DISCOUNT_PERCENT`,
/// `%FEATURES-%UPDATE`, `%OP-%ACTION-DEDUCTDISCOUNT`, or `INCLUDE TYPE ... AS <group>`) inside a `StructType`.
fn lookup_struct_field_path_type(
    st: &StructType,
    path: &str,
    struct_groups: &HashMap<String, Vec<abap_cloud_hir::StructGroup>>,
) -> Option<AbapType> {
    if let Some(ty) = st.field_type(path) {
        return Some(ty.clone());
    }
    if let Some(grp) = find_struct_group_in_map(st, path, struct_groups) {
        return Some(AbapType::Struct(Rc::clone(&grp.ty)));
    }
    let mut parts = path.split('-');
    let first = parts.next()?;
    let mut cur = st.field_type(first).cloned().or_else(|| {
        find_struct_group_in_map(st, first, struct_groups)
            .map(|g| AbapType::Struct(Rc::clone(&g.ty)))
    })?;
    for seg in parts {
        match cur {
            AbapType::Struct(sub) => {
                cur = sub.field_type(seg).cloned().or_else(|| {
                    find_struct_group_in_map(&sub, seg, struct_groups)
                        .map(|g| AbapType::Struct(Rc::clone(&g.ty)))
                })?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

/// Assign a flat or dash-separated nested field path inside a `StructValue` and synchronize
/// RAP grouped components (`%KEY`, `%TKY`, `%DATA`, `%IS_DRAFT`) and `INCLUDE TYPE ... AS <group>` aliases.
fn assign_struct_field_path(
    sval: &mut StructValue,
    path: &str,
    val: AbapValue,
    struct_groups: &HashMap<String, Vec<abap_cloud_hir::StructGroup>>,
) -> Result<(), ValueError> {
    if let Some(slot) = sval.get_mut(path) {
        let fty = slot.abap_type();
        *slot = val.convert_to(&fty)?;
        sync_rap_struct_groups(sval, path);
        return Ok(());
    }
    if let Some(grp) = find_struct_group_in_map(&sval.ty, path, struct_groups) {
        let end = grp.start_idx.saturating_add(grp.ty.fields.len());
        if end <= sval.fields.len() {
            let coerced = val.convert_to(&AbapType::Struct(Rc::clone(&grp.ty)))?;
            if let AbapValue::Struct(sub) = coerced {
                for (offset, fv) in sub.fields.into_iter().enumerate() {
                    let slot_ty = sval.fields[grp.start_idx + offset].abap_type();
                    sval.fields[grp.start_idx + offset] = fv.convert_to(&slot_ty)?;
                }
            }
            return Ok(());
        }
    }
    let segs: Vec<&str> = path.split('-').collect();
    if segs.len() < 2 {
        return Ok(());
    }
    if let Some(top_slot) = sval.get_mut(segs[0]) {
        let mut cursor = top_slot;
        for seg in &segs[1..segs.len() - 1] {
            let Some(next) = cursor.field_mut(seg) else {
                return Ok(());
            };
            cursor = next;
        }
        if let Some(leaf) = cursor.field_mut(segs[segs.len() - 1]) {
            let fty = leaf.abap_type();
            *leaf = val.convert_to(&fty)?;
            sync_rap_struct_groups(sval, segs[0]);
        }
    } else if let Some(grp) = find_struct_group_in_map(&sval.ty, segs[0], struct_groups) {
        let end = grp.start_idx.saturating_add(grp.ty.fields.len());
        if end <= sval.fields.len() {
            let mut sub_sv = StructValue {
                ty: Rc::clone(&grp.ty),
                fields: sval.fields[grp.start_idx..end].to_vec(),
            };
            let rest_path = segs[1..].join("-");
            assign_struct_field_path(&mut sub_sv, &rest_path, val, struct_groups)?;
            for (offset, fv) in sub_sv.fields.into_iter().enumerate() {
                sval.fields[grp.start_idx + offset] = fv;
            }
        }
    }
    Ok(())
}

/// Keep ABAP RAP grouped components (`%KEY`, `%TKY`, `%DATA`, `%IS_DRAFT`) synchronized
/// with flat entity attributes (`TravelID`, `BeginDate`, ...) on derived RAP structures.
fn sync_rap_struct_groups(sv: &mut StructValue, written_field: &str) {
    let up = written_field.to_ascii_uppercase();
    if up == "%KEY" || up == "%TKY" {
        let pairs: Vec<(String, AbapValue)> = match sv.get(&up) {
            Some(AbapValue::Struct(sub)) => sub
                .ty
                .fields
                .iter()
                .zip(&sub.fields)
                .map(|(f, v)| (f.name.clone(), v.clone()))
                .collect(),
            _ => return,
        };
        let peer = if up == "%KEY" { "%TKY" } else { "%KEY" };
        for (k, v) in pairs {
            if let Some(slot) = sv.get_mut(&k)
                && let Ok(c) = v.convert_to(&slot.abap_type())
            {
                *slot = c;
            }
            if let Some(AbapValue::Struct(peer_s)) = sv.get_mut(peer)
                && let Some(pslot) = peer_s.get_mut(&k)
                && let Ok(c) = v.convert_to(&pslot.abap_type())
            {
                *pslot = c;
            }
            if let Some(AbapValue::Struct(data_s)) = sv.get_mut("%DATA")
                && let Some(dslot) = data_s.get_mut(&k)
                && let Ok(c) = v.convert_to(&dslot.abap_type())
            {
                *dslot = c;
            }
        }
    } else if up == "%DATA" {
        let pairs: Vec<(String, AbapValue)> = match sv.get("%DATA") {
            Some(AbapValue::Struct(sub)) => sub
                .ty
                .fields
                .iter()
                .zip(&sub.fields)
                .map(|(f, v)| (f.name.clone(), v.clone()))
                .collect(),
            _ => return,
        };
        for (k, v) in pairs {
            if let Some(slot) = sv.get_mut(&k)
                && let Ok(c) = v.convert_to(&slot.abap_type())
            {
                *slot = c;
            }
            if let Some(AbapValue::Struct(key_s)) = sv.get_mut("%KEY")
                && let Some(kslot) = key_s.get_mut(&k)
                && let Ok(c) = v.convert_to(&kslot.abap_type())
            {
                *kslot = c;
            }
            if let Some(AbapValue::Struct(tky_s)) = sv.get_mut("%TKY")
                && let Some(tslot) = tky_s.get_mut(&k)
                && let Ok(c) = v.convert_to(&tslot.abap_type())
            {
                *tslot = c;
            }
        }
    } else if let Some(val) = sv.get(&up).cloned() {
        for group in ["%KEY", "%TKY", "%DATA"] {
            if let Some(AbapValue::Struct(grp_s)) = sv.get_mut(group)
                && let Some(gslot) = grp_s.get_mut(&up)
                && let Ok(c) = val.convert_to(&gslot.abap_type())
            {
                *gslot = c;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn format_template_value(
    val: &AbapValue,
    date: Option<TemplateDateFormat>,
    time: Option<TemplateTimeFormat>,
    timestamp: Option<TemplateTimestampFormat>,
    number: Option<TemplateNumberFormat>,
    xsd: Option<bool>,
    country: Option<&str>,
    sy_langu: &str,
) -> String {
    if xsd == Some(true) {
        return format_xsd_value(val);
    }

    match val {
        AbapValue::Date(d) => {
            if let Some(fmt) = date {
                format_date_bytes(d, fmt, country, sy_langu)
            } else if country.is_some() {
                format_date_bytes(d, TemplateDateFormat::Environment, country, sy_langu)
            } else {
                val.to_abap_string()
            }
        }
        AbapValue::Time(t) => {
            if let Some(fmt) = time {
                format_time_bytes(t, fmt, country)
            } else if country.is_some() {
                format_time_bytes(t, TemplateTimeFormat::Environment, country)
            } else {
                val.to_abap_string()
            }
        }
        AbapValue::Int4(_)
        | AbapValue::Int8(_)
        | AbapValue::Packed(_)
        | AbapValue::DecFloat(_)
        | AbapValue::Float(_) => {
            let raw = val.to_abap_string();
            if let Some(ts_fmt) = timestamp {
                format_timestamp_str(&raw, ts_fmt, country, sy_langu)
            } else if matches!(
                number,
                Some(TemplateNumberFormat::User | TemplateNumberFormat::Environment)
            ) || (number.is_none() && country.is_some())
            {
                format_number_str(&raw, country, sy_langu)
            } else {
                raw
            }
        }
        AbapValue::Str(_) | AbapValue::Char { .. } => {
            let raw = val.to_abap_string();
            if let Some(ts_fmt) = timestamp {
                format_timestamp_str(&raw, ts_fmt, country, sy_langu)
            } else if country.is_some() && parse_timestamp_parts(&raw).is_some() {
                format_timestamp_str(
                    &raw,
                    TemplateTimestampFormat::Environment,
                    country,
                    sy_langu,
                )
            } else {
                raw
            }
        }
        _ => val.to_abap_string(),
    }
}

fn format_xsd_value(val: &AbapValue) -> String {
    match val {
        AbapValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        AbapValue::Date(d) => {
            let raw = std::str::from_utf8(d).unwrap_or("00000000");
            format!("{}-{}-{}", &raw[0..4], &raw[4..6], &raw[6..8])
        }
        AbapValue::Time(t) => {
            let raw = std::str::from_utf8(t).unwrap_or("000000");
            format!("{}:{}:{}", &raw[0..2], &raw[2..4], &raw[4..6])
        }
        AbapValue::XString(bytes) => encode_base64(bytes),
        _ => val.to_abap_string(),
    }
}

fn format_date_bytes(
    d: &[u8; 8],
    fmt: TemplateDateFormat,
    country: Option<&str>,
    sy_langu: &str,
) -> String {
    let raw = std::str::from_utf8(d).unwrap_or("00000000");
    let (y, m, day) = (&raw[0..4], &raw[4..6], &raw[6..8]);
    match fmt {
        TemplateDateFormat::Raw => raw.to_string(),
        TemplateDateFormat::Iso => format!("{y}-{m}-{day}"),
        TemplateDateFormat::User | TemplateDateFormat::Environment => {
            format_date_locale(y, m, day, country, sy_langu)
        }
    }
}

fn format_date_locale(
    y: &str,
    m: &str,
    day: &str,
    country: Option<&str>,
    sy_langu: &str,
) -> String {
    if let Some(cty) = country.filter(|c| !c.is_empty()) {
        return match cty {
            "DE" | "AT" | "CH" | "NL" | "NO" | "FI" | "PL" | "CZ" | "SK" | "RU" | "TR" | "DK" => {
                format!("{day}.{m}.{y}")
            }
            "US" => format!("{m}/{day}/{y}"),
            "GB" | "FR" | "ES" | "IT" | "PT" | "AU" | "NZ" | "IE" | "IN" | "BR" | "MX" | "AR"
            | "BE" => format!("{day}/{m}/{y}"),
            "JP" | "CN" | "KR" | "TW" | "HU" => format!("{y}/{m}/{day}"),
            "CA" | "SE" | "LT" | "ZA" => format!("{y}-{m}-{day}"),
            _ => format_date_by_langu(y, m, day, sy_langu),
        };
    }
    format_date_by_langu(y, m, day, sy_langu)
}

fn format_date_by_langu(y: &str, m: &str, day: &str, sy_langu: &str) -> String {
    match sy_langu.trim().to_ascii_uppercase().as_str() {
        "D" => format!("{day}.{m}.{y}"),
        "J" => format!("{y}/{m}/{day}"),
        "F" | "S" | "I" | "P" => format!("{day}/{m}/{y}"),
        _ => format!("{m}/{day}/{y}"),
    }
}

fn format_time_bytes(t: &[u8; 6], fmt: TemplateTimeFormat, country: Option<&str>) -> String {
    let raw = std::str::from_utf8(t).unwrap_or("000000");
    let (hh, mm, ss) = (&raw[0..2], &raw[2..4], &raw[4..6]);
    match fmt {
        TemplateTimeFormat::Raw => raw.to_string(),
        TemplateTimeFormat::Iso => format!("{hh}:{mm}:{ss}"),
        TemplateTimeFormat::User | TemplateTimeFormat::Environment => {
            if country == Some("US") {
                format_time_12h(hh, mm, ss, None, '.')
            } else {
                format!("{hh}:{mm}:{ss}")
            }
        }
    }
}

fn format_time_12h(hh: &str, mm: &str, ss: &str, frac: Option<&str>, dec_sep: char) -> String {
    let h: u32 = hh.parse().unwrap_or(0);
    let (h12, meridiem) = match h {
        0 => (12, "AM"),
        1..=11 => (h, "AM"),
        12 => (12, "PM"),
        _ => (h.saturating_sub(12), "PM"),
    };
    if let Some(f) = frac {
        format!("{h12:02}:{mm}:{ss}{dec_sep}{f} {meridiem}")
    } else {
        format!("{h12:02}:{mm}:{ss} {meridiem}")
    }
}

fn number_separators(country: Option<&str>, sy_langu: &str) -> (char, char) {
    let euro_comma = match country.filter(|c| !c.is_empty()) {
        Some(
            "DE" | "AT" | "CH" | "FR" | "ES" | "IT" | "PT" | "NL" | "BE" | "DK" | "NO" | "FI"
            | "SE" | "PL" | "CZ" | "SK" | "RU" | "TR" | "BR" | "AR",
        ) => true,
        Some(_) => false,
        None => matches!(
            sy_langu.trim().to_ascii_uppercase().as_str(),
            "D" | "F" | "S" | "I" | "P"
        ),
    };
    if euro_comma { ('.', ',') } else { (',', '.') }
}

fn format_number_str(raw: &str, country: Option<&str>, sy_langu: &str) -> String {
    let (thousands_sep, dec_sep) = number_separators(country, sy_langu);
    let (sign, rest) = if let Some(r) = raw.strip_prefix('-') {
        ("-", r)
    } else {
        ("", raw)
    };
    let (int_part, frac_part) = match rest.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (rest, None),
    };
    if !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return raw.to_string();
    }
    let mut grouped = String::with_capacity(int_part.len() + int_part.len() / 3);
    for (idx, ch) in int_part.chars().enumerate() {
        let rem = int_part.len() - idx;
        if idx > 0 && rem % 3 == 0 {
            grouped.push(thousands_sep);
        }
        grouped.push(ch);
    }
    match frac_part {
        Some(f) => format!("{sign}{grouped}{dec_sep}{f}"),
        None => format!("{sign}{grouped}"),
    }
}

struct TimestampParts<'a> {
    y: &'a str,
    m: &'a str,
    d: &'a str,
    hh: &'a str,
    mm: &'a str,
    ss: &'a str,
    frac: Option<&'a str>,
}

fn parse_timestamp_parts(raw: &str) -> Option<TimestampParts<'_>> {
    let s = raw.trim();
    let b = s.as_bytes();
    // ISO or space-separated: YYYY-MM-DD[T| ]HH:MM:SS[(.|,)frac]
    if b.len() >= 19
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b' ')
        && b[13] == b':'
        && b[16] == b':'
    {
        let frac = if b.len() > 20 && (b[19] == b'.' || b[19] == b',') {
            Some(&s[20..])
        } else {
            None
        };
        return Some(TimestampParts {
            y: &s[0..4],
            m: &s[5..7],
            d: &s[8..10],
            hh: &s[11..13],
            mm: &s[14..16],
            ss: &s[17..19],
            frac,
        });
    }
    // Packed timestamp: YYYYMMDDHHMMSS[(.|,)frac]
    if b.len() >= 14 && b[..14].iter().all(u8::is_ascii_digit) {
        let frac = if b.len() > 15 && (b[14] == b'.' || b[14] == b',') {
            Some(&s[15..])
        } else {
            None
        };
        return Some(TimestampParts {
            y: &s[0..4],
            m: &s[4..6],
            d: &s[6..8],
            hh: &s[8..10],
            mm: &s[10..12],
            ss: &s[12..14],
            frac,
        });
    }
    None
}

fn format_timestamp_str(
    raw: &str,
    fmt: TemplateTimestampFormat,
    country: Option<&str>,
    sy_langu: &str,
) -> String {
    let Some(p) = parse_timestamp_parts(raw) else {
        return raw.to_string();
    };
    match fmt {
        TemplateTimestampFormat::Space => match p.frac {
            Some(f) => format!("{}-{}-{} {}:{}:{}.{f}", p.y, p.m, p.d, p.hh, p.mm, p.ss),
            None => format!("{}-{}-{} {}:{}:{}", p.y, p.m, p.d, p.hh, p.mm, p.ss),
        },
        TemplateTimestampFormat::Iso => match p.frac {
            Some(f) => format!("{}-{}-{}T{}:{}:{},{f}", p.y, p.m, p.d, p.hh, p.mm, p.ss),
            None => format!("{}-{}-{}T{}:{}:{}", p.y, p.m, p.d, p.hh, p.mm, p.ss),
        },
        TemplateTimestampFormat::User | TemplateTimestampFormat::Environment => {
            let date_part = format_date_locale(p.y, p.m, p.d, country, sy_langu);
            let (_, dec_sep) = number_separators(country, sy_langu);
            if country == Some("US") {
                let time_part = format_time_12h(p.hh, p.mm, p.ss, p.frac, dec_sep);
                format!("{date_part} {time_part}")
            } else {
                match p.frac {
                    Some(f) => format!("{date_part} {}:{}:{}{dec_sep}{f}", p.hh, p.mm, p.ss),
                    None => format!("{date_part} {}:{}:{}", p.hh, p.mm, p.ss),
                }
            }
        }
    }
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod gap_abap_core_tests {
    use abap_cloud_hir::{SourceFileInput, lower_workspace};

    use crate::{ExecutionResult, VmConfig, run_sources};

    fn run_adt(file_name: &str, code: &str) -> (abap_cloud_hir::HirWorkspace, ExecutionResult) {
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: file_name.into(),
                content: code.into(),
            }],
            VmConfig::default(),
            false,
        );
        (ws, res.expect("expected execution result"))
    }

    #[test]
    fn task01_corresponding_deep_nested_structs_tables_base_and_mapping() {
        let code = r#"
CLASS zcl_deep_corr DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_deep_corr IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_addr_src,
             zip  TYPE string,
             city TYPE string,
           END OF ty_addr_src.
    TYPES: BEGIN OF ty_item_src,
             qty  TYPE i,
             sku  TYPE string,
             note TYPE string,
           END OF ty_item_src.
    TYPES tt_items_src TYPE STANDARD TABLE OF ty_item_src WITH EMPTY KEY.
    TYPES: BEGIN OF ty_ord_src,
             id    TYPE i,
             addr  TYPE ty_addr_src,
             items TYPE tt_items_src,
           END OF ty_ord_src.

    " Target types intentionally have different field orders + extra fields!
    TYPES: BEGIN OF ty_addr_dst,
             city    TYPE string,
             country TYPE string,
             zip     TYPE string,
           END OF ty_addr_dst.
    TYPES: BEGIN OF ty_item_dst,
             sku TYPE string,
             qty TYPE i,
           END OF ty_item_dst.
    TYPES tt_items_dst TYPE STANDARD TABLE OF ty_item_dst WITH EMPTY KEY.
    TYPES: BEGIN OF ty_ord_dst,
             id    TYPE i,
             addr  TYPE ty_addr_dst,
             items TYPE tt_items_dst,
           END OF ty_ord_dst.

    DATA(ls_src) = VALUE ty_ord_src(
      id   = 7
      addr = VALUE #( zip = '69190' city = 'Walldorf' )
      items = VALUE #(
        ( qty = 2 sku = 'A1' note = 'drop' )
        ( qty = 5 sku = 'B2' note = 'drop' )
      )
    ).
    DATA(ls_base) = VALUE ty_ord_dst(
      id   = 99
      addr = VALUE #( city = 'Old' country = 'DE' zip = '00000' )
      items = VALUE #( ( sku = 'OLD' qty = 1 ) )
    ).

    " Deep corresponding with BASE preserves nested unmapped BASE fields (country='DE'),
    " maps nested struct fields by name regardless of order, and maps nested table rows recursively!
    DATA(ls_deep) = CORRESPONDING ty_ord_dst( DEEP BASE ( ls_base ) ls_src ).
    " Non-deep corresponding uses positional assignment on nested structs (does NOT deep-merge by name)
    DATA(ls_shallow) = CORRESPONDING ty_ord_dst( ls_src EXCEPT items ).

    out->write( |deep={ ls_deep-id }:{ ls_deep-addr-city }/{ ls_deep-addr-country }/{ ls_deep-addr-zip }:{ lines( ls_deep-items ) }:{ ls_deep-items[ 1 ]-sku }x{ ls_deep-items[ 1 ]-qty },{ ls_deep-items[ 2 ]-sku }x{ ls_deep-items[ 2 ]-qty }| ).
    out->write( |shallow_city={ ls_shallow-addr-city }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_adt("zcl_deep_corr.clas.abap", code);
        assert!(
            !ws.has_errors(),
            "unexpected HIR errors: {:?}",
            ws.diagnostics
        );
        assert!(
            res.runtime_error.is_none(),
            "runtime error: {:?}",
            res.runtime_error
        );
        let plain = res.console.plain_text();
        let lines: Vec<&str> = plain.lines().collect();
        assert_eq!(lines[0], "deep=7:Walldorf/DE/69190:2:A1x2,B2x5");
        // Non-deep positional copy placed src.addr.zip ('69190') into dst.addr.city (field 0)
        assert_eq!(lines[1], "shallow_city=69190");
    }

    #[test]
    fn task02_secondary_table_keys_read_table_expr_and_delete_using_key() {
        let code = r#"
CLASS zcl_sec_keys DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sec_keys IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_prod,
             code  TYPE string,
             cat   TYPE string,
             price TYPE i,
           END OF ty_prod.
    TYPES tt_prod TYPE STANDARD TABLE OF ty_prod WITH EMPTY KEY
      WITH NON-UNIQUE SORTED KEY by_price COMPONENTS price
      WITH NON-UNIQUE SORTED KEY by_cat COMPONENTS cat
      WITH UNIQUE HASHED KEY by_code COMPONENTS code.

    DATA lt_p TYPE tt_prod.
    APPEND VALUE #( code = 'P1' cat = 'B' price = 300 ) TO lt_p.
    APPEND VALUE #( code = 'P2' cat = 'A' price = 100 ) TO lt_p.
    APPEND VALUE #( code = 'P3' cat = 'B' price = 200 ) TO lt_p.
    APPEND VALUE #( code = 'P4' cat = 'A' price = 400 ) TO lt_p.

    " 1. READ TABLE ... INDEX 1 USING KEY by_price
    READ TABLE lt_p INDEX 1 USING KEY by_price INTO DATA(ls_min).
    DATA(lv_tabix1) = sy-tabix.

    " 2. READ TABLE ... WITH TABLE KEY by_code COMPONENTS code = 'P3' (HASHED secondary key!)
    READ TABLE lt_p WITH TABLE KEY by_code COMPONENTS code = 'P3' INTO DATA(ls_p3).

    " 3. READ TABLE ... USING KEY by_price ASSIGNING <fs> mutates exact physical row
    READ TABLE lt_p WITH KEY price = 200 USING KEY by_price ASSIGNING FIELD-SYMBOL(<fs>).
    <fs>-price = 250.

    " 4. Table expression & line_index with KEY
    DATA(lv_idx_250) = line_index( lt_p[ KEY by_price price = 250 ] ).
    DATA(lv_code_expr) = lt_p[ KEY by_code COMPONENTS code = 'P4' ]-price.

    " 5. DELETE ADJACENT DUPLICATES ... USING KEY by_cat (keeps first of each cat in primary order!)
    DATA(lt_dedup) = lt_p.
    DELETE ADJACENT DUPLICATES FROM lt_dedup USING KEY by_cat.

    " 6. DELETE lt INDEX 1 USING KEY by_price (removes P2 with price=100)
    DATA(lt_del_idx) = lt_p.
    DELETE lt_del_idx INDEX 1 USING KEY by_price.

    " 7. DELETE TABLE lt WITH TABLE KEY by_code COMPONENTS code = 'P4'
    DELETE TABLE lt_del_idx WITH TABLE KEY by_code COMPONENTS code = 'P4'.

    out->write( |min={ ls_min-code }:{ lv_tabix1 } p3={ ls_p3-price } mut={ lt_p[ 3 ]-price }| ).
    out->write( |expr={ lv_idx_250 }/{ lv_code_expr } dedup={ lines( lt_dedup ) }:{ lt_dedup[ 1 ]-code },{ lt_dedup[ 2 ]-code }| ).
    out->write( |after_del={ lines( lt_del_idx ) }:{ lt_del_idx[ 1 ]-code },{ lt_del_idx[ 2 ]-code }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_adt("zcl_sec_keys.clas.abap", code);
        assert!(
            !ws.has_errors(),
            "unexpected HIR errors: {:?}",
            ws.diagnostics
        );
        assert!(
            res.runtime_error.is_none(),
            "runtime error: {:?}",
            res.runtime_error
        );
        let plain = res.console.plain_text();
        let lines: Vec<&str> = plain.lines().collect();
        assert_eq!(lines[0], "min=P2:1 p3=200 mut=250");
        assert_eq!(lines[1], "expr=2/400 dedup=2:P1,P2");
        assert_eq!(lines[2], "after_del=2:P1,P3");
    }

    #[test]
    fn task03_append_constraints_on_sorted_and_hashed_tables() {
        let code = r#"
CLASS zcl_append_chk DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_append_chk IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lt_hash TYPE HASHED TABLE OF i WITH UNIQUE KEY table_line.
    DATA lt_sort TYPE SORTED TABLE OF i WITH UNIQUE KEY table_line.
    DATA lt_snu  TYPE SORTED TABLE OF i WITH NON-UNIQUE KEY table_line.

    DATA(lv_hash_err) = abap_false.
    TRY.
        APPEND 1 TO lt_hash.
      CATCH cx_sy_itab_dyn_loop.
        lv_hash_err = abap_true.
    ENDTRY.

    " Ascending APPEND on SORTED UNIQUE succeeds
    APPEND 10 TO lt_sort.
    APPEND 20 TO lt_sort.

    " Duplicate key on SORTED UNIQUE raises CX_SY_ITAB_DUPLICATE_KEY
    DATA(lv_dup_err) = abap_false.
    TRY.
        APPEND 20 TO lt_sort.
      CATCH cx_sy_itab_duplicate_key.
        lv_dup_err = abap_true.
    ENDTRY.

    " Out-of-order key on SORTED raises CX_SY_ITAB_DYN_LOOP (via statement path too!)
    DATA(lv_order_err) = abap_false.
    TRY.
        APPEND 5 TO lt_sort ASSIGNING FIELD-SYMBOL(<fs>).
      CATCH cx_sy_itab_dyn_loop.
        lv_order_err = abap_true.
    ENDTRY.

    " Equal key on SORTED NON-UNIQUE succeeds
    APPEND 10 TO lt_snu.
    APPEND 10 TO lt_snu.

    out->write( |hash={ lv_hash_err } dup={ lv_dup_err } ord={ lv_order_err } sort_len={ lines( lt_sort ) } snu_len={ lines( lt_snu ) }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_adt("zcl_append_chk.clas.abap", code);
        assert!(
            !ws.has_errors(),
            "unexpected HIR errors: {:?}",
            ws.diagnostics
        );
        assert!(
            res.runtime_error.is_none(),
            "runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "hash=X dup=X ord=X sort_len=2 snu_len=2"
        );
    }

    #[test]
    fn task04_data_reference_cast_valid_and_incompatible() {
        let code = r#"
CLASS zcl_dref_cast DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_dref_cast IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_pair,
             a TYPE i,
             b TYPE string,
           END OF ty_pair.
    TYPES ty_ref_i TYPE REF TO i.
    TYPES tt_nums TYPE STANDARD TABLE OF i WITH EMPTY KEY.

    DATA lr_data TYPE REF TO data.
    lr_data = NEW i( 42 ).

    " Valid downcast to primitive i & via REF TO typedef
    DATA(lr_i) = CAST i( lr_data ).
    DATA(lr_i2) = CAST ty_ref_i( lr_data ).
    " Upcast back to data
    DATA(lr_up) = CAST data( lr_i ).

    " Invalid downcast i -> string raises CX_SY_MOVE_CAST_ERROR
    DATA(lv_bad_str) = abap_false.
    TRY.
        DATA(lr_s) = CAST string( lr_data ).
      CATCH cx_sy_move_cast_error.
        lv_bad_str = abap_true.
    ENDTRY.

    " Invalid ?= downcast raises CX_SY_MOVE_CAST_ERROR
    DATA lr_str_var TYPE REF TO string.
    DATA(lv_bad_qeq) = abap_false.
    TRY.
        lr_str_var ?= lr_data.
      CATCH cx_sy_move_cast_error.
        lv_bad_qeq = abap_true.
    ENDTRY.

    " Struct & table DataRef CAST
    DATA lr_st_data TYPE REF TO data.
    lr_st_data = NEW ty_pair( a = 9 b = 'ok' ).
    DATA(lr_st) = CAST ty_pair( lr_st_data ).

    DATA lr_tab_data TYPE REF TO data.
    lr_tab_data = NEW tt_nums( ( 1 ) ( 2 ) ( 3 ) ).
    DATA(lr_tab) = CAST tt_nums( lr_tab_data ).

    " Unbound DataRef cast succeeds and stays unbound
    DATA lr_null TYPE REF TO data.
    DATA(lr_null_i) = CAST i( lr_null ).
    DATA(lv_null_unbound) = xsdbool( lr_null_i IS NOT BOUND ).

    out->write( |i={ lr_i->* }/{ lr_i2->* } up={ xsdbool( lr_up IS BOUND ) } bad={ lv_bad_str }/{ lv_bad_qeq } st={ lr_st->a }:{ lr_st->b } tab={ lines( lr_tab->* ) } null={ lv_null_unbound }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_adt("zcl_dref_cast.clas.abap", code);
        assert!(
            !ws.has_errors(),
            "unexpected HIR errors: {:?}",
            ws.diagnostics
        );
        assert!(
            res.runtime_error.is_none(),
            "runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "i=42/42 up=X bad=X/X st=9:ok tab=3 null=X"
        );
    }

    #[test]
    fn task05_multi_token_default_exprs_in_methods_and_events() {
        let code = r#"
CLASS zcl_def_expr DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    CONSTANTS c_tag TYPE string VALUE 'CONST_OK'.
    EVENTS ev_notify EXPORTING VALUE(iv_code) TYPE i DEFAULT -99
                               VALUE(iv_tag)  TYPE string DEFAULT zcl_def_expr=>c_tag.
    METHODS calc
      IMPORTING
        iv_neg   TYPE i DEFAULT -1
        iv_const TYPE string DEFAULT zcl_def_expr=>c_tag
        iv_flag  TYPE abap_bool DEFAULT abap_true
        iv_typed TYPE string DEFAULT string`abc`
        iv_lit   TYPE string DEFAULT 'hello'
        VALUE(iv_sum) TYPE i DEFAULT 10 + 5
      RETURNING VALUE(rv_res) TYPE string.
ENDCLASS.
CLASS zcl_def_expr IMPLEMENTATION.
  METHOD calc.
    rv_res = |{ iv_neg }/{ iv_const }/{ iv_flag }/{ iv_typed }/{ iv_lit }/{ iv_sum }|.
  ENDMETHOD.
  METHOD if_oo_adt_classrun~main.
    out->write( calc( ) ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_adt("zcl_def_expr.clas.abap", code);
        assert!(
            !ws.has_errors(),
            "unexpected HIR errors: {:?}",
            ws.diagnostics
        );
        assert!(
            res.runtime_error.is_none(),
            "runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "-1/CONST_OK/X/abc/hello/15");
    }

    #[test]
    fn task06_string_template_formatting_options_and_unknown_option_diagnostic() {
        let valid_code = r#"
CLASS zcl_tpl_opts DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_tpl_opts IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lv_n TYPE p LENGTH 8 DECIMALS 3 VALUE '12.345'.
    DATA lv_z TYPE i VALUE 0.
    DATA lv_id TYPE n LENGTH 6 VALUE '000042'.
    DATA lv_s TYPE string VALUE '7'.
    DATA(lv_out) = |{ lv_n DECIMALS = 2 SIGN = LEFTPLUS }/{ lv_z ZERO = NO }/{ lv_id ALPHA = OUT }/{ lv_s WIDTH = 4 ALPHA = IN }|.
    out->write( lv_out ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws_ok, res_ok) = run_adt("zcl_tpl_opts.clas.abap", valid_code);
        assert!(
            ws_ok
                .diagnostics
                .iter()
                .all(|d| d.code != "TEMPLATE_UNKNOWN_FORMAT_OPTION"),
            "valid options should not trigger unknown diagnostic: {:?}",
            ws_ok.diagnostics
        );
        assert!(
            res_ok.runtime_error.is_none(),
            "runtime error: {:?}",
            res_ok.runtime_error
        );
        assert_eq!(res_ok.console.plain_text(), "+12.35//42/0007");

        let bad_code = r#"
CLASS zcl_tpl_bad DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_tpl_bad IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lv_x TYPE i VALUE 5.
    out->write( |{ lv_x FOOBAR = 123 }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws_bad, _) = run_adt("zcl_tpl_bad.clas.abap", bad_code);
        let unknown_diags: Vec<_> = ws_bad
            .diagnostics
            .iter()
            .filter(|d| d.code == "TEMPLATE_UNKNOWN_FORMAT_OPTION")
            .collect();
        assert_eq!(
            unknown_diags.len(),
            1,
            "expected 1 unknown template option diagnostic, got: {:?}",
            ws_bad.diagnostics
        );
        assert!(unknown_diags[0].message.contains("FOOBAR"));
    }

    #[test]
    fn task07_generic_types_fidelity_static_check_and_runtime_compat() {
        // 1. Runtime `IS COMPATIBLE WITH` distinguishes NUMERIC vs CLIKE vs CSEQUENCE vs XSEQUENCE vs table kinds
        let ok_code = r#"
CLASS zcl_gen_ok DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    METHODS take_num IMPORTING iv_n TYPE numeric RETURNING VALUE(rv) TYPE i.
    METHODS take_str IMPORTING iv_s TYPE clike RETURNING VALUE(rv) TYPE string.
    METHODS take_idx IMPORTING it_t TYPE index table RETURNING VALUE(rv) TYPE i.
ENDCLASS.
CLASS zcl_gen_ok IMPLEMENTATION.
  METHOD take_num.
    rv = iv_n + 1.
  ENDMETHOD.
  METHOD take_str.
    rv = iv_s.
  ENDMETHOD.
  METHOD take_idx.
    rv = lines( it_t ).
  ENDMETHOD.
  METHOD if_oo_adt_classrun~main.
    DATA lv_i TYPE i VALUE 10.
    DATA lv_s TYPE string VALUE 'abc'.
    DATA lv_d TYPE d VALUE '20260501'.
    DATA lv_x TYPE xstring VALUE '0A0B'.
    DATA lt_std TYPE STANDARD TABLE OF i WITH EMPTY KEY.
    DATA lt_hash TYPE HASHED TABLE OF i WITH UNIQUE KEY table_line.
    APPEND 1 TO lt_std.

    DATA(b1) = xsdbool( lv_i IS COMPATIBLE WITH numeric ).
    DATA(b2) = xsdbool( lv_i IS COMPATIBLE WITH clike ).
    DATA(b3) = xsdbool( lv_d IS COMPATIBLE WITH clike ).
    DATA(b4) = xsdbool( lv_d IS COMPATIBLE WITH csequence ).
    DATA(b5) = xsdbool( lv_x IS COMPATIBLE WITH xsequence ).
    DATA(b6) = xsdbool( lt_std IS COMPATIBLE WITH index table ).
    DATA(b7) = xsdbool( lt_hash IS COMPATIBLE WITH index table ).
    DATA(b8) = xsdbool( lt_hash IS COMPATIBLE WITH any table ).

    out->write( |{ b1 },{ b2 },{ b3 },{ b4 },{ b5 },{ b6 },{ b7 },{ b8 }:{ take_num( lv_i ) }:{ take_str( lv_s ) }:{ take_idx( lt_std ) }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws_ok, res_ok) = run_adt("zcl_gen_ok.clas.abap", ok_code);
        assert!(
            !ws_ok.has_errors(),
            "unexpected HIR errors: {:?}",
            ws_ok.diagnostics
        );
        assert!(
            res_ok.runtime_error.is_none(),
            "runtime error: {:?}",
            res_ok.runtime_error
        );
        assert_eq!(res_ok.console.plain_text(), "X,,X,,X,X,,X:11:abc:1");

        // 2. Static visibility checker catches passing string to `TYPE numeric` and int to `TYPE clike`
        let bad_code = r#"
CLASS zcl_gen_bad DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    METHODS take_num IMPORTING iv_n TYPE numeric.
    METHODS take_str IMPORTING iv_s TYPE clike.
ENDCLASS.
CLASS zcl_gen_bad IMPLEMENTATION.
  METHOD take_num.
  ENDMETHOD.
  METHOD take_str.
  ENDMETHOD.
  METHOD if_oo_adt_classrun~main.
    take_num( 'not_a_number' ).
    take_str( 42 ).
  ENDMETHOD.
ENDCLASS.
"#;
        let ws_bad = lower_workspace(&[SourceFileInput {
            name: "zcl_gen_bad.clas.abap".into(),
            content: bad_code.into(),
        }]);
        let mismatches: Vec<_> = ws_bad
            .diagnostics
            .iter()
            .filter(|d| d.code == "SEMANTIC_TYPE_MISMATCH")
            .collect();
        assert_eq!(
            mismatches.len(),
            2,
            "expected 2 SEMANTIC_TYPE_MISMATCH diagnostics, got: {:?}",
            ws_bad.diagnostics
        );
    }

    #[test]
    fn task08_commit_work_and_rollback_work_dml_transactions() {
        let code = r#"
CLASS zcl_tx_dml DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_tx_dml IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. Insert + Rollback reverts DB to initial seeded state
    DATA(ls_c1) = VALUE /dmo/carrier( carrier_id = 'Z1' name = 'Temp Air' currency_code = 'USD' ).
    INSERT /dmo/carrier FROM @ls_c1.
    SELECT SINGLE name FROM /dmo/carrier WHERE carrier_id = 'Z1' INTO @DATA(lv_before_rb).
    ROLLBACK WORK.
    DATA(lv_rb_subrc) = sy-subrc.
    SELECT SINGLE name FROM /dmo/carrier WHERE carrier_id = 'Z1' INTO @DATA(lv_after_rb).
    DATA(lv_gone_subrc) = sy-subrc.

    " 2. Insert + Commit persists snapshot; subsequent Delete + Rollback restores committed row!
    DATA(ls_c2) = VALUE /dmo/carrier( carrier_id = 'Z2' name = 'Committed Air' currency_code = 'EUR' ).
    INSERT /dmo/carrier FROM @ls_c2.
    COMMIT WORK.
    DATA(lv_cm_subrc) = sy-subrc.
    DELETE FROM /dmo/carrier WHERE carrier_id = 'Z2'.
    ROLLBACK WORK.
    SELECT SINGLE name FROM /dmo/carrier WHERE carrier_id = 'Z2' INTO @DATA(lv_restored).

    out->write( |before={ lv_before_rb } rb={ lv_rb_subrc } gone={ lv_gone_subrc } cm={ lv_cm_subrc } restored={ lv_restored }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_adt("zcl_tx_dml.clas.abap", code);
        assert!(
            !ws.has_errors(),
            "unexpected HIR errors: {:?}",
            ws.diagnostics
        );
        assert!(
            res.runtime_error.is_none(),
            "runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "before=Temp Air rb=0 gone=4 cm=0 restored=Committed Air"
        );
    }

    #[test]
    fn task10_pcre_enhancements_end_to_end_in_abap() {
        let code = r#"
CLASS zcl_pcre_ext DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_pcre_ext IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " Positive & negative lookahead
    DATA(lv_la_pos) = match( val = 'xxfoobar' pcre = 'foo(?=bar)' ).
    DATA(lv_la_neg) = match( val = 'foobar foobaz' pcre = 'foo(?!bar)' ).
    " Backreference \1
    DATA(lv_br) = match( val = 'a-b c-c d-e' pcre = '(\w+)-\1' ).
    " Named capture group + replacement
    DATA(lv_rep) = replace( val = 'key=123' pcre = '(?<k>[a-z]+)=(?<v>\d+)' with = '${v}:${k}' occ = 0 ).
    " Scoped inline flag (?i:...)
    DATA(lv_i1) = xsdbool( matches( val = 'ABAPCloud' pcre = '(?i:abap)Cloud' ) ).
    DATA(lv_i2) = xsdbool( matches( val = 'ABAPCLOUD' pcre = '(?i:abap)Cloud' ) ).

    out->write( |{ lv_la_pos }/{ lv_la_neg }/{ lv_br }/{ lv_rep }/{ lv_i1 }/{ lv_i2 }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_adt("zcl_pcre_ext.clas.abap", code);
        assert!(
            !ws.has_errors(),
            "unexpected HIR errors: {:?}",
            ws.diagnostics
        );
        assert!(
            res.runtime_error.is_none(),
            "runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "foo/foo/c-c/123:key/X/");
    }

    #[test]
    fn task11_unknown_unit_assert_and_ui2_json_methods_raise_illegal_method() {
        let code = r#"
CLASS zcl_bad_stdlib DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_bad_stdlib IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA(lv_u_err) = ``.
    TRY.
        cl_abap_unit_assert=>assert_nonexistent( act = 1 ).
      CATCH cx_sy_dyn_call_illegal_method INTO DATA(lx1).
        lv_u_err = lx1->get_text( ).
    ENDTRY.

    DATA(lv_j_err) = ``.
    TRY.
        /ui2/cl_json=>bogus_method( data = 1 ).
      CATCH cx_sy_dyn_call_illegal_method INTO DATA(lx2).
        lv_j_err = lx2->get_text( ).
    ENDTRY.

    out->write( |u={ lv_u_err }| ).
    out->write( |j={ lv_j_err }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_adt("zcl_bad_stdlib.clas.abap", code);
        assert!(
            !ws.has_errors(),
            "unexpected HIR errors: {:?}",
            ws.diagnostics
        );
        assert!(
            res.runtime_error.is_none(),
            "runtime error: {:?}",
            res.runtime_error
        );
        let text = res.console.plain_text();
        assert!(text.contains("ASSERT_NONEXISTENT"), "got: {text}");
        assert!(text.contains("BOGUS_METHOD"), "got: {text}");
    }
}
