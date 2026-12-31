import { EditorState, RangeSet, StateEffect, StateField } from "@codemirror/state";
import {
  Decoration,
  EditorView,
  GutterMarker,
  gutter,
  hoverTooltip,
  keymap,
  lineNumbers,
  highlightActiveLine,
  highlightActiveLineGutter,
  drawSelection,
} from "@codemirror/view";
import {
  defaultKeymap,
  history,
  historyKeymap,
  indentWithTab,
} from "@codemirror/commands";
import {
  autocompletion,
  closeBrackets,
  closeBracketsKeymap,
  completionKeymap,
  snippetCompletion,
  startCompletion,
} from "@codemirror/autocomplete";
import { bracketMatching } from "@codemirror/language";
import { linter, lintGutter } from "@codemirror/lint";
import { searchKeymap } from "@codemirror/search";

const SAMPLES = {
  rap_fullstack: {
    label: "1. Full-Stack Managed RAP BO: CDS + BDEF + Behavior Pool + EML",
    files: [
      {
        name: "zi_rap_travel.ddls.asddls",
        content: `// Tab 1: Root CDS View Entity on /DMO/TRAVEL
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Managed RAP Travel BO'
define root view entity ZI_RAP_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      customer_id    as CustomerId,
      begin_date     as BeginDate,
      end_date       as EndDate,
      total_price    as TotalPrice,
      currency_code  as CurrencyCode,
      description    as Description,
      overall_status as OverallStatus
}
`,
      },
      {
        name: "zi_rap_travel.bdef.asbdef",
        content: `// Tab 2: RAP Behavior Definition (Managed Numbering, Action, Determination & Validation)
managed implementation in class zbp_i_rap_travel unique;
strict ( 2 );

define behavior for ZI_RAP_Travel alias Travel
persistent table /dmo/travel
lock master
authorization master ( instance )
{
  create;
  update;
  delete;

  field ( readonly, numbering : managed ) TravelId;

  action acceptTravel result [1] $self;

  determination setInitialStatus on modify { create; }
  validation validateDates on save { create; update; field BeginDate, EndDate; }

  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    CustomerId    = customer_id;
    BeginDate     = begin_date;
    EndDate       = end_date;
    TotalPrice    = total_price;
    CurrencyCode  = currency_code;
    Description   = description;
    OverallStatus = overall_status;
  }
}
`,
      },
      {
        name: "zbp_i_rap_travel.clas.abap",
        content: `* Tab 3: RAP Behavior Pool — hover 'keys', 'result', 'failed', or 'reported' to see derived RAP types!
CLASS lhc_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS acceptTravel FOR MODIFY
      IMPORTING keys FOR ACTION Travel~acceptTravel
      RESULT result.

    METHODS setInitialStatus FOR DETERMINE ON MODIFY
      IMPORTING keys FOR Travel~setInitialStatus.

    METHODS validateDates FOR VALIDATE ON SAVE
      IMPORTING keys FOR Travel~validateDates.
ENDCLASS.

CLASS lhc_travel IMPLEMENTATION.
  METHOD setInitialStatus.
    READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      FIELDS ( OverallStatus ) WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_travels).

    MODIFY ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR t IN lt_travels WHERE ( OverallStatus IS INITIAL )
                    ( %tky = t-%tky OverallStatus = 'O' ) ).
  ENDMETHOD.

  METHOD acceptTravel.
    MODIFY ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR k IN keys ( %tky = k-%tky OverallStatus = 'A' ) ).

    READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_updated).

    result = VALUE #( FOR t IN lt_updated ( %tky = t-%tky %param = t ) ).
  ENDMETHOD.

  METHOD validateDates.
    READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      FIELDS ( BeginDate EndDate ) WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_travels).

    LOOP AT lt_travels INTO FINAL(ls_travel).
      IF ls_travel-EndDate < ls_travel-BeginDate.
        APPEND VALUE #( %tky = ls_travel-%tky ) TO failed-travel.
        APPEND VALUE #(
          %tky = ls_travel-%tky
          %msg = new_message_with_text( text = \`EndDate must not precede BeginDate\` )
        ) TO reported-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
`,
      },
      {
        name: "zcl_rap_eml_demo.clas.abap",
        content: `CLASS zcl_rap_eml_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_rap_eml_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. Create a new Travel via EML (managed auto-numbering + setInitialStatus -> 'O')
    MODIFY ENTITIES OF ZI_RAP_Travel
      ENTITY Travel
      CREATE FIELDS ( AgencyId CustomerId BeginDate EndDate TotalPrice CurrencyCode Description )
      WITH VALUE #( (
        %cid         = 'NEW_TRIP'
        AgencyId     = '070001'
        CustomerId   = '000001'
        BeginDate    = '20270601'
        EndDate      = '20270610'
        TotalPrice   = '1850.00'
        CurrencyCode = 'EUR'
        Description  = \`SAP Devtoberfest RAP Live Demo\`
      ) )
      MAPPED FINAL(ls_mapped).

    FINAL(lv_id) = ls_mapped-travel[ 1 ]-TravelId.

    READ ENTITIES OF ZI_RAP_Travel
      ENTITY Travel FIELDS ( TravelId OverallStatus Description )
      WITH VALUE #( ( TravelId = lv_id ) )
      RESULT FINAL(lt_in_buffer).
    out->write( data = lt_in_buffer name = '1. Transactional Buffer after CREATE + Determination (Status = O)' ).

    " 2. Execute RAP Action 'acceptTravel' -> flips Status to 'A'
    MODIFY ENTITIES OF ZI_RAP_Travel
      ENTITY Travel
      EXECUTE acceptTravel
      FROM VALUE #( ( TravelId = lv_id ) )
      RESULT FINAL(lt_act_res).
    out->write( |2. Action acceptTravel result status: { lt_act_res[ 1 ]-%param-OverallStatus }| ).

    " 3. Trigger RAP Save Sequence (runs validateDates -> persists via mapping to /dmo/travel!)
    COMMIT ENTITIES RESPONSE OF ZI_RAP_Travel FAILED FINAL(ls_failed).

    SELECT FROM /dmo/travel
      FIELDS travel_id, customer_id, total_price, overall_status, description
      WHERE travel_id = @lv_id
      INTO TABLE @FINAL(lt_persisted).
    out->write( data = lt_persisted name = '3. Persisted in /DMO/TRAVEL after COMMIT ENTITIES' ).
  ENDMETHOD.
ENDCLASS.
`,
      },
    ],
  },
  cds_and_abap: {
    label: "2. Multi-File: CDS View Entity + Association + ABAP SQL (F8 / F9)",
    files: [
      {
        name: "zi_accepted_travel.ddls.asddls",
        content: `// Tab 1: ABAP CDS View Entity over pre-seeded /DMO/TRAVEL + _Customer association
// Press F8 to preview this CDS View directly, or switch to Tab 2 and press F9!
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Accepted Travels with Customer Details'
define view entity ZI_Accepted_Travel
  as select from /dmo/travel as Travel
  association [0..1] to /dmo/customer as _Customer
    on $projection.CustomerId = _Customer.customer_id
{
  key Travel.travel_id     as TravelId,
      Travel.customer_id   as CustomerId,
      _Customer.first_name as FirstName,
      _Customer.last_name  as LastName,
      _Customer.city       as City,
      Travel.total_price   as TotalPrice,
      Travel.currency_code as CurrencyCode,
      Travel.description   as Description
}
where Travel.overall_status = 'A'
`,
      },
      {
        name: "zcl_travel_report.clas.abap",
        content: `CLASS zcl_travel_report DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_travel_report IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lv_currency) = 'EUR'.

    SELECT FROM ZI_Accepted_Travel
      FIELDS TravelId, LastName, City, TotalPrice, Description
      WHERE CurrencyCode = @lv_currency
      ORDER BY TotalPrice DESCENDING
      INTO TABLE @FINAL(lt_eur_travels).

    out->write( data = lt_eur_travels name = 'Accepted EUR Travels (from CDS View ZI_Accepted_Travel)' ).
    out->write( |Rows selected: { sy-dbcnt }| ).
  ENDMETHOD.
ENDCLASS.
`,
      },
    ],
  },
  abap_sql_joins: {
    label: "3. ABAP SQL on /DMO/FLIGHT: INNER JOIN, GROUP BY & HAVING",
    files: [
      {
        name: "sql_analytics.abap",
        content: `* Query pre-seeded /DMO/FLIGHT + /DMO/CARRIER directly in WebAssembly!
SELECT FROM /dmo/flight AS f
  INNER JOIN /dmo/carrier AS c ON f~carrier_id = c~carrier_id
  FIELDS c~carrier_id   AS id,
         c~name         AS airline,
         COUNT( * )     AS flights,
         SUM( f~price ) AS total_fare,
         AVG( f~price ) AS avg_fare
  GROUP BY c~carrier_id, c~name
  HAVING COUNT( * ) >= 1
  ORDER BY total_fare DESCENDING
  INTO TABLE @FINAL(lt_airline_kpis).

out->write( data = lt_airline_kpis name = 'Airline Revenue KPIs (/DMO/FLIGHT)' ).
`,
      },
    ],
  },
  hybrid_itab_sql: {
    label: "4. Hybrid ABAP Cloud SQL: Joining @lt_itab with /DMO/CARRIER",
    files: [
      {
        name: "hybrid_itab_join.abap",
        content: `* Modern ABAP Cloud: SELECT can join an in-memory internal table (@lt_tiers)
* directly with database tables (/dmo/carrier & /dmo/flight) — zero SQLite mismatch!
TYPES: BEGIN OF ty_alliance,
         carr TYPE c LENGTH 3,
         tier TYPE string,
       END OF ty_alliance.
TYPES ty_alliances TYPE STANDARD TABLE OF ty_alliance WITH EMPTY KEY.

FINAL(lt_tiers) = VALUE ty_alliances(
  ( carr = 'LH' tier = \`Star Alliance Senator\` )
  ( carr = 'SQ' tier = \`KrisFlyer Solitaire\` )
  ( carr = 'BA' tier = \`Oneworld Emerald\` )
).

SELECT FROM @lt_tiers AS t
  INNER JOIN /dmo/carrier AS c ON t~carr = c~carrier_id
  FIELDS c~carrier_id, c~name AS airline, c~currency_code, t~tier
  ORDER BY c~carrier_id ASCENDING
  INTO TABLE @FINAL(lt_partner_carriers).

out->write( data = lt_partner_carriers name = 'In-Memory @lt_tiers Joined with /DMO/CARRIER' ).
`,
      },
    ],
  },
  scratchpad: {
    label: "5. Scratchpad Quickstart (Zero Boilerplate + Hover & Completion)",
    files: [
      {
        name: "scratchpad.abap",
        content: `* Scratchpad Mode: try hovering 'lt_flights' or typing 'out->' or 'sy-'!
FINAL(lv_release) = 2026.
FINAL(lv_msg)     = |Hello ABAP Cloud { lv_release } — running in Rust + WebAssembly!|.
out->write( lv_msg ).

TYPES: BEGIN OF ty_flight,
         carrid TYPE c LENGTH 3,
         connid TYPE n LENGTH 4,
         price  TYPE p LENGTH 8 DECIMALS 2,
       END OF ty_flight.
TYPES ty_flights TYPE STANDARD TABLE OF ty_flight WITH EMPTY KEY.

FINAL(lt_flights) = VALUE ty_flights(
  ( carrid = 'LH' connid = 400 price = '849.50' )
  ( carrid = 'SQ' connid = 26  price = '1290.00' )
  ( carrid = 'UA' connid = 901 price = '675.25' )
).

out->write( data = lt_flights name = 'Flights' ).
`,
      },
    ],
  },
  constructors: {
    label: "6. VALUE / REDUCE / FILTER / COND Constructor Expressions",
    files: [
      {
        name: "zcl_functional_demo.clas.abap",
        content: `CLASS zcl_functional_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_functional_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_booking,
             carrier TYPE c LENGTH 3,
             seats   TYPE i,
             amount  TYPE p LENGTH 10 DECIMALS 2,
           END OF ty_booking.
    TYPES ty_bookings TYPE STANDARD TABLE OF ty_booking WITH EMPTY KEY.

    FINAL(lt_all) = VALUE ty_bookings(
      ( carrier = 'LH' seats = 2  amount = '920.00' )
      ( carrier = 'AA' seats = 1  amount = '410.50' )
      ( carrier = 'LH' seats = 4  amount = '1840.00' )
      ( carrier = 'SQ' seats = 2  amount = '2450.75' )
    ).

    FINAL(lt_premium) = VALUE ty_bookings(
      FOR b IN lt_all WHERE ( amount >= 900 )
      ( carrier = b-carrier seats = b-seats amount = b-amount )
    ).

    FINAL(lv_total) = REDUCE i(
      INIT sum = 0
      FOR row IN lt_premium
      NEXT sum = sum + row-amount
    ).

    out->write( data = lt_premium name = 'Premium Bookings (>= 900)' ).
    out->write( |Rounded Premium Revenue: { lv_total } EUR| ).
  ENDMETHOD.
ENDCLASS.
`,
      },
    ],
  },
  oo_exceptions: {
    label: "7. OO Polymorphism & TRY / CATCH / CLEANUP",
    files: [
      {
        name: "oo_demo.abap",
        content: `CLASS lcx_limit_exceeded DEFINITION INHERITING FROM cx_static_check.
  PUBLIC SECTION.
    METHODS constructor IMPORTING msg TYPE string.
    METHODS get_text REDEFINITION.
  PRIVATE SECTION.
    DATA mv_msg TYPE string.
ENDCLASS.

CLASS lcx_limit_exceeded IMPLEMENTATION.
  METHOD constructor.
    mv_msg = msg.
  ENDMETHOD.
  METHOD get_text.
    result = mv_msg.
  ENDMETHOD.
ENDCLASS.

INTERFACE lif_validator.
  METHODS validate IMPORTING amount TYPE i RAISING lcx_limit_exceeded.
ENDINTERFACE.

CLASS lcl_budget_guard DEFINITION.
  PUBLIC SECTION.
    INTERFACES lif_validator.
ENDCLASS.

CLASS lcl_budget_guard IMPLEMENTATION.
  METHOD lif_validator~validate.
    IF amount > 1000.
      RAISE EXCEPTION NEW lcx_limit_exceeded( msg = |Amount { amount } exceeds 1000 EUR limit| ).
    ENDIF.
  ENDMETHOD.
ENDCLASS.

DATA lo_guard TYPE REF TO lif_validator.
lo_guard = NEW lcl_budget_guard( ).
DATA lv_trace TYPE string.

TRY.
    TRY.
        lo_guard->validate( 2500 ).
      CLEANUP.
        lv_trace &&= \`[CLEANUP ran on stack unwind] \`.
    ENDTRY.
  CATCH lcx_limit_exceeded INTO DATA(lx).
    lv_trace &&= lx->get_text( ).
ENDTRY.

out->write( lv_trace ).
`,
      },
    ],
  },
  unit_tests: {
    label: "8. ABAP Unit (FOR TESTING + cl_abap_unit_assert)",
    files: [
      {
        name: "zcl_tax_calc.clas.abap",
        content: `CLASS lcl_tax DEFINITION.
  PUBLIC SECTION.
    TYPES ty_money TYPE p LENGTH 8 DECIMALS 2.
    CLASS-METHODS gross
      IMPORTING net TYPE ty_money
      RETURNING VALUE(rv_gross) TYPE ty_money.
ENDCLASS.

CLASS lcl_tax IMPLEMENTATION.
  METHOD gross.
    rv_gross = net * '1.19'.
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_tax_test DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS test_standard_vat FOR TESTING.
    METHODS test_rounding_half_away FOR TESTING.
ENDCLASS.

CLASS ltcl_tax_test IMPLEMENTATION.
  METHOD test_standard_vat.
    cl_abap_unit_assert=>assert_equals(
      act = lcl_tax=>gross( '100.00' )
      exp = '119.00' ).
  ENDMETHOD.

  METHOD test_rounding_half_away.
    cl_abap_unit_assert=>assert_equals(
      act = lcl_tax=>gross( '19.95' )
      exp = '23.74' ).
  ENDMETHOD.
ENDCLASS.

out->write( |Sample gross(19.95) = { lcl_tax=>gross( '19.95' ) }| ).
`,
      },
    ],
  },
  gatekeeper: {
    label: "9. ABAP Cloud Gatekeeper + Inline Squiggles & Quick Fix",
    files: [
      {
        name: "legacy_r3.abap",
        content: `* Hover the red underlines or click ⚡ Quick Fix below!
REPORT z_legacy_report.
DATA lv_total TYPE i VALUE 10.
ADD 32 TO lv_total.
MOVE lv_total TO DATA(lv_final).
WRITE lv_final.
`,
      },
    ],
  },
};

// ─── WASM Worker Bridge ───────────────────────────────────────────────────────

const MAX_WORKSPACE_FILES = 20;
const MAX_WORKSPACE_BYTES = 256 * 1024; // 256 KiB
const DEFAULT_WORKER_TIMEOUT_MS = 15_000;
const utf8Encoder = typeof TextEncoder === "function" ? new TextEncoder() : null;

let workerTimeoutMs = DEFAULT_WORKER_TIMEOUT_MS;

function measureUtf8Bytes(text) {
  const str = String(text ?? "");
  return utf8Encoder ? utf8Encoder.encode(str).byteLength : str.length;
}

function validateWorkspaceCeiling(files) {
  if (!Array.isArray(files)) return;
  if (files.length > MAX_WORKSPACE_FILES) {
    throw new Error(
      `Workspace exceeds maximum file ceiling (${files.length} files > ${MAX_WORKSPACE_FILES} max).`
    );
  }
  let totalBytes = 0;
  for (const f of files) {
    totalBytes += measureUtf8Bytes(f?.name) + measureUtf8Bytes(f?.content);
    if (totalBytes > MAX_WORKSPACE_BYTES) {
      throw new Error(
        `Workspace exceeds maximum size ceiling (${Math.ceil(totalBytes / 1024)} KiB > ${MAX_WORKSPACE_BYTES / 1024} KiB max).`
      );
    }
  }
}

function setWorkerTimeout(ms) {
  const parsed = Number(ms);
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new Error(`Invalid worker timeout: ${ms}`);
  }
  workerTimeoutMs = parsed;
}

const worker = new Worker("./worker.js", { type: "module" });
let nextReqId = 1;
const pending = new Map();

worker.onmessage = (ev) => {
  const { id, ok, elapsedMs, data, error } = ev.data;
  const cb = pending.get(id);
  if (!cb) return;
  if (cb.timer !== null) clearTimeout(cb.timer);
  pending.delete(id);
  if (ok) cb.resolve({ elapsedMs, data });
  else cb.reject(new Error(error));
};

worker.onerror = (ev) => {
  const msg =
    ev.message ||
    "Failed to start WebAssembly worker (ensure page is served via http://, not file://)";
  for (const [id, cb] of pending.entries()) {
    if (cb.timer !== null) clearTimeout(cb.timer);
    pending.delete(id);
    cb.reject(new Error(msg));
  }
  document.getElementById("output-container").innerHTML =
    `<div class="runtime-err"><b>Worker Error:</b> ${msg}</div>`;
};

function callWorker(action, payload, opts = {}) {
  try {
    if (payload && Array.isArray(payload.files)) {
      validateWorkspaceCeiling(payload.files);
    }
  } catch (err) {
    return Promise.reject(err);
  }

  const timeoutMs =
    opts && opts.timeoutMs !== undefined && opts.timeoutMs !== null
      ? Number(opts.timeoutMs)
      : workerTimeoutMs;

  const id = nextReqId++;
  return new Promise((resolve, reject) => {
    let timer = null;
    if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => {
        if (!pending.has(id)) return;
        pending.delete(id);
        reject(new Error(`WASM worker request '${action}' timed out after ${timeoutMs} ms`));
      }, timeoutMs);
    }
    pending.set(id, { resolve, reject, timer });
    worker.postMessage({ id, action, payload });
  });
}

// ─── Multi-File Workspace State ───────────────────────────────────────────────

const sampleSelect = document.getElementById("sample-select");
const entitySelect = document.getElementById("entity-select");
const previewPickerWrap = document.getElementById("preview-picker-wrap");
const fileTabsEl = document.getElementById("file-tabs");
const modeBadge = document.getElementById("mode-badge");
const perfBadge = document.getElementById("perf-badge");
const diagBar = document.getElementById("diagnostics-bar");
const outputEl = document.getElementById("output-container");

let workspaceFiles = SAMPLES.rap_fullstack.files.map((f) => ({ ...f }));
let activeFileIndex = 3; // Open Tab 4 (`zcl_rap_eml_demo.clas.abap`) initially!
let activeTab = "console"; // "console" | "preview" | "disasm"
let lastRunResult = null;
let lastPreviewResult = null;
let lastDisasm = "";
let editorView = null;
let isSwitchingTab = false;

for (const [key, s] of Object.entries(SAMPLES)) {
  const opt = document.createElement("option");
  opt.value = key;
  opt.textContent = s.label;
  sampleSelect.appendChild(opt);
}

function activeFileObj() {
  return workspaceFiles[activeFileIndex] || workspaceFiles[0];
}

function syncActiveEditorToWorkspace() {
  if (!editorView || isSwitchingTab) return;
  const cur = activeFileObj();
  if (cur) {
    cur.content = editorView.state.doc.toString();
  }
}

function getWorkspacePayloadFiles() {
  syncActiveEditorToWorkspace();
  return workspaceFiles.map((f) => ({ name: f.name, content: f.content }));
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function renderFileTabs() {
  fileTabsEl.innerHTML = "";
  workspaceFiles.forEach((f, idx) => {
    const btn = document.createElement("button");
    btn.className = "tab" + (idx === activeFileIndex ? " active" : "");
    btn.textContent = f.name;
    btn.onclick = () => switchToFileTab(idx);
    fileTabsEl.appendChild(btn);
  });
}

function switchToFileTab(idx) {
  if (idx < 0 || idx >= workspaceFiles.length) return;
  syncActiveEditorToWorkspace();
  activeFileIndex = idx;
  renderFileTabs();
  const f = activeFileObj();
  const isCds = f.name.endsWith(".asddls") || f.name.endsWith(".ddls");
  const isBdef = f.name.endsWith(".asbdef") || f.name.endsWith(".bdef");
  if (isCds) modeBadge.textContent = "Mode: ABAP CDS (DDLS)";
  else if (isBdef) modeBadge.textContent = "Mode: RAP Behavior (BDEF)";

  isSwitchingTab = true;
  editorView.dispatch({
    changes: { from: 0, to: editorView.state.doc.length, insert: f.content },
  });
  isSwitchingTab = false;
  refreshHighlighting(editorView);
  syncEditorBreakpointsAndDebugLine();
}

// ─── 1. CodeMirror 6 WASM Semantic Token Highlighter ──────────────────────────

const setHighlightEffect = StateEffect.define();
const highlightMarksCache = new Map();

function markForKind(kind) {
  let m = highlightMarksCache.get(kind);
  if (!m) {
    m = Decoration.mark({ class: `tok-${kind}` });
    highlightMarksCache.set(kind, m);
  }
  return m;
}

const semanticHighlightField = StateField.define({
  create() {
    return Decoration.none;
  },
  update(deco, tr) {
    deco = deco.map(tr.changes);
    for (const e of tr.effects) {
      if (e.is(setHighlightEffect)) {
        deco = e.value;
      }
    }
    return deco;
  },
  provide: (f) => EditorView.decorations.from(f),
});

let highlightSeq = 0;
async function refreshHighlighting(view) {
  const seq = ++highlightSeq;
  const fileName = activeFileObj().name;
  const content = view.state.doc.toString();
  try {
    const { data } = await callWorker("highlight", { fileName, content });
    if (seq !== highlightSeq) return;
    const docLen = view.state.doc.length;
    const ranges = [];
    for (const sp of data.spans || []) {
      const from = Math.max(0, Math.min(docLen, sp.startUtf16));
      const to = Math.max(from, Math.min(docLen, sp.endUtf16));
      if (from < to) {
        ranges.push(markForKind(sp.kind).range(from, to));
      }
    }
    view.dispatch({
      effects: setHighlightEffect.of(Decoration.set(ranges, true)),
    });
  } catch {
    // Ignore transient highlight cancellation
  }
}

// ─── 2. CodeMirror 6 WASM Context-Aware Autocomplete ──────────────────────────

async function abapCompletionSource(context) {
  const pos = context.pos;
  const line = context.state.doc.lineAt(pos);
  const textBefore = line.text.slice(0, pos - line.from);

  const triggeredBySelector =
    textBefore.endsWith("->") ||
    textBefore.endsWith("=>") ||
    /[A-Za-z0-9_>]-$/.test(textBefore) ||
    textBefore.endsWith("@") ||
    textBefore.endsWith("$") ||
    /\[\s*$/.test(textBefore);

  const wordMatch = context.matchBefore(/[A-Za-z0-9_<>@$#/]+/);
  if (!context.explicit && !triggeredBySelector) {
    if (!wordMatch || wordMatch.to - wordMatch.from < 2) {
      return null;
    }
  }

  const files = getWorkspacePayloadFiles();
  const activeFile = activeFileObj().name;
  const { data } = await callWorker("complete", {
    files,
    activeFile,
    utf16Offset: pos,
  });

  if (!data.items || data.items.length === 0) {
    return null;
  }

  const options = data.items.map((item) => {
    const spec = {
      label: item.label,
      type: item.kind,
      detail: item.detail || undefined,
      info: item.documentation || undefined,
      boost: item.boost || 0,
    };
    return item.snippet ? snippetCompletion(item.snippet, spec) : spec;
  });

  return {
    from: data.fromUtf16,
    to: data.toUtf16,
    options,
    validFor: /^[A-Za-z0-9_<>@$#/]*$/,
  };
}

// ─── 3. CodeMirror 6 WASM Hover Type Inspector ────────────────────────────────

const abapHoverExtension = hoverTooltip(async (_view, pos) => {
  const files = getWorkspacePayloadFiles();
  const activeFile = activeFileObj().name;
  const { data } = await callWorker("hover", {
    files,
    activeFile,
    utf16Offset: pos,
  });
  const h = data?.hover;
  if (!h) return null;

  return {
    pos: h.startUtf16,
    end: h.endUtf16,
    above: true,
    create() {
      const dom = document.createElement("div");
      dom.className = "abap-hover-card";
      let inner = `<div class="abap-hover-cat">${escapeHtml(h.category)}</div>`;
      inner += `<div class="abap-hover-sig">${escapeHtml(h.signature)}</div>`;
      if (h.documentation) {
        inner += `<div class="abap-hover-doc">${escapeHtml(h.documentation)}</div>`;
      }
      if (h.fields && h.fields.length > 0) {
        const rows = h.fields
          .slice(0, 10)
          .map(
            ([fname, ftype]) =>
              `<tr><td>${escapeHtml(fname)}</td><td>${escapeHtml(ftype)}</td></tr>`
          )
          .join("");
        inner += `<table class="abap-hover-fields"><tbody>${rows}</tbody></table>`;
      }
      dom.innerHTML = inner;
      return { dom };
    },
  };
});

// ─── 4. CodeMirror 6 Inline Linter + 1-Click Quick Fix Actions ────────────────

const abapLinterExtension = linter(
  async (view) => {
    const files = getWorkspacePayloadFiles();
    const activeName = activeFileObj().name;
    const { elapsedMs, data } = await callWorker("check", { files });

    const isCds = activeName.endsWith(".asddls") || activeName.endsWith(".ddls");
    const isBdef = activeName.endsWith(".asbdef") || activeName.endsWith(".bdef");
    modeBadge.textContent = isCds
      ? "Mode: ABAP CDS (DDLS)"
      : isBdef
      ? "Mode: RAP Behavior (BDEF)"
      : data.mode === "scratchpad"
      ? "Mode: Scratchpad"
      : "Mode: Strict ADT Class";
    perfBadge.textContent = `Check: ${elapsedMs} ms`;

    const allDiags = data.diagnostics || [];
    renderDiagnosticsBar(allDiags);

    const fileDiags = allDiags.filter((d) => d.loc.file === activeName);
    const docLen = view.state.doc.length;
    return fileDiags.map((d) => {
      const from = Math.max(0, Math.min(docLen, d.loc.startUtf16));
      const to = Math.max(from, Math.min(docLen, Math.max(d.loc.endUtf16, from + 1)));
      const cmDiag = {
        from,
        to,
        severity: d.severity === "warning" ? "warning" : "error",
        message: `[${d.code}] ${d.message}`,
      };
      if (d.quickFix) {
        cmDiag.actions = [
          {
            name: `⚡ ${d.quickFix.title}`,
            apply(v) {
              applyQuickFix(d.quickFix, v);
            },
          },
        ];
      }
      return cmDiag;
    });
  },
  { delay: 140 }
);

function applyQuickFix(fix, view = editorView) {
  if (!view) return;
  const docLen = view.state.doc.length;
  const from = Math.max(0, Math.min(docLen, fix.startUtf16));
  const to = Math.max(from, Math.min(docLen, fix.endUtf16));
  view.dispatch({
    changes: { from, to, insert: fix.replacement },
  });
}

function renderDiagnosticsBar(diags) {
  diagBar.innerHTML = "";
  for (const d of diags) {
    const row = document.createElement("div");
    row.className = "diag-item";
    const msg = document.createElement("span");
    msg.className = "diag-err";
    msg.textContent = `${d.loc.file} L${d.loc.line}:${d.loc.column} [${d.code}] ${d.message}`;
    row.appendChild(msg);

    if (d.quickFix && d.loc.file === activeFileObj().name) {
      const btn = document.createElement("button");
      btn.className = "fix-btn";
      btn.textContent = `⚡ ${d.quickFix.title}`;
      btn.onclick = () => applyQuickFix(d.quickFix);
      row.appendChild(btn);
    }
    diagBar.appendChild(row);
  }
}

// ─── 4b. CodeMirror 6 Breakpoint Gutter + Active Execution Line Highlight ────

const breakpointsByFile = new Map(); // fileName -> Set<1-based lineNumber>
let debugSession = null; // { trace, stepIdx }

const setBreakpointsEffect = StateEffect.define();
const setDebugLineEffect = StateEffect.define(); // 1-based line number or null

class BreakpointDotMarker extends GutterMarker {
  toDOM() {
    const span = document.createElement("span");
    span.className = "cm-bp-dot";
    span.textContent = "●";
    span.title = "Breakpoint";
    return span;
  }
}
const bpMarkerInstance = new BreakpointDotMarker();

const breakpointStateField = StateField.define({
  create() {
    return RangeSet.empty;
  },
  update(set, tr) {
    set = set.map(tr.changes);
    for (const e of tr.effects) {
      if (e.is(setBreakpointsEffect)) {
        set = e.value;
      }
    }
    return set;
  },
});

const breakpointGutterExtension = gutter({
  class: "cm-breakpoint-gutter",
  markers: (view) => view.state.field(breakpointStateField),
  initialSpacer: () => bpMarkerInstance,
  domEventHandlers: {
    mousedown(view, line) {
      const lineNo = view.state.doc.lineAt(line.from).number;
      toggleBreakpoint(activeFileObj().name, lineNo);
      return true;
    },
  },
});

const debugActiveLineDeco = Decoration.line({ class: "cm-debug-active-line" });

const debugActiveLineField = StateField.define({
  create() {
    return Decoration.none;
  },
  update(deco, tr) {
    deco = deco.map(tr.changes);
    for (const e of tr.effects) {
      if (e.is(setDebugLineEffect)) {
        const lineNo = e.value;
        if (lineNo && lineNo >= 1 && lineNo <= tr.state.doc.lines) {
          const linePos = tr.state.doc.line(lineNo).from;
          deco = Decoration.set([debugActiveLineDeco.range(linePos)]);
        } else {
          deco = Decoration.none;
        }
      }
    }
    return deco;
  },
  provide: (f) => EditorView.decorations.from(f),
});

function toggleBreakpoint(fileName, lineNo) {
  let set = breakpointsByFile.get(fileName);
  if (!set) {
    set = new Set();
    breakpointsByFile.set(fileName, set);
  }
  if (set.has(lineNo)) set.delete(lineNo);
  else set.add(lineNo);
  syncEditorBreakpointsAndDebugLine();
}

function syncEditorBreakpointsAndDebugLine() {
  if (!editorView) return;
  const curName = activeFileObj().name;
  const set = breakpointsByFile.get(curName) || new Set();
  const doc = editorView.state.doc;
  const markers = [];
  const sortedLines = [...set].sort((a, b) => a - b);
  for (const ln of sortedLines) {
    if (ln >= 1 && ln <= doc.lines) {
      markers.push(bpMarkerInstance.range(doc.line(ln).from));
    }
  }

  let activeLineNo = null;
  if (debugSession) {
    const curStep = debugSession.trace.steps[debugSession.stepIdx];
    if (curStep && curStep.loc.file === curName) {
      activeLineNo = curStep.loc.line;
    }
  }

  const effects = [
    setBreakpointsEffect.of(RangeSet.of(markers, true)),
    setDebugLineEffect.of(activeLineNo),
  ];
  if (activeLineNo && activeLineNo >= 1 && activeLineNo <= doc.lines) {
    effects.push(
      EditorView.scrollIntoView(doc.line(activeLineNo).from, { y: "center" })
    );
  }
  editorView.dispatch({ effects });
}

// ─── Mount CodeMirror 6 Instance ──────────────────────────────────────────────

editorView = new EditorView({
  state: EditorState.create({
    doc: activeFileObj().content,
    extensions: [
      breakpointStateField,
      breakpointGutterExtension,
      lineNumbers(),
      highlightActiveLineGutter(),
      highlightActiveLine(),
      history(),
      drawSelection(),
      bracketMatching(),
      closeBrackets(),
      lintGutter(),
      semanticHighlightField,
      debugActiveLineField,
      abapLinterExtension,
      abapHoverExtension,
      autocompletion({
        override: [abapCompletionSource],
        activateOnTyping: true,
        defaultKeymap: true,
      }),
      keymap.of([
        {
          key: "F9",
          run: () => {
            runCode(false);
            return true;
          },
        },
        {
          key: "F8",
          run: () => {
            if (debugSession && activeTab === "debug") {
              debugContinue();
            } else {
              runDataPreview();
            }
            return true;
          },
        },
        {
          key: "F5",
          run: () => {
            if (debugSession) {
              debugStepInto();
              return true;
            }
            return false;
          },
        },
        {
          key: "F6",
          run: () => {
            if (debugSession) {
              debugStepOver();
              return true;
            }
            return false;
          },
        },
        {
          key: "F7",
          run: () => {
            if (debugSession) {
              debugStepOut();
              return true;
            }
            return false;
          },
        },
        ...closeBracketsKeymap,
        ...completionKeymap,
        ...defaultKeymap,
        ...historyKeymap,
        ...searchKeymap,
        indentWithTab,
      ]),
      EditorView.updateListener.of((update) => {
        if (update.docChanged) {
          syncActiveEditorToWorkspace();
          refreshHighlighting(update.view);
          const head = update.state.selection.main.head;
          const slice = update.state.sliceDoc(Math.max(0, head - 2), head);
          if (
            slice === "->" ||
            slice === "=>" ||
            /[A-Za-z0-9_>]-$/.test(update.state.sliceDoc(Math.max(0, head - 3), head))
          ) {
            setTimeout(() => startCompletion(update.view), 10);
          }
        }
      }),
    ],
  }),
  parent: document.getElementById("editor-host"),
});

window.__playground = {
  MAX_WORKSPACE_FILES,
  MAX_WORKSPACE_BYTES,
  callWorker,
  setWorkerTimeout,
  validateWorkspaceCeiling,
  getEditorText: () => editorView.state.doc.toString(),
  setWorkspace(files, focusIdx = 0) {
    debugSession = null;
    workspaceFiles = files.map((f) => ({ ...f }));
    activeFileIndex = -1;
    switchToFileTab(Math.min(focusIdx, workspaceFiles.length - 1));
  },
  switchTab: switchToFileTab,
  toggleBreakpoint,
  startDebugSession,
  debugStepInto,
  debugStepOver,
  debugStepOut,
  debugStepBack,
  debugContinue,
  debugStop,
  runDataPreview,
  runCode,
};

// ─── Interactive Time-Travel ABAP Debugger (`/h`) ─────────────────────────────

function isStepAtBreakpoint(step) {
  if (step.isExplicitBreakpoint) return true;
  const bpSet = breakpointsByFile.get(step.loc.file);
  return bpSet ? bpSet.has(step.loc.line) : false;
}

function focusDebuggerOnStep(idx) {
  if (!debugSession || !debugSession.trace.steps.length) return;
  const clamped = Math.max(0, Math.min(debugSession.trace.steps.length - 1, idx));
  debugSession.stepIdx = clamped;
  const step = debugSession.trace.steps[clamped];

  // Auto-switch file tab when execution steps across `.clas.abap` files (e.g. into RAP Behavior Pool)!
  const targetTab = workspaceFiles.findIndex((f) => f.name === step.loc.file);
  if (targetTab >= 0 && targetTab !== activeFileIndex) {
    switchToFileTab(targetTab);
  } else {
    syncEditorBreakpointsAndDebugLine();
  }

  activeTab = "debug";
  syncOutputTabs();
  renderOutput();
}

async function startDebugSession() {
  const files = getWorkspacePayloadFiles();
  const { elapsedMs, data } = await callWorker("debug", {
    files,
    maxFuel: 100000,
    maxTraceSteps: 1200,
  });
  renderDiagnosticsBar(data.diagnostics || []);
  perfBadge.textContent =
    `Debug Trace: ${elapsedMs} ms` +
    (data.trace ? ` · ${data.trace.steps.length} steps` : "");

  if (!data.ok && !data.trace) {
    debugSession = null;
    activeTab = "debug";
    syncOutputTabs();
    outputEl.innerHTML = `<div class="runtime-err">Fix compile errors before starting Debugger (/h).</div>`;
    return;
  }

  const steps = data.trace?.steps || [];
  if (steps.length === 0) {
    debugSession = null;
    activeTab = "debug";
    syncOutputTabs();
    outputEl.innerHTML = `<div style="color:var(--muted)">No executable ABAP statements to debug in this workspace.</div>`;
    return;
  }

  debugSession = { trace: data.trace, stepIdx: 0 };
  const firstBp = steps.findIndex(isStepAtBreakpoint);
  focusDebuggerOnStep(firstBp >= 0 ? firstBp : 0);
}

function debugStepBack() {
  if (!debugSession) return;
  focusDebuggerOnStep(debugSession.stepIdx - 1);
}

function debugStepInto() {
  if (!debugSession) return;
  focusDebuggerOnStep(debugSession.stepIdx + 1);
}

function debugStepOver() {
  if (!debugSession) return;
  const steps = debugSession.trace.steps;
  const curDepth = steps[debugSession.stepIdx].stackDepth;
  for (let i = debugSession.stepIdx + 1; i < steps.length; i++) {
    if (steps[i].stackDepth <= curDepth || isStepAtBreakpoint(steps[i])) {
      focusDebuggerOnStep(i);
      return;
    }
  }
  focusDebuggerOnStep(steps.length - 1);
}

function debugStepOut() {
  if (!debugSession) return;
  const steps = debugSession.trace.steps;
  const curDepth = steps[debugSession.stepIdx].stackDepth;
  for (let i = debugSession.stepIdx + 1; i < steps.length; i++) {
    if (steps[i].stackDepth < curDepth || isStepAtBreakpoint(steps[i])) {
      focusDebuggerOnStep(i);
      return;
    }
  }
  focusDebuggerOnStep(steps.length - 1);
}

function debugContinue() {
  if (!debugSession) return;
  const steps = debugSession.trace.steps;
  for (let i = debugSession.stepIdx + 1; i < steps.length; i++) {
    if (isStepAtBreakpoint(steps[i])) {
      focusDebuggerOnStep(i);
      return;
    }
  }
  focusDebuggerOnStep(steps.length - 1);
}

function debugStop() {
  debugSession = null;
  syncEditorBreakpointsAndDebugLine();
  renderOutput();
}

// ─── Execution, F8 Data Preview, Unit Runner, Expand & Disassembly ───────────

async function runCode(withUnitTests = false) {
  const curName = activeFileObj().name;
  // If user clicks Run while focused on a `.ddls.asddls` file and there is no ABAP runner, run F8 Data Preview!
  const hasAbapFile = workspaceFiles.some((f) => f.name.endsWith(".abap"));
  if ((curName.endsWith(".asddls") || curName.endsWith(".ddls")) && !hasAbapFile) {
    return runDataPreview();
  }

  const files = getWorkspacePayloadFiles();
  const { elapsedMs, data } = await callWorker("run", {
    files,
    runUnitTests: withUnitTests,
    maxFuel: 100000,
  });
  lastRunResult = { elapsedMs, data, withUnitTests };
  perfBadge.textContent =
    `WASM Run: ${elapsedMs} ms` +
    (data.execution ? ` · ${data.execution.fuelUsed} ops` : "");
  renderDiagnosticsBar(data.diagnostics || []);
  activeTab = "console";
  syncOutputTabs();
  renderOutput();
}

async function runDataPreview(explicitEntity = null) {
  const files = getWorkspacePayloadFiles();
  const { elapsedMs, data } = await callWorker("preview", {
    files,
    entityName: explicitEntity,
    maxRows: 100,
  });
  lastPreviewResult = { elapsedMs, data };
  perfBadge.textContent =
    `Data Preview: ${elapsedMs} ms` +
    (data.preview ? ` · ${data.preview.rowCount} rows` : "");
  renderDiagnosticsBar(data.diagnostics || []);

  // Populate Entity dropdown (`ZI_*` CDS views + `/DMO/*` tables)
  if (data.availableEntities) {
    const selected = data.preview?.entityName || explicitEntity || data.availableEntities[0];
    entitySelect.innerHTML = "";
    for (const ent of data.availableEntities) {
      const opt = document.createElement("option");
      opt.value = ent;
      opt.textContent = ent;
      if (ent === selected) opt.selected = true;
      entitySelect.appendChild(opt);
    }
  }

  activeTab = "preview";
  syncOutputTabs();
  renderOutput();
}

async function showDisassembly() {
  const { elapsedMs, data } = await callWorker("disasm", {
    files: getWorkspacePayloadFiles(),
  });
  perfBadge.textContent = `Compile: ${elapsedMs} ms`;
  lastDisasm = data.disassembly || "(No ABAP class/scratchpad instructions to disassemble)";
  activeTab = "disasm";
  syncOutputTabs();
  renderOutput();
}

async function expandToAdt() {
  const cur = activeFileObj();
  if (!cur.name.endsWith(".abap")) return;
  const { data } = await callWorker("expand", {
    snippet: editorView.state.doc.toString(),
    className: "zcl_playground_demo",
  });
  if (data.source) {
    cur.name = "zcl_playground_demo.clas.abap";
    cur.content = data.source;
    switchToFileTab(activeFileIndex);
  }
}

function syncOutputTabs() {
  document.getElementById("tab-console").classList.toggle("active", activeTab === "console");
  document.getElementById("tab-debug").classList.toggle("active", activeTab === "debug");
  document.getElementById("tab-preview").classList.toggle("active", activeTab === "preview");
  document.getElementById("tab-disasm").classList.toggle("active", activeTab === "disasm");
  previewPickerWrap.style.display = activeTab === "preview" ? "flex" : "none";
}

function renderDebugValueHtml(v) {
  if (v.kind === "scalar") {
    return `<div class="dbg-var-val">${escapeHtml(v.value)}</div>`;
  }
  if (v.kind === "struct") {
    const rows = v.fields
      .map(
        ([fk, fv]) =>
          `<tr><th>${escapeHtml(fk)}</th><td>${
            fv.kind === "scalar" ? escapeHtml(fv.value) : escapeHtml(fv.typeLabel)
          }</td></tr>`
      )
      .join("");
    return `<table class="adt-table" style="margin-top:5px;"><tbody>${rows}</tbody></table>`;
  }
  if (v.kind === "table") {
    if (v.rowCount === 0) {
      return `<div class="dbg-var-val" style="color:var(--muted)">[empty table: 0 rows]</div>`;
    }
    const ths = v.columns.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
    const trs = v.rows
      .map((r) => `<tr>${r.map((cell) => `<td>${escapeHtml(cell)}</td>`).join("")}</tr>`)
      .join("");
    return `<table class="adt-table" style="margin-top:5px;"><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table>`;
  }
  if (v.kind === "objRef") {
    if (!v.objectId) {
      return `<div class="dbg-var-val" style="color:var(--muted)">&lt;initial ref&gt;</div>`;
    }
    const attrRows = (v.attrs || [])
      .map(
        ([ak, av]) =>
          `<tr><th>${escapeHtml(ak)}</th><td>${
            av.kind === "scalar" ? escapeHtml(av.value) : escapeHtml(av.typeLabel)
          }</td></tr>`
      )
      .join("");
    return `<div class="dbg-var-val">&lt;obj#${v.objectId}&gt;</div>${
      attrRows ? `<table class="adt-table" style="margin-top:4px;"><tbody>${attrRows}</tbody></table>` : ""
    }`;
  }
  return "";
}

function renderDebuggerPane() {
  if (!debugSession) {
    outputEl.innerHTML = `<div style="color:var(--muted);line-height:1.6;">
      Click the left gutter next to any line number to set a red <b>●</b> breakpoint (even across tabs like <code>zbp_i_rap_travel.clas.abap</code>!), or click <b>🐞 Debug (/h)</b> above to step through execution.
    </div>`;
    return;
  }

  const { trace, stepIdx } = debugSession;
  const total = trace.steps.length;
  const step = trace.steps[stepIdx];
  const atStart = stepIdx === 0;
  const atEnd = stepIdx >= total - 1;

  let html = `
    <div class="dbg-toolbar">
      <span class="dbg-step-pill">Step ${stepIdx + 1} / ${total}</span>
      <button id="dbg-back" ${atStart ? "disabled" : ""} title="Time-travel one statement back">◀ Back</button>
      <button id="dbg-into" ${atEnd ? "disabled" : ""} title="Step Into (F5)">⤵ Into (F5)</button>
      <button id="dbg-over" ${atEnd ? "disabled" : ""} title="Step Over (F6)">↷ Over (F6)</button>
      <button id="dbg-out"  ${atEnd ? "disabled" : ""} title="Step Out (F7)">⤴ Out (F7)</button>
      <button id="dbg-cont" ${atEnd ? "disabled" : ""} title="Continue to next breakpoint (F8)">▶ Continue</button>
      <button id="dbg-stop" title="Stop debugging">⏹ Stop</button>
    </div>

    <div class="dbg-sy-strip">
      <div class="dbg-sy-item"><b>sy-subrc:</b> <span>${step.sy.subrc}</span></div>
      <div class="dbg-sy-item"><b>sy-tabix:</b> <span>${step.sy.tabix}</span></div>
      <div class="dbg-sy-item"><b>sy-index:</b> <span>${step.sy.index}</span></div>
      <div class="dbg-sy-item"><b>sy-dbcnt:</b> <span>${step.sy.dbcnt}</span></div>
      <div class="dbg-sy-item"><b>File:</b> <span>${escapeHtml(step.loc.file)}:${step.loc.line}</span></div>
    </div>
  `;

  // 1. Call Stack
  html += `<div class="dbg-section"><div class="dbg-section-title">Call Stack (${step.stack.length})</div>`;
  step.stack.forEach((fr, i) => {
    html += `<div class="dbg-stack-frame ${i === 0 ? "top" : ""}">
      <b>${escapeHtml(fr.className)}-&gt;${escapeHtml(fr.methodName)}</b>
      <span style="color:var(--muted);float:right;">${escapeHtml(fr.loc.file)}:${fr.loc.line}</span>
    </div>`;
  });
  html += `</div>`;

  // 2. Live RAP Transactional Buffer (when active!)
  if (step.rapBuffer && step.rapBuffer.length > 0) {
    html += `<div class="dbg-section"><div class="dbg-section-title">RAP Transactional Buffer (Uncommitted LUW)</div>`;
    for (const eb of step.rapBuffer) {
      html += `<div class="dbg-var-card">
        <div class="dbg-var-head">
          <span class="dbg-var-name">${escapeHtml(eb.entityName)}</span>
          <span class="dbg-var-type">created: ${eb.createdCount} · updated: ${eb.updatedCount} · deleted: ${eb.deletedCount}</span>
        </div>`;
      if (eb.rows && eb.rows.length > 0) {
        const ths = `<th>Op</th>` + eb.columns.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
        const trs = eb.rows
          .map(
            ([op, vals]) =>
              `<tr><td><b>${escapeHtml(op)}</b></td>${vals
                .map((v) => `<td>${escapeHtml(v)}</td>`)
                .join("")}</tr>`
          )
          .join("");
        html += `<table class="adt-table" style="margin-top:5px;"><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table>`;
      }
      html += `</div>`;
    }
    html += `</div>`;
  }

  // 3. Variables & Internal Tables in Current Frame
  html += `<div class="dbg-section"><div class="dbg-section-title">Variables &amp; Internal Tables (${step.variables.length})</div>`;
  if (step.variables.length === 0) {
    html += `<div style="color:var(--muted);font-size:12px;">(No local variables initialized yet in this frame)</div>`;
  } else {
    for (const [vname, vview] of step.variables) {
      const extraCount = vview.kind === "table" ? ` (${vview.rowCount} rows)` : "";
      html += `<div class="dbg-var-card">
        <div class="dbg-var-head">
          <span class="dbg-var-name">${escapeHtml(vname)}</span>
          <span class="dbg-var-type">${escapeHtml(vview.typeLabel)}${extraCount}</span>
        </div>
        ${renderDebugValueHtml(vview)}
      </div>`;
    }
  }
  html += `</div>`;

  // 4. Console Output Emitted So Far (`0..step.consoleEntryCount`)
  const emittedEntries = (trace.execution.console?.entries || []).slice(0, step.consoleEntryCount);
  if (emittedEntries.length > 0) {
    html += `<div class="dbg-section"><div class="dbg-section-title">Console Output So Far (${emittedEntries.length})</div>`;
    for (const e of emittedEntries) {
      if (e.kind === "text") {
        html += `<div class="console-text" style="margin-bottom:6px;">${escapeHtml(e.text)}</div>`;
      } else {
        html += `<div class="console-text" style="margin-bottom:6px;">[${escapeHtml(e.name || e.kind)} emitted]</div>`;
      }
    }
    html += `</div>`;
  }

  outputEl.innerHTML = html;

  document.getElementById("dbg-back").onclick = debugStepBack;
  document.getElementById("dbg-into").onclick = debugStepInto;
  document.getElementById("dbg-over").onclick = debugStepOver;
  document.getElementById("dbg-out").onclick = debugStepOut;
  document.getElementById("dbg-cont").onclick = debugContinue;
  document.getElementById("dbg-stop").onclick = debugStop;
}

function renderOutput() {
  if (activeTab === "debug") {
    renderDebuggerPane();
    return;
  }
  if (activeTab === "disasm") {
    outputEl.innerHTML = `<div class="console-text">${escapeHtml(lastDisasm)}</div>`;
    return;
  }

  if (activeTab === "preview") {
    if (!lastPreviewResult) {
      outputEl.innerHTML = `<div style="color:var(--muted)">Press <b>🔍 Data Preview (F8)</b> to inspect any CDS View Entity or <code>/DMO/*</code> table.</div>`;
      return;
    }
    const { data } = lastPreviewResult;
    if (!data.ok || !data.preview) {
      outputEl.innerHTML = `<div class="runtime-err"><b>Data Preview Error:</b> ${escapeHtml(data.error || "Unknown error")}</div>`;
      return;
    }
    const p = data.preview;
    let html = `<div class="console-block">`;
    html += `<div class="console-label">${escapeHtml(p.entityName)}${p.label ? ` — ${escapeHtml(p.label)}` : ""} (${p.rowCount} rows)</div>`;
    const ths = p.columns
      .map(
        ([cname, ctype]) =>
          `<th>${escapeHtml(cname)}<span class="col-type-sub">${escapeHtml(ctype)}</span></th>`
      )
      .join("");
    const trs = p.rows
      .map((r) => `<tr>${r.map((v) => `<td>${escapeHtml(v)}</td>`).join("")}</tr>`)
      .join("");
    html += `<table class="adt-table"><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table></div>`;
    outputEl.innerHTML = html;
    return;
  }

  if (!lastRunResult) {
    outputEl.innerHTML = `<div style="color:var(--muted)">Press <b>Run (F9)</b> to execute in WebAssembly.</div>`;
    return;
  }
  const { data } = lastRunResult;
  let html = "";

  if (!data.execution) {
    html += `<div class="runtime-err">Compilation stopped due to ABAP Cloud Gatekeeper / syntax errors. Hover the red underlines in the editor or click ⚡ Quick Fix!</div>`;
    outputEl.innerHTML = html;
    return;
  }

  const exec = data.execution;
  if (exec.runtimeError) {
    const e = exec.runtimeError;
    html += `<div class="runtime-err"><b>${escapeHtml(e.exceptionClass)}</b> (${escapeHtml(e.loc.file)} Line ${e.loc.line}): ${escapeHtml(e.message)}</div>`;
  }

  for (const u of exec.unitTests || []) {
    html += `<div class="unit-item ${u.passed ? "unit-pass" : "unit-fail"}">
      <b>${u.passed ? "PASS" : "FAIL"}</b> ${escapeHtml(u.className)}-&gt;${escapeHtml(u.methodName)}
      ${u.failureMessage ? `<div style="margin-top:4px;color:#fca5a5">${escapeHtml(u.failureMessage)}</div>` : ""}
    </div>`;
  }

  for (const entry of exec.console?.entries || []) {
    html += `<div class="console-block">`;
    if (entry.name) {
      html += `<div class="console-label">${escapeHtml(entry.name)}</div>`;
    }
    if (entry.kind === "text") {
      html += `<div class="console-text">${escapeHtml(entry.text)}</div>`;
    } else if (entry.kind === "struct") {
      const cells = entry.fields
        .map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`)
        .join("");
      html += `<table class="adt-table"><tbody>${cells}</tbody></table>`;
    } else if (entry.kind === "table") {
      const ths = entry.columns.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
      const trs = entry.rows
        .map((r) => `<tr>${r.map((v) => `<td>${escapeHtml(v)}</td>`).join("")}</tr>`)
        .join("");
      html += `<table class="adt-table"><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table>`;
    }
    html += `</div>`;
  }

  if (!html) {
    html = `<div style="color:var(--muted)">Execution finished with empty console output (sy-subrc = ${exec.sy.subrc}).</div>`;
  }
  outputEl.innerHTML = html;
}

sampleSelect.addEventListener("change", () => {
  const key = sampleSelect.value;
  const s = SAMPLES[key];
  const defaultTabIdx = s.files.length - 1;
  window.__playground.setWorkspace(s.files, defaultTabIdx);
  runCode(key === "unit_tests");
});

entitySelect.addEventListener("change", () => {
  runDataPreview(entitySelect.value);
});

function canAddWorkspaceFile() {
  if (workspaceFiles.length >= MAX_WORKSPACE_FILES) {
    outputEl.innerHTML = `<div class="runtime-err">Workspace limit reached: maximum ${MAX_WORKSPACE_FILES} files allowed.</div>`;
    return false;
  }
  return true;
}

document.getElementById("btn-add-cds").onclick = () => {
  syncActiveEditorToWorkspace();
  if (!canAddWorkspaceFile()) return;
  const n = workspaceFiles.filter((f) => f.name.includes(".ddls")).length + 1;
  const viewName = `ZI_Custom_View_${n}`;
  workspaceFiles.push({
    name: `${viewName.toLowerCase()}.ddls.asddls`,
    content: `@AccessControl.authorizationCheck: #NOT_REQUIRED\n@EndUserText.label: 'Custom View ${n}'\ndefine view entity ${viewName}\n  as select from /dmo/flight\n{\n  key carrier_id    as CarrierId,\n  key connection_id as ConnectionId,\n      price         as Price,\n      currency_code as CurrencyCode\n}\n`,
  });
  switchToFileTab(workspaceFiles.length - 1);
};

document.getElementById("btn-add-bdef").onclick = () => {
  syncActiveEditorToWorkspace();
  if (!canAddWorkspaceFile()) return;
  workspaceFiles.push({
    name: "zi_custom.bdef.asbdef",
    content: `managed implementation in class zbp_i_custom unique;\nstrict ( 2 );\n\ndefine behavior for ZI_Custom_View_1 alias Custom\npersistent table /dmo/flight\nlock master\n{\n  create;\n  update;\n  delete;\n}\n`,
  });
  switchToFileTab(workspaceFiles.length - 1);
};

document.getElementById("btn-add-abap").onclick = () => {
  syncActiveEditorToWorkspace();
  if (!canAddWorkspaceFile()) return;
  const n = workspaceFiles.filter((f) => f.name.endsWith(".abap")).length + 1;
  workspaceFiles.push({
    name: `zcl_custom_${n}.clas.abap`,
    content: `SELECT FROM /dmo/carrier FIELDS carrier_id, name INTO TABLE @FINAL(lt_c).\nout->write( lt_c ).\n`,
  });
  switchToFileTab(workspaceFiles.length - 1);
};

document.getElementById("btn-run").onclick = () => {
  debugSession = null;
  syncEditorBreakpointsAndDebugLine();
  runCode(false);
};
document.getElementById("btn-debug").onclick = () => startDebugSession();
document.getElementById("btn-unit").onclick = () => runCode(true);
document.getElementById("btn-preview").onclick = () => runDataPreview(null);
document.getElementById("btn-expand").onclick = expandToAdt;

document.getElementById("tab-console").onclick = () => {
  activeTab = "console";
  syncOutputTabs();
  renderOutput();
};
document.getElementById("tab-debug").onclick = () => {
  if (!debugSession) {
    startDebugSession();
  } else {
    activeTab = "debug";
    syncOutputTabs();
    renderOutput();
  }
};
document.getElementById("tab-preview").onclick = () => {
  if (!lastPreviewResult) {
    runDataPreview(null);
  } else {
    activeTab = "preview";
    syncOutputTabs();
    renderOutput();
  }
};
document.getElementById("tab-disasm").onclick = showDisassembly;

// Boot with Sample 1 (Multi-File CDS View Entity + ABAP SQL!)
renderFileTabs();
refreshHighlighting(editorView);
runCode(false).catch((err) => {
  outputEl.innerHTML = `<div class="runtime-err"><b>Startup Error:</b> ${escapeHtml(err.message || err)}</div>`;
});
