// End-to-end automated verification of the compiled WebAssembly module (`abap_cloud_wasm_bg.wasm`).
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const wasm = require("./pkg-node/abap_cloud_wasm.js");

// 1. Scratchpad mode + structured table output
{
  const res = JSON.parse(
    wasm.runWorkspaceJson(
      JSON.stringify({
        files: [
          {
            name: "scratch.abap",
            content: `
TYPES ty_price TYPE p LENGTH 8 DECIMALS 2.
TYPES: BEGIN OF ty_f, carrid TYPE c LENGTH 3, price TYPE ty_price, END OF ty_f.
TYPES ty_ft TYPE STANDARD TABLE OF ty_f WITH EMPTY KEY.
FINAL(lt) = VALUE ty_ft( ( carrid = 'LH' price = '450.25' ) ( carrid = 'SQ' price = '980.75' ) ).
FINAL(lv_total) = REDUCE ty_price( INIT s TYPE ty_price = '0.00' FOR r IN lt NEXT s = s + r-price ).
out->write( data = lt name = 'Flights' ).
out->write( |Total={ lv_total }| ).
`,
          },
        ],
      })
    )
  );
  assert.equal(res.ok, true);
  assert.equal(res.execution.mode, "scratchpad");
  assert.equal(res.execution.console.entries[0].kind, "table");
  assert.deepEqual(res.execution.console.entries[0].columns, ["carrid", "price"]);
  assert.equal(res.execution.console.entries[1].text, "Total=1431.00");
}

// 2. Expand Scratchpad -> Strict ADT Class -> Execute
{
  const expanded = JSON.parse(
    wasm.expandScratchpadJson(
      JSON.stringify({
        snippet: "out->write( `Expanded OK` ).",
        className: "zcl_demo_run",
      })
    )
  );
  assert.ok(expanded.source.includes("CLASS zcl_demo_run DEFINITION"));

  const runRes = JSON.parse(
    wasm.runWorkspaceJson(
      JSON.stringify({
        files: [{ name: "zcl_demo_run.clas.abap", content: expanded.source }],
      })
    )
  );
  assert.equal(runRes.ok, true);
  assert.equal(runRes.execution.mode, "adtClass");
  assert.equal(runRes.plainConsole, "Expanded OK");
}

// 3. Cloud Gatekeeper Quick Fix verification
{
  const check = JSON.parse(
    wasm.checkWorkspaceJson(
      JSON.stringify({
        files: [{ name: "legacy.abap", content: "WRITE 'legacy'." }],
      })
    )
  );
  assert.equal(check.ok, false);
  assert.equal(check.diagnostics[0].code, "CLOUD_NO_WRITE");
  assert.equal(check.diagnostics[0].quickFix.replacement, "out->write( 'legacy' ).");
}

// 4. ABAP Unit runner verification
{
  const unitRes = JSON.parse(
    wasm.runWorkspaceJson(
      JSON.stringify({
        runUnitTests: true,
        files: [
          {
            name: "unit.clas.abap",
            content: `
CLASS ltcl_test DEFINITION FOR TESTING.
  PRIVATE SECTION.
    METHODS test_add FOR TESTING.
ENDCLASS.
CLASS ltcl_test IMPLEMENTATION.
  METHOD test_add.
    cl_abap_unit_assert=>assert_equals( act = 20 + 22 exp = 42 ).
  ENDMETHOD.
ENDCLASS.
`,
          },
        ],
      })
    )
  );
  assert.equal(unitRes.ok, true);
  assert.equal(unitRes.execution.unitTests.length, 1);
  assert.equal(unitRes.execution.unitTests[0].passed, true);
}

// 5. Fuel limit halts infinite loops deterministically
{
  const infRes = JSON.parse(
    wasm.runWorkspaceJson(
      JSON.stringify({
        maxFuel: 500,
        files: [{ name: "loop.abap", content: "DO.\nENDDO." }],
      })
    )
  );
  assert.equal(infRes.ok, false);
  assert.equal(
    infRes.execution.runtimeError.exceptionClass,
    "CX_ABAP_PLAYGROUND_FUEL_LIMIT"
  );
}

// 6. Semantic Token Highlighting (ABAP + CDS) via WASM
{
  const abapHl = JSON.parse(
    wasm.highlightSourceJson(
      JSON.stringify({
        fileName: "demo.abap",
        content: "DATA data TYPE string.",
      })
    )
  );
  assert.ok(abapHl.spans.length >= 3);
  assert.equal(abapHl.spans[0].kind, "keyword"); // DATA
  assert.equal(abapHl.spans[1].kind, "variable"); // data
  assert.equal(abapHl.spans[2].kind, "keyword"); // TYPE
  assert.equal(abapHl.spans[3].kind, "type"); // string

  const cdsHl = JSON.parse(
    wasm.highlightSourceJson(
      JSON.stringify({
        fileName: "zi_travel.ddls.asddls",
        content: "@EndUserText.label: 'Travel'\ndefine view entity ZI_Travel as select from /dmo/travel { key travel_id }",
      })
    )
  );
  assert.ok(cdsHl.spans.some((s) => s.kind === "annotation"));
  assert.ok(cdsHl.spans.some((s) => s.kind === "definition"));
}

// 7. Context-Aware Code Completion + Hover via WASM
{
  const src =
    "TYPES: BEGIN OF ty_s, carrid TYPE c LENGTH 3, price TYPE i, END OF ty_s.\nFINAL(ls_row) = VALUE ty_s( carrid = 'LH' price = 500 ).\nls_row-";
  const comp = JSON.parse(
    wasm.completeAtJson(
      JSON.stringify({
        files: [{ name: "demo.abap", content: src }],
        activeFile: "demo.abap",
        utf16Offset: src.length,
      })
    )
  );
  assert.deepEqual(
    comp.items.map((i) => i.label),
    ["carrid", "price"]
  );

  const hover = JSON.parse(
    wasm.hoverAtJson(
      JSON.stringify({
        files: [{ name: "demo.abap", content: src }],
        activeFile: "demo.abap",
        utf16Offset: src.indexOf("ls_row") + 2,
      })
    )
  );
  assert.equal(hover.hover.signature, "ls_row: TY_S");
  assert.equal(hover.hover.fields.length, 2);
}

// 8. Multi-file CDS View Entity + Association + ABAP SQL + F8 Data Preview via WASM
{
  const files = [
    {
      name: "zi_accepted_travel.ddls.asddls",
      content: `
@EndUserText.label: 'Accepted Travels'
define view entity ZI_Accepted_Travel
  as select from /dmo/travel as Travel
  association [0..1] to /dmo/customer as _Customer
    on $projection.CustomerId = _Customer.customer_id
{
  key Travel.travel_id     as TravelId,
      Travel.customer_id   as CustomerId,
      _Customer.last_name  as LastName,
      Travel.total_price   as TotalPrice,
      Travel.currency_code as CurrencyCode
}
where Travel.overall_status = 'A'
`,
    },
    {
      name: "run.abap",
      content: `
SELECT FROM ZI_Accepted_Travel
  FIELDS TravelId, LastName, TotalPrice
  WHERE CurrencyCode = 'EUR'
  ORDER BY TotalPrice DESCENDING
  INTO TABLE @FINAL(lt_res).
out->write( lt_res ).
`,
    },
  ];

  const prev = JSON.parse(
    wasm.previewEntityJson(JSON.stringify({ files, entityName: "ZI_ACCEPTED_TRAVEL" }))
  );
  assert.equal(prev.ok, true);
  assert.equal(prev.preview.rowCount, 3);
  assert.equal(prev.preview.label, "Accepted Travels");
  assert.ok(prev.availableEntities.includes("/DMO/FLIGHT"));

  const run = JSON.parse(wasm.runWorkspaceJson(JSON.stringify({ files })));
  assert.equal(run.ok, true);
  assert.equal(run.execution.console.entries[0].rows.length, 2);
  assert.equal(run.execution.console.entries[0].rows[0][1], "Chen");
}

// 9. Full-stack Managed RAP Business Object + EML + Save Sequence via WASM
{
  const rapFiles = [
    {
      name: "zi_rap_travel.ddls.asddls",
      content: `define root view entity ZI_RAP_Travel as select from /dmo/travel {
        key travel_id as TravelId, agency_id as AgencyId, customer_id as CustomerId,
        begin_date as BeginDate, end_date as EndDate, total_price as TotalPrice,
        currency_code as CurrencyCode, description as Description, overall_status as OverallStatus
      }`,
    },
    {
      name: "zi_rap_travel.bdef.asbdef",
      content: `managed implementation in class zbp_i_rap_travel unique; strict ( 2 );
      define behavior for ZI_RAP_Travel alias Travel persistent table /dmo/travel lock master {
        create; update; delete;
        field ( readonly, numbering : managed ) TravelId;
        action acceptTravel result [1] $self;
        determination setInitialStatus on modify { create; }
        mapping for /dmo/travel {
          TravelId = travel_id; AgencyId = agency_id; CustomerId = customer_id;
          BeginDate = begin_date; EndDate = end_date; TotalPrice = total_price;
          CurrencyCode = currency_code; Description = description; OverallStatus = overall_status;
        }
      }`,
    },
    {
      name: "zbp_i_rap_travel.clas.abap",
      content: `CLASS lhc_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
        PRIVATE SECTION.
          METHODS acceptTravel FOR MODIFY IMPORTING keys FOR ACTION Travel~acceptTravel RESULT result.
          METHODS setInitialStatus FOR DETERMINE ON MODIFY IMPORTING keys FOR Travel~setInitialStatus.
      ENDCLASS.
      CLASS lhc_travel IMPLEMENTATION.
        METHOD setInitialStatus.
          READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE ENTITY Travel FIELDS ( OverallStatus ) WITH CORRESPONDING #( keys ) RESULT FINAL(lt_t).
          MODIFY ENTITIES OF ZI_RAP_Travel IN LOCAL MODE ENTITY Travel UPDATE FIELDS ( OverallStatus )
            WITH VALUE #( FOR t IN lt_t WHERE ( OverallStatus IS INITIAL ) ( %tky = t-%tky OverallStatus = 'O' ) ).
        ENDMETHOD.
        METHOD acceptTravel.
          MODIFY ENTITIES OF ZI_RAP_Travel IN LOCAL MODE ENTITY Travel UPDATE FIELDS ( OverallStatus )
            WITH VALUE #( FOR k IN keys ( %tky = k-%tky OverallStatus = 'A' ) ).
          READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE ENTITY Travel ALL FIELDS WITH CORRESPONDING #( keys ) RESULT FINAL(lt_u).
          result = VALUE #( FOR t IN lt_u ( %tky = t-%tky %param = t ) ).
        ENDMETHOD.
      ENDCLASS.`,
    },
    {
      name: "run_eml.abap",
      content: `MODIFY ENTITIES OF ZI_RAP_Travel ENTITY Travel
        CREATE FIELDS ( AgencyId CustomerId BeginDate EndDate TotalPrice CurrencyCode Description )
        WITH VALUE #( ( %cid = 'C1' AgencyId = '070001' CustomerId = '000001' BeginDate = '20270601' EndDate = '20270610' TotalPrice = '999.00' CurrencyCode = 'EUR' Description = \`RAP WASM\` ) )
        MAPPED FINAL(ls_mapped).
      FINAL(lv_id) = ls_mapped-travel[ 1 ]-TravelId.
      MODIFY ENTITIES OF ZI_RAP_Travel ENTITY Travel EXECUTE acceptTravel FROM VALUE #( ( TravelId = lv_id ) ) RESULT FINAL(lt_res).
      COMMIT ENTITIES.
      SELECT SINGLE overall_status, description FROM /dmo/travel WHERE travel_id = @lv_id INTO @FINAL(ls_db).
      out->write( |{ lv_id }:{ lt_res[ 1 ]-%param-OverallStatus }:{ ls_db-overall_status }:{ ls_db-description }| ).`,
    },
  ];

  const rapRun = JSON.parse(wasm.runWorkspaceJson(JSON.stringify({ files: rapFiles })));
  assert.equal(rapRun.ok, true);
  assert.equal(rapRun.plainConsole, "00000007:A:A:RAP WASM");
}

// 10. Deterministic Time-Travel Debugger (`debugWorkspaceJson`) via WASM
{
  const dbg = JSON.parse(
    wasm.debugWorkspaceJson(
      JSON.stringify({
        files: [
          {
            name: "dbg.abap",
            content:
              "DATA lv_sum TYPE i VALUE 10.\nBREAK-POINT.\nlv_sum += 32.\nout->write( lv_sum ).",
          },
        ],
      })
    )
  );
  assert.equal(dbg.ok, true);
  assert.ok(dbg.trace.steps.length >= 4);
  const bp = dbg.trace.steps.find((s) => s.isExplicitBreakpoint);
  assert.ok(bp, "expected explicit BREAK-POINT snapshot");
  const last = dbg.trace.steps[dbg.trace.steps.length - 1];
  const sumVar = last.variables.find(([k]) => k === "lv_sum");
  assert.equal(sumVar[1].value, "42");
}

// 11. Quick Fixes, AFF Object Scaffolding, and RuntimeContext via WASM
{
  const qf = JSON.parse(
    wasm.applyQuickFixesJson(
      JSON.stringify({
        files: [{ name: "legacy.abap", content: "WRITE 'fixed'." }],
      })
    )
  );
  assert.equal(qf.ok, true);
  assert.equal(qf.appliedCount, 1);
  assert.equal(qf.patchedFiles[0].content, "out->write( 'fixed' ).");

  const types = JSON.parse(wasm.listObjectTypesJson());
  assert.equal(types.ok, true);
  assert.equal(types.objectTypes.length, 13);

  const val = JSON.parse(
    wasm.validateObjectCreationJson(
      JSON.stringify({ objectType: "CLAS", objectName: "zcl_demo_wasm" })
    )
  );
  assert.equal(val.ok, true);

  const scaff = JSON.parse(
    wasm.scaffoldObjectJson(
      JSON.stringify({
        objectType: "CLAS",
        objectName: "zcl_demo_wasm",
        includeTestClass: true,
      })
    )
  );
  assert.equal(scaff.ok, true);
  assert.equal(scaff.files.length, 2);

  const ctxRun = JSON.parse(
    wasm.runWorkspaceJson(
      JSON.stringify({
        files: [
          {
            name: "ctx.abap",
            content:
              "out->write( |{ cl_abap_context_info=>get_user_technical_name( ) }:{ sy-langu }:{ sy-mandt }| ).",
          },
        ],
        context: { user: "WASM_DEV", locale: "de", tenant: "300" },
      })
    )
  );
  assert.equal(ctxRun.ok, true);
  assert.equal(ctxRun.plainConsole, "WASM_DEV:D:300");
}

console.log("ALL 11 END-TO-END WASM INTEGRATION CHECKS PASSED!");

