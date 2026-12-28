import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';
import { decodeWorkspaceFromHash, encodeWorkspaceToHash } from '../lib/share-url';
import { buildAbapGitZipBytes } from '../lib/abapgit-zip';
import { STARTER_TEMPLATES, buildNewArtifactFile } from '../data/starters';
import { splitPathAndQuery } from '../store/usePlaygroundStore';

const require = createRequire(import.meta.url);

describe('Web IDE Share URL & abapGit Export Utilities', () => {
  it('roundtrips a multi-file ABAP + CDS workspace through compressed URL hash', async () => {
    const files = [
      { name: 'zi_test.ddls.asddls', content: 'define view entity ZI_Test as select from /dmo/carrier { key carrier_id }' },
      { name: 'zcl_run.clas.abap', content: 'out->write( `Hello Horizon!` ).' },
    ];
    const hash = await encodeWorkspaceToHash(files, 'zcl_run.clas.abap', 'My Demo');
    expect(hash.startsWith('ws=')).toBe(true);

    const decoded = await decodeWorkspaceFromHash(`#${hash}`);
    expect(decoded).not.toBeNull();
    expect(decoded!.title).toBe('My Demo');
    expect(decoded!.active).toBe('zcl_run.clas.abap');
    expect(decoded!.files).toEqual(files);
  });

  it('generates a valid PKZIP archive containing .abapgit.xml and src/ artifacts', () => {
    const zip = buildAbapGitZipBytes([
      { name: 'zcl_demo.clas.abap', content: 'CLASS zcl_demo DEFINITION PUBLIC. ENDCLASS.' },
    ]);
    // Verify PK\x03\x04 local file signature
    expect(zip[0]).toBe(0x50);
    expect(zip[1]).toBe(0x4b);
    expect(zip[2]).toBe(0x03);
    expect(zip[3]).toBe(0x04);

    const ascii = new TextDecoder().decode(zip);
    expect(ascii).toContain('.abapgit.xml');
    expect(ascii).toContain('src/zcl_demo.clas.abap');
  });

  it('compiles and executes all runnable Web IDE starter templates (including ABAP 2611/2702 & SQL CTE/Window) via WebAssembly', () => {
    const wasm = require('../../../playground-poc/pkg-node/abap_cloud_wasm.js');
    for (const tpl of STARTER_TEMPLATES) {
      if (tpl.id === 'clean-core-gatekeeper') continue;
      if (tpl.publishOnLoad) {
        const comp = JSON.parse(
          wasm.compileScriptWorkspaceJson(JSON.stringify({ files: tpl.files }))
        );
        expect(comp.ok, `template ${tpl.id} compile ok`).toBe(true);
        expect(comp.diagnostics, `template ${tpl.id} diagnostics`).toEqual([]);
        expect(
          (comp.services?.length ?? 0) + (comp.httpHandlers?.length ?? 0),
          `template ${tpl.id} exposes at least one service`
        ).toBeGreaterThan(0);
        wasm.disposeProgramJson(JSON.stringify({ programId: comp.programId }));
        continue;
      }
      const res = JSON.parse(
        wasm.runWorkspaceJson(
          JSON.stringify({
            files: tpl.files,
            runUnitTests: Boolean(tpl.runUnitOnLoad),
          })
        )
      );
      expect(res.diagnostics, `template ${tpl.id} diagnostics`).toEqual([]);
      expect(res.execution?.runtimeError, `template ${tpl.id} runtimeError`).toBeUndefined();
    }
  });

  it('publishes and serves the RAP OData V4 starter (CSDL $metadata, DCL roles, POST, bound action, and persistent DB)', () => {
    const wasm = require('../../../playground-poc/pkg-node/abap_cloud_wasm.js');
    const tpl = STARTER_TEMPLATES.find((t) => t.id === 'rap-odata-v4-service')!;
    const comp = JSON.parse(
      wasm.compileScriptWorkspaceJson(JSON.stringify({ files: tpl.files }))
    );
    expect(comp.ok).toBe(true);
    expect(comp.services).toHaveLength(1);
    expect(comp.services[0].displayName).toBe('ZUI_Travel_O4');

    const pid = comp.programId;

    // 1. $metadata returns valid CSDL 4.0 XML with bound actions
    const meta = JSON.parse(
      wasm.handleOdataJson(
        JSON.stringify({
          programId: pid,
          serviceName: 'ZUI_TRAVEL_O4',
          request: { method: 'GET', path: '/odata/v4/ZUI_Travel_O4/$metadata' },
        })
      )
    );
    expect(meta.ok).toBe(true);
    expect(meta.result.response.body).toContain('<edmx:Edmx Version="4.0"');
    expect(meta.result.response.body).toContain('ACCEPTTRAVEL');

    // 2. DCL filtering: empty roles sees only Accepted ('A'); '*' sees all travels
    const restricted = JSON.parse(
      wasm.handleOdataJson(
        JSON.stringify({
          programId: pid,
          serviceName: 'ZUI_TRAVEL_O4',
          context: { roles: [] },
          request: { method: 'GET', path: '/odata/v4/ZUI_Travel_O4/Travel', query: { $count: 'true' } },
        })
      )
    );
    const unrestricted = JSON.parse(
      wasm.handleOdataJson(
        JSON.stringify({
          programId: pid,
          serviceName: 'ZUI_TRAVEL_O4',
          context: { roles: ['*'] },
          request: { method: 'GET', path: '/odata/v4/ZUI_Travel_O4/Travel', query: { $count: 'true' } },
        })
      )
    );
    const restrictedRows = JSON.parse(restricted.result.response.body).value;
    const unrestrictedRows = JSON.parse(unrestricted.result.response.body).value;
    expect(unrestrictedRows.length).toBeGreaterThan(restrictedRows.length);

    // 3. POST creates a Travel via RAP + returns updatedTables for session persistence
    const created = JSON.parse(
      wasm.handleOdataJson(
        JSON.stringify({
          programId: pid,
          serviceName: 'ZUI_TRAVEL_O4',
          context: { roles: ['*'] },
          request: {
            method: 'POST',
            path: '/odata/v4/ZUI_Travel_O4/Travel',
            body: JSON.stringify({
              AgencyId: '070001',
              CustomerId: '000001',
              BeginDate: '2027-07-01',
              EndDate: '2027-07-10',
              BookingFee: 25,
              TotalPrice: 1200,
              CurrencyCode: 'EUR',
              Description: 'Phase 1 Vitest OData Trip',
            }),
          },
        })
      )
    );
    expect(created.ok).toBe(true);
    expect(created.result.response.status).toBe(201);
    expect(created.updatedTables['/DMO/TRAVEL']).toBeDefined();

    // 4. F8 Data Preview receives updatedTables and sees the new persisted Travel
    const preview = JSON.parse(
      wasm.previewEntityJson(
        JSON.stringify({
          files: tpl.files,
          entityName: 'ZI_RAP_Travel_O4',
          tables: created.updatedTables,
        })
      )
    );
    expect(preview.ok).toBe(true);
    expect(JSON.stringify(preview.preview)).toContain('Phase 1 Vitest OData Trip');

    wasm.disposeProgramJson(JSON.stringify({ programId: pid }));
  });

  it('publishes and serves the ICM HTTP starter (IF_HTTP_SERVICE_EXTENSION) with query filtering', () => {
    const wasm = require('../../../playground-poc/pkg-node/abap_cloud_wasm.js');
    const tpl = STARTER_TEMPLATES.find((t) => t.id === 'abap-http-service')!;
    const comp = JSON.parse(
      wasm.compileScriptWorkspaceJson(JSON.stringify({ files: tpl.files }))
    );
    expect(comp.ok).toBe(true);
    expect(comp.httpHandlers).toEqual(['ZCL_FLIGHT_HTTP_API']);

    const { path, query } = splitPathAndQuery('/flights?carrier=LH');
    const resp = JSON.parse(
      wasm.handleHttpJson(
        JSON.stringify({
          programId: comp.programId,
          className: 'ZCL_FLIGHT_HTTP_API',
          request: { method: 'GET', path, query },
        })
      )
    );
    expect(resp.ok).toBe(true);
    expect(resp.result.response.status).toBe(200);
    const flights = JSON.parse(resp.result.response.body);
    expect(Array.isArray(flights)).toBe(true);
    expect(flights.length).toBeGreaterThan(0);
    expect(flights.every((f: { carrierId: string }) => f.carrierId === 'LH')).toBe(true);

    wasm.disposeProgramJson(JSON.stringify({ programId: comp.programId }));
  });

  it('builds SRVD, DCL, and HTTP artifacts and preserves extensions in abapGit zip export', () => {
    const srvd = buildNewArtifactFile('srvd', 'ZUI_Demo_O4');
    const dcl = buildNewArtifactFile('dcl', 'ZI_Demo');
    const http = buildNewArtifactFile('http', 'zcl_demo_api');
    expect(srvd.name).toBe('zui_demo_o4.srvd.srvdsrv');
    expect(dcl.name).toBe('zi_demo.dcls.asdcls');
    expect(http.name).toBe('zcl_demo_api.clas.abap');

    const zip = buildAbapGitZipBytes([srvd, dcl, http]);
    const ascii = new TextDecoder().decode(zip);
    expect(ascii).toContain('src/zui_demo_o4.srvd.srvdsrv');
    expect(ascii).toContain('src/zi_demo.dcls.asdcls');
    expect(ascii).toContain('src/zcl_demo_api.clas.abap');
  });
});
