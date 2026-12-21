import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { closePool, query } from '../src/db/pool.js';
import {
  PassNotFoundError,
  RejectedScanReplayError,
  createPass,
  getAdminSummary,
  manualCheckInOverride,
  type PassRecord,
} from '../src/passes/repo.js';
import { signPassToken, verifyPassToken } from '../src/qr/sign.js';
import { createAppServer } from '../src/server.js';

function createTempEs256KeyPair() {
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

function makeFakePass(overrides: Partial<PassRecord> = {}): PassRecord {
  return {
    pass_id: overrides.pass_id ?? 'P3PASS0000000001',
    reg_number: overrides.reg_number ?? '22BCE0301',
    holder_name: overrides.holder_name ?? 'Ananya Rao',
    email: overrides.email ?? 'private-p3@example.edu.in',
    event_code: overrides.event_code ?? 'VITOPIA26',
    used: overrides.used ?? false,
    revoked: overrides.revoked ?? false,
    used_at: overrides.used_at ?? null,
    used_lane: overrides.used_lane ?? null,
    last_scan_id: overrides.last_scan_id ?? null,
    email_status: overrides.email_status ?? 'SENT',
    created_at: overrides.created_at ?? new Date(),
  };
}

async function withServer(
  server: ReturnType<typeof createAppServer>,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  }
}

describe('Phase 3 static pages, path safety & admin/scanner HTTP flows (no DB required)', () => {
  it('serves /scan and /admin HTML safely and blocks path-traversal attempts', async () => {
    const server = createAppServer({
      getAdminSummary: async () => ({
        total_passes: 10,
        used_count: 4,
        revoked_count: 1,
        remaining_count: 5,
        lanes: [{ lane_id: 'LANE-1', granted_count: 4, rejected_count: 1 }],
      }),
    });

    await withServer(server, async (base) => {
      const scanRes = await fetch(`${base}/scan`);
      assert.equal(scanRes.status, 200);
      assert.match(scanRes.headers.get('content-type') ?? '', /^text\/html/i);
      const scanHtml = await scanRes.text();
      assert.match(scanHtml, /BarcodeDetector/);
      assert.match(scanHtml, /vitopia_scan_retry_queue/);
      assert.match(scanHtml, /torch-btn/);
      assert.match(scanHtml, /\/api\/scans\/reject/);

      const adminRes = await fetch(`${base}/admin`);
      assert.equal(adminRes.status, 200);
      assert.match(adminRes.headers.get('content-type') ?? '', /^text\/html/i);
      const adminHtml = await adminRes.text();
      assert.match(adminHtml, /\/api\/admin\/summary/);
      assert.match(adminHtml, /\/api\/passes\/lookup/);

      for (const badPath of [
        '/../package.json',
        '/scan/../pass.html',
        '/%2e%2e/package.json',
        '/public/scan.html',
      ]) {
        const res = await fetch(`${base}${badPath}`);
        assert.equal(res.status, 404, `Expected 404 for ${badPath}`);
      }

      const summaryRes = await fetch(`${base}/api/admin/summary`);
      assert.equal(summaryRes.status, 200);
      const summary = (await summaryRes.json()) as Record<string, unknown>;
      assert.equal(summary.total_passes, 10);
      assert.equal(summary.used_count, 4);
      assert.equal(summary.revoked_count, 1);
      assert.equal(summary.remaining_count, 5);
      assert.deepEqual(summary.lanes, [
        { lane_id: 'LANE-1', granted_count: 4, rejected_count: 1 },
      ]);
      assert.ok(!JSON.stringify(summary).includes('@'));
    });
  });

  it('supports end-to-end verify -> reject rollback -> re-scan flow and blocks email leaks & replay', async () => {
    const prevWindowFlag = process.env.ENFORCE_ENTRY_WINDOW;
    process.env.ENFORCE_ENTRY_WINDOW = 'false';

    const { privateKey, publicKey } = createTempEs256KeyPair();
    let pass = makeFakePass();
    const rejectedScans = new Set<string>();
    const token = signPassToken(pass.pass_id, privateKey);

    const server = createAppServer({
      verifyToken: (t) => verifyPassToken(t, publicKey),
      getPassByRegNumber: async (reg) => (reg.toUpperCase() === pass.reg_number ? pass : null),
      claimPassAtomic: async ({ passId, laneId, scanId }) => {
        if (passId !== pass.pass_id) throw new PassNotFoundError(passId);
        if (rejectedScans.has(`${passId}::${scanId}`)) {
          throw new RejectedScanReplayError(passId, scanId);
        }
        if (pass.revoked) return { outcome: 'REVOKED', pass, scanId, laneId };
        if (pass.used && pass.last_scan_id === scanId && pass.used_lane === laneId) {
          return { outcome: 'RETRY', pass, scanId, laneId };
        }
        if (pass.used) return { outcome: 'ALREADY_USED', pass, scanId, laneId };
        pass = { ...pass, used: true, used_lane: laneId, last_scan_id: scanId, used_at: new Date() };
        return { outcome: 'GRANTED', pass, scanId, laneId };
      },
      rejectScanAtomic: async ({ passId, scanId }) => {
        if (passId !== pass.pass_id) throw new PassNotFoundError(passId);
        if (pass.used && !pass.revoked && pass.last_scan_id === scanId) {
          rejectedScans.add(`${passId}::${scanId}`);
          pass = { ...pass, used: false, used_lane: null, last_scan_id: null, used_at: null };
          return { rejected: true, pass };
        }
        return { rejected: false, reason: 'SCAN_ID_MISMATCH', pass };
      },
    });

    try {
      await withServer(server, async (base) => {
        // Lookup must not leak email
        const lookupRes = await fetch(`${base}/api/passes/lookup?reg_number=${pass.reg_number}`);
        assert.equal(lookupRes.status, 200);
        const lookupBody = (await lookupRes.json()) as { pass: Record<string, unknown> };
        assert.ok(!('email' in lookupBody.pass));
        assert.ok(!JSON.stringify(lookupBody).includes('private-p3@example.edu.in'));

        // First scan -> GRANTED
        const scan1 = await fetch(`${base}/api/scans/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token, lane_id: 'LANE-1', scan_id: 'scan-1' }),
        });
        assert.equal(scan1.status, 200);
        const scan1Body = (await scan1.json()) as { outcome: string; pass: Record<string, unknown> };
        assert.equal(scan1Body.outcome, 'GRANTED');
        assert.ok(!('email' in scan1Body.pass));

        // Same lane + same scan_id -> RETRY
        const retry1 = await fetch(`${base}/api/scans/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token, lane_id: 'LANE-1', scan_id: 'scan-1' }),
        });
        assert.equal(retry1.status, 200);
        assert.equal(((await retry1.json()) as { outcome: string }).outcome, 'RETRY');

        // Reject with matching scan_id -> rolled back
        const rejectRes = await fetch(`${base}/api/scans/reject`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pass_id: pass.pass_id,
            lane_id: 'LANE-1',
            scan_id: 'scan-1',
            reason: 'College ID mismatch',
          }),
        });
        assert.equal(rejectRes.status, 200);
        const rejectBody = (await rejectRes.json()) as { rejected: boolean; pass: { used: boolean } };
        assert.equal(rejectBody.rejected, true);
        assert.equal(rejectBody.pass.used, false);

        // Replaying the rejected scan_id must be refused (409)
        const replayRes = await fetch(`${base}/api/scans/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token, lane_id: 'LANE-1', scan_id: 'scan-1' }),
        });
        assert.equal(replayRes.status, 409);
        assert.equal(((await replayRes.json()) as { error: string }).error, 'REJECTED_SCAN_REPLAY');

        // Real owner re-scans with a new scan_id -> GRANTED
        const scan2 = await fetch(`${base}/api/scans/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token, lane_id: 'LANE-2', scan_id: 'scan-owner-2' }),
        });
        assert.equal(scan2.status, 200);
        assert.equal(((await scan2.json()) as { outcome: string }).outcome, 'GRANTED');
      });
    } finally {
      if (prevWindowFlag === undefined) delete process.env.ENFORCE_ENTRY_WINDOW;
      else process.env.ENFORCE_ENTRY_WINDOW = prevWindowFlag;
    }
  });

  it('gates POST /api/admin/override behind ADMIN_OVERRIDE_TOKEN', async () => {
    const prevToken = process.env.ADMIN_OVERRIDE_TOKEN;
    const pass = makeFakePass();
    const server = createAppServer({
      manualCheckInOverride: async ({ passId, laneId, scanId }) => ({
        granted: true,
        pass: { ...pass, pass_id: passId, used: true, used_lane: laneId, last_scan_id: scanId },
        laneId,
        scanId,
      }),
    });

    try {
      await withServer(server, async (base) => {
        delete process.env.ADMIN_OVERRIDE_TOKEN;
        const disabled = await fetch(`${base}/api/admin/override`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pass_id: pass.pass_id, reason: 'Help desk test' }),
        });
        assert.equal(disabled.status, 403);

        process.env.ADMIN_OVERRIDE_TOKEN = 'test-secret-token';
        const bad = await fetch(`${base}/api/admin/override`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-admin-token': 'wrong' },
          body: JSON.stringify({ pass_id: pass.pass_id, reason: 'Help desk test' }),
        });
        assert.equal(bad.status, 401);

        const ok = await fetch(`${base}/api/admin/override`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-admin-token': 'test-secret-token' },
          body: JSON.stringify({ pass_id: pass.pass_id, reason: 'ID verified manually' }),
        });
        assert.equal(ok.status, 200);
        const body = (await ok.json()) as { outcome: string; override: boolean; pass: Record<string, unknown> };
        assert.equal(body.outcome, 'GRANTED');
        assert.equal(body.override, true);
        assert.ok(!('email' in body.pass));
      });
    } finally {
      if (prevToken === undefined) delete process.env.ADMIN_OVERRIDE_TOKEN;
      else process.env.ADMIN_OVERRIDE_TOKEN = prevToken;
    }
  });
});

const dbUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL;
if (dbUrl) {
  process.env.DATABASE_URL = dbUrl;
}

describe(
  'PostgreSQL Phase 3 admin summary, override & HTTP scan->reject->rescan',
  { skip: dbUrl ? false : 'Set TEST_DATABASE_URL or DATABASE_URL to run PostgreSQL Phase 3 tests.' },
  () => {
    const runTag = `P3${randomBytes(3).toString('hex').toUpperCase()}`;
    const createdPassIds: string[] = [];
    const { privateKey, publicKey } = createTempEs256KeyPair();

    before(async () => {
      const ddlPath = path.resolve(process.cwd(), 'src/db/migrate.sql');
      await query(readFileSync(ddlPath, 'utf8'));
    });

    after(async () => {
      if (createdPassIds.length > 0) {
        await query('DELETE FROM scan_logs WHERE pass_id = ANY($1::text[])', [createdPassIds]);
        await query('DELETE FROM passes WHERE pass_id = ANY($1::text[])', [createdPassIds]);
      }
      await closePool();
    });

    it('runs scan -> reject -> re-scan, logs override, and reflects counts in getAdminSummary()', async () => {
      const prevWindow = process.env.ENFORCE_ENTRY_WINDOW;
      process.env.ENFORCE_ENTRY_WINDOW = 'false';

      const lane1 = `LANE-${runTag}-1`;
      const lane2 = `LANE-${runTag}-2`;
      const passA = await createPass({
        regNumber: `${runTag}A`,
        holderName: 'PG Student A',
        email: 'a@example.edu.in',
        eventCode: 'VITOPIA26',
      });
      const passB = await createPass({
        regNumber: `${runTag}B`,
        holderName: 'PG Student B',
        email: 'b@example.edu.in',
        eventCode: 'VITOPIA26',
      });
      createdPassIds.push(passA.pass_id, passB.pass_id);

      const server = createAppServer({
        verifyToken: (t) => verifyPassToken(t, publicKey),
      });

      try {
        await withServer(server, async (base) => {
          const tokenA = signPassToken(passA.pass_id, privateKey);

          // Grant on lane1
          const g1 = await fetch(`${base}/api/scans/verify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token: tokenA, lane_id: lane1, scan_id: `s-${runTag}-1` }),
          });
          assert.equal(g1.status, 200);

          // Reject on lane1
          const rej = await fetch(`${base}/api/scans/reject`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              pass_id: passA.pass_id,
              lane_id: lane1,
              scan_id: `s-${runTag}-1`,
              reason: 'ID mismatch',
            }),
          });
          assert.equal(rej.status, 200);

          // Re-scan with new scan_id on lane2
          const g2 = await fetch(`${base}/api/scans/verify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token: tokenA, lane_id: lane2, scan_id: `s-${runTag}-2` }),
          });
          assert.equal(g2.status, 200);
          assert.equal(((await g2.json()) as { outcome: string }).outcome, 'GRANTED');
        });

        // Manual override on passB
        const overrideRes = await manualCheckInOverride({
          passId: passB.pass_id,
          laneId: lane2,
          scanId: `ovr-${runTag}`,
          reason: 'Verified physical ID',
        });
        assert.equal(overrideRes.granted, true);

        const summary = await getAdminSummary();
        assert.ok(summary.total_passes >= 2);
        const l1 = summary.lanes.find((l) => l.lane_id === lane1);
        const l2 = summary.lanes.find((l) => l.lane_id === lane2);
        assert.deepEqual(l1, { lane_id: lane1, granted_count: 1, rejected_count: 1 });
        assert.deepEqual(l2, { lane_id: lane2, granted_count: 2, rejected_count: 0 });
      } finally {
        if (prevWindow === undefined) delete process.env.ENFORCE_ENTRY_WINDOW;
        else process.env.ENFORCE_ENTRY_WINDOW = prevWindow;
      }
    });
  },
);
