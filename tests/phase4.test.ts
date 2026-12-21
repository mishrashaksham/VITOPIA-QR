import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { describe, it } from 'node:test';
import { runDrillCheck } from '../scripts/drill-check.js';
import { runStressScan } from '../scripts/stress-scan.js';
import {
  PassNotFoundError,
  RejectedScanReplayError,
  type PassRecord,
} from '../src/passes/repo.js';
import { signPassToken, verifyPassToken } from '../src/qr/sign.js';
import { createAppServer } from '../src/server.js';

function createTempEs256KeyPair() {
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

function createStatefulMockServer(passIds: string[]) {
  const { privateKey, publicKey } = createTempEs256KeyPair();
  const passes = new Map<string, PassRecord>();
  const rejectedScans = new Set<string>();

  for (let i = 0; i < passIds.length; i += 1) {
    const passId = passIds[i]!;
    passes.set(passId, {
      pass_id: passId,
      reg_number: `22BCE${String(4000 + i)}`,
      holder_name: `Drill Student ${i + 1}`,
      email: `drill${i}@example.edu.in`,
      event_code: 'VITOPIA26',
      used: false,
      revoked: false,
      used_at: null,
      used_lane: null,
      last_scan_id: null,
      email_status: 'SENT',
      created_at: new Date(),
    });
  }

  const server = createAppServer({
    verifyToken: (t) => verifyPassToken(t, publicKey),
    getAdminSummary: async () => {
      const all = [...passes.values()];
      return {
        total_passes: all.length,
        used_count: all.filter((p) => p.used).length,
        revoked_count: all.filter((p) => p.revoked).length,
        remaining_count: all.filter((p) => !p.used && !p.revoked).length,
        lanes: [],
      };
    },
    claimPassAtomic: async ({ passId, laneId, scanId }) => {
      const current = passes.get(passId);
      if (!current) throw new PassNotFoundError(passId);
      if (rejectedScans.has(`${passId}::${scanId}`)) {
        throw new RejectedScanReplayError(passId, scanId);
      }
      if (current.revoked) {
        return { outcome: 'REVOKED', pass: current, scanId, laneId };
      }
      if (current.used && current.last_scan_id === scanId && current.used_lane === laneId) {
        return { outcome: 'RETRY', pass: current, scanId, laneId };
      }
      if (current.used) {
        return { outcome: 'ALREADY_USED', pass: current, scanId, laneId };
      }
      const updated: PassRecord = {
        ...current,
        used: true,
        used_at: new Date(),
        used_lane: laneId,
        last_scan_id: scanId,
      };
      passes.set(passId, updated);
      return { outcome: 'GRANTED', pass: updated, scanId, laneId };
    },
    rejectScanAtomic: async ({ passId, scanId }) => {
      const current = passes.get(passId);
      if (!current) throw new PassNotFoundError(passId);
      if (current.revoked) return { rejected: false, reason: 'REVOKED', pass: current };
      if (!current.used) return { rejected: false, reason: 'NOT_ACTIVE', pass: current };
      if (current.last_scan_id !== scanId) {
        return { rejected: false, reason: 'SCAN_ID_MISMATCH', pass: current };
      }
      rejectedScans.add(`${passId}::${scanId}`);
      const reset: PassRecord = {
        ...current,
        used: false,
        used_at: null,
        used_lane: null,
        last_scan_id: null,
      };
      passes.set(passId, reset);
      return { rejected: true, pass: reset };
    },
  });

  const tokens = passIds.map((id) => signPassToken(id, privateKey));
  return { server, tokens };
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

describe('Phase 4 stress harness (in-process HTTP bursts)', () => {
  it('enforces zero double-grants across 60 concurrent duplicate scans on 2 shared passes', async () => {
    const prev = process.env.ENFORCE_ENTRY_WINDOW;
    process.env.ENFORCE_ENTRY_WINDOW = 'false';

    const { server, tokens } = createStatefulMockServer([
      'STRESSPASS000001',
      'STRESSPASS000002',
    ]);

    try {
      await withServer(server, async (base) => {
        const summary = await runStressScan({
          baseUrl: base,
          tokens,
          concurrency: 20,
          requests: 60,
          lanes: 3,
          mode: 'duplicates',
        });

        assert.equal(summary.total_requests, 60);
        assert.equal(summary.errors, 0);
        assert.equal(summary.double_grant_detected, false);
        assert.equal(summary.outcome_counts.GRANTED, 2);
        assert.equal(summary.outcome_counts.ALREADY_USED, 58);
        assert.equal(summary.status_counts['200'], 2);
        assert.equal(summary.status_counts['409'], 58);
        assert.ok(summary.latency_ms.p50 >= 0);
        assert.ok(summary.latency_ms.p95 >= summary.latency_ms.p50);
        assert.ok(summary.latency_ms.p99 >= summary.latency_ms.p95);
      });
    } finally {
      if (prev === undefined) delete process.env.ENFORCE_ENTRY_WINDOW;
      else process.env.ENFORCE_ENTRY_WINDOW = prev;
    }
  });

  it('verifies exact retry idempotency across 50 concurrent retry scans', async () => {
    const prev = process.env.ENFORCE_ENTRY_WINDOW;
    process.env.ENFORCE_ENTRY_WINDOW = 'false';

    const { server, tokens } = createStatefulMockServer(['STRESSRETRY00001']);

    try {
      await withServer(server, async (base) => {
        const summary = await runStressScan({
          baseUrl: base,
          tokens,
          concurrency: 15,
          requests: 50,
          lanes: 3,
          mode: 'retries',
        });

        assert.equal(summary.total_requests, 50);
        assert.equal(summary.errors, 0);
        assert.equal(summary.double_grant_detected, false);
        assert.equal(summary.outcome_counts.GRANTED, 1);
        assert.equal(summary.outcome_counts.RETRY, 49);
        assert.equal(summary.status_counts['200'], 50);
      });
    } finally {
      if (prev === undefined) delete process.env.ENFORCE_ENTRY_WINDOW;
      else process.env.ENFORCE_ENTRY_WINDOW = prev;
    }
  });

  it('handles mixed burst traffic with zero double-grants', async () => {
    const prev = process.env.ENFORCE_ENTRY_WINDOW;
    process.env.ENFORCE_ENTRY_WINDOW = 'false';

    const { server, tokens } = createStatefulMockServer([
      'STRESSMIX0000001',
      'STRESSMIX0000002',
      'STRESSMIX0000003',
    ]);

    try {
      await withServer(server, async (base) => {
        const summary = await runStressScan({
          baseUrl: base,
          tokens,
          concurrency: 20,
          requests: 60,
          lanes: 3,
          mode: 'mixed',
        });

        assert.equal(summary.total_requests, 60);
        assert.equal(summary.errors, 0);
        assert.equal(summary.double_grant_detected, false);
        assert.equal(summary.outcome_counts.GRANTED, 3);
        assert.equal(
          summary.outcome_counts.GRANTED +
            summary.outcome_counts.RETRY +
            summary.outcome_counts.ALREADY_USED,
          60,
        );
      });
    } finally {
      if (prev === undefined) delete process.env.ENFORCE_ENTRY_WINDOW;
      else process.env.ENFORCE_ENTRY_WINDOW = prev;
    }
  });
});

describe('Phase 4 drill-check helper', () => {
  it('passes full lifecycle drill (including rejected replay block) on healthy server', async () => {
    const prev = process.env.ENFORCE_ENTRY_WINDOW;
    process.env.ENFORCE_ENTRY_WINDOW = 'false';

    const { server, tokens } = createStatefulMockServer(['DRILLPASS0000001']);

    try {
      await withServer(server, async (base) => {
        const report = await runDrillCheck({
          baseUrl: base,
          token: tokens[0],
          skipKeyCheck: true,
        });

        const byName = Object.fromEntries(report.checks.map((c) => [c.name, c.status]));
        // Note: /health hits real DB pool in createAppServer, so assert lifecycle checks explicitly
        assert.equal(byName.route_pass, 'PASS');
        assert.equal(byName.route_scan, 'PASS');
        assert.equal(byName.route_admin, 'PASS');
        assert.equal(byName.admin_summary, 'PASS');
        assert.equal(byName.invalid_qr_rejected, 'PASS');
        assert.equal(byName.drill_initial_grant, 'PASS');
        assert.equal(byName.drill_retry_idempotency, 'PASS');
        assert.equal(byName.drill_duplicate_blocked, 'PASS');
        assert.equal(byName.drill_reject_mismatch_refused, 'PASS');
        assert.equal(byName.drill_reject_rollback, 'PASS');
        assert.equal(byName.drill_rejected_replay_blocked, 'PASS');
        assert.equal(byName.drill_owner_rescan_granted, 'PASS');
        assert.equal(byName.entry_window_enforcement, 'WARN');
      });
    } finally {
      if (prev === undefined) delete process.env.ENFORCE_ENTRY_WINDOW;
      else process.env.ENFORCE_ENTRY_WINDOW = prev;
    }
  });

  it('reports FAIL when server is unreachable / degraded', async () => {
    const report = await runDrillCheck({
      baseUrl: 'http://127.0.0.1:1',
      skipKeyCheck: true,
      skipScanDrill: true,
      timeoutMs: 300,
    });

    assert.equal(report.ok, false);
    assert.ok(report.failed >= 1);
    assert.equal(report.checks.find((c) => c.name === 'health')?.status, 'FAIL');
  });
});
