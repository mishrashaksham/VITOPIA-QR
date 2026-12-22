import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { describe, it } from 'node:test';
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

describe('Phase 5 single-port access & cross-device pages', () => {
  it('serves / and /generate HTML safely and blocks path-traversal probes', async () => {
    const server = createAppServer();

    await withServer(server, async (base) => {
      const homeRes = await fetch(`${base}/`);
      assert.equal(homeRes.status, 200);
      assert.match(homeRes.headers.get('content-type') ?? '', /^text\/html/i);
      const homeHtml = await homeRes.text();
      for (const href of ['/generate', '/pass', '/scan', '/admin']) {
        assert.ok(homeHtml.includes(`href="${href}"`), `Landing page should link to ${href}`);
      }

      const genRes = await fetch(`${base}/generate`);
      assert.equal(genRes.status, 200);
      assert.match(genRes.headers.get('content-type') ?? '', /^text\/html/i);
      const genHtml = await genRes.text();
      assert.match(genHtml, /\/api\/passes\/issue/);
      assert.match(genHtml, /\/api\/passes\/download/);
      assert.match(genHtml, /copy-token-btn/);

      for (const badPath of [
        '/../package.json',
        '/generate/../pass.html',
        '/%2e%2e/src/server.ts',
        '/public/generate.html',
      ]) {
        const res = await fetch(`${base}${badPath}`);
        assert.equal(res.status, 404, `Expected 404 for ${badPath}`);
      }
    });
  });

  it('uses relative /api/ paths in all static HTML pages and checks isSecureContext in scan.html', () => {
    const publicDir = path.resolve(process.cwd(), 'public');
    for (const file of ['index.html', 'generate.html', 'pass.html', 'scan.html', 'admin.html']) {
      const content = readFileSync(path.join(publicDir, file), 'utf8');
      assert.ok(!/localhost:3000/i.test(content), `${file} must not hardcode localhost:3000`);
      assert.ok(!/127\.0\.0\.1:3000/i.test(content), `${file} must not hardcode 127.0.0.1:3000`);
      assert.ok(!/https?:\/\/localhost/i.test(content), `${file} must not hardcode http://localhost`);
      assert.ok(!/https?:\/\/127\.0\.0\.1/i.test(content), `${file} must not hardcode http://127.0.0.1`);

      if (file === 'scan.html') {
        assert.match(content, /window\.isSecureContext/);
        assert.match(content, /ngrok http 3000/);
      }
    }
  });

  it('runs end-to-end issue -> download -> scan -> reject on a single createAppServer() port', async () => {
    const prevWindow = process.env.ENFORCE_ENTRY_WINDOW;
    process.env.ENFORCE_ENTRY_WINDOW = 'false';

    const { privateKey, publicKey } = createTempEs256KeyPair();
    const passes = new Map<string, PassRecord>();
    const rejectedScans = new Set<string>();

    const server = createAppServer({
      issueAndEmailPass: async (input) => {
        const pass: PassRecord = {
          pass_id: 'P5PASS0000000001',
          reg_number: input.regNumber.trim().toUpperCase(),
          holder_name: input.holderName.trim(),
          email: input.email.trim().toLowerCase(),
          event_code: input.eventCode.trim().toUpperCase(),
          used: false,
          revoked: false,
          used_at: null,
          used_lane: null,
          last_scan_id: null,
          email_status: 'SENT',
          created_at: new Date(),
        };
        passes.set(pass.pass_id, pass);
        return { pass, emailStatus: 'SENT', messageId: 'p5-msg-1' };
      },
      findPassByRegAndEvent: async (reg, eventCode) => {
        const normReg = reg.trim().toUpperCase();
        const normEv = eventCode?.trim().toUpperCase();
        return (
          [...passes.values()].find(
            (p) => p.reg_number === normReg && (!normEv || p.event_code === normEv),
          ) ?? null
        );
      },
      signToken: (id) => signPassToken(id, privateKey),
      verifyToken: (t) => verifyPassToken(t, publicKey),
      claimPassAtomic: async ({ passId, laneId, scanId }) => {
        const current = passes.get(passId);
        if (!current) throw new PassNotFoundError(passId);
        if (rejectedScans.has(`${passId}::${scanId}`)) {
          throw new RejectedScanReplayError(passId, scanId);
        }
        if (current.used && current.last_scan_id === scanId && current.used_lane === laneId) {
          return { outcome: 'RETRY', pass: current, scanId, laneId };
        }
        if (current.used) return { outcome: 'ALREADY_USED', pass: current, scanId, laneId };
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
        if (current.used && !current.revoked && current.last_scan_id === scanId) {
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
        }
        return { rejected: false, reason: 'SCAN_ID_MISMATCH', pass: current };
      },
    });

    try {
      await withServer(server, async (base) => {
        // 1. Issue
        const issueRes = await fetch(`${base}/api/passes/issue`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            reg_number: '22BCE0555',
            holder_name: 'Kiran Verma',
            email: 'kiran-secret@example.edu.in',
            event_code: 'VITOPIA26',
          }),
        });
        assert.equal(issueRes.status, 201);
        const issueBody = (await issueRes.json()) as {
          email_status: string;
          pass: Record<string, unknown>;
        };
        assert.equal(issueBody.email_status, 'SENT');
        assert.ok(!('email' in issueBody.pass));

        // 2. Download (returns qr_data_url + qr_token, zero email leak)
        const dlRes = await fetch(
          `${base}/api/passes/download?reg_number=22BCE0555&event_code=VITOPIA26`,
        );
        assert.equal(dlRes.status, 200);
        const dlBody = (await dlRes.json()) as {
          pass_id: string;
          qr_token: string;
          qr_data_url: string;
        };
        assert.ok(!('email' in dlBody));
        assert.ok(!JSON.stringify(dlBody).includes('kiran-secret@example.edu.in'));
        assert.ok(dlBody.qr_data_url.startsWith('data:image/png;base64,'));
        assert.equal(dlBody.qr_token.split('.').length, 2);

        // 3. Scan -> GRANTED
        const scanRes = await fetch(`${base}/api/scans/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            token: dlBody.qr_token,
            lane_id: 'LANE-1',
            scan_id: 'p5-scan-1',
          }),
        });
        assert.equal(scanRes.status, 200);
        assert.equal(((await scanRes.json()) as { outcome: string }).outcome, 'GRANTED');

        // 4. Reject -> rolled back
        const rejRes = await fetch(`${base}/api/scans/reject`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pass_id: dlBody.pass_id,
            lane_id: 'LANE-1',
            scan_id: 'p5-scan-1',
            reason: 'ID mismatch',
          }),
        });
        assert.equal(rejRes.status, 200);
        const rejBody = (await rejRes.json()) as { rejected: boolean; pass: { used: boolean } };
        assert.equal(rejBody.rejected, true);
        assert.equal(rejBody.pass.used, false);
      });
    } finally {
      if (prevWindow === undefined) delete process.env.ENFORCE_ENTRY_WINDOW;
      else process.env.ENFORCE_ENTRY_WINDOW = prevWindow;
    }
  });
});
