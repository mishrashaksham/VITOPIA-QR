import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { closePool, query } from '../src/db/pool.js';
import { issueAndEmailPass } from '../src/mail/vitapMailer.js';
import {
  claimPassAtomic,
  createPass,
  generatePassId,
  getPassByRegNumber,
  rejectScanAtomic,
  revokePass,
  type PassRecord,
} from '../src/passes/repo.js';
import { generateQrDataUrl, generateQrPngBuffer } from '../src/qr/qrImage.js';
import { signPassToken, verifyPassToken } from '../src/qr/sign.js';
import { getEntryWindowStatus } from '../src/server.js';

function createTempEs256KeyPair() {
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

describe('ES256 QR token security (no DB required)', () => {
  it('signs only pass_id + ES256 signature with zero PII and verifies cleanly', () => {
    const { privateKey, publicKey } = createTempEs256KeyPair();
    const passId = generatePassId();
    const token = signPassToken(passId, privateKey);

    assert.equal(token.split('.').length, 2);
    assert.ok(token.startsWith(`${passId}.`));
    assert.ok(!token.includes('@'));
    assert.ok(!token.includes('22BCE'));

    const verified = verifyPassToken(token, publicKey);
    assert.deepEqual(verified, { valid: true, passId });
  });

  it('rejects tampered pass_id, tampered signature, malformed tokens, and wrong key', () => {
    const kp1 = createTempEs256KeyPair();
    const kp2 = createTempEs256KeyPair();
    const passId = generatePassId();
    const token = signPassToken(passId, kp1.privateKey);
    const [, sig] = token.split('.');

    assert.equal(verifyPassToken(`OTHERPASSID01.${sig}`, kp1.publicKey).valid, false);
    assert.equal(verifyPassToken(`${passId}.${sig}x`, kp1.publicKey).valid, false);
    assert.equal(verifyPassToken(token, kp2.publicKey).valid, false);
    assert.equal(verifyPassToken('not-a-token', kp1.publicKey).valid, false);
  });

  it('renders QR PNG buffer and data URL', async () => {
    const { privateKey } = createTempEs256KeyPair();
    const token = signPassToken(generatePassId(), privateKey);

    const png = await generateQrPngBuffer(token);
    assert.ok(Buffer.isBuffer(png));
    assert.deepEqual([...png.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

    const dataUrl = await generateQrDataUrl(token);
    assert.ok(dataUrl.startsWith('data:image/png;base64,'));
  });
});

describe('DB-first invariant ordering & entry window (no DB required)', () => {
  it('never emits an email if the DB insert fails', async () => {
    let mailCalled = false;

    await assert.rejects(
      () =>
        issueAndEmailPass(
          {
            regNumber: '22BCE9999',
            holderName: 'Test Student',
            email: 'student@example.edu.in',
            eventCode: 'VITOPIA26',
          },
          {
            createPass: async () => {
              throw new Error('simulated DB insert failure');
            },
            sendEmail: async () => {
              mailCalled = true;
              return { messageId: 'should-not-happen' };
            },
          },
        ),
      /simulated DB insert failure/,
    );

    assert.equal(mailCalled, false);
  });

  it('enforces single-day 7:00 PM to 9:00 PM IST window without rollover', () => {
    // 18:59 IST = 13:29 UTC
    assert.equal(getEntryWindowStatus(new Date('2026-12-21T13:29:00Z')).open, false);
    // 19:00 IST = 13:30 UTC
    assert.equal(getEntryWindowStatus(new Date('2026-12-21T13:30:00Z')).open, true);
    // 20:59 IST = 15:29 UTC
    assert.equal(getEntryWindowStatus(new Date('2026-12-21T15:29:00Z')).open, true);
    // 21:00 IST = 15:30 UTC
    assert.equal(getEntryWindowStatus(new Date('2026-12-21T15:30:00Z')).open, false);
    // 09:05 IST = 03:35 UTC (explicitly closed; no 9 AM-9 AM rollover)
    assert.equal(getEntryWindowStatus(new Date('2026-12-21T03:35:00Z')).open, false);
  });
});

const dbUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL;
if (dbUrl) {
  process.env.DATABASE_URL = dbUrl;
}

describe(
  'PostgreSQL Phase 1 invariants',
  { skip: dbUrl ? false : 'Set TEST_DATABASE_URL or DATABASE_URL to run PostgreSQL integration tests.' },
  () => {
    const runTag = `T${randomBytes(3).toString('hex').toUpperCase()}`;
    const createdPassIds: string[] = [];
    const { privateKey } = createTempEs256KeyPair();

    async function makePass(suffix: string): Promise<PassRecord> {
      const pass = await createPass({
        regNumber: `${runTag}${suffix}`,
        holderName: `Student ${suffix}`,
        email: `${suffix.toLowerCase()}@example.edu.in`,
        eventCode: 'VITOPIA26',
      });
      createdPassIds.push(pass.pass_id);
      return pass;
    }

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

    it('keeps committed pass row in PostgreSQL with email_status=FAILED when mail fails', async () => {
      const events: string[] = [];

      const result = await issueAndEmailPass(
        {
          regNumber: `${runTag}MAILFAIL`,
          holderName: 'Mail Failure Case',
          email: 'fail@example.edu.in',
          eventCode: 'VITOPIA26',
        },
        {
          createPass: async (input) => {
            const p = await createPass(input);
            createdPassIds.push(p.pass_id);
            events.push(`db_committed:${p.email_status}`);
            return p;
          },
          signToken: (id) => signPassToken(id, privateKey),
          sendEmail: async () => {
            events.push('mail_attempted');
            throw new Error('SMTP relay unavailable');
          },
        },
      );

      assert.deepEqual(events, ['db_committed:PENDING', 'mail_attempted']);
      assert.equal(result.emailStatus, 'FAILED');
      assert.match(result.error ?? '', /SMTP relay unavailable/);

      const persisted = await getPassByRegNumber(`${runTag}MAILFAIL`);
      assert.ok(persisted);
      assert.equal(persisted.pass_id, result.pass.pass_id);
      assert.equal(persisted.email_status, 'FAILED');
    });

    it('grants strictly one entry under concurrent duplicate scans (Promise.all)', async () => {
      const pass = await makePass('CONCUR');
      const lanes = ['LANE-1', 'LANE-2', 'LANE-3', 'LANE-1', 'LANE-2', 'LANE-3'];

      const results = await Promise.all(
        lanes.map((laneId, idx) =>
          claimPassAtomic({
            passId: pass.pass_id,
            laneId,
            scanId: `scan-${runTag}-${idx}`,
          }),
        ),
      );

      const granted = results.filter((r) => r.outcome === 'GRANTED');
      const alreadyUsed = results.filter((r) => r.outcome === 'ALREADY_USED');

      assert.equal(granted.length, 1);
      assert.equal(alreadyUsed.length, lanes.length - 1);

      const logs = await query<{ action: string; count: string }>(
        `SELECT action, COUNT(*)::text AS count
         FROM scan_logs
         WHERE pass_id = $1
         GROUP BY action`,
        [pass.pass_id],
      );
      const counts = Object.fromEntries(logs.rows.map((r) => [r.action, Number(r.count)]));
      assert.equal(counts.GRANTED, 1);
      assert.equal(counts.ALREADY_USED, lanes.length - 1);
    });

    it('treats retries with the exact same scan_id as idempotent without duplicate GRANTED logs', async () => {
      const pass = await makePass('RETRY');
      const scanId = `scan-retry-${runTag}`;

      const first = await claimPassAtomic({ passId: pass.pass_id, laneId: 'LANE-1', scanId });
      const second = await claimPassAtomic({ passId: pass.pass_id, laneId: 'LANE-1', scanId });
      const third = await claimPassAtomic({ passId: pass.pass_id, laneId: 'LANE-1', scanId });

      assert.equal(first.outcome, 'GRANTED');
      assert.equal(second.outcome, 'RETRY');
      assert.equal(third.outcome, 'RETRY');

      const grantedLogs = await query<{ count: string }>(
        `SELECT COUNT(*)::text AS count
         FROM scan_logs
         WHERE pass_id = $1 AND action = 'GRANTED'`,
        [pass.pass_id],
      );
      assert.equal(Number(grantedLogs.rows[0]?.count), 1);
    });

    it('rolls back only matching scan_id on Reject and allows real owner to enter later', async () => {
      const pass = await makePass('REJECT');
      const badScanId = `scan-bad-${runTag}`;
      const wrongScanId = `scan-wrong-${runTag}`;
      const ownerScanId = `scan-owner-${runTag}`;

      const initial = await claimPassAtomic({ passId: pass.pass_id, laneId: 'LANE-2', scanId: badScanId });
      assert.equal(initial.outcome, 'GRANTED');

      const mismatchedReject = await rejectScanAtomic({
        passId: pass.pass_id,
        scanId: wrongScanId,
        laneId: 'LANE-2',
        reason: 'Wrong scan id test',
      });
      assert.equal(mismatchedReject.rejected, false);
      if (!mismatchedReject.rejected) {
        assert.equal(mismatchedReject.reason, 'SCAN_ID_MISMATCH');
      }

      const validReject = await rejectScanAtomic({
        passId: pass.pass_id,
        scanId: badScanId,
        laneId: 'LANE-2',
        reason: 'College ID photo mismatch',
      });
      assert.equal(validReject.rejected, true);
      assert.equal(validReject.pass.used, false);
      assert.equal(validReject.pass.last_scan_id, null);

      const ownerEntry = await claimPassAtomic({ passId: pass.pass_id, laneId: 'LANE-3', scanId: ownerScanId });
      assert.equal(ownerEntry.outcome, 'GRANTED');

      const logs = await query<{ action: string }>(
        `SELECT action FROM scan_logs WHERE pass_id = $1 ORDER BY log_id ASC`,
        [pass.pass_id],
      );
      assert.deepEqual(
        logs.rows.map((r) => r.action),
        ['GRANTED', 'REJECTED', 'GRANTED'],
      );
    });

    it('denies revoked passes and records REVOKED audit event', async () => {
      const pass = await makePass('REVOKED');

      const revoked = await revokePass({ passId: pass.pass_id, reason: 'Duplicate pass issued' });
      assert.equal(revoked.revoked, true);

      const scan = await claimPassAtomic({
        passId: pass.pass_id,
        laneId: 'LANE-1',
        scanId: `scan-revoked-${runTag}`,
      });
      assert.equal(scan.outcome, 'REVOKED');

      const revokedLogs = await query<{ count: string }>(
        `SELECT COUNT(*)::text AS count
         FROM scan_logs
         WHERE pass_id = $1 AND action = 'REVOKED'`,
        [pass.pass_id],
      );
      assert.equal(Number(revokedLogs.rows[0]?.count), 2);
    });
  },
);
