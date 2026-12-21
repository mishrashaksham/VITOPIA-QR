import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { retryPendingEmails } from '../scripts/retry-emails.js';
import { closePool, query } from '../src/db/pool.js';
import { issueAndEmailPass } from '../src/mail/vitapMailer.js';
import {
  importPasses,
  parseCsvRecords,
  parseImportContent,
} from '../src/passes/batchImport.js';
import {
  createPass,
  findPassByRegAndEvent,
  listPassesNeedingEmail,
  revokePass,
  updatePassEmailStatus,
  type CreatePassInput,
  type EmailStatus,
  type PassRecord,
} from '../src/passes/repo.js';
import { signPassToken, verifyPassToken } from '../src/qr/sign.js';
import { createAppServer } from '../src/server.js';

function createTempEs256KeyPair() {
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

function makeFakePass(overrides: Partial<PassRecord> = {}): PassRecord {
  return {
    pass_id: overrides.pass_id ?? 'FAKEPASS00000001',
    reg_number: overrides.reg_number ?? '22BCE0001',
    holder_name: overrides.holder_name ?? 'Aarav Sharma',
    email: overrides.email ?? 'aarav@example.edu.in',
    event_code: overrides.event_code ?? 'VITOPIA26',
    used: overrides.used ?? false,
    revoked: overrides.revoked ?? false,
    used_at: overrides.used_at ?? null,
    used_lane: overrides.used_lane ?? null,
    last_scan_id: overrides.last_scan_id ?? null,
    email_status: overrides.email_status ?? 'PENDING',
    created_at: overrides.created_at ?? new Date(),
  };
}

describe('Phase 2 batch import parsing & validation (no DB required)', () => {
  it('parses quoted CSV fields, skips blank lines, and normalizes headers', () => {
    const csv = [
      '\uFEFFreg_number, holder_name, email, event_code',
      '22bce0001,"Sharma, ""Aarav""",AARAV@EXAMPLE.EDU.IN,vitopia26',
      '',
      '22BCE0002,Diya Nair,diya@example.edu.in,VITOPIA26',
    ].join('\r\n');

    const rows = parseCsvRecords(csv);
    assert.equal(rows.length, 2);
    assert.equal(rows[0]?.holder_name, 'Sharma, "Aarav"');
    assert.equal(rows[1]?.reg_number, '22BCE0002');
  });

  it('rejects CSV missing required columns and non-array JSON', () => {
    assert.throws(() => parseCsvRecords('reg_number,email\n22BCE0001,a@b.com'), /missing required/);
    assert.throws(() => parseImportContent('{"reg_number":"22BCE0001"}', 'json'), /array/);
  });

  it('validates rows, detects DB + in-file duplicates, and respects --allow-duplicate', async () => {
    const rows = [
      { reg_number: '22BCE0001', holder_name: 'Existing', email: 'e@example.edu.in', event_code: 'VITOPIA26' },
      { reg_number: '22BCE0002', holder_name: 'Valid', email: 'v@example.edu.in', event_code: 'VITOPIA26' },
      { reg_number: '22bce0002', holder_name: 'In-File Dup', email: 'v@example.edu.in', event_code: 'vitopia26' },
      { reg_number: '22BCE0003', holder_name: 'Bad Email', email: 'not-an-email', event_code: 'VITOPIA26' },
      { reg_number: '22BCE0004', holder_name: '', email: 'm@example.edu.in', event_code: 'VITOPIA26' },
    ];

    const created: CreatePassInput[] = [];
    const summary = await importPasses(
      rows,
      { skipEmail: true },
      {
        findExisting: async (reg, event) =>
          reg === '22BCE0001' && event === 'VITOPIA26' ? makeFakePass() : null,
        createPass: async (input) => {
          created.push(input);
          return makeFakePass({
            pass_id: `TESTPASS0000000${created.length}`,
            reg_number: input.regNumber,
            holder_name: input.holderName,
            email: input.email,
            event_code: input.eventCode,
          });
        },
      },
    );

    assert.equal(summary.total, 5);
    assert.equal(summary.inserted, 1);
    assert.equal(summary.sent, 0);
    assert.equal(summary.mail_failed, 0);
    assert.equal(summary.skipped_duplicate, 2);
    assert.equal(summary.invalid_rows.length, 2);
    assert.equal(summary.invalid_rows[0]?.row, 4);
    assert.equal(summary.invalid_rows[1]?.row, 5);
    assert.equal(created[0]?.regNumber, '22BCE0002');

    let allowDupInserted = 0;
    const dupSummary = await importPasses(
      rows.slice(0, 3),
      { allowDuplicate: true, skipEmail: true },
      {
        findExisting: async () => makeFakePass(),
        createPass: async (input) => {
          allowDupInserted += 1;
          return makeFakePass({ reg_number: input.regNumber });
        },
      },
    );
    assert.equal(dupSummary.skipped_duplicate, 0);
    assert.equal(dupSummary.inserted, 3);
    assert.equal(allowDupInserted, 3);
  });

  it('supports --dry-run (no writes/emails) and --skip-email (PENDING DB insert only)', async () => {
    const rows = [
      { reg_number: '22BCE0010', holder_name: 'Dry Run', email: 'dry@example.edu.in', event_code: 'VITOPIA26' },
    ];
    let writeCount = 0;
    let mailCount = 0;

    const drySummary = await importPasses(
      rows,
      { dryRun: true },
      {
        findExisting: async () => null,
        createPass: async () => {
          writeCount += 1;
          return makeFakePass();
        },
        issueAndEmail: async () => {
          mailCount += 1;
          return { pass: makeFakePass(), emailStatus: 'SENT' };
        },
      },
    );

    assert.equal(drySummary.dry_run, true);
    assert.equal(drySummary.total, 1);
    assert.equal(drySummary.inserted, 0);
    assert.equal(writeCount, 0);
    assert.equal(mailCount, 0);

    const skipSummary = await importPasses(
      rows,
      { skipEmail: true },
      {
        findExisting: async () => null,
        createPass: async () => {
          writeCount += 1;
          return makeFakePass({ email_status: 'PENDING' });
        },
        issueAndEmail: async () => {
          mailCount += 1;
          return { pass: makeFakePass(), emailStatus: 'SENT' };
        },
      },
    );

    assert.equal(skipSummary.skip_email, true);
    assert.equal(skipSummary.inserted, 1);
    assert.equal(writeCount, 1);
    assert.equal(mailCount, 0);
  });

  it('preserves DB-first pass on mail failure during batch import and retries to SENT', async () => {
    const { privateKey } = createTempEs256KeyPair();
    const store = new Map<string, PassRecord>();
    const events: string[] = [];

    const persist = async (input: CreatePassInput): Promise<PassRecord> => {
      const pass = makeFakePass({
        pass_id: `BATCHPASS00000${store.size + 10}`,
        reg_number: input.regNumber,
        holder_name: input.holderName,
        email: input.email,
        event_code: input.eventCode,
        email_status: 'PENDING',
      });
      store.set(pass.pass_id, pass);
      events.push(`db_committed:${pass.email_status}`);
      return pass;
    };

    const markStatus = async (passId: string, status: EmailStatus): Promise<PassRecord> => {
      const existing = store.get(passId);
      assert.ok(existing);
      const updated = { ...existing, email_status: status };
      store.set(passId, updated);
      events.push(`status:${status}`);
      return updated;
    };

    const importSummary = await importPasses(
      [
        {
          reg_number: '22BCE0020',
          holder_name: 'Retry Me',
          email: 'retry@example.edu.in',
          event_code: 'VITOPIA26',
        },
      ],
      { concurrency: 1 },
      {
        findExisting: async () => null,
        issueAndEmail: (input) =>
          issueAndEmailPass(input, {
            createPass: persist,
            updateEmailStatus: markStatus,
            signToken: (id) => signPassToken(id, privateKey),
            sendEmail: async () => {
              events.push('mail_attempt_1');
              throw new Error('SMTP temporary outage');
            },
          }),
      },
    );

    assert.equal(importSummary.inserted, 1);
    assert.equal(importSummary.sent, 0);
    assert.equal(importSummary.mail_failed, 1);
    assert.deepEqual(events, ['db_committed:PENDING', 'mail_attempt_1', 'status:FAILED']);
    assert.equal(store.size, 1);

    const retrySummary = await retryPendingEmails(
      { limit: 10 },
      {
        listPending: async () =>
          [...store.values()].filter(
            (p) => (p.email_status === 'FAILED' || p.email_status === 'PENDING') && !p.revoked,
          ),
        updateEmailStatus: markStatus,
        signToken: (id) => signPassToken(id, privateKey),
        sendEmail: async () => {
          events.push('mail_attempt_2');
          return { messageId: 'retry-ok-1' };
        },
      },
    );

    assert.equal(retrySummary.candidates, 1);
    assert.equal(retrySummary.sent, 1);
    assert.equal(retrySummary.failed, 0);
    assert.deepEqual(events, [
      'db_committed:PENDING',
      'mail_attempt_1',
      'status:FAILED',
      'mail_attempt_2',
      'status:SENT',
    ]);
    assert.equal([...store.values()][0]?.email_status, 'SENT');
  });
});

describe('Phase 2 re-download API & static /pass page (no DB required)', () => {
  it('serves /pass HTML with 200 and handles download happy/400/404/403 without leaking email', async () => {
    const { privateKey, publicKey } = createTempEs256KeyPair();
    const validPass = makeFakePass({
      pass_id: 'DOWNPASS00000001',
      reg_number: '22BCE0101',
      holder_name: 'Meera Iyer',
      email: 'secret-student@example.edu.in',
      event_code: 'VITOPIA26',
      used: false,
      revoked: false,
      email_status: 'SENT',
    });
    const revokedPass = makeFakePass({
      pass_id: 'DOWNPASS00000002',
      reg_number: '22BCE0102',
      revoked: true,
    });

    const server = createAppServer({
      findPassByRegAndEvent: async (reg) => {
        const key = reg.trim().toUpperCase();
        if (key === validPass.reg_number) return validPass;
        if (key === revokedPass.reg_number) return revokedPass;
        return null;
      },
      signToken: (id) => signPassToken(id, privateKey),
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const { port } = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${port}`;

    try {
      // Static /pass page
      const pageRes = await fetch(`${base}/pass`);
      assert.equal(pageRes.status, 200);
      assert.match(pageRes.headers.get('content-type') ?? '', /^text\/html/i);
      const html = await pageRes.text();
      assert.match(html, /Save \/ Screenshot this QR/);

      // Missing query param -> 400
      const badRes = await fetch(`${base}/api/passes/download`);
      assert.equal(badRes.status, 400);

      // Missing pass -> 404
      const notFoundRes = await fetch(`${base}/api/passes/download?reg_number=22BCE9999`);
      assert.equal(notFoundRes.status, 404);

      // Revoked pass -> 403
      const revokedRes = await fetch(`${base}/api/passes/download?reg_number=22BCE0102`);
      assert.equal(revokedRes.status, 403);
      const revokedBody = (await revokedRes.json()) as Record<string, unknown>;
      assert.equal(revokedBody.error, 'PASS_REVOKED');

      // Valid pass -> 200 with QR data URL and ZERO email leak
      const okRes = await fetch(`${base}/api/passes/download?reg_number=22bce0101`);
      assert.equal(okRes.status, 200);
      const body = (await okRes.json()) as Record<string, unknown>;
      assert.equal(body.pass_id, validPass.pass_id);
      assert.equal(body.reg_number, validPass.reg_number);
      assert.equal(body.holder_name, validPass.holder_name);
      assert.equal(body.event_code, validPass.event_code);
      assert.equal(body.used, false);
      assert.equal(body.revoked, false);
      assert.equal(body.email_status, 'SENT');
      assert.ok(!('email' in body));
      assert.ok(!JSON.stringify(body).includes('secret-student@example.edu.in'));
      assert.equal(typeof body.qr_data_url, 'string');
      assert.ok((body.qr_data_url as string).startsWith('data:image/png;base64,'));

      // Verify server's signing function produces a valid token for the same keypair
      assert.deepEqual(
        verifyPassToken(signPassToken(validPass.pass_id, privateKey), publicKey),
        { valid: true, passId: validPass.pass_id },
      );
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });
});

const dbUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL;
if (dbUrl) {
  process.env.DATABASE_URL = dbUrl;
}

describe(
  'PostgreSQL Phase 2 helpers & retry flow',
  { skip: dbUrl ? false : 'Set TEST_DATABASE_URL or DATABASE_URL to run PostgreSQL Phase 2 tests.' },
  () => {
    const runTag = `P2${randomBytes(3).toString('hex').toUpperCase()}`;
    const createdPassIds: string[] = [];
    const { privateKey } = createTempEs256KeyPair();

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

    it('finds pass by (reg_number, event_code) and retries FAILED/PENDING non-revoked passes', async () => {
      const passFailed = await createPass({
        regNumber: `${runTag}01`,
        holderName: 'Batch Student 1',
        email: 'b1@example.edu.in',
        eventCode: 'VITOPIA26',
      });
      createdPassIds.push(passFailed.pass_id);
      await updatePassEmailStatus(passFailed.pass_id, 'FAILED');

      const passRevoked = await createPass({
        regNumber: `${runTag}02`,
        holderName: 'Revoked Student',
        email: 'b2@example.edu.in',
        eventCode: 'VITOPIA26',
      });
      createdPassIds.push(passRevoked.pass_id);
      await revokePass({ passId: passRevoked.pass_id, reason: 'Test revoke' });

      const found = await findPassByRegAndEvent(`${runTag}01`, 'VITOPIA26');
      assert.equal(found?.pass_id, passFailed.pass_id);
      assert.equal(await findPassByRegAndEvent(`${runTag}01`, 'OTHER_EVENT'), null);

      const candidates = await listPassesNeedingEmail();
      const candidateIds = candidates.map((p) => p.pass_id);
      assert.ok(candidateIds.includes(passFailed.pass_id));
      assert.ok(!candidateIds.includes(passRevoked.pass_id));

      const retryRes = await retryPendingEmails(
        {},
        {
          listPending: async () => candidates.filter((p) => p.pass_id === passFailed.pass_id),
          signToken: (id) => signPassToken(id, privateKey),
          sendEmail: async () => ({ messageId: 'pg-retry-1' }),
        },
      );
      assert.equal(retryRes.sent, 1);

      const afterRetry = await findPassByRegAndEvent(`${runTag}01`, 'VITOPIA26');
      assert.equal(afterRetry?.email_status, 'SENT');
    });
  },
);
