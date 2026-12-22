import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { describe, it } from 'node:test';
import type { Transporter } from 'nodemailer';
import {
  issueAndEmailPass,
  sanitizeEmailError,
  sendPassEmail,
} from '../src/mail/vitapMailer.js';
import type { PassRecord } from '../src/passes/repo.js';
import { signPassToken } from '../src/qr/sign.js';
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

describe('Phase 6 rich pass email composition & secret redaction', () => {
  it('composes HTML + plain-text email with inline CID QR, downloadable PNG, and optional PUBLIC_BASE_URL/pass link', async () => {
    const prevFrom = process.env.SMTP_FROM;
    const prevBaseUrl = process.env.PUBLIC_BASE_URL;
    const prevPass = process.env.SMTP_PASS;
    process.env.SMTP_FROM = 'VITOPIA Events <no-reply@example.edu.in>';
    process.env.SMTP_PASS = 'super-secret-app-password';
    process.env.PUBLIC_BASE_URL = 'https://vitopia-test.ngrok-free.app/';

    const captured: Array<Record<string, unknown>> = [];
    const fakeTransport = {
      sendMail: async (msg: Record<string, unknown>) => {
        captured.push(msg);
        return { messageId: 'p6-msg-1' };
      },
    } as unknown as Transporter;

    const qrPng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

    try {
      // With PUBLIC_BASE_URL set
      const res1 = await sendPassEmail(
        {
          to: 'student@example.edu.in',
          holderName: 'Riya <Sharma>',
          regNumber: '22BCE0777',
          eventCode: 'VITOPIA26',
          passId: 'P6PASS0000000001',
          qrPngBuffer: qrPng,
        },
        fakeTransport,
      );
      assert.equal(res1.messageId, 'p6-msg-1');

      const msg1 = captured[0]!;
      const text1 = String(msg1.text);
      const html1 = String(msg1.html);
      const attachments1 = msg1.attachments as Array<Record<string, unknown>>;

      for (const expected of [
        'Riya <Sharma>',
        '22BCE0777',
        'VITOPIA26',
        'P6PASS0000000001',
        '7:00 PM - 9:00 PM IST',
        'no re-entry',
        'college ID card',
        'screenshot',
        'https://vitopia-test.ngrok-free.app/pass',
      ]) {
        assert.ok(text1.includes(expected), `Plain-text email should include "${expected}"`);
      }

      for (const expected of [
        'Riya &lt;Sharma&gt;',
        '22BCE0777',
        'VITOPIA26',
        'P6PASS0000000001',
        '7:00 PM &ndash; 9:00 PM IST',
        'no re-entry',
        'college ID card',
        'screenshot',
        'cid:vitopia-qr@local',
        'https://vitopia-test.ngrok-free.app/pass',
      ]) {
        assert.ok(html1.includes(expected), `HTML email should include "${expected}"`);
      }

      assert.equal(attachments1.length, 2);
      const inlineAtt = attachments1.find((a) => a.cid === 'vitopia-qr@local');
      const downloadAtt = attachments1.find((a) => a.contentDisposition === 'attachment');
      assert.ok(inlineAtt);
      assert.equal(inlineAtt.contentDisposition, 'inline');
      assert.equal(inlineAtt.contentType, 'image/png');
      assert.ok(downloadAtt);
      assert.equal(downloadAtt.filename, 'vitopia-pass-22BCE0777.png');
      assert.equal(downloadAtt.contentType, 'image/png');

      // Never leak SMTP_PASS in email body/headers
      assert.ok(!JSON.stringify(msg1).includes('super-secret-app-password'));

      // Without PUBLIC_BASE_URL set — omit re-download link gracefully
      delete process.env.PUBLIC_BASE_URL;
      await sendPassEmail(
        {
          to: 'student@example.edu.in',
          holderName: 'Riya Sharma',
          regNumber: '22BCE0777',
          eventCode: 'VITOPIA26',
          passId: 'P6PASS0000000001',
          qrPngBuffer: qrPng,
        },
        fakeTransport,
      );
      const msg2 = captured[1]!;
      assert.ok(!String(msg2.text).includes('/pass'));
      assert.ok(!String(msg2.html).includes('/pass'));
    } finally {
      if (prevFrom === undefined) delete process.env.SMTP_FROM;
      else process.env.SMTP_FROM = prevFrom;
      if (prevBaseUrl === undefined) delete process.env.PUBLIC_BASE_URL;
      else process.env.PUBLIC_BASE_URL = prevBaseUrl;
      if (prevPass === undefined) delete process.env.SMTP_PASS;
      else process.env.SMTP_PASS = prevPass;
    }
  });

  it('keeps DB-first pass committed as FAILED and redacts SMTP secrets on failure', async () => {
    const prevPass = process.env.SMTP_PASS;
    const prevUser = process.env.SMTP_USER;
    process.env.SMTP_PASS = 'top-secret-gmail-app-pw';
    process.env.SMTP_USER = 'mailer-bot@example.edu.in';

    const { privateKey } = createTempEs256KeyPair();
    const events: string[] = [];
    let storedPass: PassRecord | null = null;

    try {
      const result = await issueAndEmailPass(
        {
          regNumber: '22BCE0888',
          holderName: 'Vikram Das',
          email: 'vikram@example.edu.in',
          eventCode: 'VITOPIA26',
        },
        {
          createPass: async (input) => {
            storedPass = {
              pass_id: 'P6FAIL0000000001',
              reg_number: input.regNumber,
              holder_name: input.holderName,
              email: input.email,
              event_code: input.eventCode,
              used: false,
              revoked: false,
              used_at: null,
              used_lane: null,
              last_scan_id: null,
              email_status: 'PENDING',
              created_at: new Date(),
            };
            events.push('db_committed:PENDING');
            return storedPass;
          },
          updateEmailStatus: async (_id, status) => {
            assert.ok(storedPass);
            storedPass = { ...storedPass, email_status: status };
            events.push(`status:${status}`);
            return storedPass;
          },
          signToken: (id) => signPassToken(id, privateKey),
          sendEmail: async (input) => {
            assert.equal(input.regNumber, '22BCE0888');
            events.push('smtp_attempt');
            throw new Error(
              '535 Invalid login for mailer-bot@example.edu.in with top-secret-gmail-app-pw',
            );
          },
        },
      );

      assert.deepEqual(events, ['db_committed:PENDING', 'smtp_attempt', 'status:FAILED']);
      assert.equal(result.emailStatus, 'FAILED');
      assert.equal(result.pass.email_status, 'FAILED');
      assert.ok(result.error);
      assert.ok(!result.error.includes('top-secret-gmail-app-pw'));
      assert.ok(!result.error.includes('mailer-bot@example.edu.in'));
      assert.match(result.error, /\[REDACTED\]/);
      assert.match(sanitizeEmailError(new Error('AUTH PLAIN dXNlcjpwYXNz')), /\[REDACTED\]/);
    } finally {
      if (prevPass === undefined) delete process.env.SMTP_PASS;
      else process.env.SMTP_PASS = prevPass;
      if (prevUser === undefined) delete process.env.SMTP_USER;
      else process.env.SMTP_USER = prevUser;
    }
  });

  it('surfaces email_status and sanitized email_error on POST /api/passes/issue', async () => {
    const prevPass = process.env.SMTP_PASS;
    process.env.SMTP_PASS = 'never-leak-this-secret';

    const server = createAppServer({
      issueAndEmailPass: async (input) => ({
        pass: {
          pass_id: 'P6HTTP0000000001',
          reg_number: input.regNumber,
          holder_name: input.holderName,
          email: input.email,
          event_code: input.eventCode,
          used: false,
          revoked: false,
          used_at: null,
          used_lane: null,
          last_scan_id: null,
          email_status: 'FAILED',
          created_at: new Date(),
        },
        emailStatus: 'FAILED',
        error: 'SMTP auth rejected: never-leak-this-secret',
      }),
    });

    try {
      await withServer(server, async (base) => {
        const res = await fetch(`${base}/api/passes/issue`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            reg_number: '22BCE0999',
            holder_name: 'Neha Rao',
            email: 'neha@example.edu.in',
            event_code: 'VITOPIA26',
          }),
        });
        assert.equal(res.status, 201);
        const body = (await res.json()) as {
          email_status: string;
          email_error?: string;
          pass: Record<string, unknown>;
        };
        assert.equal(body.email_status, 'FAILED');
        assert.ok(body.email_error);
        assert.ok(!body.email_error.includes('never-leak-this-secret'));
        assert.match(body.email_error, /\[REDACTED\]/);
        assert.ok(!('email' in body.pass));
      });
    } finally {
      if (prevPass === undefined) delete process.env.SMTP_PASS;
      else process.env.SMTP_PASS = prevPass;
    }
  });
});
