import nodemailer, { type Transporter } from 'nodemailer';
import {
  createPass,
  updatePassEmailStatus,
  type CreatePassInput,
  type EmailStatus,
  type PassRecord,
} from '../passes/repo.js';
import { generateQrPngBuffer } from '../qr/qrImage.js';
import { signPassToken } from '../qr/sign.js';

export interface SendPassEmailInput {
  to: string;
  holderName: string;
  eventCode: string;
  passId: string;
  qrPngBuffer: Buffer;
}

export interface SendPassEmailResult {
  messageId: string;
}

export interface MailerDeps {
  createPass?: (input: CreatePassInput) => Promise<PassRecord>;
  updateEmailStatus?: (passId: string, status: EmailStatus) => Promise<PassRecord>;
  signToken?: (passId: string) => string;
  renderQrPng?: (token: string) => Promise<Buffer>;
  sendEmail?: (input: SendPassEmailInput) => Promise<SendPassEmailResult>;
}

export interface IssueAndEmailResult {
  pass: PassRecord;
  emailStatus: Exclude<EmailStatus, 'PENDING'>;
  messageId?: string;
  error?: string;
}

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value.trim() === '') return fallback;
  return value.trim().toLowerCase() === 'true';
}

export function createSmtpTransportFromEnv(): Transporter {
  const host = process.env.SMTP_HOST?.trim();
  if (!host) {
    throw new Error('SMTP_HOST environment variable is required to send pass emails.');
  }

  const port = Number(process.env.SMTP_PORT ?? 587);
  const secure = parseBool(process.env.SMTP_SECURE, port === 465);
  const requireTLS = parseBool(process.env.SMTP_REQUIRE_TLS, !secure);
  const rejectUnauthorized = parseBool(process.env.SMTP_REJECT_UNAUTHORIZED, true);
  const user = process.env.SMTP_USER?.trim();
  const pass = process.env.SMTP_PASS;

  return nodemailer.createTransport({
    host,
    port,
    secure,
    requireTLS,
    tls: { rejectUnauthorized },
    auth: user && pass ? { user, pass } : undefined,
  });
}

export async function sendPassEmail(
  input: SendPassEmailInput,
  transport?: Transporter,
): Promise<SendPassEmailResult> {
  const from = process.env.SMTP_FROM?.trim();
  if (!from) {
    throw new Error('SMTP_FROM environment variable is required.');
  }

  const mailer = transport ?? createSmtpTransportFromEnv();
  const cid = 'vitopia-qr@local';

  const info = await mailer.sendMail({
    from,
    to: input.to,
    subject: `Your VITOPIA Entry Pass (${input.eventCode})`,
    text: [
      `Hello ${input.holderName},`,
      '',
      `Here is your single-entry QR pass for ${input.eventCode}.`,
      `Pass ID: ${input.passId}`,
      'Entry window: 7:00 PM - 9:00 PM IST (no re-entry).',
      'Please carry your college ID card for verification at the gate.',
    ].join('\n'),
    html: [
      `<p>Hello ${escapeHtml(input.holderName)},</p>`,
      `<p>Here is your single-entry QR pass for <strong>${escapeHtml(input.eventCode)}</strong>.</p>`,
      `<p><img src="cid:${cid}" alt="VITOPIA Entry QR Pass" width="260" height="260" /></p>`,
      `<p><strong>Pass ID:</strong> <code>${escapeHtml(input.passId)}</code></p>`,
      '<p>Entry window: <strong>7:00 PM &ndash; 9:00 PM IST</strong> (single entry, no re-entry). Please carry your college ID card for verification at the gate.</p>',
    ].join('\n'),
    attachments: [
      {
        filename: `vitopia-pass-${input.passId}.png`,
        content: input.qrPngBuffer,
        contentType: 'image/png',
        cid,
      },
    ],
  });

  return { messageId: info.messageId };
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/**
 * Invariant #1 (DB-first email order):
 * 1. Commit the pass row in PostgreSQL with email_status='PENDING' FIRST.
 *    If DB insert fails, throw immediately without ever sending an email.
 * 2. Generate the ES256 QR token + PNG and dispatch via VIT-AP mail relay.
 * 3. Update email_status to 'SENT' on success, or 'FAILED' on mail error.
 *    Never roll back the committed pass row when email delivery fails.
 */
export async function issueAndEmailPass(
  input: CreatePassInput,
  deps: MailerDeps = {},
): Promise<IssueAndEmailResult> {
  const persistPass = deps.createPass ?? createPass;
  const markEmailStatus = deps.updateEmailStatus ?? updatePassEmailStatus;
  const signToken = deps.signToken ?? ((id: string) => signPassToken(id));
  const renderQrPng = deps.renderQrPng ?? generateQrPngBuffer;
  const dispatchEmail = deps.sendEmail ?? sendPassEmail;

  // Step 1: Commit DB row before any signing/email side effects.
  const committedPass = await persistPass(input);

  // Step 2: Sign QR & send email; update status without ever deleting/rolling back DB row.
  try {
    const token = signToken(committedPass.pass_id);
    const qrPngBuffer = await renderQrPng(token);
    const mailResult = await dispatchEmail({
      to: committedPass.email,
      holderName: committedPass.holder_name,
      eventCode: committedPass.event_code,
      passId: committedPass.pass_id,
      qrPngBuffer,
    });

    const updatedPass = await markEmailStatus(committedPass.pass_id, 'SENT');
    return {
      pass: updatedPass,
      emailStatus: 'SENT',
      messageId: mailResult.messageId,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const updatedPass = await markEmailStatus(committedPass.pass_id, 'FAILED');
    return {
      pass: updatedPass,
      emailStatus: 'FAILED',
      error: message,
    };
  }
}
