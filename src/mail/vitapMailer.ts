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
  regNumber: string;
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

export function sanitizeEmailError(err: unknown): string {
  let message = err instanceof Error ? err.message : String(err);
  const smtpPass = process.env.SMTP_PASS;
  if (smtpPass && smtpPass.length > 0) {
    message = message.replaceAll(smtpPass, '[REDACTED]');
  }
  const smtpUser = process.env.SMTP_USER?.trim();
  if (smtpUser && smtpUser.length > 0) {
    message = message.replaceAll(smtpUser, '[SMTP_USER]');
  }
  message = message
    .replace(/(AUTH\s+(?:PLAIN|LOGIN)\s+)[^\s]+/gi, '$1[REDACTED]')
    .replace(/(password|pass|token|secret)\s*[:=]\s*[^\s,;]+/gi, '$1=[REDACTED]')
    .replace(/[\r\n]+/g, ' ')
    .trim();
  if (!message) {
    return 'Email delivery failed.';
  }
  return message.length > 240 ? `${message.slice(0, 237)}...` : message;
}

function getRedownloadUrl(): string | null {
  const raw = process.env.PUBLIC_BASE_URL?.trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return `${parsed.toString().replace(/\/+$/, '')}/pass`;
  } catch {
    return null;
  }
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
  const safeReg =
    input.regNumber.trim().toUpperCase().replace(/[^A-Za-z0-9_-]/g, '') || input.passId;
  const redownloadUrl = getRedownloadUrl();

  const textLines = [
    `Hello ${input.holderName},`,
    '',
    `Your single-entry QR pass for ${input.eventCode} is ready.`,
    '',
    `Holder Name:         ${input.holderName}`,
    `Registration Number: ${input.regNumber}`,
    `Event Code:          ${input.eventCode}`,
    `Pass ID:             ${input.passId}`,
    '',
    'Entry Instructions:',
    '- Single entry between 7:00 PM - 9:00 PM IST (no re-entry).',
    '- Carry your college ID card for verification at the gate.',
    '- Save or screenshot this QR code before arriving at the gate.',
    `- A downloadable PNG copy (vitopia-pass-${safeReg}.png) is attached to this email.`,
  ];
  if (redownloadUrl) {
    textLines.push('', `Lost your pass? Re-download it anytime at: ${redownloadUrl}`);
  }

  const htmlRedownloadBlock = redownloadUrl
    ? `<p style="margin: 16px 0 0; font-size: 13px; color: #475569; text-align: center;">Lost this email? <a href="${escapeHtml(redownloadUrl)}" style="color: #1a56db; font-weight: 600;">Re-download your QR pass</a></p>`
    : '';

  const html = `<!doctype html>
<html lang="en">
  <body style="margin: 0; padding: 16px; background: #f4f6f9; font-family: Arial, Helvetica, sans-serif; color: #141b24;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width: 480px; margin: 0 auto; background: #ffffff; border: 1px solid #d7dee8; border-radius: 12px; overflow: hidden;">
      <tr>
        <td style="padding: 20px 24px 12px; background: #1a56db; color: #ffffff;">
          <h1 style="margin: 0; font-size: 20px; line-height: 1.3;">VITOPIA Entry Pass</h1>
          <p style="margin: 4px 0 0; font-size: 13px; opacity: 0.9;">${escapeHtml(input.eventCode)} &bull; Single Entry (7:00 PM &ndash; 9:00 PM IST)</p>
        </td>
      </tr>
      <tr>
        <td style="padding: 20px 24px;">
          <p style="margin: 0 0 16px; font-size: 15px;">Hello <strong>${escapeHtml(input.holderName)}</strong>,</p>
          <div style="text-align: center; padding: 14px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; margin-bottom: 16px;">
            <img src="cid:${cid}" alt="VITOPIA Entry QR Pass" width="240" height="240" style="display: block; margin: 0 auto; max-width: 100%; height: auto;" />
            <p style="margin: 10px 0 0; font-size: 12px; color: #475569;">Save or screenshot this QR before arriving at the gate.</p>
          </div>
          <table role="presentation" width="100%" cellpadding="6" cellspacing="0" style="font-size: 14px; border-collapse: collapse; margin-bottom: 16px;">
            <tr>
              <td style="color: #526071; border-bottom: 1px solid #e2e8f0; width: 42%;">Holder Name</td>
              <td style="font-weight: 600; border-bottom: 1px solid #e2e8f0;">${escapeHtml(input.holderName)}</td>
            </tr>
            <tr>
              <td style="color: #526071; border-bottom: 1px solid #e2e8f0;">Reg Number</td>
              <td style="font-weight: 600; border-bottom: 1px solid #e2e8f0;">${escapeHtml(input.regNumber)}</td>
            </tr>
            <tr>
              <td style="color: #526071; border-bottom: 1px solid #e2e8f0;">Event Code</td>
              <td style="font-weight: 600; border-bottom: 1px solid #e2e8f0;">${escapeHtml(input.eventCode)}</td>
            </tr>
            <tr>
              <td style="color: #526071;">Pass ID</td>
              <td style="font-family: Consolas, Monaco, monospace; font-weight: 600;">${escapeHtml(input.passId)}</td>
            </tr>
          </table>
          <div style="padding: 12px 14px; background: #fef3c7; border-radius: 8px; font-size: 13px; color: #92400e; line-height: 1.45;">
            <strong>Entry Instructions:</strong><br />
            &bull; Entry window: <strong>7:00 PM &ndash; 9:00 PM IST</strong> (single entry, no re-entry).<br />
            &bull; Carry your <strong>college ID card</strong> for gate verification.<br />
            &bull; A backup PNG (<code>vitopia-pass-${escapeHtml(safeReg)}.png</code>) is attached.
          </div>
          ${htmlRedownloadBlock}
        </td>
      </tr>
    </table>
  </body>
</html>`;

  const info = await mailer.sendMail({
    from,
    to: input.to,
    subject: `Your VITOPIA Entry Pass (${input.eventCode}) - ${input.regNumber}`,
    text: textLines.join('\n'),
    html,
    attachments: [
      {
        filename: `vitopia-qr-inline.png`,
        content: input.qrPngBuffer,
        contentType: 'image/png',
        cid,
        contentDisposition: 'inline',
      },
      {
        filename: `vitopia-pass-${safeReg}.png`,
        content: input.qrPngBuffer,
        contentType: 'image/png',
        contentDisposition: 'attachment',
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
      regNumber: committedPass.reg_number,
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
    const message = sanitizeEmailError(err);
    const updatedPass = await markEmailStatus(committedPass.pass_id, 'FAILED');
    return {
      pass: updatedPass,
      emailStatus: 'FAILED',
      error: message,
    };
  }
}
