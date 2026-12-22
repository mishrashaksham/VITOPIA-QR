import { pathToFileURL } from 'node:url';
import { closePool } from '../src/db/pool.js';
import {
  sanitizeEmailError,
  sendPassEmail,
  type SendPassEmailInput,
  type SendPassEmailResult,
} from '../src/mail/vitapMailer.js';
import {
  listPassesNeedingEmail,
  updatePassEmailStatus,
  type EmailStatus,
  type PassRecord,
} from '../src/passes/repo.js';
import { generateQrPngBuffer } from '../src/qr/qrImage.js';
import { signPassToken } from '../src/qr/sign.js';

export interface RetryEmailsOptions {
  limit?: number;
  dryRun?: boolean;
}

export interface RetryEmailsDeps {
  listPending?: (limit?: number) => Promise<PassRecord[]>;
  updateEmailStatus?: (passId: string, status: EmailStatus) => Promise<PassRecord>;
  signToken?: (passId: string) => string;
  renderQrPng?: (token: string) => Promise<Buffer>;
  sendEmail?: (input: SendPassEmailInput) => Promise<SendPassEmailResult>;
}

export interface RetryEmailsSummary {
  dry_run: boolean;
  candidates: number;
  attempted: number;
  sent: number;
  failed: number;
  failures: Array<{ pass_id: string; reason: string }>;
  pass_ids?: string[];
}

export async function retryPendingEmails(
  options: RetryEmailsOptions = {},
  deps: RetryEmailsDeps = {},
): Promise<RetryEmailsSummary> {
  const dryRun = options.dryRun === true;
  const listPending = deps.listPending ?? listPassesNeedingEmail;
  const markStatus = deps.updateEmailStatus ?? updatePassEmailStatus;
  const signToken = deps.signToken ?? ((passId: string) => signPassToken(passId));
  const renderQrPng = deps.renderQrPng ?? generateQrPngBuffer;
  const dispatchEmail = deps.sendEmail ?? sendPassEmail;

  const passes = await listPending(options.limit);

  if (dryRun) {
    return {
      dry_run: true,
      candidates: passes.length,
      attempted: 0,
      sent: 0,
      failed: 0,
      failures: [],
      pass_ids: passes.map((p) => p.pass_id),
    };
  }

  let sent = 0;
  let failed = 0;
  const failures: Array<{ pass_id: string; reason: string }> = [];

  for (const pass of passes) {
    try {
      const token = signToken(pass.pass_id);
      const qrPngBuffer = await renderQrPng(token);
      await dispatchEmail({
        to: pass.email,
        holderName: pass.holder_name,
        regNumber: pass.reg_number,
        eventCode: pass.event_code,
        passId: pass.pass_id,
        qrPngBuffer,
      });
      await markStatus(pass.pass_id, 'SENT');
      sent += 1;
    } catch (err) {
      const reason = sanitizeEmailError(err);
      await markStatus(pass.pass_id, 'FAILED');
      failed += 1;
      failures.push({ pass_id: pass.pass_id, reason });
    }
  }

  return {
    dry_run: false,
    candidates: passes.length,
    attempted: passes.length,
    sent,
    failed,
    failures,
  };
}

function parseArgs(argv: string[]): RetryEmailsOptions {
  let limit: number | undefined;
  let dryRun = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--limit') {
      const raw = Number(argv[i + 1]);
      if (!Number.isFinite(raw) || raw < 1) {
        throw new Error('--limit must be a positive integer.');
      }
      limit = Math.floor(raw);
      i += 1;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return { limit, dryRun };
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return import.meta.url === pathToFileURL(entry).href;
}

if (isMainModule()) {
  let options: RetryEmailsOptions;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  }

  retryPendingEmails(options)
    .then((summary) => {
      console.log(JSON.stringify(summary, null, 2));
      if (summary.failed > 0) {
        process.exitCode = 1;
      }
    })
    .catch((err) => {
      console.error('Retry failed:', err instanceof Error ? err.message : err);
      process.exitCode = 1;
    })
    .finally(() => closePool());
}
