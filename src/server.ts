import { timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse, type Server } from 'node:http';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { closePool, query } from './db/pool.js';
import { issueAndEmailPass, sanitizeEmailError, type IssueAndEmailResult } from './mail/vitapMailer.js';
import {
  PassNotFoundError,
  RejectedScanReplayError,
  claimPassAtomic,
  findPassByRegAndEvent,
  getAdminSummary,
  getPassByRegNumber,
  manualCheckInOverride,
  rejectScanAtomic,
  revokePass,
  type AdminSummary,
  type ClaimPassInput,
  type ClaimPassResult,
  type CreatePassInput,
  type ManualOverrideInput,
  type ManualOverrideResult,
  type PassRecord,
  type RejectScanInput,
  type RejectScanResult,
  type RevokePassInput,
} from './passes/repo.js';
import { generateQrDataUrl } from './qr/qrImage.js';
import { signPassToken, verifyPassToken, type VerifyPassTokenResult } from './qr/sign.js';

const MAX_BODY_BYTES = 64 * 1024;
const BASIC_EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ALLOWED_HTML_FILES = new Set(['index.html', 'generate.html', 'pass.html', 'scan.html', 'admin.html']);

const CANDIDATE_PUBLIC_DIRS = [
  fileURLToPath(new URL('../public', import.meta.url)),
  fileURLToPath(new URL('../../public', import.meta.url)),
];

export interface ServerDeps {
  issueAndEmailPass?: (input: CreatePassInput) => Promise<IssueAndEmailResult>;
  findPassByRegAndEvent?: (regNumber: string, eventCode?: string) => Promise<PassRecord | null>;
  getPassByRegNumber?: (regNumber: string) => Promise<PassRecord | null>;
  signToken?: (passId: string) => string;
  verifyToken?: (token: string) => VerifyPassTokenResult;
  renderQrDataUrl?: (token: string) => Promise<string>;
  claimPassAtomic?: (input: ClaimPassInput) => Promise<ClaimPassResult>;
  rejectScanAtomic?: (input: RejectScanInput) => Promise<RejectScanResult>;
  revokePass?: (input: RevokePassInput) => Promise<PassRecord>;
  getAdminSummary?: () => Promise<AdminSummary>;
  manualCheckInOverride?: (input: ManualOverrideInput) => Promise<ManualOverrideResult>;
}

export interface EntryWindowStatus {
  open: boolean;
  timeLocal: string;
  timeZone: string;
  windowStart: string;
  windowEnd: string;
}

function parseMinutes(hhmm: string, fallback: number): number {
  const match = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(hhmm.trim());
  if (!match) return fallback;
  return Number(match[1]) * 60 + Number(match[2]);
}

function formatTimeInZone(date: Date, timeZone: string): { hhmm: string; minutes: number } {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone,
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(date);

  const hour = Number(parts.find((p) => p.type === 'hour')?.value ?? '0');
  const minute = Number(parts.find((p) => p.type === 'minute')?.value ?? '0');
  return {
    hhmm: `${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}`,
    minutes: hour * 60 + minute,
  };
}

/**
 * Single-day entry window check in Asia/Kolkata (default 19:00 inclusive to 21:00 exclusive).
 * Intentionally contains no 9 AM-9 AM rollover logic.
 */
export function getEntryWindowStatus(now: Date = new Date()): EntryWindowStatus {
  const timeZone = process.env.ENTRY_WINDOW_TZ?.trim() || 'Asia/Kolkata';
  const windowStart = process.env.ENTRY_WINDOW_START?.trim() || '19:00';
  const windowEnd = process.env.ENTRY_WINDOW_END?.trim() || '21:00';

  const startMinutes = parseMinutes(windowStart, 19 * 60);
  const endMinutes = parseMinutes(windowEnd, 21 * 60);
  const current = formatTimeInZone(now, timeZone);

  return {
    open: current.minutes >= startMinutes && current.minutes < endMinutes,
    timeLocal: current.hhmm,
    timeZone,
    windowStart,
    windowEnd,
  };
}

function isEntryWindowEnforced(): boolean {
  const raw = process.env.ENFORCE_ENTRY_WINDOW?.trim().toLowerCase();
  if (!raw) return true;
  return raw !== 'false' && raw !== '0';
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function serveStaticHtml(res: ServerResponse, fileName: string): void {
  if (!ALLOWED_HTML_FILES.has(fileName)) {
    throw new HttpError(404, 'NOT_FOUND', 'Page not found.');
  }

  const publicDir = CANDIDATE_PUBLIC_DIRS.find((dir) => existsSync(path.join(dir, fileName)));
  if (!publicDir) {
    throw new HttpError(404, 'NOT_FOUND', 'Requested page is unavailable.');
  }

  const baseDir = path.resolve(publicDir);
  const resolved = path.resolve(baseDir, fileName);
  if (!resolved.startsWith(`${baseDir}${path.sep}`)) {
    throw new HttpError(403, 'FORBIDDEN', 'Invalid static asset path.');
  }

  const html = readFileSync(resolved, 'utf8');
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(html),
    'Cache-Control': 'no-store',
  });
  res.end(html);
}

function getAdminOverrideToken(): string {
  return process.env.ADMIN_OVERRIDE_TOKEN?.trim() ?? '';
}

function tokensMatch(expected: string, provided: string): boolean {
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

class HttpError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds 64 KB limit.');
    }
    chunks.push(buf);
  }

  if (chunks.length === 0) {
    return {};
  }

  try {
    const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HttpError(400, 'INVALID_JSON', 'Request body must be a JSON object.');
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(400, 'INVALID_JSON', 'Request body must be valid JSON.');
  }
}

function requireString(body: Record<string, unknown>, key: string): string {
  const value = body[key];
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new HttpError(400, 'MISSING_FIELD', `Field "${key}" is required.`);
  }
  return value.trim();
}

function formatPassSummary(pass: PassRecord) {
  return {
    pass_id: pass.pass_id,
    reg_number: pass.reg_number,
    holder_name: pass.holder_name,
    event_code: pass.event_code,
    used: pass.used,
    revoked: pass.revoked,
    used_at: pass.used_at,
    used_lane: pass.used_lane,
    last_scan_id: pass.last_scan_id,
    email_status: pass.email_status,
    created_at: pass.created_at,
  };
}

async function handleRequest(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ServerDeps = {},
): Promise<void> {
  const method = req.method ?? 'GET';
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
  const pathname = url.pathname;

  if (method === 'GET' && pathname === '/') {
    serveStaticHtml(res, 'index.html');
    return;
  }

  if (method === 'GET' && pathname === '/generate') {
    serveStaticHtml(res, 'generate.html');
    return;
  }

  if (method === 'GET' && pathname === '/pass') {
    serveStaticHtml(res, 'pass.html');
    return;
  }

  if (method === 'GET' && pathname === '/scan') {
    serveStaticHtml(res, 'scan.html');
    return;
  }

  if (method === 'GET' && pathname === '/admin') {
    serveStaticHtml(res, 'admin.html');
    return;
  }

  if (method === 'GET' && pathname === '/health') {
    const windowStatus = getEntryWindowStatus();
    try {
      await query('SELECT 1');
      sendJson(res, 200, {
        status: 'ok',
        db: 'up',
        entry_window: windowStatus,
        entry_window_enforced: isEntryWindowEnforced(),
      });
    } catch {
      sendJson(res, 503, {
        status: 'degraded',
        db: 'down',
        entry_window: windowStatus,
      });
    }
    return;
  }

  if (method === 'POST' && pathname === '/api/passes/issue') {
    const body = await readJsonBody(req);
    const email = requireString(body, 'email');
    if (!BASIC_EMAIL_REGEX.test(email)) {
      throw new HttpError(400, 'INVALID_EMAIL', 'Field "email" must be a valid email address.');
    }

    const runIssue = deps.issueAndEmailPass ?? issueAndEmailPass;
    const result = await runIssue({
      regNumber: requireString(body, 'reg_number'),
      holderName: requireString(body, 'holder_name'),
      email,
      eventCode: requireString(body, 'event_code'),
    });

    sendJson(res, 201, {
      pass: formatPassSummary(result.pass),
      email_status: result.emailStatus,
      ...(result.messageId ? { message_id: result.messageId } : {}),
      ...(result.error ? { email_error: sanitizeEmailError(result.error) } : {}),
    });
    return;
  }

  if (method === 'GET' && pathname === '/api/admin/summary') {
    const loadSummary = deps.getAdminSummary ?? getAdminSummary;
    const summary = await loadSummary();
    sendJson(res, 200, {
      ...summary,
      entry_window: getEntryWindowStatus(),
      entry_window_enforced: isEntryWindowEnforced(),
      override_enabled: getAdminOverrideToken().length > 0,
    });
    return;
  }

  if (method === 'POST' && pathname === '/api/admin/override') {
    const expectedToken = getAdminOverrideToken();
    if (!expectedToken) {
      throw new HttpError(
        403,
        'OVERRIDE_DISABLED',
        'Manual check-in override is disabled (set ADMIN_OVERRIDE_TOKEN to enable).',
      );
    }

    const providedHeader = req.headers['x-admin-token'];
    const providedToken = Array.isArray(providedHeader)
      ? (providedHeader[0] ?? '').trim()
      : (providedHeader ?? '').trim();
    if (!providedToken || !tokensMatch(expectedToken, providedToken)) {
      throw new HttpError(401, 'UNAUTHORIZED', 'Invalid or missing x-admin-token header.');
    }

    const body = await readJsonBody(req);
    const passId = requireString(body, 'pass_id');
    const reason = requireString(body, 'reason');
    let laneId = 'HELP_DESK';
    if (body.lane_id !== undefined) {
      if (typeof body.lane_id !== 'string' || body.lane_id.trim().length === 0) {
        throw new HttpError(
          400,
          'INVALID_FIELD',
          'Field "lane_id" must be a non-empty string when provided.',
        );
      }
      laneId = body.lane_id.trim();
    }
    const scanId =
      typeof body.scan_id === 'string' && body.scan_id.trim().length > 0
        ? body.scan_id.trim()
        : `OVERRIDE-${Date.now()}`;

    const runOverride = deps.manualCheckInOverride ?? manualCheckInOverride;
    const result = await runOverride({ passId, laneId, scanId, reason });
    if (!result.granted) {
      sendJson(res, result.reason === 'REVOKED' ? 403 : 409, {
        outcome: result.reason,
        pass: formatPassSummary(result.pass),
      });
      return;
    }

    sendJson(res, 200, {
      outcome: 'GRANTED',
      override: true,
      scan_id: result.scanId,
      lane_id: result.laneId,
      pass: formatPassSummary(result.pass),
    });
    return;
  }

  if (method === 'GET' && pathname === '/api/passes/lookup') {
    const regNumber = url.searchParams.get('reg_number')?.trim();
    if (!regNumber) {
      throw new HttpError(400, 'MISSING_QUERY_PARAM', 'Query parameter "reg_number" is required.');
    }

    const lookupPass = deps.getPassByRegNumber ?? getPassByRegNumber;
    const pass = await lookupPass(regNumber);
    if (!pass) {
      throw new HttpError(404, 'PASS_NOT_FOUND', `No pass found for reg_number=${regNumber}`);
    }

    sendJson(res, 200, { pass: formatPassSummary(pass) });
    return;
  }

  if (method === 'GET' && pathname === '/api/passes/download') {
    const regNumber = url.searchParams.get('reg_number')?.trim();
    if (!regNumber) {
      throw new HttpError(400, 'MISSING_QUERY_PARAM', 'Query parameter "reg_number" is required.');
    }

    const eventCode = url.searchParams.get('event_code')?.trim() || undefined;
    const findPass = deps.findPassByRegAndEvent ?? findPassByRegAndEvent;
    const signToken = deps.signToken ?? ((id: string) => signPassToken(id));
    const renderQrDataUrl = deps.renderQrDataUrl ?? generateQrDataUrl;

    const pass = await findPass(regNumber, eventCode);
    if (!pass) {
      throw new HttpError(404, 'PASS_NOT_FOUND', `No pass found for reg_number=${regNumber}`);
    }

    if (pass.revoked) {
      sendJson(res, 403, {
        error: 'PASS_REVOKED',
        message: 'This pass has been revoked and cannot be downloaded.',
      });
      return;
    }

    const token = signToken(pass.pass_id);
    const qrDataUrl = await renderQrDataUrl(token);

    // Intentionally excludes email and any signing keys.
    sendJson(res, 200, {
      pass_id: pass.pass_id,
      reg_number: pass.reg_number,
      holder_name: pass.holder_name,
      event_code: pass.event_code,
      used: pass.used,
      revoked: pass.revoked,
      email_status: pass.email_status,
      qr_token: token,
      qr_data_url: qrDataUrl,
    });
    return;
  }

  if (method === 'POST' && pathname === '/api/scans/verify') {
    const body = await readJsonBody(req);
    const token = requireString(body, 'token');
    const laneId = requireString(body, 'lane_id');
    const scanId = requireString(body, 'scan_id');

    const windowStatus = getEntryWindowStatus();
    if (isEntryWindowEnforced() && !windowStatus.open) {
      sendJson(res, 403, {
        outcome: 'OUTSIDE_WINDOW',
        message: `Entry allowed only between ${windowStatus.windowStart} and ${windowStatus.windowEnd} ${windowStatus.timeZone}.`,
        entry_window: windowStatus,
      });
      return;
    }

    const verifyToken = deps.verifyToken ?? ((t: string) => verifyPassToken(t));
    const verified = verifyToken(token);
    if (!verified.valid) {
      sendJson(res, 401, {
        outcome: 'INVALID_QR',
        reason: verified.reason,
      });
      return;
    }

    const claimPass = deps.claimPassAtomic ?? claimPassAtomic;
    const claim = await claimPass({
      passId: verified.passId,
      laneId,
      scanId,
    });

    const statusByOutcome = {
      GRANTED: 200,
      RETRY: 200,
      ALREADY_USED: 409,
      REVOKED: 403,
    } as const;

    sendJson(res, statusByOutcome[claim.outcome], {
      outcome: claim.outcome,
      scan_id: claim.scanId,
      lane_id: claim.laneId,
      pass: formatPassSummary(claim.pass),
    });
    return;
  }

  if (method === 'POST' && pathname === '/api/scans/reject') {
    const body = await readJsonBody(req);
    const passId = requireString(body, 'pass_id');
    const scanId = requireString(body, 'scan_id');
    const laneId = requireString(body, 'lane_id');
    const reason = requireString(body, 'reason');

    const rejectScan = deps.rejectScanAtomic ?? rejectScanAtomic;
    const result = await rejectScan({ passId, scanId, laneId, reason });
    if (!result.rejected) {
      sendJson(res, 409, {
        rejected: false,
        reason: result.reason,
        pass: formatPassSummary(result.pass),
      });
      return;
    }

    sendJson(res, 200, {
      rejected: true,
      action: 'REJECTED',
      pass: formatPassSummary(result.pass),
    });
    return;
  }

  const revokeMatch = /^\/api\/passes\/([^/]+)\/revoke$/.exec(pathname);
  if (method === 'POST' && revokeMatch && revokeMatch[1]) {
    let passId: string;
    try {
      passId = decodeURIComponent(revokeMatch[1]);
    } catch {
      throw new HttpError(400, 'INVALID_PASS_ID', 'Malformed passId in request path.');
    }

    const body = await readJsonBody(req);
    const reason = requireString(body, 'reason');
    let laneId = 'ADMIN';
    if (body.lane_id !== undefined) {
      if (typeof body.lane_id !== 'string' || body.lane_id.trim().length === 0) {
        throw new HttpError(
          400,
          'INVALID_FIELD',
          'Field "lane_id" must be a non-empty string when provided.',
        );
      }
      laneId = body.lane_id.trim();
    }

    const doRevoke = deps.revokePass ?? revokePass;
    const pass = await doRevoke({ passId, reason, laneId });
    sendJson(res, 200, {
      revoked: true,
      pass: formatPassSummary(pass),
    });
    return;
  }

  throw new HttpError(404, 'NOT_FOUND', `Route not found: ${method} ${pathname}`);
}

export function createAppServer(deps: ServerDeps = {}): Server {
  return createServer((req, res) => {
    handleRequest(req, res, deps).catch((err) => {
      if (err instanceof HttpError) {
        sendJson(res, err.statusCode, { error: err.code, message: err.message });
        return;
      }

      if (err instanceof PassNotFoundError) {
        sendJson(res, 404, { error: 'PASS_NOT_FOUND', message: err.message });
        return;
      }

      if (err instanceof RejectedScanReplayError) {
        sendJson(res, 409, { error: 'REJECTED_SCAN_REPLAY', message: err.message });
        return;
      }

      console.error('Unhandled server error:', err);
      sendJson(res, 500, { error: 'INTERNAL_ERROR', message: 'Internal server error.' });
    });
  });
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return import.meta.url === pathToFileURL(entry).href;
}

if (isMainModule()) {
  const host = process.env.HOST?.trim() || '0.0.0.0';
  const port = Number(process.env.PORT ?? 3000);
  const server = createAppServer();

  server.listen(port, host, () => {
    console.log(`VITOPIA-QR API listening on http://${host}:${port}`);
  });

  const shutdown = (signal: string) => {
    console.log(`Received ${signal}, shutting down...`);
    server.close(async () => {
      await closePool();
      process.exit(0);
    });
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}
