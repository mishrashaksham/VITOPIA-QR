import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadKeyPair } from '../src/qr/keys.js';
import { signPassToken } from '../src/qr/sign.js';

export type CheckStatus = 'PASS' | 'WARN' | 'FAIL';

export interface DrillCheckItem {
  name: string;
  status: CheckStatus;
  detail: string;
}

export interface DrillCheckOptions {
  baseUrl: string;
  token?: string;
  laneId?: string;
  skipScanDrill?: boolean;
  skipKeyCheck?: boolean;
  timeoutMs?: number;
}

export interface DrillCheckSummary {
  ok: boolean;
  base_url: string;
  passed: number;
  warned: number;
  failed: number;
  checks: DrillCheckItem[];
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = 4000,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function checkEs256Keys(): DrillCheckItem[] {
  const items: DrillCheckItem[] = [];
  try {
    loadKeyPair();
    items.push({ name: 'es256_keys_load', status: 'PASS', detail: 'ES256 P-256 keypair loaded cleanly.' });
  } catch (err) {
    items.push({
      name: 'es256_keys_load',
      status: 'FAIL',
      detail: `Failed to load ES256 keypair: ${err instanceof Error ? err.message : String(err)}`,
    });
    return items;
  }

  const gitignorePath = path.resolve(process.cwd(), '.gitignore');
  if (existsSync(gitignorePath)) {
    const content = readFileSync(gitignorePath, 'utf8');
    const ignoresKeys = content.includes('keys/') && content.includes('*.pem');
    items.push({
      name: 'es256_keys_gitignored',
      status: ignoresKeys ? 'PASS' : 'WARN',
      detail: ignoresKeys
        ? '.gitignore excludes keys/ and *.pem.'
        : 'Ensure keys/ and *.pem are listed in .gitignore.',
    });
  }

  const privPath = path.resolve(
    process.cwd(),
    process.env.ES256_PRIVATE_KEY_PATH?.trim() || './keys/es256-private.pem',
  );
  if (!process.env.ES256_PRIVATE_KEY_PEM?.trim() && existsSync(privPath)) {
    if (process.platform === 'win32') {
      items.push({
        name: 'es256_private_key_perms',
        status: 'WARN',
        detail: `Windows host: verify ACLs restrict read access on ${privPath} to server user only.`,
      });
    } else {
      const mode = statSync(privPath).mode & 0o777;
      const worldOrGroupReadable = (mode & 0o077) !== 0;
      items.push({
        name: 'es256_private_key_perms',
        status: worldOrGroupReadable ? 'WARN' : 'PASS',
        detail: worldOrGroupReadable
          ? `Private key permissions ${mode.toString(8)} are too open; run chmod 600 ${privPath}.`
          : `Private key permissions ${mode.toString(8)} look restricted.`,
      });
    }
  }

  return items;
}

export async function runDrillCheck(options: DrillCheckOptions): Promise<DrillCheckSummary> {
  const baseUrl = options.baseUrl.replace(/\/+$/, '');
  const timeoutMs = options.timeoutMs ?? 4000;
  const checks: DrillCheckItem[] = [];
  const add = (name: string, status: CheckStatus, detail: string) =>
    checks.push({ name, status, detail });

  // 1. /health + timezone/window check
  let windowOpen = true;
  let windowEnforced = true;
  try {
    const res = await fetchWithTimeout(`${baseUrl}/health`, {}, timeoutMs);
    const body = (await res.json().catch(() => ({}))) as {
      status?: string;
      db?: string;
      entry_window?: { open?: boolean; timeLocal?: string; timeZone?: string; windowStart?: string; windowEnd?: string };
      entry_window_enforced?: boolean;
    };

    if (res.status === 200 && body.db === 'up') {
      add('health', 'PASS', `HTTP 200, db=up`);
    } else {
      add('health', 'FAIL', `HTTP ${res.status}, status=${body.status ?? 'unknown'}, db=${body.db ?? 'unknown'}`);
    }

    const win = body.entry_window;
    windowOpen = win?.open ?? true;
    windowEnforced = body.entry_window_enforced ?? true;

    if (win?.timeZone === 'Asia/Kolkata') {
      add('timezone', 'PASS', `IST=${win.timeLocal ?? '?'}, window=${win.windowStart ?? '19:00'}-${win.windowEnd ?? '21:00'} ${win.timeZone}`);
    } else {
      add('timezone', 'WARN', `Unexpected timezone: ${win?.timeZone ?? 'missing'} (expected Asia/Kolkata).`);
    }

    if (!windowEnforced) {
      add('entry_window_enforcement', 'WARN', 'ENFORCE_ENTRY_WINDOW is disabled — remember to set true on event day.');
    } else if (!windowOpen) {
      add('entry_window_enforcement', 'WARN', `Entry window is currently CLOSED (${win?.timeLocal ?? '?'} IST). Scan drill checks will hit OUTSIDE_WINDOW.`);
    } else {
      add('entry_window_enforcement', 'PASS', 'Entry window enforcement ON and window currently OPEN.');
    }
  } catch (err) {
    add('health', 'FAIL', `Unreachable: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 2. Static HTML routes
  for (const route of ['/pass', '/scan', '/admin']) {
    try {
      const res = await fetchWithTimeout(`${baseUrl}${route}`, {}, timeoutMs);
      const ct = res.headers.get('content-type') ?? '';
      if (res.status === 200 && /^text\/html/i.test(ct)) {
        add(`route_${route.slice(1)}`, 'PASS', `HTTP 200 (${ct})`);
      } else {
        add(`route_${route.slice(1)}`, 'FAIL', `HTTP ${res.status} (${ct})`);
      }
    } catch (err) {
      add(`route_${route.slice(1)}`, 'FAIL', `Error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // 3. /api/admin/summary reachability & no email leak
  try {
    const res = await fetchWithTimeout(`${baseUrl}/api/admin/summary`, {}, timeoutMs);
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (res.status === 200 && typeof body.total_passes === 'number' && !JSON.stringify(body).includes('@')) {
      add('admin_summary', 'PASS', `total=${body.total_passes}, used=${body.used_count}, revoked=${body.revoked_count}`);
    } else {
      add('admin_summary', 'FAIL', `HTTP ${res.status} or unexpected payload`);
    }
  } catch (err) {
    add('admin_summary', 'FAIL', `Error: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 4. Local ES256 key hygiene
  if (!options.skipKeyCheck) {
    checks.push(...checkEs256Keys());
  }

  // 5. Invalid QR rejection
  try {
    const res = await fetchWithTimeout(
      `${baseUrl}/api/scans/verify`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token: 'INVALIDPASS0001.not-a-valid-signature',
          lane_id: options.laneId ?? 'DRILL-LANE-1',
          scan_id: `drill-bad-${randomBytes(3).toString('hex')}`,
        }),
      },
      timeoutMs,
    );
    const body = (await res.json().catch(() => ({}))) as { outcome?: string };
    if (res.status === 401 && body.outcome === 'INVALID_QR') {
      add('invalid_qr_rejected', 'PASS', 'HTTP 401 INVALID_QR');
    } else if (res.status === 403 && body.outcome === 'OUTSIDE_WINDOW') {
      add('invalid_qr_rejected', 'WARN', 'Blocked by OUTSIDE_WINDOW before signature check.');
    } else {
      add('invalid_qr_rejected', 'FAIL', `Expected 401 INVALID_QR, got HTTP ${res.status} (${body.outcome ?? '?'})`);
    }
  } catch (err) {
    add('invalid_qr_rejected', 'FAIL', `Error: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 6. Optional live scan lifecycle drill using a dedicated throwaway pass token
  if (options.token && !options.skipScanDrill) {
    const lane1 = options.laneId ?? 'DRILL-LANE-1';
    const lane2 = `${lane1}-DUP`;
    const runId = randomBytes(3).toString('hex');
    const scan1 = `drill-${runId}-1`;
    const scanDup = `drill-${runId}-dup`;
    const scanWrong = `drill-${runId}-wrong`;
    const scanRe = `drill-${runId}-reentry`;

    const postJson = async (route: string, payload: unknown) => {
      const res = await fetchWithTimeout(
        `${baseUrl}${route}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        },
        timeoutMs,
      );
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      return { status: res.status, data };
    };

    try {
      const g1 = await postJson('/api/scans/verify', { token: options.token, lane_id: lane1, scan_id: scan1 });
      const passObj = (g1.data.pass ?? {}) as { pass_id?: string };
      const passId = passObj.pass_id ?? options.token.split('.')[0] ?? '';

      if (g1.status === 200 && g1.data.outcome === 'GRANTED') {
        add('drill_initial_grant', 'PASS', `GRANTED on ${lane1}`);

        const retry = await postJson('/api/scans/verify', { token: options.token, lane_id: lane1, scan_id: scan1 });
        add(
          'drill_retry_idempotency',
          retry.status === 200 && retry.data.outcome === 'RETRY' ? 'PASS' : 'FAIL',
          `HTTP ${retry.status} outcome=${String(retry.data.outcome ?? '?')}`,
        );

        const dup = await postJson('/api/scans/verify', { token: options.token, lane_id: lane2, scan_id: scanDup });
        add(
          'drill_duplicate_blocked',
          dup.status === 409 && dup.data.outcome === 'ALREADY_USED' ? 'PASS' : 'FAIL',
          `HTTP ${dup.status} outcome=${String(dup.data.outcome ?? '?')}`,
        );

        const badRej = await postJson('/api/scans/reject', {
          pass_id: passId,
          lane_id: lane1,
          scan_id: scanWrong,
          reason: 'Wrong scan_id drill',
        });
        add(
          'drill_reject_mismatch_refused',
          badRej.status === 409 && badRej.data.reason === 'SCAN_ID_MISMATCH' ? 'PASS' : 'FAIL',
          `HTTP ${badRej.status} reason=${String(badRej.data.reason ?? '?')}`,
        );

        const okRej = await postJson('/api/scans/reject', {
          pass_id: passId,
          lane_id: lane1,
          scan_id: scan1,
          reason: 'Drill ID mismatch rollback',
        });
        add(
          'drill_reject_rollback',
          okRej.status === 200 && okRej.data.rejected === true ? 'PASS' : 'FAIL',
          `HTTP ${okRej.status} rejected=${String(okRej.data.rejected)}`,
        );

        const replay = await postJson('/api/scans/verify', { token: options.token, lane_id: lane1, scan_id: scan1 });
        add(
          'drill_rejected_replay_blocked',
          replay.status === 409 && replay.data.error === 'REJECTED_SCAN_REPLAY' ? 'PASS' : 'FAIL',
          `HTTP ${replay.status} error=${String(replay.data.error ?? '?')}`,
        );

        const reEntry = await postJson('/api/scans/verify', { token: options.token, lane_id: lane2, scan_id: scanRe });
        add(
          'drill_owner_rescan_granted',
          reEntry.status === 200 && reEntry.data.outcome === 'GRANTED' ? 'PASS' : 'FAIL',
          `HTTP ${reEntry.status} outcome=${String(reEntry.data.outcome ?? '?')}`,
        );
      } else {
        add(
          'drill_initial_grant',
          'FAIL',
          `Expected 200 GRANTED (use a fresh unused drill pass), got HTTP ${g1.status} (${String(g1.data.outcome ?? g1.data.error ?? '?')})`,
        );
      }
    } catch (err) {
      add('drill_lifecycle', 'FAIL', `Error: ${err instanceof Error ? err.message : String(err)}`);
    }
  } else if (!options.skipScanDrill) {
    add('drill_lifecycle', 'WARN', 'Skipped live scan lifecycle drill (pass --token or --pass-id with a fresh drill pass to run it).');
  }

  const passed = checks.filter((c) => c.status === 'PASS').length;
  const warned = checks.filter((c) => c.status === 'WARN').length;
  const failed = checks.filter((c) => c.status === 'FAIL').length;

  return { ok: failed === 0, base_url: baseUrl, passed, warned, failed, checks };
}

function parseArgs(argv: string[]): DrillCheckOptions {
  let baseUrl = 'http://127.0.0.1:3000';
  let token: string | undefined;
  let laneId = 'DRILL-LANE-1';
  let skipScanDrill = false;
  let skipKeyCheck = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--url') {
      baseUrl = argv[i + 1] ?? baseUrl;
      i += 1;
    } else if (arg === '--token') {
      token = argv[i + 1];
      i += 1;
    } else if (arg === '--pass-id') {
      const passId = argv[i + 1] ?? '';
      token = signPassToken(passId);
      i += 1;
    } else if (arg === '--lane') {
      laneId = argv[i + 1] ?? laneId;
      i += 1;
    } else if (arg === '--skip-scan-drill') {
      skipScanDrill = true;
    } else if (arg === '--skip-key-check') {
      skipKeyCheck = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return { baseUrl, token, laneId, skipScanDrill, skipKeyCheck };
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return import.meta.url === pathToFileURL(entry).href;
}

if (isMainModule()) {
  Promise.resolve()
    .then(async () => {
      const options = parseArgs(process.argv.slice(2));
      const summary = await runDrillCheck(options);
      console.log(JSON.stringify(summary, null, 2));
      if (!summary.ok) {
        process.exitCode = 1;
      }
    })
    .catch((err) => {
      console.error('Drill check failed:', err instanceof Error ? err.message : err);
      process.exitCode = 1;
    });
}
