import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseCsvRecords } from '../src/passes/batchImport.js';
import { signPassToken } from '../src/qr/sign.js';

export type StressMode = 'mixed' | 'duplicates' | 'retries';

export interface StressScanOptions {
  baseUrl: string;
  tokens: string[];
  concurrency?: number;
  durationSec?: number;
  requests?: number;
  lanes?: number;
  mode?: StressMode;
  timeoutMs?: number;
}

export interface LatencyStats {
  min: number;
  p50: number;
  p95: number;
  p99: number;
  max: number;
}

export interface StressScanSummary {
  base_url: string;
  mode: StressMode;
  concurrency: number;
  lanes: number;
  total_requests: number;
  duration_ms: number;
  rps: number;
  status_counts: Record<string, number>;
  outcome_counts: {
    GRANTED: number;
    RETRY: number;
    ALREADY_USED: number;
    REVOKED: number;
    REJECTED_SCAN_REPLAY: number;
    INVALID_QR: number;
    OUTSIDE_WINDOW: number;
    OTHER: number;
  };
  latency_ms: LatencyStats;
  errors: number;
  sample_errors: string[];
  double_grant_detected: boolean;
  double_grant_tokens: Array<{ token_prefix: string; granted_count: number }>;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number((sorted[idx] ?? 0).toFixed(2));
}

function computeLatencyStats(samples: number[]): LatencyStats {
  if (samples.length === 0) {
    return { min: 0, p50: 0, p95: 0, p99: 0, max: 0 };
  }
  const sorted = [...samples].sort((a, b) => a - b);
  return {
    min: Number((sorted[0] ?? 0).toFixed(2)),
    p50: percentile(sorted, 50),
    p95: percentile(sorted, 95),
    p99: percentile(sorted, 99),
    max: Number((sorted[sorted.length - 1] ?? 0).toFixed(2)),
  };
}

function buildScanJob(
  index: number,
  tokens: string[],
  laneNames: string[],
  mode: StressMode,
  runId: string,
  retryScanIds: Map<string, { laneId: string; scanId: string }>,
): { token: string; laneId: string; scanId: string } {
  const token = tokens[index % tokens.length] ?? tokens[0] ?? '';
  const laneId = laneNames[index % laneNames.length] ?? 'LANE-1';

  if (mode === 'duplicates') {
    return { token, laneId, scanId: `stress-dup-${runId}-${index}` };
  }

  if (mode === 'retries') {
    let fixed = retryScanIds.get(token);
    if (!fixed) {
      fixed = { laneId: laneNames[0] ?? 'LANE-1', scanId: `stress-retry-${runId}-${retryScanIds.size}` };
      retryScanIds.set(token, fixed);
    }
    return { token, laneId: fixed.laneId, scanId: fixed.scanId };
  }

  // mixed: 1/3 retry same (lane, scan_id), 2/3 distinct scan_ids across lanes
  if (index % 3 === 0) {
    let fixed = retryScanIds.get(token);
    if (!fixed) {
      fixed = { laneId, scanId: `stress-mix-retry-${runId}-${retryScanIds.size}` };
      retryScanIds.set(token, fixed);
    }
    return { token, laneId: fixed.laneId, scanId: fixed.scanId };
  }

  return { token, laneId, scanId: `stress-mix-${runId}-${index}` };
}

export async function runStressScan(options: StressScanOptions): Promise<StressScanSummary> {
  const baseUrl = options.baseUrl.replace(/\/+$/, '');
  const tokens = options.tokens.filter((t) => t.trim().length > 0);
  if (tokens.length === 0) {
    throw new Error('At least one valid QR token is required for stress scan.');
  }

  const mode: StressMode = options.mode ?? 'mixed';
  const concurrency = Math.max(1, Math.floor(options.concurrency ?? 20));
  const lanes = Math.max(1, Math.floor(options.lanes ?? 3));
  const timeoutMs = Math.max(500, Math.floor(options.timeoutMs ?? 5000));
  const durationMsLimit =
    options.durationSec !== undefined && options.durationSec > 0
      ? options.durationSec * 1000
      : null;
  const maxRequests =
    durationMsLimit !== null
      ? Number.POSITIVE_INFINITY
      : Math.max(1, Math.floor(options.requests ?? Math.max(concurrency * 3, tokens.length * lanes * 2)));

  const laneNames = Array.from({ length: lanes }, (_, i) => `LANE-${i + 1}`);
  const runId = randomBytes(3).toString('hex');
  const retryScanIds = new Map<string, { laneId: string; scanId: string }>();

  const statusCounts: Record<string, number> = {};
  const outcomeCounts: StressScanSummary['outcome_counts'] = {
    GRANTED: 0,
    RETRY: 0,
    ALREADY_USED: 0,
    REVOKED: 0,
    REJECTED_SCAN_REPLAY: 0,
    INVALID_QR: 0,
    OUTSIDE_WINDOW: 0,
    OTHER: 0,
  };
  const grantedByToken = new Map<string, number>();
  const latencies: number[] = [];
  const sampleErrors: string[] = [];
  let errors = 0;
  let dispatched = 0;
  let completed = 0;

  const startedAt = performance.now();
  const deadline = durationMsLimit !== null ? startedAt + durationMsLimit : Number.POSITIVE_INFINITY;

  const worker = async () => {
    while (true) {
      if (dispatched >= maxRequests) break;
      if (performance.now() >= deadline) break;

      const idx = dispatched;
      dispatched += 1;
      const job = buildScanJob(idx, tokens, laneNames, mode, runId, retryScanIds);
      const reqStart = performance.now();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const res = await fetch(`${baseUrl}/api/scans/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            token: job.token,
            lane_id: job.laneId,
            scan_id: job.scanId,
          }),
          signal: controller.signal,
        });
        clearTimeout(timer);
        latencies.push(performance.now() - reqStart);
        completed += 1;

        const statusKey = String(res.status);
        statusCounts[statusKey] = (statusCounts[statusKey] ?? 0) + 1;

        const body = (await res.json().catch(() => ({}))) as {
          outcome?: string;
          error?: string;
        };
        const label = body.outcome || body.error || '';

        if (label === 'GRANTED') {
          outcomeCounts.GRANTED += 1;
          grantedByToken.set(job.token, (grantedByToken.get(job.token) ?? 0) + 1);
        } else if (label === 'RETRY') {
          outcomeCounts.RETRY += 1;
        } else if (label === 'ALREADY_USED') {
          outcomeCounts.ALREADY_USED += 1;
        } else if (label === 'REVOKED') {
          outcomeCounts.REVOKED += 1;
        } else if (label === 'REJECTED_SCAN_REPLAY') {
          outcomeCounts.REJECTED_SCAN_REPLAY += 1;
        } else if (label === 'INVALID_QR') {
          outcomeCounts.INVALID_QR += 1;
        } else if (label === 'OUTSIDE_WINDOW') {
          outcomeCounts.OUTSIDE_WINDOW += 1;
        } else {
          outcomeCounts.OTHER += 1;
        }
      } catch (err) {
        clearTimeout(timer);
        latencies.push(performance.now() - reqStart);
        completed += 1;
        errors += 1;
        statusCounts['0'] = (statusCounts['0'] ?? 0) + 1;
        if (sampleErrors.length < 5) {
          sampleErrors.push(err instanceof Error ? err.message : String(err));
        }
      }
    }
  };

  const workerCount = Math.min(concurrency, maxRequests);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  const totalDurationMs = Math.max(1, performance.now() - startedAt);
  const doubleGrantTokens: Array<{ token_prefix: string; granted_count: number }> = [];
  for (const [token, count] of grantedByToken.entries()) {
    if (count > 1) {
      doubleGrantTokens.push({
        token_prefix: token.split('.')[0] ?? token.slice(0, 12),
        granted_count: count,
      });
    }
  }

  return {
    base_url: baseUrl,
    mode,
    concurrency,
    lanes,
    total_requests: completed,
    duration_ms: Number(totalDurationMs.toFixed(2)),
    rps: Number(((completed / totalDurationMs) * 1000).toFixed(2)),
    status_counts: statusCounts,
    outcome_counts: outcomeCounts,
    latency_ms: computeLatencyStats(latencies),
    errors,
    sample_errors: sampleErrors,
    double_grant_detected: doubleGrantTokens.length > 0,
    double_grant_tokens: doubleGrantTokens,
  };
}

function loadTokensFromFile(filePath: string): string[] {
  const resolved = path.resolve(process.cwd(), filePath);
  const ext = path.extname(resolved).toLowerCase();
  const content = readFileSync(resolved, 'utf8').replace(/^\uFEFF/, '');

  if (ext === '.json') {
    const parsed: unknown = JSON.parse(content);
    if (!Array.isArray(parsed)) {
      throw new Error('JSON passes file must be an array of tokens or objects with token/pass_id.');
    }
    return parsed.map((item, idx) => {
      if (typeof item === 'string' && item.trim()) return item.trim();
      if (item && typeof item === 'object') {
        const obj = item as Record<string, unknown>;
        if (typeof obj.token === 'string' && obj.token.trim()) return obj.token.trim();
        if (typeof obj.pass_id === 'string' && obj.pass_id.trim()) {
          return signPassToken(obj.pass_id.trim());
        }
      }
      throw new Error(`Invalid entry at index ${idx} in ${filePath}: expected token or pass_id.`);
    });
  }

  if (ext === '.csv') {
    const lines = content
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    const header = lines[0]?.toLowerCase() ?? '';
    if (header.includes('reg_number') && header.includes('event_code')) {
      const records = parseCsvRecords(content) as Array<Record<string, string>>;
      return records.map((r, idx) => {
        if (r.token) return r.token;
        if (r.pass_id) return signPassToken(r.pass_id);
        throw new Error(`CSV row ${idx + 1} needs a token or pass_id column.`);
      });
    }

    const headers = header.split(',').map((h) => h.trim());
    const tokenIdx = headers.indexOf('token');
    const passIdIdx = headers.indexOf('pass_id');
    if (tokenIdx === -1 && passIdIdx === -1) {
      throw new Error('CSV must include a "token" or "pass_id" column.');
    }
    return lines.slice(1).map((line, idx) => {
      const cols = line.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
      const token = tokenIdx >= 0 ? cols[tokenIdx] : '';
      if (token) return token;
      const passId = passIdIdx >= 0 ? cols[passIdIdx] : '';
      if (passId) return signPassToken(passId);
      throw new Error(`CSV row ${idx + 1} is missing token/pass_id.`);
    });
  }

  throw new Error(`Unsupported file extension "${ext}". Use .json or .csv.`);
}

interface CliArgs {
  baseUrl: string;
  passesFile: string;
  concurrency: number;
  durationSec?: number;
  requests?: number;
  lanes: number;
  mode: StressMode;
}

function parseArgs(argv: string[]): CliArgs {
  let baseUrl = 'http://127.0.0.1:3000';
  let passesFile = '';
  let concurrency = 20;
  let durationSec: number | undefined;
  let requests: number | undefined;
  let lanes = 3;
  let mode: StressMode = 'mixed';

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--url') {
      baseUrl = argv[i + 1] ?? baseUrl;
      i += 1;
    } else if (arg === '--passes') {
      passesFile = argv[i + 1] ?? '';
      i += 1;
    } else if (arg === '--concurrency') {
      concurrency = Number(argv[i + 1]);
      i += 1;
    } else if (arg === '--duration-sec') {
      durationSec = Number(argv[i + 1]);
      i += 1;
    } else if (arg === '--requests') {
      requests = Number(argv[i + 1]);
      i += 1;
    } else if (arg === '--lanes') {
      lanes = Number(argv[i + 1]);
      i += 1;
    } else if (arg === '--mode') {
      const m = argv[i + 1];
      if (m !== 'mixed' && m !== 'duplicates' && m !== 'retries') {
        throw new Error('--mode must be one of: mixed, duplicates, retries');
      }
      mode = m;
      i += 1;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (!passesFile) {
    throw new Error(
      'Usage: npm run stress:scan -- --passes <file.json|csv> [--url http://127.0.0.1:3000] [--concurrency 20] [--duration-sec <n>] [--requests <n>] [--lanes 3] [--mode mixed|duplicates|retries]',
    );
  }

  return { baseUrl, passesFile, concurrency, durationSec, requests, lanes, mode };
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return import.meta.url === pathToFileURL(entry).href;
}

if (isMainModule()) {
  Promise.resolve()
    .then(async () => {
      const args = parseArgs(process.argv.slice(2));
      const tokens = loadTokensFromFile(args.passesFile);
      const summary = await runStressScan({
        baseUrl: args.baseUrl,
        tokens,
        concurrency: args.concurrency,
        durationSec: args.durationSec,
        requests: args.requests,
        lanes: args.lanes,
        mode: args.mode,
      });

      console.log(JSON.stringify(summary, null, 2));
      if (summary.double_grant_detected) {
        console.error('FAIL: Double-grant detected!');
        process.exitCode = 1;
      }
    })
    .catch((err) => {
      console.error('Stress scan failed:', err instanceof Error ? err.message : err);
      process.exitCode = 1;
    });
}
