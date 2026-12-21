import { randomBytes } from 'node:crypto';
import type { PoolClient } from 'pg';
import { query, withTransaction } from '../db/pool.js';

export type EmailStatus = 'PENDING' | 'SENT' | 'FAILED';
export type ScanOutcome = 'GRANTED' | 'RETRY' | 'ALREADY_USED' | 'REVOKED';
export type ScanLogAction = ScanOutcome | 'REJECTED';

export interface PassRecord {
  pass_id: string;
  reg_number: string;
  holder_name: string;
  email: string;
  event_code: string;
  used: boolean;
  revoked: boolean;
  used_at: Date | null;
  used_lane: string | null;
  last_scan_id: string | null;
  email_status: EmailStatus;
  created_at: Date;
}

export interface CreatePassInput {
  regNumber: string;
  holderName: string;
  email: string;
  eventCode: string;
  passId?: string;
}

export interface ClaimPassInput {
  passId: string;
  laneId: string;
  scanId: string;
}

export interface ClaimPassResult {
  outcome: ScanOutcome;
  pass: PassRecord;
  scanId: string;
  laneId: string;
}

export interface RejectScanInput {
  passId: string;
  scanId: string;
  laneId: string;
  reason: string;
}

export type RejectScanResult =
  | { rejected: true; pass: PassRecord }
  | { rejected: false; reason: 'NOT_ACTIVE' | 'REVOKED' | 'SCAN_ID_MISMATCH'; pass: PassRecord };

export interface RevokePassInput {
  passId: string;
  reason: string;
  laneId?: string;
}

export class PassNotFoundError extends Error {
  constructor(passId: string) {
    super(`Pass not found: ${passId}`);
    this.name = 'PassNotFoundError';
  }
}

export class RejectedScanReplayError extends Error {
  constructor(passId: string, scanId: string) {
    super(`Scan ID "${scanId}" was previously rejected for pass ${passId} and cannot be replayed.`);
    this.name = 'RejectedScanReplayError';
  }
}

const PASS_COLUMNS = `
  pass_id, reg_number, holder_name, email, event_code,
  used, revoked, used_at, used_lane, last_scan_id,
  email_status, created_at
`;

export function generatePassId(): string {
  // 12 random bytes -> 16 base64url characters (96 bits entropy), zero PII.
  return randomBytes(12).toString('base64url');
}

async function insertScanLog(
  client: PoolClient,
  entry: {
    passId: string;
    scanId: string;
    laneId: string;
    action: ScanLogAction;
    reason?: string | null;
  },
): Promise<void> {
  await query(
    `INSERT INTO scan_logs (pass_id, scan_id, lane_id, action, reason)
     VALUES ($1, $2, $3, $4, $5)`,
    [entry.passId, entry.scanId, entry.laneId, entry.action, entry.reason ?? null],
    client,
  );
}

export async function createPass(input: CreatePassInput): Promise<PassRecord> {
  const regNumber = input.regNumber.trim().toUpperCase();
  const holderName = input.holderName.trim();
  const email = input.email.trim().toLowerCase();
  const eventCode = input.eventCode.trim().toUpperCase();
  const passId = input.passId?.trim() || generatePassId();

  if (!regNumber || !holderName || !email || !eventCode) {
    throw new Error('regNumber, holderName, email, and eventCode are required.');
  }

  const result = await query<PassRecord>(
    `INSERT INTO passes (pass_id, reg_number, holder_name, email, event_code, email_status)
     VALUES ($1, $2, $3, $4, $5, 'PENDING')
     RETURNING ${PASS_COLUMNS}`,
    [passId, regNumber, holderName, email, eventCode],
  );

  const row = result.rows[0];
  if (!row) {
    throw new Error('Failed to persist pass row in PostgreSQL.');
  }
  return row;
}

export async function updatePassEmailStatus(
  passId: string,
  status: EmailStatus,
): Promise<PassRecord> {
  const result = await query<PassRecord>(
    `UPDATE passes
     SET email_status = $2
     WHERE pass_id = $1
     RETURNING ${PASS_COLUMNS}`,
    [passId, status],
  );

  const row = result.rows[0];
  if (!row) {
    throw new PassNotFoundError(passId);
  }
  return row;
}

export async function claimPassAtomic(input: ClaimPassInput): Promise<ClaimPassResult> {
  const { passId, laneId, scanId } = input;
  if (!passId || !laneId || !scanId) {
    throw new Error('passId, laneId, and scanId are required.');
  }

  return withTransaction(async (client) => {
    const rejectedReplay = await query(
      `SELECT 1
       FROM scan_logs
       WHERE pass_id = $1
         AND scan_id = $2
         AND action = 'REJECTED'
       LIMIT 1`,
      [passId, scanId],
      client,
    );
    if (rejectedReplay.rowCount && rejectedReplay.rowCount > 0) {
      throw new RejectedScanReplayError(passId, scanId);
    }

    // Retry once if a concurrent rejectScanAtomic rolls the pass back between
    // our conditional UPDATE returning 0 rows and the follow-up SELECT FOR UPDATE.
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const claim = await query<PassRecord>(
        `UPDATE passes
         SET used = TRUE,
             used_at = NOW(),
             used_lane = $2,
             last_scan_id = $3
         WHERE pass_id = $1
           AND used = FALSE
           AND revoked = FALSE
         RETURNING ${PASS_COLUMNS}`,
        [passId, laneId, scanId],
        client,
      );

      if (claim.rowCount === 1 && claim.rows[0]) {
        const pass = claim.rows[0];
        await insertScanLog(client, { passId, scanId, laneId, action: 'GRANTED' });
        return { outcome: 'GRANTED', pass, scanId, laneId };
      }

      const currentRes = await query<PassRecord>(
        `SELECT ${PASS_COLUMNS}
         FROM passes
         WHERE pass_id = $1
         FOR UPDATE`,
        [passId],
        client,
      );

      const current = currentRes.rows[0];
      if (!current) {
        throw new PassNotFoundError(passId);
      }

      if (current.revoked) {
        await insertScanLog(client, {
          passId,
          scanId,
          laneId,
          action: 'REVOKED',
          reason: 'Pass is revoked',
        });
        return { outcome: 'REVOKED', pass: current, scanId, laneId };
      }

      if (current.used && current.last_scan_id === scanId && current.used_lane === laneId) {
        // Idempotent retry: never emit a duplicate GRANTED audit entry.
        await insertScanLog(client, {
          passId,
          scanId,
          laneId,
          action: 'RETRY',
          reason: 'Idempotent retry for active scan_id',
        });
        return { outcome: 'RETRY', pass: current, scanId, laneId };
      }

      if (current.used) {
        await insertScanLog(client, {
          passId,
          scanId,
          laneId,
          action: 'ALREADY_USED',
          reason: `Already used on lane ${current.used_lane ?? 'unknown'}`,
        });
        return { outcome: 'ALREADY_USED', pass: current, scanId, laneId };
      }
    }

    throw new Error(`Could not resolve atomic claim state for pass ${passId}.`);
  });
}

export async function rejectScanAtomic(input: RejectScanInput): Promise<RejectScanResult> {
  const { passId, scanId, laneId, reason } = input;
  if (!passId || !scanId || !laneId || !reason?.trim()) {
    throw new Error('passId, scanId, laneId, and reason are required.');
  }

  return withTransaction(async (client) => {
    const rollback = await query<PassRecord>(
      `UPDATE passes
       SET used = FALSE,
           used_at = NULL,
           used_lane = NULL,
           last_scan_id = NULL
       WHERE pass_id = $1
         AND used = TRUE
         AND revoked = FALSE
         AND last_scan_id = $2
       RETURNING ${PASS_COLUMNS}`,
      [passId, scanId],
      client,
    );

    if (rollback.rowCount === 1 && rollback.rows[0]) {
      await insertScanLog(client, {
        passId,
        scanId,
        laneId,
        action: 'REJECTED',
        reason: reason.trim(),
      });
      return { rejected: true, pass: rollback.rows[0] };
    }

    const currentRes = await query<PassRecord>(
      `SELECT ${PASS_COLUMNS}
       FROM passes
       WHERE pass_id = $1
       FOR UPDATE`,
      [passId],
      client,
    );

    const current = currentRes.rows[0];
    if (!current) {
      throw new PassNotFoundError(passId);
    }

    if (current.revoked) {
      return { rejected: false, reason: 'REVOKED', pass: current };
    }

    if (!current.used) {
      return { rejected: false, reason: 'NOT_ACTIVE', pass: current };
    }

    return { rejected: false, reason: 'SCAN_ID_MISMATCH', pass: current };
  });
}

export async function revokePass(input: RevokePassInput): Promise<PassRecord> {
  const { passId, reason } = input;
  const laneId = input.laneId?.trim() || 'ADMIN';
  if (!passId || !reason?.trim()) {
    throw new Error('passId and reason are required.');
  }

  return withTransaction(async (client) => {
    const res = await query<PassRecord>(
      `UPDATE passes
       SET revoked = TRUE
       WHERE pass_id = $1
       RETURNING ${PASS_COLUMNS}`,
      [passId],
      client,
    );

    const pass = res.rows[0];
    if (!pass) {
      throw new PassNotFoundError(passId);
    }

    await insertScanLog(client, {
      passId,
      scanId: `REVOKE-${Date.now()}`,
      laneId,
      action: 'REVOKED',
      reason: reason.trim(),
    });

    return pass;
  });
}

export async function getPassByRegNumber(regNumber: string): Promise<PassRecord | null> {
  const normalized = regNumber.trim().toUpperCase();
  if (!normalized) {
    return null;
  }

  const res = await query<PassRecord>(
    `SELECT ${PASS_COLUMNS}
     FROM passes
     WHERE reg_number = $1
     ORDER BY created_at DESC
     LIMIT 1`,
    [normalized],
  );

  return res.rows[0] ?? null;
}

export async function findPassByRegAndEvent(
  regNumber: string,
  eventCode?: string,
): Promise<PassRecord | null> {
  const normalizedReg = regNumber.trim().toUpperCase();
  if (!normalizedReg) {
    return null;
  }

  const normalizedEvent = eventCode?.trim().toUpperCase();
  if (normalizedEvent) {
    const res = await query<PassRecord>(
      `SELECT ${PASS_COLUMNS}
       FROM passes
       WHERE reg_number = $1
         AND event_code = $2
       ORDER BY created_at DESC
       LIMIT 1`,
      [normalizedReg, normalizedEvent],
    );
    return res.rows[0] ?? null;
  }

  return getPassByRegNumber(normalizedReg);
}

export async function listPassesNeedingEmail(limit?: number): Promise<PassRecord[]> {
  if (limit !== undefined) {
    const safeLimit = Math.max(1, Math.floor(limit));
    const res = await query<PassRecord>(
      `SELECT ${PASS_COLUMNS}
       FROM passes
       WHERE email_status IN ('FAILED', 'PENDING')
         AND revoked = FALSE
       ORDER BY created_at ASC
       LIMIT $1`,
      [safeLimit],
    );
    return res.rows;
  }

  const res = await query<PassRecord>(
    `SELECT ${PASS_COLUMNS}
     FROM passes
     WHERE email_status IN ('FAILED', 'PENDING')
       AND revoked = FALSE
     ORDER BY created_at ASC`,
  );
  return res.rows;
}

export interface LaneSummaryRow {
  lane_id: string;
  granted_count: number;
  rejected_count: number;
}

export interface AdminSummary {
  total_passes: number;
  used_count: number;
  revoked_count: number;
  remaining_count: number;
  lanes: LaneSummaryRow[];
}

export async function getAdminSummary(): Promise<AdminSummary> {
  const totalsRes = await query<{
    total_passes: number;
    used_count: number;
    revoked_count: number;
    remaining_count: number;
  }>(
    `SELECT
       COUNT(*)::int AS total_passes,
       COUNT(*) FILTER (WHERE used = TRUE)::int AS used_count,
       COUNT(*) FILTER (WHERE revoked = TRUE)::int AS revoked_count,
       COUNT(*) FILTER (WHERE used = FALSE AND revoked = FALSE)::int AS remaining_count
     FROM passes`,
  );

  const lanesRes = await query<LaneSummaryRow>(
    `SELECT
       lane_id,
       COUNT(*) FILTER (WHERE action = 'GRANTED')::int AS granted_count,
       COUNT(*) FILTER (WHERE action = 'REJECTED')::int AS rejected_count
     FROM scan_logs
     WHERE action IN ('GRANTED', 'REJECTED')
     GROUP BY lane_id
     ORDER BY lane_id ASC`,
  );

  const totals = totalsRes.rows[0] ?? {
    total_passes: 0,
    used_count: 0,
    revoked_count: 0,
    remaining_count: 0,
  };

  return {
    total_passes: totals.total_passes,
    used_count: totals.used_count,
    revoked_count: totals.revoked_count,
    remaining_count: totals.remaining_count,
    lanes: lanesRes.rows,
  };
}

export interface ManualOverrideInput {
  passId: string;
  laneId: string;
  scanId: string;
  reason: string;
}

export type ManualOverrideResult =
  | { granted: true; pass: PassRecord; scanId: string; laneId: string }
  | { granted: false; reason: 'ALREADY_USED' | 'REVOKED'; pass: PassRecord };

export async function manualCheckInOverride(
  input: ManualOverrideInput,
): Promise<ManualOverrideResult> {
  const { passId, laneId, scanId, reason } = input;
  if (!passId || !laneId || !scanId || !reason?.trim()) {
    throw new Error('passId, laneId, scanId, and reason are required.');
  }

  return withTransaction(async (client) => {
    const claim = await query<PassRecord>(
      `UPDATE passes
       SET used = TRUE,
           used_at = NOW(),
           used_lane = $2,
           last_scan_id = $3
       WHERE pass_id = $1
         AND used = FALSE
         AND revoked = FALSE
       RETURNING ${PASS_COLUMNS}`,
      [passId, laneId, scanId],
      client,
    );

    if (claim.rowCount === 1 && claim.rows[0]) {
      await insertScanLog(client, {
        passId,
        scanId,
        laneId,
        action: 'GRANTED',
        reason: `[ADMIN_OVERRIDE] ${reason.trim()}`,
      });
      return { granted: true, pass: claim.rows[0], scanId, laneId };
    }

    const currentRes = await query<PassRecord>(
      `SELECT ${PASS_COLUMNS}
       FROM passes
       WHERE pass_id = $1
       FOR UPDATE`,
      [passId],
      client,
    );

    const current = currentRes.rows[0];
    if (!current) {
      throw new PassNotFoundError(passId);
    }

    if (current.revoked) {
      return { granted: false, reason: 'REVOKED', pass: current };
    }

    return { granted: false, reason: 'ALREADY_USED', pass: current };
  });
}
