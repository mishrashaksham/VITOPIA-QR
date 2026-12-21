import path from 'node:path';
import {
  issueAndEmailPass,
  type IssueAndEmailResult,
} from '../mail/vitapMailer.js';
import {
  createPass,
  findPassByRegAndEvent,
  type CreatePassInput,
  type PassRecord,
} from './repo.js';

export const BASIC_EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export interface RawImportRow {
  reg_number?: unknown;
  holder_name?: unknown;
  email?: unknown;
  event_code?: unknown;
}

export interface InvalidRowEntry {
  row: number;
  reason: string;
}

export interface BatchImportError {
  row: number;
  reg_number: string;
  reason: string;
}

export interface BatchImportSummary {
  total: number;
  inserted: number;
  sent: number;
  mail_failed: number;
  skipped_duplicate: number;
  invalid_rows: InvalidRowEntry[];
  dry_run: boolean;
  skip_email: boolean;
  errors?: BatchImportError[];
}

export interface BatchImportOptions {
  allowDuplicate?: boolean;
  dryRun?: boolean;
  skipEmail?: boolean;
  concurrency?: number;
}

export interface BatchImportDeps {
  findExisting?: (regNumber: string, eventCode: string) => Promise<PassRecord | null>;
  createPass?: (input: CreatePassInput) => Promise<PassRecord>;
  issueAndEmail?: (input: CreatePassInput) => Promise<IssueAndEmailResult>;
}

const REQUIRED_COLUMNS = ['reg_number', 'holder_name', 'email', 'event_code'] as const;

export function detectImportFormat(filePath: string): 'csv' | 'json' {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.csv') return 'csv';
  if (ext === '.json') return 'json';
  throw new Error(`Unsupported import file extension "${ext || '(none)'}". Use .csv or .json.`);
}

/**
 * Minimal RFC-4180 CSV parser (handles quoted fields, escaped quotes, BOM, CRLF/LF).
 */
export function parseCsvRecords(content: string): RawImportRow[] {
  const text = content.replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (text[i + 1] === '\n') i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  if (inQuotes) {
    throw new Error('Malformed CSV: unclosed quoted field.');
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  const nonEmptyRows = rows.filter((cells) => cells.some((cell) => cell.trim().length > 0));
  const headerRow = nonEmptyRows[0];
  if (!headerRow) {
    return [];
  }

  const headers = headerRow.map((h) => h.trim().toLowerCase());
  const missingHeaders = REQUIRED_COLUMNS.filter((col) => !headers.includes(col));
  if (missingHeaders.length > 0) {
    throw new Error(`CSV is missing required column(s): ${missingHeaders.join(', ')}.`);
  }

  return nonEmptyRows.slice(1).map((cells) => {
    const record: Record<string, string> = {};
    headers.forEach((header, idx) => {
      record[header] = (cells[idx] ?? '').trim();
    });
    return record;
  });
}

export function parseImportContent(content: string, format: 'csv' | 'json'): RawImportRow[] {
  if (format === 'csv') {
    return parseCsvRecords(content);
  }

  const text = content.replace(/^\uFEFF/, '').trim();
  if (!text) return [];

  const parsed: unknown = JSON.parse(text);
  if (!Array.isArray(parsed)) {
    throw new Error('JSON import file must contain an array of registration objects.');
  }

  return parsed.map((entry, idx) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`JSON row ${idx + 1} must be an object.`);
    }
    return entry as RawImportRow;
  });
}

type ValidatedRow =
  | { ok: true; input: CreatePassInput; dedupeKey: string }
  | { ok: false; reason: string };

function validateImportRow(row: RawImportRow): ValidatedRow {
  const regRaw = typeof row.reg_number === 'string' ? row.reg_number.trim() : '';
  const nameRaw = typeof row.holder_name === 'string' ? row.holder_name.trim() : '';
  const emailRaw = typeof row.email === 'string' ? row.email.trim() : '';
  const eventRaw = typeof row.event_code === 'string' ? row.event_code.trim() : '';

  const missing: string[] = [];
  if (!regRaw) missing.push('reg_number');
  if (!nameRaw) missing.push('holder_name');
  if (!emailRaw) missing.push('email');
  if (!eventRaw) missing.push('event_code');

  if (missing.length > 0) {
    return { ok: false, reason: `Missing required field(s): ${missing.join(', ')}` };
  }

  if (!BASIC_EMAIL_REGEX.test(emailRaw)) {
    return { ok: false, reason: `Invalid email format: "${emailRaw}"` };
  }

  const regNumber = regRaw.toUpperCase();
  const eventCode = eventRaw.toUpperCase();
  const email = emailRaw.toLowerCase();

  return {
    ok: true,
    input: { regNumber, holderName: nameRaw, email, eventCode },
    dedupeKey: `${regNumber}::${eventCode}`,
  };
}

function resolveConcurrency(requested?: number): number {
  const raw = requested ?? Number(process.env.BATCH_EMAIL_CONCURRENCY ?? 2);
  if (!Number.isFinite(raw) || raw < 1) return 2;
  return Math.max(1, Math.floor(raw));
}

export async function importPasses(
  rows: RawImportRow[],
  options: BatchImportOptions = {},
  deps: BatchImportDeps = {},
): Promise<BatchImportSummary> {
  const allowDuplicate = options.allowDuplicate === true;
  const dryRun = options.dryRun === true;
  const skipEmail = options.skipEmail === true;
  const concurrency = resolveConcurrency(options.concurrency);

  const findExisting = deps.findExisting ?? findPassByRegAndEvent;
  const persistPass = deps.createPass ?? createPass;
  const issueAndEmail = deps.issueAndEmail ?? ((input: CreatePassInput) => issueAndEmailPass(input));

  const summary: BatchImportSummary = {
    total: rows.length,
    inserted: 0,
    sent: 0,
    mail_failed: 0,
    skipped_duplicate: 0,
    invalid_rows: [],
    dry_run: dryRun,
    skip_email: skipEmail,
  };

  const errors: BatchImportError[] = [];
  const seenKeys = new Set<string>();
  const toProcess: Array<{ rowNumber: number; input: CreatePassInput }> = [];

  // Phase A: validate and deduplicate sequentially so in-batch duplicates are deterministic.
  for (let i = 0; i < rows.length; i += 1) {
    const rowNumber = i + 1;
    const rawRow = rows[i] ?? {};
    const validated = validateImportRow(rawRow);

    if (!validated.ok) {
      summary.invalid_rows.push({ row: rowNumber, reason: validated.reason });
      continue;
    }

    if (!allowDuplicate) {
      if (seenKeys.has(validated.dedupeKey)) {
        summary.skipped_duplicate += 1;
        continue;
      }

      const existing = await findExisting(validated.input.regNumber, validated.input.eventCode);
      if (existing) {
        summary.skipped_duplicate += 1;
        continue;
      }
    }

    seenKeys.add(validated.dedupeKey);
    toProcess.push({ rowNumber, input: validated.input });
  }

  if (dryRun) {
    return summary;
  }

  // Phase B: persist (DB-first) and optionally send email with bounded concurrency.
  let nextIndex = 0;
  const workerCount = Math.min(concurrency, toProcess.length);

  const worker = async () => {
    while (nextIndex < toProcess.length) {
      const current = toProcess[nextIndex];
      nextIndex += 1;
      if (!current) break;

      try {
        if (skipEmail) {
          await persistPass(current.input);
          summary.inserted += 1;
          continue;
        }

        const result = await issueAndEmail(current.input);
        summary.inserted += 1;
        if (result.emailStatus === 'SENT') {
          summary.sent += 1;
        } else {
          summary.mail_failed += 1;
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        errors.push({
          row: current.rowNumber,
          reg_number: current.input.regNumber,
          reason: message,
        });
      }
    }
  };

  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  if (errors.length > 0) {
    summary.errors = errors;
  }

  return summary;
}
