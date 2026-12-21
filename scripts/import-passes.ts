import { readFileSync } from 'node:fs';
import path from 'node:path';
import { closePool } from '../src/db/pool.js';
import {
  detectImportFormat,
  importPasses,
  parseImportContent,
} from '../src/passes/batchImport.js';

interface CliArgs {
  filePath: string;
  dryRun: boolean;
  skipEmail: boolean;
  allowDuplicate: boolean;
  concurrency?: number;
}

function parseArgs(argv: string[]): CliArgs {
  let filePath = '';
  let dryRun = false;
  let skipEmail = false;
  let allowDuplicate = false;
  let concurrency: number | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--skip-email') {
      skipEmail = true;
    } else if (arg === '--allow-duplicate') {
      allowDuplicate = true;
    } else if (arg === '--file') {
      filePath = argv[i + 1] ?? '';
      i += 1;
    } else if (arg === '--concurrency') {
      const raw = Number(argv[i + 1]);
      if (!Number.isFinite(raw) || raw < 1) {
        throw new Error('--concurrency must be a positive integer.');
      }
      concurrency = Math.floor(raw);
      i += 1;
    } else if (!arg.startsWith('--') && !filePath) {
      filePath = arg;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (!filePath) {
    throw new Error(
      'Usage: npm run import:passes -- <path-to-export.csv|json> [--dry-run] [--skip-email] [--allow-duplicate] [--concurrency <n>]',
    );
  }

  return { filePath, dryRun, skipEmail, allowDuplicate, concurrency };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const resolved = path.resolve(process.cwd(), args.filePath);
  const format = detectImportFormat(resolved);
  const content = readFileSync(resolved, 'utf8');
  const rows = parseImportContent(content, format);

  const hasDatabase = Boolean(process.env.DATABASE_URL?.trim());
  const skipDbLookup = args.dryRun && !hasDatabase;
  if (skipDbLookup) {
    console.error('Note: DATABASE_URL not set; --dry-run will check format and in-file duplicates only.');
  }

  const summary = await importPasses(
    rows,
    {
      allowDuplicate: args.allowDuplicate,
      dryRun: args.dryRun,
      skipEmail: args.skipEmail,
      concurrency: args.concurrency,
    },
    skipDbLookup ? { findExisting: async () => null } : {},
  );

  console.log(JSON.stringify(summary, null, 2));

  if (summary.errors && summary.errors.length > 0) {
    process.exitCode = 1;
  }
}

main()
  .catch((err) => {
    console.error('Import failed:', err instanceof Error ? err.message : err);
    process.exitCode = 1;
  })
  .finally(() => closePool());
