import { closePool, query } from './pool.js';
import { createPass } from '../passes/repo.js';
import { signPassToken } from '../qr/sign.js';

const SEED_PASSES = [
  {
    passId: 'SEEDPASS00000001',
    regNumber: '22BCE0001',
    holderName: 'Aarav Sharma',
    email: 'aarav.test@example.edu.in',
    eventCode: 'VITOPIA26',
  },
  {
    passId: 'SEEDPASS00000002',
    regNumber: '22BCE0002',
    holderName: 'Diya Nair',
    email: 'diya.test@example.edu.in',
    eventCode: 'VITOPIA26',
  },
  {
    passId: 'SEEDPASS00000003',
    regNumber: '22BCE0003',
    holderName: 'Rohan Reddy',
    email: 'rohan.test@example.edu.in',
    eventCode: 'VITOPIA26',
  },
];

async function seed(): Promise<void> {
  for (const item of SEED_PASSES) {
    const existing = await query<{ pass_id: string }>(
      `SELECT pass_id FROM passes WHERE pass_id = $1`,
      [item.passId],
    );

    if (existing.rowCount && existing.rowCount > 0) {
      console.log(`Skipping existing seed pass ${item.passId} (${item.regNumber})`);
      continue;
    }

    const pass = await createPass(item);
    let tokenNote = '(set ES256 keys to print signed QR token)';
    try {
      tokenNote = signPassToken(pass.pass_id);
    } catch {
      // Keys may not be generated yet when only seeding DB.
    }

    console.log(`Seeded ${pass.pass_id} | ${pass.reg_number} | token=${tokenNote}`);
  }
}

seed()
  .catch((err) => {
    console.error('Seed failed:', err);
    process.exitCode = 1;
  })
  .finally(() => closePool());
