import { generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const keysDir = path.resolve(process.cwd(), process.env.KEYS_DIR || 'keys');
const privateKeyPath = path.join(keysDir, 'es256-private.pem');
const publicKeyPath = path.join(keysDir, 'es256-public.pem');
const force = process.argv.includes('--force');

if (!force && (existsSync(privateKeyPath) || existsSync(publicKeyPath))) {
  console.error(
    `Refusing to overwrite existing keys in ${keysDir}. Re-run with --force to replace them.`,
  );
  process.exit(1);
}

mkdirSync(keysDir, { recursive: true, mode: 0o700 });

const { privateKey, publicKey } = generateKeyPairSync('ec', {
  namedCurve: 'prime256v1',
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

writeFileSync(privateKeyPath, privateKey, { encoding: 'utf8', mode: 0o600 });
writeFileSync(publicKeyPath, publicKey, { encoding: 'utf8', mode: 0o644 });

console.log(`Generated ES256 (P-256) dev keypair:`);
console.log(`  private: ${privateKeyPath} (gitignored, keep secret)`);
console.log(`  public:  ${publicKeyPath} (gitignored)`);
