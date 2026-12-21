import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

export interface Es256KeyPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
}

const DEFAULT_PRIVATE_KEY_PATH = './keys/es256-private.pem';
const DEFAULT_PUBLIC_KEY_PATH = './keys/es256-public.pem';

let cachedKeys: Partial<Es256KeyPair> = {};

function normalizePem(raw: string): string {
  return raw.replace(/\\n/g, '\n').trim();
}

function readPem(inlineEnv: string, pathEnv: string, defaultPath: string): string {
  const inline = process.env[inlineEnv];
  if (inline && inline.trim().length > 0) {
    return normalizePem(inline);
  }

  const configuredPath = process.env[pathEnv]?.trim() || defaultPath;
  const resolved = path.resolve(process.cwd(), configuredPath);
  return readFileSync(resolved, 'utf8').trim();
}

function assertEs256Key(key: KeyObject, label: string): KeyObject {
  const namedCurve = key.asymmetricKeyDetails?.namedCurve;
  if (key.asymmetricKeyType !== 'ec' || namedCurve !== 'prime256v1') {
    throw new Error(
      `${label} must be an EC P-256 (prime256v1) key for ES256; received type=${String(key.asymmetricKeyType)}, curve=${String(namedCurve)}.`,
    );
  }
  return key;
}

export function loadPrivateKey(): KeyObject {
  if (!cachedKeys.privateKey) {
    const pem = readPem(
      'ES256_PRIVATE_KEY_PEM',
      'ES256_PRIVATE_KEY_PATH',
      DEFAULT_PRIVATE_KEY_PATH,
    );
    cachedKeys.privateKey = assertEs256Key(createPrivateKey(pem), 'ES256 private key');
  }
  return cachedKeys.privateKey;
}

export function loadPublicKey(): KeyObject {
  if (!cachedKeys.publicKey) {
    const pem = readPem(
      'ES256_PUBLIC_KEY_PEM',
      'ES256_PUBLIC_KEY_PATH',
      DEFAULT_PUBLIC_KEY_PATH,
    );
    cachedKeys.publicKey = assertEs256Key(createPublicKey(pem), 'ES256 public key');
  }
  return cachedKeys.publicKey;
}

export function loadKeyPair(): Es256KeyPair {
  return {
    privateKey: loadPrivateKey(),
    publicKey: loadPublicKey(),
  };
}

export function resetKeyCache(): void {
  cachedKeys = {};
}
