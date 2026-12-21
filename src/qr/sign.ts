import { sign, verify, type KeyObject } from 'node:crypto';
import { loadPrivateKey, loadPublicKey } from './keys.js';

// Compact QR token format: "<pass_id>.<base64url(es256_ieee_p1363_sig)>"
// Strictly carries only the random pass_id and its ES256 signature (zero PII).
const PASS_ID_REGEX = /^[A-Za-z0-9_-]{8,32}$/;
const BASE64URL_REGEX = /^[A-Za-z0-9_-]+$/;
const ES256_SIG_BYTES = 64; // Raw r || s for ECDSA P-256

export type VerifyPassTokenResult =
  | { valid: true; passId: string }
  | { valid: false; reason: 'MALFORMED_TOKEN' | 'INVALID_PASS_ID' | 'INVALID_SIGNATURE' };

export function signPassToken(passId: string, privateKey?: KeyObject): string {
  if (!PASS_ID_REGEX.test(passId)) {
    throw new Error(`Invalid pass_id format for QR signing: "${passId}".`);
  }

  const key = privateKey ?? loadPrivateKey();
  const signature = sign('sha256', Buffer.from(passId, 'utf8'), {
    key,
    dsaEncoding: 'ieee-p1363',
  });

  return `${passId}.${signature.toString('base64url')}`;
}

export function verifyPassToken(token: string, publicKey?: KeyObject): VerifyPassTokenResult {
  if (typeof token !== 'string') {
    return { valid: false, reason: 'MALFORMED_TOKEN' };
  }

  const parts = token.trim().split('.');
  if (parts.length !== 2) {
    return { valid: false, reason: 'MALFORMED_TOKEN' };
  }

  const [passId, sigEncoded] = parts;
  if (!passId || !PASS_ID_REGEX.test(passId)) {
    return { valid: false, reason: 'INVALID_PASS_ID' };
  }

  if (!sigEncoded || !BASE64URL_REGEX.test(sigEncoded)) {
    return { valid: false, reason: 'MALFORMED_TOKEN' };
  }

  const sigBytes = Buffer.from(sigEncoded, 'base64url');
  if (sigBytes.length !== ES256_SIG_BYTES || sigBytes.toString('base64url') !== sigEncoded) {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }

  const key = publicKey ?? loadPublicKey();
  const isValid = verify(
    'sha256',
    Buffer.from(passId, 'utf8'),
    { key, dsaEncoding: 'ieee-p1363' },
    sigBytes,
  );

  if (!isValid) {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }

  return { valid: true, passId };
}
