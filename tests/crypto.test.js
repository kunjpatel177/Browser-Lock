import {
  base64ToBytes,
  benchmarkCryptoDerive,
  bytesToBase64,
  constantTimeEqual,
  decryptJsonPayload,
  deriveKeyHash,
  encryptJsonPayload,
  generateRandomBytes,
  generateRecoveryKey,
  hashSecret,
  verifySecret
} from '../services/crypto.service.js';
import { PBKDF2_MIN_ITERATIONS } from '../utils/constants.js';
import { isValidRecoveryKeyFormat, normalizeRecoveryKey } from '../utils/validators.js';
import { assert, assertEqual, assertRejects, runSuite } from './test-harness.js';

export function runCryptoTests() {
  return runSuite('Crypto Service', [
    ['generates cryptographically random bytes of requested size', async () => {
      const a = generateRandomBytes(32);
      const b = generateRandomBytes(32);
      assertEqual(a.length, 32);
      assertEqual(b.length, 32);
      assert(!constantTimeEqual(a, b), 'Two random 32-byte buffers should not match');
    }],

    ['roundtrips base64 encoding and decoding', async () => {
      const bytes = generateRandomBytes(24);
      const encoded = bytesToBase64(bytes);
      const decoded = base64ToBytes(encoded);
      assert(constantTimeEqual(bytes, decoded), 'Decoded bytes must equal original');
    }],

    ['constantTimeEqual detects differences and length mismatches', async () => {
      const a = new Uint8Array([1, 2, 3, 4]);
      const b = new Uint8Array([1, 2, 3, 4]);
      const c = new Uint8Array([1, 2, 3, 5]);
      const d = new Uint8Array([1, 2, 3]);
      assert(constantTimeEqual(a, b));
      assert(!constantTimeEqual(a, c));
      assert(!constantTimeEqual(a, d));
    }],

    ['enforces minimum 600,000 PBKDF2 iterations', async () => {
      const salt = bytesToBase64(generateRandomBytes(32));
      await assertRejects(
        () => deriveKeyHash('StrongPass#2026', salt, PBKDF2_MIN_ITERATIONS - 1),
        'at least 600000'
      );
    }],

    ['hashes and verifies secrets with unique random salts', async () => {
      const secret = 'CorrectHorseBattery#99';
      const rec1 = await hashSecret(secret);
      const rec2 = await hashSecret(secret);
      assert(rec1.salt !== rec2.salt, 'Independent hashes must use distinct salts');
      assert(rec1.hash !== rec2.hash, 'Independent salts must yield distinct hashes');
      assertEqual(rec1.iterations, PBKDF2_MIN_ITERATIONS);

      assert(await verifySecret(secret, rec1.hash, rec1.salt, rec1.iterations), 'Valid secret must verify');
      assert(!(await verifySecret('WrongPassword!1', rec1.hash, rec1.salt, rec1.iterations)), 'Invalid secret must fail');
    }],

    ['generates >= 128-bit formatted recovery key passing format validation', async () => {
      const key1 = generateRecoveryKey();
      const key2 = generateRecoveryKey();
      assert(key1 !== key2, 'Recovery keys must be unique');
      assertEqual(key1.split('-').length, 8, 'Expected 8 groups of 4 chars');
      assertEqual(normalizeRecoveryKey(key1).length, 32, 'Expected 32 Base32 chars (160 bits)');
      assert(isValidRecoveryKeyFormat(key1), 'Generated key must pass format validator');
    }],

    ['encrypts and decrypts backup payloads using AES-256-GCM and rejects wrong passphrases', async () => {
      const payload = { application: 'BrowseGuard', schemaVersion: 2, note: 'secret-test' };
      const envelope = await encryptJsonPayload(payload, 'BackupPass!2026');
      assertEqual(envelope.format, 'BrowseGuardEncryptedBackup');
      assertEqual(envelope.algorithm, 'AES-256-GCM');

      const decrypted = await decryptJsonPayload(envelope, 'BackupPass!2026');
      assertEqual(decrypted.note, 'secret-test');

      await assertRejects(() => decryptJsonPayload(envelope, 'WrongPass!2026'), 'Incorrect backup passphrase');
    }],

    ['runs PBKDF2 benchmark returning non-negative milliseconds', async () => {
      const ms = await benchmarkCryptoDerive();
      assert(Number.isFinite(ms) && ms >= 0, 'Benchmark should return valid duration');
    }]
  ]);
}
