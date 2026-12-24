import {
  DERIVED_BIT_LENGTH,
  PBKDF2_DEFAULT_ITERATIONS,
  PBKDF2_MIN_ITERATIONS,
  RECOVERY_KEY_BYTE_LENGTH,
  SALT_BYTE_LENGTH
} from '../utils/constants.js';
import { AppError, ERROR_CODES } from '../utils/error-handler.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function getCryptoApi() {
  if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
    return globalThis.crypto;
  }
  throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Web Crypto API is unavailable in this environment.');
}

export function generateRandomBytes(length) {
  if (!Number.isInteger(length) || length <= 0) {
    throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Invalid random byte length requested.');
  }
  const cryptoApi = getCryptoApi();
  const buffer = new Uint8Array(length);
  cryptoApi.getRandomValues(buffer);
  return buffer;
}

export function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(base64) {
  if (typeof base64 !== 'string' || !base64) {
    throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Invalid base64 cryptographic value.');
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(base64Url) {
  if (typeof base64Url !== 'string' || !base64Url) {
    throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Invalid base64url cryptographic value.');
  }
  const padded = base64Url.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((base64Url.length + 3) % 4);
  return base64ToBytes(padded);
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) {
    return false;
  }
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function deriveKeyHash(secret, saltBase64, iterations = PBKDF2_DEFAULT_ITERATIONS) {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Secret value must not be empty.');
  }
  if (!Number.isInteger(iterations) || iterations < PBKDF2_MIN_ITERATIONS) {
    throw new AppError(
      ERROR_CODES.CRYPTO_ERROR,
      `PBKDF2 iterations must be at least ${PBKDF2_MIN_ITERATIONS}.`
    );
  }

  const cryptoApi = getCryptoApi();
  const encoder = new TextEncoder();
  const saltBytes = base64ToBytes(saltBase64);

  try {
    const keyMaterial = await cryptoApi.subtle.importKey(
      'raw',
      encoder.encode(secret),
      { name: 'PBKDF2' },
      false,
      ['deriveBits']
    );

    const derivedBits = await cryptoApi.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations,
        hash: 'SHA-256'
      },
      keyMaterial,
      DERIVED_BIT_LENGTH
    );

    return bytesToBase64(new Uint8Array(derivedBits));
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Cryptographic key derivation failed.', error);
  }
}

export async function hashSecret(secret, iterations = PBKDF2_DEFAULT_ITERATIONS) {
  const saltBytes = generateRandomBytes(SALT_BYTE_LENGTH);
  const salt = bytesToBase64(saltBytes);
  const hash = await deriveKeyHash(secret, salt, iterations);
  return { hash, salt, iterations };
}

export async function verifySecret(secret, expectedHashBase64, saltBase64, iterations) {
  if (
    typeof secret !== 'string' ||
    !secret ||
    typeof expectedHashBase64 !== 'string' ||
    !expectedHashBase64 ||
    typeof saltBase64 !== 'string' ||
    !saltBase64
  ) {
    return false;
  }

  try {
    const candidateHashBase64 = await deriveKeyHash(secret, saltBase64, iterations);
    const candidateBytes = base64ToBytes(candidateHashBase64);
    const expectedBytes = base64ToBytes(expectedHashBase64);
    return constantTimeEqual(candidateBytes, expectedBytes);
  } catch {
    return false;
  }
}

export function generateRecoveryKey() {
  const bytes = generateRandomBytes(RECOVERY_KEY_BYTE_LENGTH);
  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  const groups = [];
  for (let i = 0; i < output.length; i += 4) {
    groups.push(output.slice(i, i + 4));
  }
  return groups.join('-');
}

async function deriveAesGcmKey(passphrase, saltBytes, iterations, usages) {
  const cryptoApi = getCryptoApi();
  const encoder = new TextEncoder();
  const keyMaterial = await cryptoApi.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return cryptoApi.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256'
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    usages
  );
}

/**
 * Encrypts a JSON-serializable payload using PBKDF2-SHA256 + AES-256-GCM.
 */
export async function encryptJsonPayload(dataObject, passphrase, iterations = PBKDF2_DEFAULT_ITERATIONS) {
  if (typeof passphrase !== 'string' || passphrase.length < 8) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Backup passphrase must be at least 8 characters.');
  }
  if (!Number.isInteger(iterations) || iterations < PBKDF2_MIN_ITERATIONS) {
    throw new AppError(ERROR_CODES.CRYPTO_ERROR, `PBKDF2 iterations must be at least ${PBKDF2_MIN_ITERATIONS}.`);
  }

  const cryptoApi = getCryptoApi();
  const saltBytes = generateRandomBytes(SALT_BYTE_LENGTH);
  const ivBytes = generateRandomBytes(12);
  const plaintextBytes = new TextEncoder().encode(JSON.stringify(dataObject));

  try {
    const aesKey = await deriveAesGcmKey(passphrase, saltBytes, iterations, ['encrypt']);
    const cipherBuffer = await cryptoApi.subtle.encrypt(
      { name: 'AES-GCM', iv: ivBytes },
      aesKey,
      plaintextBytes
    );

    return {
      application: 'BrowseGuard',
      format: 'BrowseGuardEncryptedBackup',
      version: 1,
      algorithm: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256',
      iterations,
      salt: bytesToBase64(saltBytes),
      iv: bytesToBase64(ivBytes),
      ciphertext: bytesToBase64(new Uint8Array(cipherBuffer))
    };
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Failed to encrypt backup payload.', error);
  }
}

/**
 * Decrypts a BrowseGuardEncryptedBackup envelope using PBKDF2-SHA256 + AES-256-GCM.
 */
export async function decryptJsonPayload(envelope, passphrase) {
  if (
    !envelope ||
    typeof envelope !== 'object' ||
    envelope.format !== 'BrowseGuardEncryptedBackup' ||
    typeof envelope.salt !== 'string' ||
    typeof envelope.iv !== 'string' ||
    typeof envelope.ciphertext !== 'string'
  ) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Invalid encrypted backup file format.');
  }

  const iterations = Number(envelope.iterations);
  if (!Number.isInteger(iterations) || iterations < PBKDF2_MIN_ITERATIONS) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Encrypted backup uses unsupported KDF parameters.');
  }

  if (typeof passphrase !== 'string' || !passphrase) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Passphrase is required to decrypt backup.');
  }

  const cryptoApi = getCryptoApi();
  try {
    const saltBytes = base64ToBytes(envelope.salt);
    const ivBytes = base64ToBytes(envelope.iv);
    const cipherBytes = base64ToBytes(envelope.ciphertext);
    const aesKey = await deriveAesGcmKey(passphrase, saltBytes, iterations, ['decrypt']);
    const plainBuffer = await cryptoApi.subtle.decrypt(
      { name: 'AES-GCM', iv: ivBytes },
      aesKey,
      cipherBytes
    );
    const text = new TextDecoder().decode(plainBuffer);
    return JSON.parse(text);
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError(ERROR_CODES.INVALID_CREDENTIALS, 'Incorrect backup passphrase or corrupted encrypted file.');
  }
}

/**
 * Measures local Web Crypto PBKDF2 derivation latency for diagnostics.
 */
export async function benchmarkCryptoDerive(iterations = PBKDF2_DEFAULT_ITERATIONS) {
  const salt = bytesToBase64(generateRandomBytes(SALT_BYTE_LENGTH));
  const start = performance.now();
  await deriveKeyHash('BrowseGuard-Benchmark-Probe', salt, iterations);
  return Math.round(performance.now() - start);
}
