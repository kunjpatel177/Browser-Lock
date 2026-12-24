import {
  ACTIVITY_EVENT_TYPES,
  ACTIVITY_STATUS,
  LOCAL_STORAGE_KEYS,
  SESSION_STORAGE_KEYS
} from '../utils/constants.js';
import { AppError, ERROR_CODES } from '../utils/error-handler.js';
import { logActivity } from './activity.service.js';
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64Url,
  constantTimeEqual,
  generateRandomBytes
} from './crypto.service.js';
import { localGet, localSet, sessionGet, sessionSet } from './storage.service.js';

const CHALLENGE_TTL_MS = 2 * 60 * 1000;

async function getAcceptedRpIdHashes() {
  const candidates = new Set(['localhost']);
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id) {
    candidates.add(chrome.runtime.id);
    candidates.add(`chrome-extension://${chrome.runtime.id}`);
    candidates.add(`extension://${chrome.runtime.id}`);
  }
  const hashes = [];
  const encoder = new TextEncoder();
  for (const rpId of candidates) {
    const digest = new Uint8Array(
      await globalThis.crypto.subtle.digest('SHA-256', encoder.encode(rpId))
    );
    hashes.push(digest);
  }
  return hashes;
}

/**
 * Converts an ASN.1 DER-encoded ECDSA P-256 signature into raw 64-byte IEEE P1363 (r || s).
 */
export function derToP1363(derBytes) {
  if (!(derBytes instanceof Uint8Array) || derBytes.length < 8 || derBytes[0] !== 0x30) {
    throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Invalid ECDSA DER signature.');
  }

  let offset = 2;
  if (derBytes[1] & 0x80) {
    const lenBytes = derBytes[1] & 0x7f;
    offset = 2 + lenBytes;
  }

  if (derBytes[offset] !== 0x02) throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Invalid ECDSA R integer.');
  const rLen = derBytes[offset + 1];
  const rStart = offset + 2;
  const rSlice = derBytes.slice(rStart, rStart + rLen);
  offset = rStart + rLen;

  if (derBytes[offset] !== 0x02) throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Invalid ECDSA S integer.');
  const sLen = derBytes[offset + 1];
  const sStart = offset + 2;
  const sSlice = derBytes.slice(sStart, sStart + sLen);

  const out = new Uint8Array(64);
  const rClean = rSlice[0] === 0 && rSlice.length > 32 ? rSlice.slice(rSlice.length - 32) : rSlice;
  const sClean = sSlice[0] === 0 && sSlice.length > 32 ? sSlice.slice(sSlice.length - 32) : sSlice;

  if (rClean.length > 32 || sClean.length > 32) {
    throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Unexpected ECDSA coordinate length.');
  }

  out.set(rClean, 32 - rClean.length);
  out.set(sClean, 64 - sClean.length);
  return out;
}

async function importSpkiVerificationKey(spkiBytes, algorithm) {
  if (algorithm === -257) {
    const key = await globalThis.crypto.subtle.importKey(
      'spki',
      spkiBytes,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    return { key, alg: -257 };
  }
  const key = await globalThis.crypto.subtle.importKey(
    'spki',
    spkiBytes,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );
  return { key, alg: -7 };
}

export async function getWebAuthnCredential() {
  const data = await localGet([LOCAL_STORAGE_KEYS.WEBAUTHN]);
  const cred = data[LOCAL_STORAGE_KEYS.WEBAUTHN];
  if (!cred || typeof cred.credentialId !== 'string' || typeof cred.publicKeySpki !== 'string') {
    return null;
  }
  return cred;
}

export async function issueWebAuthnChallenge() {
  const challengeBytes = generateRandomBytes(32);
  const challengeBase64Url = bytesToBase64Url(challengeBytes);
  await sessionSet({
    [SESSION_STORAGE_KEYS.WEBAUTHN_CHALLENGE]: {
      challenge: challengeBase64Url,
      expiresAt: Date.now() + CHALLENGE_TTL_MS
    }
  });
  return challengeBase64Url;
}

export async function registerWebAuthnCredential({
  credentialIdBase64Url,
  publicKeySpkiBase64,
  algorithm = -7,
  transports = [],
  rpId = null,
  rpIdHashBase64Url = null,
  label = 'Platform Passkey'
}) {
  if (typeof credentialIdBase64Url !== 'string' || !credentialIdBase64Url) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Missing WebAuthn credential ID.');
  }
  if (typeof publicKeySpkiBase64 !== 'string' || !publicKeySpkiBase64) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Missing WebAuthn SPKI public key.');
  }

  const normalizedAlg = Number(algorithm) === -257 ? -257 : -7;

  try {
    const spkiBytes = base64ToBytes(publicKeySpkiBase64);
    await importSpkiVerificationKey(spkiBytes, normalizedAlg);
  } catch {
    throw new AppError(
      ERROR_CODES.CRYPTO_ERROR,
      'Passkey must use ES256 (P-256) or RS256 public key format.'
    );
  }

  const safeTransports = Array.isArray(transports)
    ? transports.filter((t) => typeof t === 'string').slice(0, 8)
    : [];

  const record = {
    credentialId: credentialIdBase64Url,
    publicKeySpki: publicKeySpkiBase64,
    algorithm: normalizedAlg,
    transports: safeTransports,
    rpId: typeof rpId === 'string' && rpId ? rpId : null,
    rpIdHash: typeof rpIdHashBase64Url === 'string' && rpIdHashBase64Url ? rpIdHashBase64Url : null,
    label: String(label || 'Platform Passkey').slice(0, 60),
    createdAt: Date.now()
  };

  await localSet({ [LOCAL_STORAGE_KEYS.WEBAUTHN]: record });
  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.WEBAUTHN_UPDATED,
    status: ACTIVITY_STATUS.SUCCESS,
    description: 'Platform Passkey / Biometric unlock credential enrolled.'
  });

  return { enrolled: true, label: record.label, createdAt: record.createdAt };
}

export async function removeWebAuthnCredential() {
  await localSet({ [LOCAL_STORAGE_KEYS.WEBAUTHN]: null });
  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.WEBAUTHN_UPDATED,
    status: ACTIVITY_STATUS.INFO,
    description: 'Platform Passkey / Biometric unlock credential removed.'
  });
  return { removed: true };
}

/**
 * Cryptographically verifies a WebAuthn assertion in the background service worker:
 * single-use challenge, rpIdHash, User Present + User Verified flags, and ES256/RS256 signature.
 */
export async function verifyWebAuthnAssertion({
  credentialIdBase64Url,
  clientDataJSONBase64Url,
  authenticatorDataBase64Url,
  signatureBase64Url
}) {
  const stored = await getWebAuthnCredential();
  if (!stored) {
    throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'No passkey credential is enrolled.');
  }

  if (credentialIdBase64Url !== stored.credentialId) {
    throw new AppError(ERROR_CODES.INVALID_CREDENTIALS, 'Unrecognized passkey credential.');
  }

  const sessionData = await sessionGet([SESSION_STORAGE_KEYS.WEBAUTHN_CHALLENGE]);
  const pendingChallenge = sessionData[SESSION_STORAGE_KEYS.WEBAUTHN_CHALLENGE];
  await sessionSet({ [SESSION_STORAGE_KEYS.WEBAUTHN_CHALLENGE]: null });

  if (!pendingChallenge || !pendingChallenge.challenge || pendingChallenge.expiresAt < Date.now()) {
    throw new AppError(ERROR_CODES.UNAUTHORIZED, 'Passkey challenge expired. Please try again.');
  }

  const clientDataBytes = base64UrlToBytes(clientDataJSONBase64Url);
  const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
  if (clientData.type !== 'webauthn.get' || clientData.challenge !== pendingChallenge.challenge) {
    throw new AppError(ERROR_CODES.INVALID_CREDENTIALS, 'Passkey challenge mismatch.');
  }

  const authDataBytes = base64UrlToBytes(authenticatorDataBase64Url);
  if (authDataBytes.length < 37) {
    throw new AppError(ERROR_CODES.CRYPTO_ERROR, 'Malformed WebAuthn authenticator data.');
  }

  const acceptedHashes = await getAcceptedRpIdHashes();
  if (stored.rpIdHash) {
    try {
      acceptedHashes.push(base64UrlToBytes(stored.rpIdHash));
    } catch {
      // Ignore malformed stored rpIdHash
    }
  }
  const actualRpHash = authDataBytes.slice(0, 32);
  const rpHashMatched = acceptedHashes.some((expected) => constantTimeEqual(actualRpHash, expected));
  if (!rpHashMatched) {
    throw new AppError(ERROR_CODES.INVALID_CREDENTIALS, 'WebAuthn relying party mismatch.');
  }

  const flags = authDataBytes[32];
  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  if (!userPresent || !userVerified) {
    throw new AppError(ERROR_CODES.INVALID_CREDENTIALS, 'Biometric / user verification flag not present.');
  }

  const clientDataHash = new Uint8Array(
    await globalThis.crypto.subtle.digest('SHA-256', clientDataBytes)
  );
  const signedPayload = new Uint8Array(authDataBytes.length + clientDataHash.length);
  signedPayload.set(authDataBytes, 0);
  signedPayload.set(clientDataHash, authDataBytes.length);

  const spkiBytes = base64ToBytes(stored.publicKeySpki);
  const alg = stored.algorithm || -7;
  const { key } = await importSpkiVerificationKey(spkiBytes, alg);
  const rawSigBytes = base64UrlToBytes(signatureBase64Url);

  let valid = false;
  if (alg === -257) {
    valid = await globalThis.crypto.subtle.verify(
      { name: 'RSASSA-PKCS1-v1_5' },
      key,
      rawSigBytes,
      signedPayload
    );
  } else {
    const p1363Sig = derToP1363(rawSigBytes);
    valid = await globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      p1363Sig,
      signedPayload
    );
  }

  if (!valid) {
    throw new AppError(ERROR_CODES.INVALID_CREDENTIALS, 'Passkey signature verification failed.');
  }

  return { verified: true };
}
