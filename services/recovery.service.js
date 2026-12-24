import { PBKDF2_DEFAULT_ITERATIONS } from '../utils/constants.js';
import { AppError, ERROR_CODES } from '../utils/error-handler.js';
import { isValidRecoveryKeyFormat, normalizeRecoveryKey } from '../utils/validators.js';
import { generateRecoveryKey, hashSecret, verifySecret } from './crypto.service.js';

/**
 * Generates a fresh recovery key and returns both the one-time plaintext key
 * and its salted PBKDF2 verification record.
 */
export async function generateRecoveryRecord(iterations = PBKDF2_DEFAULT_ITERATIONS) {
  const plaintextKey = generateRecoveryKey();
  const normalized = normalizeRecoveryKey(plaintextKey);
  const { hash, salt } = await hashSecret(normalized, iterations);

  return {
    plaintextKey,
    recoveryHash: hash,
    recoverySalt: salt,
    recoveryIterations: iterations
  };
}

/**
 * Verifies a user-supplied recovery key against the stored PBKDF2 record.
 */
export async function verifyRecoveryKey(candidateKey, authRecord) {
  if (!isValidRecoveryKeyFormat(candidateKey)) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      'Invalid recovery key format. Expected 32 alphanumeric characters (8 groups of 4).'
    );
  }

  if (
    !authRecord ||
    !authRecord.recoveryHash ||
    !authRecord.recoverySalt ||
    !authRecord.recoveryIterations
  ) {
    throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'Recovery key is not configured.');
  }

  const normalized = normalizeRecoveryKey(candidateKey);
  return verifySecret(
    normalized,
    authRecord.recoveryHash,
    authRecord.recoverySalt,
    authRecord.recoveryIterations
  );
}
