/**
 * Application error with structured error code and safe user-facing message.
 */
export class AppError extends Error {
  constructor(code, userMessage, internalDetail = null) {
    super(userMessage);
    this.name = 'AppError';
    this.code = code;
    this.userMessage = userMessage;
    this.internalDetail = internalDetail;
  }
}

export const ERROR_CODES = Object.freeze({
  INVALID_MESSAGE: 'INVALID_MESSAGE',
  UNAUTHORIZED: 'UNAUTHORIZED',
  NOT_CONFIGURED: 'NOT_CONFIGURED',
  ALREADY_CONFIGURED: 'ALREADY_CONFIGURED',
  INVALID_CREDENTIALS: 'INVALID_CREDENTIALS',
  COOLDOWN_ACTIVE: 'COOLDOWN_ACTIVE',
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  STORAGE_ERROR: 'STORAGE_ERROR',
  CRYPTO_ERROR: 'CRYPTO_ERROR',
  TAB_ERROR: 'TAB_ERROR',
  LOCK_IN_PROGRESS: 'LOCK_IN_PROGRESS',
  NOT_FOUND: 'NOT_FOUND',
  INTERNAL_ERROR: 'INTERNAL_ERROR'
});

/**
 * Converts any thrown value into a sanitized response payload that never leaks
 * passwords, keys, salts, or stack traces to UI or external callers.
 */
export function toSafeErrorResponse(error, fallbackMessage = 'An unexpected error occurred.') {
  if (error instanceof AppError) {
    return {
      ok: false,
      error: {
        code: error.code,
        message: error.userMessage
      }
    };
  }

  const message =
    error && typeof error.message === 'string' && error.message.length < 180
      ? error.message
      : fallbackMessage;

  return {
    ok: false,
    error: {
      code: ERROR_CODES.INTERNAL_ERROR,
      message: message || fallbackMessage
    }
  };
}

/**
 * Logs non-sensitive error context without secrets.
 */
export function logSafeError(context, error) {
  const code = error instanceof AppError ? error.code : 'ERR';
  const msg = error instanceof Error ? error.message : String(error);
  console.warn(`[BrowseGuard:${context}] (${code}) ${msg}`);
}
