import {
  MASTER_PASSWORD_MAX_LENGTH,
  MASTER_PASSWORD_MIN_LENGTH,
} from '../config/vaultCrypto.config.js';

function getCryptoApi() {
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi || typeof cryptoApi.getRandomValues !== 'function' || !cryptoApi.subtle) {
    throw new Error('Secure Web Crypto API is not available in this environment.');
  }
  return cryptoApi;
}

export function getSubtleCrypto() {
  return getCryptoApi().subtle;
}

export function generateRandomBytes(length) {
  if (!Number.isInteger(length) || length <= 0) {
    throw new RangeError('Random byte length must be a positive integer.');
  }
  const bytes = new Uint8Array(length);
  getCryptoApi().getRandomValues(bytes);
  return bytes;
}

export function bytesToBase64(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('Input must be a Uint8Array.');
  }
  if (typeof globalThis.btoa === 'function') {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return globalThis.btoa(binary);
  }
  return Buffer.from(bytes).toString('base64');
}

export function base64ToBytes(base64) {
  if (typeof base64 !== 'string' || base64.length === 0) {
    throw new TypeError('Base64 input must be a non-empty string.');
  }
  if (typeof globalThis.atob === 'function') {
    const binary = globalThis.atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  return new Uint8Array(Buffer.from(base64, 'base64'));
}

// Best-effort overwrite of mutable typed-array buffers.
// Note: JavaScript engines do not guarantee secure memory erasure for strings or GC'd copies.
export function bestEffortZeroBytes(bytes) {
  if (bytes instanceof Uint8Array) {
    bytes.fill(0);
  }
}

export function validateMasterPassword(password) {
  if (typeof password !== 'string') {
    return 'Master password must be a valid string.';
  }
  if (password.length < MASTER_PASSWORD_MIN_LENGTH) {
    return `Master password must be at least ${MASTER_PASSWORD_MIN_LENGTH} characters long.`;
  }
  if (password.length > MASTER_PASSWORD_MAX_LENGTH) {
    return `Master password must not exceed ${MASTER_PASSWORD_MAX_LENGTH} characters.`;
  }
  return null;
}

export function evaluatePasswordStrength(password) {
  if (!password) {
    return { score: 0, label: 'Empty', feedback: [] };
  }

  let score = 0;
  const feedback = [];

  if (password.length >= MASTER_PASSWORD_MIN_LENGTH) {
    score += 1;
  } else {
    feedback.push(`Use at least ${MASTER_PASSWORD_MIN_LENGTH} characters`);
  }

  if (password.length >= 16) {
    score += 1;
  }

  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) {
    score += 1;
  } else {
    feedback.push('Mix uppercase and lowercase letters');
  }

  if (/\d/.test(password)) {
    score += 1;
  } else {
    feedback.push('Include at least one number');
  }

  if (/[^A-Za-z0-9]/.test(password)) {
    score += 1;
  } else {
    feedback.push('Include a symbol or punctuation');
  }

  const clampedScore = Math.min(score, 4);
  const labels = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];

  return {
    score: clampedScore,
    label: labels[clampedScore],
    feedback,
  };
}
