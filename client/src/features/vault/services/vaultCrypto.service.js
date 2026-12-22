import { argon2id } from 'hash-wasm';
import {
  DEFAULT_KDF_PARAMETERS,
  ENCRYPTION_ALGORITHM,
  KDF_ALGORITHM,
  VAULT_CRYPTO_BYTE_LENGTHS,
  VAULT_CRYPTO_VERSION,
} from '../config/vaultCrypto.config.js';
import {
  bestEffortZeroBytes,
  bytesToBase64,
  generateRandomBytes,
  getSubtleCrypto,
  validateMasterPassword,
} from '../utils/vaultCrypto.utils.js';

/**
 * Generates a cryptographically secure random 256-bit Vault Encryption Key (VEK).
 * Never derived from the master password and never persisted in plaintext.
 */
export function generateVaultKey() {
  return generateRandomBytes(VAULT_CRYPTO_BYTE_LENGTHS.vaultKey);
}

/**
 * Generates a cryptographically secure random 128-bit salt for Argon2id.
 */
export function generateSalt() {
  return generateRandomBytes(VAULT_CRYPTO_BYTE_LENGTHS.salt);
}

/**
 * Derives a 256-bit Key Encryption Key (KEK) from the master password using Argon2id
 * (via maintained WebAssembly implementation `hash-wasm`) and imports it into the
 * Web Crypto API as a non-extractable AES-GCM CryptoKey.
 */
export async function deriveWrappingKey(
  masterPassword,
  salt,
  parameters = DEFAULT_KDF_PARAMETERS,
) {
  if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
    throw new TypeError('Master password must be a non-empty string.');
  }
  if (!(salt instanceof Uint8Array) || salt.length !== VAULT_CRYPTO_BYTE_LENGTHS.salt) {
    throw new TypeError(`Salt must be a ${VAULT_CRYPTO_BYTE_LENGTHS.salt}-byte Uint8Array.`);
  }
  if (
    !parameters ||
    !Number.isInteger(parameters.memoryCost) ||
    !Number.isInteger(parameters.timeCost) ||
    !Number.isInteger(parameters.parallelism) ||
    parameters.memoryCost <= 0 ||
    parameters.timeCost <= 0 ||
    parameters.parallelism <= 0
  ) {
    throw new TypeError('Invalid Argon2id KDF parameters.');
  }

  let derivedKeyBytes;
  try {
    derivedKeyBytes = await argon2id({
      password: masterPassword,
      salt,
      parallelism: parameters.parallelism,
      iterations: parameters.timeCost,
      memorySize: parameters.memoryCost,
      hashLength: VAULT_CRYPTO_BYTE_LENGTHS.wrappingKey,
      outputType: 'binary',
    });

    const subtle = getSubtleCrypto();
    return await subtle.importKey(
      'raw',
      derivedKeyBytes,
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable CryptoKey
      ['encrypt', 'decrypt'],
    );
  } finally {
    // Best-effort clearing of raw derived key bytes after importing into Web Crypto.
    bestEffortZeroBytes(derivedKeyBytes);
  }
}

/**
 * Wraps (encrypts) the raw 256-bit VEK using AES-256-GCM and a fresh random 96-bit nonce.
 * Web Crypto appends the 128-bit GCM authentication tag to the returned ciphertext.
 */
export async function wrapVaultKey(vaultKey, wrappingKey) {
  if (
    !(vaultKey instanceof Uint8Array) ||
    vaultKey.length !== VAULT_CRYPTO_BYTE_LENGTHS.vaultKey
  ) {
    throw new TypeError(`Vault key must be a ${VAULT_CRYPTO_BYTE_LENGTHS.vaultKey}-byte Uint8Array.`);
  }
  if (!wrappingKey) {
    throw new TypeError('A valid wrapping CryptoKey is required.');
  }

  const nonce = generateRandomBytes(VAULT_CRYPTO_BYTE_LENGTHS.nonce);
  const subtle = getSubtleCrypto();

  const ciphertextBuffer = await subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: nonce,
      tagLength: VAULT_CRYPTO_BYTE_LENGTHS.authTag * 8,
    },
    wrappingKey,
    vaultKey,
  );

  return {
    encryptedVaultKey: new Uint8Array(ciphertextBuffer),
    wrappingNonce: nonce,
  };
}

/**
 * Unwraps (decrypts) an encrypted VEK using AES-256-GCM.
 * Fails safely without leaking key material on wrong password or tampered data.
 */
export async function unwrapVaultKey(encryptedVaultKey, wrappingKey, nonce) {
  const expectedWrappedLength =
    VAULT_CRYPTO_BYTE_LENGTHS.vaultKey + VAULT_CRYPTO_BYTE_LENGTHS.authTag;

  if (
    !(encryptedVaultKey instanceof Uint8Array) ||
    encryptedVaultKey.length !== expectedWrappedLength
  ) {
    throw new TypeError(`Encrypted vault key must be ${expectedWrappedLength} bytes.`);
  }
  if (!(nonce instanceof Uint8Array) || nonce.length !== VAULT_CRYPTO_BYTE_LENGTHS.nonce) {
    throw new TypeError(`Wrapping nonce must be a ${VAULT_CRYPTO_BYTE_LENGTHS.nonce}-byte Uint8Array.`);
  }
  if (!wrappingKey) {
    throw new TypeError('A valid wrapping CryptoKey is required.');
  }

  const subtle = getSubtleCrypto();
  try {
    const plaintextBuffer = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        tagLength: VAULT_CRYPTO_BYTE_LENGTHS.authTag * 8,
      },
      wrappingKey,
      encryptedVaultKey,
    );
    return new Uint8Array(plaintextBuffer);
  } catch {
    throw new Error('Failed to decrypt vault key. Invalid master password or corrupted metadata.');
  }
}

/**
 * Performs complete client-side zero-knowledge vault initialization:
 * 1. Validates master password
 * 2. Generates random 256-bit VEK and 128-bit Argon2id salt
 * 3. Derives non-extractable KEK via Argon2id
 * 4. Wraps VEK with AES-256-GCM and a fresh 96-bit nonce
 * 5. Returns ONLY non-secret metadata and Base64-encoded ciphertext for the server
 *
 * Plaintext master password and plaintext VEK are never included in the returned payload.
 */
export async function initializeVaultCrypto(masterPassword) {
  const validationError = validateMasterPassword(masterPassword);
  if (validationError) {
    throw new Error(validationError);
  }

  const salt = generateSalt();
  const vaultKey = generateVaultKey();
  const kdfParameters = { ...DEFAULT_KDF_PARAMETERS };

  try {
    const wrappingKey = await deriveWrappingKey(masterPassword, salt, kdfParameters);
    const { encryptedVaultKey, wrappingNonce } = await wrapVaultKey(vaultKey, wrappingKey);

    return {
      cryptoVersion: VAULT_CRYPTO_VERSION,
      kdfAlgorithm: KDF_ALGORITHM,
      kdfSalt: bytesToBase64(salt),
      kdfParameters,
      encryptionAlgorithm: ENCRYPTION_ALGORITHM,
      encryptedVaultKey: bytesToBase64(encryptedVaultKey),
      wrappingNonce: bytesToBase64(wrappingNonce),
    };
  } finally {
    // Best-effort overwrite of raw VEK bytes before exiting initialization.
    bestEffortZeroBytes(vaultKey);
  }
}
