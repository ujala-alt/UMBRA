import { argon2id } from 'hash-wasm';
import {
  DEFAULT_KDF_PARAMETERS,
  ENCRYPTION_ALGORITHM,
  KDF_ALGORITHM,
  MAX_ENTRY_CIPHERTEXT_BYTES,
  VAULT_CRYPTO_BYTE_LENGTHS,
  VAULT_CRYPTO_VERSION,
} from '../config/vaultCrypto.config.js';
import {
  base64ToBytes,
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

/**
 * Imports a raw 256-bit VEK into Web Crypto as a non-extractable AES-256-GCM CryptoKey.
 */
export async function importVaultKey(rawVaultKeyBytes) {
  if (
    !(rawVaultKeyBytes instanceof Uint8Array) ||
    rawVaultKeyBytes.length !== VAULT_CRYPTO_BYTE_LENGTHS.vaultKey
  ) {
    throw new TypeError(`Vault key must be a ${VAULT_CRYPTO_BYTE_LENGTHS.vaultKey}-byte Uint8Array.`);
  }

  const subtle = getSubtleCrypto();
  return subtle.importKey(
    'raw',
    rawVaultKeyBytes,
    { name: 'AES-GCM', length: 256 },
    false, // non-extractable CryptoKey
    ['encrypt', 'decrypt'],
  );
}

/**
 * Unlocks an initialized vault locally:
 * 1. Validates crypto version and metadata
 * 2. Derives non-extractable KEK from master password via Argon2id
 * 3. Unwraps the VEK with AES-256-GCM
 * 4. Imports the VEK as a non-extractable AES-256-GCM CryptoKey
 * 5. Best-effort zeroes raw VEK bytes in memory
 */
export async function unlockVaultCrypto(masterPassword, vaultMetadata) {
  if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
    throw new Error('Master password is required.');
  }
  if (!vaultMetadata || vaultMetadata.cryptoVersion !== VAULT_CRYPTO_VERSION) {
    throw new Error('Unsupported vault cryptographic version.');
  }
  if (
    vaultMetadata.kdfAlgorithm !== KDF_ALGORITHM ||
    vaultMetadata.encryptionAlgorithm !== ENCRYPTION_ALGORITHM
  ) {
    throw new Error('Unsupported vault cryptographic algorithm.');
  }

  const salt = base64ToBytes(vaultMetadata.kdfSalt);
  const encryptedVaultKey = base64ToBytes(vaultMetadata.encryptedVaultKey);
  const wrappingNonce = base64ToBytes(vaultMetadata.wrappingNonce);

  const wrappingKey = await deriveWrappingKey(
    masterPassword,
    salt,
    vaultMetadata.kdfParameters,
  );

  let rawVaultKey;
  try {
    rawVaultKey = await unwrapVaultKey(encryptedVaultKey, wrappingKey, wrappingNonce);
    return await importVaultKey(rawVaultKey);
  } finally {
    bestEffortZeroBytes(rawVaultKey);
  }
}

/**
 * Encrypts a plaintext vault entry object locally using AES-256-GCM and a fresh 96-bit nonce.
 * Returns ONLY opaque Base64 ciphertext, nonce, and cryptoVersion safe to send to the backend.
 */
export async function encryptVaultEntry(entry, vaultKey) {
  if (!entry || typeof entry !== 'object') {
    throw new TypeError('Vault entry must be an object.');
  }
  if (!vaultKey) {
    throw new TypeError('Vault is locked. A valid vault CryptoKey is required.');
  }

  const normalizedEntry = {
    title: typeof entry.title === 'string' ? entry.title.trim() : '',
    username: typeof entry.username === 'string' ? entry.username.trim() : '',
    password: typeof entry.password === 'string' ? entry.password : '',
    website: typeof entry.website === 'string' ? entry.website.trim() : '',
    notes: typeof entry.notes === 'string' ? entry.notes : '',
  };

  if (!normalizedEntry.title) {
    throw new Error('Entry title is required.');
  }

  const plaintextBytes = new TextEncoder().encode(JSON.stringify(normalizedEntry));
  const nonce = generateRandomBytes(VAULT_CRYPTO_BYTE_LENGTHS.nonce);
  const subtle = getSubtleCrypto();

  try {
    const ciphertextBuffer = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        tagLength: VAULT_CRYPTO_BYTE_LENGTHS.authTag * 8,
      },
      vaultKey,
      plaintextBytes,
    );

    const ciphertextBytes = new Uint8Array(ciphertextBuffer);
    if (ciphertextBytes.length > MAX_ENTRY_CIPHERTEXT_BYTES) {
      throw new Error('Encrypted entry exceeds maximum allowed size.');
    }

    return {
      encryptedData: bytesToBase64(ciphertextBytes),
      nonce: bytesToBase64(nonce),
      cryptoVersion: VAULT_CRYPTO_VERSION,
    };
  } finally {
    bestEffortZeroBytes(plaintextBytes);
  }
}

/**
 * Decrypts an encrypted vault entry record locally using AES-256-GCM.
 * Never falls back to plaintext and throws a safe error on tampering or wrong key.
 */
export async function decryptVaultEntry(encryptedRecord, vaultKey) {
  if (!encryptedRecord || typeof encryptedRecord !== 'object') {
    throw new TypeError('Encrypted record must be an object.');
  }
  if (encryptedRecord.cryptoVersion !== VAULT_CRYPTO_VERSION) {
    throw new Error('Unsupported vault entry cryptographic version.');
  }
  if (!vaultKey) {
    throw new TypeError('Vault is locked. A valid vault CryptoKey is required.');
  }

  const ciphertextBytes = base64ToBytes(encryptedRecord.encryptedData);
  const nonce = base64ToBytes(encryptedRecord.nonce);

  if (nonce.length !== VAULT_CRYPTO_BYTE_LENGTHS.nonce) {
    throw new Error('Invalid vault entry nonce length.');
  }
  if (ciphertextBytes.length < VAULT_CRYPTO_BYTE_LENGTHS.authTag) {
    throw new Error('Invalid vault entry ciphertext length.');
  }

  const subtle = getSubtleCrypto();
  let plaintextBytes;
  try {
    const plaintextBuffer = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        tagLength: VAULT_CRYPTO_BYTE_LENGTHS.authTag * 8,
      },
      vaultKey,
      ciphertextBytes,
    );
    plaintextBytes = new Uint8Array(plaintextBuffer);
    const parsed = JSON.parse(new TextDecoder().decode(plaintextBytes));

    if (!parsed || typeof parsed !== 'object') {
      throw new Error('Invalid decrypted entry format.');
    }

    return {
      title: typeof parsed.title === 'string' ? parsed.title : '',
      username: typeof parsed.username === 'string' ? parsed.username : '',
      password: typeof parsed.password === 'string' ? parsed.password : '',
      website: typeof parsed.website === 'string' ? parsed.website : '',
      notes: typeof parsed.notes === 'string' ? parsed.notes : '',
    };
  } catch {
    throw new Error('Failed to decrypt vault entry. Data may be tampered or key is invalid.');
  } finally {
    bestEffortZeroBytes(plaintextBytes);
  }
}
