import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  DEFAULT_KDF_PARAMETERS,
  ENCRYPTION_ALGORITHM,
  KDF_ALGORITHM,
  VAULT_CRYPTO_BYTE_LENGTHS,
  VAULT_CRYPTO_VERSION,
} from '../src/features/vault/config/vaultCrypto.config.js';
import {
  deriveWrappingKey,
  generateSalt,
  generateVaultKey,
  initializeVaultCrypto,
  unwrapVaultKey,
  wrapVaultKey,
} from '../src/features/vault/services/vaultCrypto.service.js';
import { base64ToBytes } from '../src/features/vault/utils/vaultCrypto.utils.js';

describe('Milestone 2.3: Client-Side Zero-Knowledge Vault Cryptography', () => {
  it('generates cryptographically random 256-bit VEKs that differ per call', () => {
    const vek1 = generateVaultKey();
    const vek2 = generateVaultKey();

    assert.equal(vek1.length, VAULT_CRYPTO_BYTE_LENGTHS.vaultKey);
    assert.equal(vek2.length, VAULT_CRYPTO_BYTE_LENGTHS.vaultKey);
    assert.notDeepEqual(vek1, vek2);
  });

  it('generates cryptographically random 128-bit salts that differ per call', () => {
    const salt1 = generateSalt();
    const salt2 = generateSalt();

    assert.equal(salt1.length, VAULT_CRYPTO_BYTE_LENGTHS.salt);
    assert.equal(salt2.length, VAULT_CRYPTO_BYTE_LENGTHS.salt);
    assert.notDeepEqual(salt1, salt2);
  });

  it('derives a non-extractable AES-GCM wrapping key via Argon2id', async () => {
    const salt = generateSalt();
    const wrappingKey = await deriveWrappingKey(
      'TestMasterPassphrase!2026',
      salt,
      DEFAULT_KDF_PARAMETERS,
    );

    assert.equal(wrappingKey.type, 'secret');
    assert.equal(wrappingKey.extractable, false);
    assert.equal(wrappingKey.algorithm.name, 'AES-GCM');
    assert.equal(wrappingKey.algorithm.length, 256);
  });

  it('wraps and unwraps a VEK accurately using AES-256-GCM', async () => {
    const salt = generateSalt();
    const vek = generateVaultKey();
    const wrappingKey = await deriveWrappingKey(
      'TestMasterPassphrase!2026',
      salt,
      DEFAULT_KDF_PARAMETERS,
    );

    const { encryptedVaultKey, wrappingNonce } = await wrapVaultKey(vek, wrappingKey);
    assert.equal(
      encryptedVaultKey.length,
      VAULT_CRYPTO_BYTE_LENGTHS.vaultKey + VAULT_CRYPTO_BYTE_LENGTHS.authTag,
    );
    assert.equal(wrappingNonce.length, VAULT_CRYPTO_BYTE_LENGTHS.nonce);
    assert.notDeepEqual(encryptedVaultKey.slice(0, 32), vek);

    const unwrapped = await unwrapVaultKey(encryptedVaultKey, wrappingKey, wrappingNonce);
    assert.deepEqual(unwrapped, vek);
  });

  it('fails authentication when unwrapping with the wrong master password', async () => {
    const salt = generateSalt();
    const vek = generateVaultKey();
    const rightKey = await deriveWrappingKey(
      'CorrectMasterPass!2026',
      salt,
      DEFAULT_KDF_PARAMETERS,
    );
    const wrongKey = await deriveWrappingKey(
      'WrongMasterPass!2026',
      salt,
      DEFAULT_KDF_PARAMETERS,
    );

    const { encryptedVaultKey, wrappingNonce } = await wrapVaultKey(vek, rightKey);

    await assert.rejects(
      () => unwrapVaultKey(encryptedVaultKey, wrongKey, wrappingNonce),
      /Failed to decrypt vault key/,
    );
  });

  it('fails authentication when ciphertext or nonce is modified', async () => {
    const salt = generateSalt();
    const vek = generateVaultKey();
    const wrappingKey = await deriveWrappingKey(
      'IntegrityTestPass!2026',
      salt,
      DEFAULT_KDF_PARAMETERS,
    );
    const { encryptedVaultKey, wrappingNonce } = await wrapVaultKey(vek, wrappingKey);

    const tamperedCiphertext = new Uint8Array(encryptedVaultKey);
    tamperedCiphertext[0] ^= 0xff;
    await assert.rejects(
      () => unwrapVaultKey(tamperedCiphertext, wrappingKey, wrappingNonce),
      /Failed to decrypt vault key/,
    );

    const tamperedNonce = new Uint8Array(wrappingNonce);
    tamperedNonce[0] ^= 0xff;
    await assert.rejects(
      () => unwrapVaultKey(encryptedVaultKey, wrappingKey, tamperedNonce),
      /Failed to decrypt vault key/,
    );
  });

  it('initializeVaultCrypto returns only encrypted metadata with fresh salt and nonce', async () => {
    const password = 'UniqueInitTestPass!2026';
    const payload1 = await initializeVaultCrypto(password);
    const payload2 = await initializeVaultCrypto(password);

    assert.equal(payload1.cryptoVersion, VAULT_CRYPTO_VERSION);
    assert.equal(payload1.kdfAlgorithm, KDF_ALGORITHM);
    assert.equal(payload1.encryptionAlgorithm, ENCRYPTION_ALGORITHM);
    assert.deepEqual(payload1.kdfParameters, DEFAULT_KDF_PARAMETERS);

    assert.equal(payload1.masterPassword, undefined);
    assert.equal(payload1.password, undefined);
    assert.equal(payload1.vaultKey, undefined);
    assert.equal(payload1.plaintextVaultKey, undefined);

    assert.equal(base64ToBytes(payload1.kdfSalt).length, 16);
    assert.equal(base64ToBytes(payload1.wrappingNonce).length, 12);
    assert.equal(base64ToBytes(payload1.encryptedVaultKey).length, 48);

    assert.notEqual(payload1.kdfSalt, payload2.kdfSalt);
    assert.notEqual(payload1.wrappingNonce, payload2.wrappingNonce);
    assert.notEqual(payload1.encryptedVaultKey, payload2.encryptedVaultKey);
  });
});
