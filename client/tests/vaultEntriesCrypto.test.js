import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  decryptVaultEntry,
  encryptVaultEntry,
  generateVaultKey,
  importVaultKey,
  initializeVaultCrypto,
  unlockVaultCrypto,
} from '../src/features/vault/services/vaultCrypto.service.js';
import { base64ToBytes, bytesToBase64 } from '../src/features/vault/utils/vaultCrypto.utils.js';

describe('Milestone 2.4: Client-Side Vault Entry Encryption & Unlock', () => {
  const sampleEntry = {
    title: 'GitHub',
    username: 'testuser@umbra.dev',
    password: 'SampleEntryPassword!999',
    website: 'https://github.com',
    notes: 'Test account note',
  };

  it('unlocks initialized vault metadata into a non-extractable CryptoKey', async () => {
    const masterPassword = 'StrongUnlockPassword!2026';
    const metadata = await initializeVaultCrypto(masterPassword);

    const vaultKey = await unlockVaultCrypto(masterPassword, metadata);
    assert.equal(vaultKey.type, 'secret');
    assert.equal(vaultKey.extractable, false);
    assert.equal(vaultKey.algorithm.name, 'AES-GCM');
    assert.equal(vaultKey.algorithm.length, 256);

    await assert.rejects(
      () => unlockVaultCrypto('WrongMasterPassword!2026', metadata),
      /Failed to decrypt vault key/,
    );
  });

  it('encrypts and decrypts a vault entry accurately without exposing plaintext in payload', async () => {
    const vaultKey = await importVaultKey(generateVaultKey());
    const encrypted = await encryptVaultEntry(sampleEntry, vaultKey);

    assert.equal(encrypted.cryptoVersion, 1);
    assert.equal(typeof encrypted.encryptedData, 'string');
    assert.equal(typeof encrypted.nonce, 'string');
    assert.equal(base64ToBytes(encrypted.nonce).length, 12);

    // Ensure no plaintext fields or secrets appear in the transmitted object.
    assert.equal(encrypted.title, undefined);
    assert.equal(encrypted.username, undefined);
    assert.equal(encrypted.password, undefined);
    assert.equal(encrypted.website, undefined);
    assert.equal(encrypted.notes, undefined);
    const serialized = JSON.stringify(encrypted);
    assert.equal(serialized.includes(sampleEntry.password), false);
    assert.equal(serialized.includes(sampleEntry.title), false);

    const decrypted = await decryptVaultEntry(encrypted, vaultKey);
    assert.deepEqual(decrypted, sampleEntry);
  });

  it('uses a fresh random nonce on every encryption of the same entry', async () => {
    const vaultKey = await importVaultKey(generateVaultKey());
    const enc1 = await encryptVaultEntry(sampleEntry, vaultKey);
    const enc2 = await encryptVaultEntry(sampleEntry, vaultKey);

    assert.notEqual(enc1.nonce, enc2.nonce);
    assert.notEqual(enc1.encryptedData, enc2.encryptedData);
  });

  it('fails decryption with the wrong key, modified ciphertext, or modified nonce', async () => {
    const vaultKey = await importVaultKey(generateVaultKey());
    const wrongKey = await importVaultKey(generateVaultKey());
    const encrypted = await encryptVaultEntry(sampleEntry, vaultKey);

    await assert.rejects(
      () => decryptVaultEntry(encrypted, wrongKey),
      /Failed to decrypt vault entry/,
    );

    const tamperedData = base64ToBytes(encrypted.encryptedData);
    tamperedData[0] ^= 0xff;
    await assert.rejects(
      () =>
        decryptVaultEntry(
          { ...encrypted, encryptedData: bytesToBase64(tamperedData) },
          vaultKey,
        ),
      /Failed to decrypt vault entry/,
    );

    const tamperedNonce = base64ToBytes(encrypted.nonce);
    tamperedNonce[0] ^= 0xff;
    await assert.rejects(
      () =>
        decryptVaultEntry(
          { ...encrypted, nonce: bytesToBase64(tamperedNonce) },
          vaultKey,
        ),
      /Failed to decrypt vault entry/,
    );
  });

  it('rejects unsupported cryptoVersion during decryption', async () => {
    const vaultKey = await importVaultKey(generateVaultKey());
    const encrypted = await encryptVaultEntry(sampleEntry, vaultKey);

    await assert.rejects(
      () => decryptVaultEntry({ ...encrypted, cryptoVersion: 99 }, vaultKey),
      /Unsupported vault entry cryptographic version/,
    );
  });
});
