import mongoose from 'mongoose';
import { getVaultCryptoProfile } from '../config/vaultCrypto.js';
import * as vaultEntryRepository from '../repositories/vaultEntry.repository.js';
import * as vaultRepository from '../repositories/vault.repository.js';
import { AppError } from '../utils/AppError.js';

function assertValidObjectId(entryId) {
  if (!mongoose.isValidObjectId(entryId)) {
    throw new AppError('Vault entry not found', 404, 'ENTRY_NOT_FOUND');
  }
}

async function assertVaultInitialized(userId) {
  const initialized = await vaultRepository.existsByUserId(userId);
  if (!initialized) {
    throw new AppError('Vault has not been initialized for this account', 409, 'VAULT_NOT_INITIALIZED');
  }
}

function decodeAndValidateEntryPayload({ encryptedData, nonce, cryptoVersion }) {
  const profile = getVaultCryptoProfile(cryptoVersion);
  if (!profile) {
    throw new AppError('Unsupported crypto version', 400, 'UNSUPPORTED_CRYPTO_VERSION');
  }

  const encryptedDataBuffer = Buffer.from(encryptedData, 'base64');
  const nonceBuffer = Buffer.from(nonce, 'base64');

  if (nonceBuffer.length !== profile.nonceLengthBytes) {
    throw new AppError('Invalid nonce length', 400, 'INVALID_VAULT_ENTRY');
  }
  if (
    encryptedDataBuffer.length < profile.minEntryCiphertextBytes ||
    encryptedDataBuffer.length > profile.maxEntryCiphertextBytes
  ) {
    throw new AppError('Invalid encrypted data length', 400, 'INVALID_VAULT_ENTRY');
  }

  return {
    encryptedData: encryptedDataBuffer,
    nonce: nonceBuffer,
    cryptoVersion: profile.cryptoVersion,
  };
}

export async function createVaultEntry({ userId, encryptedData, nonce, cryptoVersion }) {
  await assertVaultInitialized(userId);
  const decoded = decodeAndValidateEntryPayload({ encryptedData, nonce, cryptoVersion });

  const entry = await vaultEntryRepository.createEntry({
    userId,
    ...decoded,
  });

  return entry.toJSON();
}

export async function listVaultEntries({ userId, page, limit }) {
  await assertVaultInitialized(userId);
  const result = await vaultEntryRepository.listEntriesByUser({ userId, page, limit });

  return {
    entries: result.items.map((item) => item.toJSON()),
    pagination: {
      page: result.page,
      limit: result.limit,
      total: result.total,
      totalPages: result.totalPages,
    },
  };
}

export async function getVaultEntry({ userId, entryId }) {
  assertValidObjectId(entryId);
  await assertVaultInitialized(userId);

  const entry = await vaultEntryRepository.findByIdAndUserId(entryId, userId);
  if (!entry) {
    // Return uniform 404 whether the entry does not exist or belongs to another user.
    throw new AppError('Vault entry not found', 404, 'ENTRY_NOT_FOUND');
  }

  return entry.toJSON();
}

export async function updateVaultEntry({
  userId,
  entryId,
  encryptedData,
  nonce,
  cryptoVersion,
}) {
  assertValidObjectId(entryId);
  await assertVaultInitialized(userId);
  const decoded = decodeAndValidateEntryPayload({ encryptedData, nonce, cryptoVersion });

  const updated = await vaultEntryRepository.updateByIdAndUserId(entryId, userId, decoded);
  if (!updated) {
    throw new AppError('Vault entry not found', 404, 'ENTRY_NOT_FOUND');
  }

  return updated.toJSON();
}

export async function deleteVaultEntry({ userId, entryId }) {
  assertValidObjectId(entryId);
  await assertVaultInitialized(userId);

  const deleted = await vaultEntryRepository.deleteByIdAndUserId(entryId, userId);
  if (!deleted) {
    throw new AppError('Vault entry not found', 404, 'ENTRY_NOT_FOUND');
  }

  return { deleted: true, id: deleted._id.toString() };
}
