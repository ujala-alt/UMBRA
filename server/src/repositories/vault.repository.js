import mongoose from 'mongoose';
import Vault from '../models/vault.model.js';

export async function findByUserId(userId) {
  if (!mongoose.isValidObjectId(userId)) {
    return null;
  }
  return Vault.findOne({ userId });
}

export async function existsByUserId(userId) {
  if (!mongoose.isValidObjectId(userId)) {
    return false;
  }
  const existing = await Vault.exists({ userId });
  return Boolean(existing);
}

export async function createVaultMetadata({
  userId,
  cryptoVersion,
  kdfAlgorithm,
  kdfSalt,
  kdfParameters,
  encryptionAlgorithm,
  encryptedVaultKey,
  wrappingNonce,
  initializedAt,
}) {
  return Vault.create({
    userId,
    cryptoVersion,
    kdfAlgorithm,
    kdfSalt,
    kdfParameters,
    encryptionAlgorithm,
    encryptedVaultKey,
    wrappingNonce,
    initializedAt,
  });
}
