import mongoose from 'mongoose';
import VaultEntry from '../models/vaultEntry.model.js';

export async function createEntry({ userId, encryptedData, nonce, cryptoVersion }) {
  return VaultEntry.create({
    userId,
    encryptedData,
    nonce,
    cryptoVersion,
  });
}

export async function listEntriesByUser({ userId, page = 1, limit = 20 }) {
  const skip = (page - 1) * limit;
  const filter = { userId };

  const [items, total] = await Promise.all([
    VaultEntry.find(filter)
      .sort({ updatedAt: -1, _id: -1 })
      .skip(skip)
      .limit(limit),
    VaultEntry.countDocuments(filter),
  ]);

  return {
    items,
    total,
    page,
    limit,
    totalPages: Math.max(1, Math.ceil(total / limit)),
  };
}

export async function findByIdAndUserId(entryId, userId) {
  if (!mongoose.isValidObjectId(entryId)) {
    return null;
  }
  return VaultEntry.findOne({ _id: entryId, userId });
}

export async function updateByIdAndUserId(
  entryId,
  userId,
  { encryptedData, nonce, cryptoVersion },
) {
  if (!mongoose.isValidObjectId(entryId)) {
    return null;
  }
  return VaultEntry.findOneAndUpdate(
    { _id: entryId, userId },
    {
      $set: {
        encryptedData,
        nonce,
        cryptoVersion,
      },
    },
    { returnDocument: 'after', runValidators: true },
  );
}

export async function deleteByIdAndUserId(entryId, userId) {
  if (!mongoose.isValidObjectId(entryId)) {
    return null;
  }
  return VaultEntry.findOneAndDelete({ _id: entryId, userId });
}
