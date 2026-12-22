import mongoose from 'mongoose';
import RefreshToken from '../models/refreshToken.model.js';

let cachedSupportsTransactions = null;

async function supportsTransactions() {
  if (cachedSupportsTransactions !== null) {
    return cachedSupportsTransactions;
  }

  try {
    const info = await mongoose.connection.db.admin().command({ hello: 1 });
    // Multi-document transactions require a replica set or sharded cluster (mongos).
    cachedSupportsTransactions = Boolean(info.setName || info.msg === 'isdbgrid');
  } catch {
    cachedSupportsTransactions = false;
  }

  return cachedSupportsTransactions;
}

export async function createRefreshToken({
  userId,
  tokenHash,
  familyId,
  expiresAt,
  userAgent = null,
  ipAddress = null,
}) {
  return RefreshToken.create({
    user: userId,
    tokenHash,
    familyId,
    expiresAt,
    userAgent: userAgent ? userAgent.slice(0, 256) : null,
    ipAddress: ipAddress ? ipAddress.slice(0, 64) : null,
  });
}

export async function findByTokenHash(tokenHash) {
  return RefreshToken.findOne({ tokenHash });
}

// Atomically revokes an active token and inserts its replacement.
// Uses a MongoDB transaction when supported (replica set / Atlas / mongos),
// and falls back to an atomic single-document conditional update on standalone MongoDB.
export async function rotateTokenAtomically({
  currentTokenId,
  familyId,
  userId,
  newTokenHash,
  newExpiresAt,
  userAgent = null,
  ipAddress = null,
}) {
  const replacementId = new mongoose.Types.ObjectId();
  const truncatedAgent = userAgent ? userAgent.slice(0, 256) : null;
  const truncatedIp = ipAddress ? ipAddress.slice(0, 64) : null;

  if (await supportsTransactions()) {
    const session = await mongoose.startSession();
    try {
      let rotated = false;

      await session.withTransaction(async () => {
        const consumed = await RefreshToken.findOneAndUpdate(
          { _id: currentTokenId, revokedAt: null },
          {
            $set: {
              revokedAt: new Date(),
              revokedReason: 'rotated',
              replacedByTokenId: replacementId,
            },
          },
          { returnDocument: 'after', session },
        );

        if (!consumed) {
          return;
        }

        await RefreshToken.create(
          [
            {
              _id: replacementId,
              user: userId,
              tokenHash: newTokenHash,
              familyId,
              expiresAt: newExpiresAt,
              userAgent: truncatedAgent,
              ipAddress: truncatedIp,
            },
          ],
          { session },
        );

        rotated = true;
      });

      return rotated ? { rotated: true, replacementId } : { rotated: false };
    } finally {
      await session.endSession();
    }
  }

  // Standalone MongoDB fallback: single-document conditional update prevents double rotation.
  const consumed = await RefreshToken.findOneAndUpdate(
    { _id: currentTokenId, revokedAt: null },
    {
      $set: {
        revokedAt: new Date(),
        revokedReason: 'rotated',
        replacedByTokenId: replacementId,
      },
    },
    { returnDocument: 'after' },
  );

  if (!consumed) {
    return { rotated: false };
  }

  try {
    await RefreshToken.create({
      _id: replacementId,
      user: userId,
      tokenHash: newTokenHash,
      familyId,
      expiresAt: newExpiresAt,
      userAgent: truncatedAgent,
      ipAddress: truncatedIp,
    });
  } catch (error) {
    // Best-effort compensation: revert old token link only if insert failed on standalone MongoDB.
    await RefreshToken.updateOne(
      { _id: currentTokenId },
      { $set: { revokedAt: null, revokedReason: null, replacedByTokenId: null } },
    );
    throw error;
  }

  return { rotated: true, replacementId };
}

export async function consumeActiveToken(tokenId, reason) {
  return RefreshToken.findOneAndUpdate(
    { _id: tokenId, revokedAt: null },
    {
      $set: {
        revokedAt: new Date(),
        revokedReason: reason,
      },
    },
    { returnDocument: 'after' },
  );
}

export async function revokeFamily(familyId, reason) {
  return RefreshToken.updateMany(
    { familyId, revokedAt: null },
    {
      $set: {
        revokedAt: new Date(),
        revokedReason: reason,
      },
    },
  );
}

export async function revokeAllForUser(userId, reason = 'logout_all') {
  return RefreshToken.updateMany(
    { user: userId, revokedAt: null },
    {
      $set: {
        revokedAt: new Date(),
        revokedReason: reason,
      },
    },
  );
}
