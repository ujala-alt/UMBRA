import mongoose from 'mongoose';

const refreshTokenSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
    },
    // SHA-256 hex digest of the signed refresh JWT. Plaintext tokens are never persisted.
    tokenHash: {
      type: String,
      required: true,
      unique: true,
    },
    // Groups all rotated descendants from one login session to support reuse detection.
    familyId: {
      type: String,
      required: true,
      index: true,
    },
    expiresAt: {
      type: Date,
      required: true,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
    revokedReason: {
      type: String,
      enum: [
        'rotated',
        'logout',
        'logout_all',
        'reuse_detected',
        'expired',
        'account_unavailable',
        null,
      ],
      default: null,
    },
    replacedByTokenId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'RefreshToken',
      default: null,
    },
    userAgent: {
      type: String,
      default: null,
      maxlength: 256,
    },
    ipAddress: {
      type: String,
      default: null,
      maxlength: 64,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
  },
);

// Automatically delete expired refresh token records in MongoDB.
refreshTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
refreshTokenSchema.index({ user: 1, revokedAt: 1 });

const RefreshToken = mongoose.model('RefreshToken', refreshTokenSchema);

export default RefreshToken;
