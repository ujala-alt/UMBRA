import mongoose from 'mongoose';
import { SUPPORTED_CRYPTO_VERSIONS } from '../config/vaultCrypto.js';

// Zero-knowledge encrypted vault entry.
// Stores ONLY opaque AES-256-GCM ciphertext, its unique 96-bit nonce, and crypto version.
// Plaintext fields (title, username, password, website, notes) are NEVER stored here.
const vaultEntrySchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
      immutable: true,
    },
    encryptedData: {
      type: Buffer,
      required: true,
    },
    nonce: {
      type: Buffer,
      required: true,
    },
    cryptoVersion: {
      type: Number,
      required: true,
      enum: SUPPORTED_CRYPTO_VERSIONS,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform(_doc, ret) {
        ret.id = ret._id.toString();
        delete ret._id;
        delete ret.__v;
        delete ret.userId;
        if (ret.encryptedData) {
          ret.encryptedData = Buffer.isBuffer(ret.encryptedData)
            ? ret.encryptedData.toString('base64')
            : Buffer.from(ret.encryptedData.buffer || ret.encryptedData).toString('base64');
        }
        if (ret.nonce) {
          ret.nonce = Buffer.isBuffer(ret.nonce)
            ? ret.nonce.toString('base64')
            : Buffer.from(ret.nonce.buffer || ret.nonce).toString('base64');
        }
        return ret;
      },
    },
  },
);

// Compound index for fast paginated per-user vault listing.
vaultEntrySchema.index({ userId: 1, updatedAt: -1 });

const VaultEntry = mongoose.model('VaultEntry', vaultEntrySchema);

export default VaultEntry;
