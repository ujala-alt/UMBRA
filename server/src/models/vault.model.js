import mongoose from 'mongoose';
import { SUPPORTED_CRYPTO_VERSIONS } from '../config/vaultCrypto.js';

const kdfParametersSchema = new mongoose.Schema(
  {
    memoryCost: {
      type: Number,
      required: true,
      immutable: true,
    },
    timeCost: {
      type: Number,
      required: true,
      immutable: true,
    },
    parallelism: {
      type: Number,
      required: true,
      immutable: true,
    },
  },
  { _id: false },
);

// Zero-knowledge vault initialization metadata.
// Stores ONLY encrypted/wrapped key material and non-secret KDF/algorithm metadata.
// Plaintext master passwords, KEKs, and unwrapped VEKs are never stored here.
const vaultSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      unique: true, // Enforces one initialized vault per user at the DB level.
      immutable: true,
    },
    cryptoVersion: {
      type: Number,
      required: true,
      enum: SUPPORTED_CRYPTO_VERSIONS,
      immutable: true,
    },
    kdfAlgorithm: {
      type: String,
      required: true,
      enum: ['Argon2id'],
      immutable: true,
    },
    kdfSalt: {
      type: Buffer,
      required: true,
      immutable: true,
    },
    kdfParameters: {
      type: kdfParametersSchema,
      required: true,
      immutable: true,
    },
    encryptionAlgorithm: {
      type: String,
      required: true,
      enum: ['AES-256-GCM'],
      immutable: true,
    },
    encryptedVaultKey: {
      type: Buffer,
      required: true,
      immutable: true,
    },
    wrappingNonce: {
      type: Buffer,
      required: true,
      immutable: true,
    },
    initializedAt: {
      type: Date,
      required: true,
      default: Date.now,
      immutable: true,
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
        if (Buffer.isBuffer(ret.kdfSalt)) {
          ret.kdfSalt = ret.kdfSalt.toString('base64');
        }
        if (Buffer.isBuffer(ret.encryptedVaultKey)) {
          ret.encryptedVaultKey = ret.encryptedVaultKey.toString('base64');
        }
        if (Buffer.isBuffer(ret.wrappingNonce)) {
          ret.wrappingNonce = ret.wrappingNonce.toString('base64');
        }
        return ret;
      },
    },
  },
);

const Vault = mongoose.model('Vault', vaultSchema);

export default Vault;
