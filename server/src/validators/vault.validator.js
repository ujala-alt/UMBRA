import { z } from 'zod';
import { getVaultCryptoProfile } from '../config/vaultCrypto.js';

const CANONICAL_BASE64_REGEX = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function decodeCanonicalBase64(value) {
  if (typeof value !== 'string' || value.length === 0 || !CANONICAL_BASE64_REGEX.test(value)) {
    return null;
  }
  const buf = Buffer.from(value, 'base64');
  if (buf.toString('base64') !== value) {
    return null;
  }
  return buf;
}

function base64Field(label) {
  return z
    .string({ required_error: `${label} is required` })
    .min(1, `${label} is required`)
    .max(512, `${label} exceeds maximum length`)
    .refine((val) => decodeCanonicalBase64(val) !== null, {
      message: `${label} must be valid canonical Base64`,
    });
}

// Strict schema: rejects any unknown fields including masterPassword, password,
// plaintextVaultKey, vaultKey, unwrappedKey, userId, etc.
export const initializeVaultSchema = z
  .object({
    cryptoVersion: z.number().int('cryptoVersion must be an integer'),
    kdfAlgorithm: z.literal('Argon2id', {
      errorMap: () => ({ message: 'Unsupported KDF algorithm' }),
    }),
    kdfSalt: base64Field('kdfSalt'),
    kdfParameters: z
      .object({
        memoryCost: z.number().int().positive(),
        timeCost: z.number().int().positive(),
        parallelism: z.number().int().positive(),
      })
      .strict(),
    encryptionAlgorithm: z.literal('AES-256-GCM', {
      errorMap: () => ({ message: 'Unsupported encryption algorithm' }),
    }),
    encryptedVaultKey: base64Field('encryptedVaultKey'),
    wrappingNonce: base64Field('wrappingNonce'),
  })
  .strict()
  .superRefine((data, ctx) => {
    const profile = getVaultCryptoProfile(data.cryptoVersion);
    if (!profile) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['cryptoVersion'],
        message: 'Unsupported crypto version',
      });
      return;
    }

    if (data.kdfAlgorithm !== profile.kdfAlgorithm) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['kdfAlgorithm'],
        message: 'Unsupported KDF algorithm for this crypto version',
      });
    }

    if (data.encryptionAlgorithm !== profile.encryptionAlgorithm) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['encryptionAlgorithm'],
        message: 'Unsupported encryption algorithm for this crypto version',
      });
    }

    const expectedParams = profile.kdfParameters;
    if (
      data.kdfParameters.memoryCost !== expectedParams.memoryCost ||
      data.kdfParameters.timeCost !== expectedParams.timeCost ||
      data.kdfParameters.parallelism !== expectedParams.parallelism
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['kdfParameters'],
        message: 'KDF parameters do not match the supported profile for this crypto version',
      });
    }

    const saltBuf = decodeCanonicalBase64(data.kdfSalt);
    if (saltBuf && saltBuf.length !== profile.saltLengthBytes) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['kdfSalt'],
        message: `kdfSalt must decode to exactly ${profile.saltLengthBytes} bytes`,
      });
    }

    const nonceBuf = decodeCanonicalBase64(data.wrappingNonce);
    if (nonceBuf && nonceBuf.length !== profile.nonceLengthBytes) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['wrappingNonce'],
        message: `wrappingNonce must decode to exactly ${profile.nonceLengthBytes} bytes`,
      });
    }

    const wrappedKeyBuf = decodeCanonicalBase64(data.encryptedVaultKey);
    if (wrappedKeyBuf && wrappedKeyBuf.length !== profile.wrappedKeyLengthBytes) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['encryptedVaultKey'],
        message: `encryptedVaultKey must decode to exactly ${profile.wrappedKeyLengthBytes} bytes`,
      });
    }
  });
