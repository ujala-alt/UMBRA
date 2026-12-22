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

// Strict schema: rejects any plaintext fields (title, username, password, website, notes,
// masterPassword, vaultKey, userId, etc.) via .strict().
export const vaultEntryPayloadSchema = z
  .object({
    encryptedData: z
      .string({ required_error: 'encryptedData is required' })
      .min(1, 'encryptedData is required')
      .max(90000, 'encryptedData exceeds maximum encoded length')
      .refine((val) => decodeCanonicalBase64(val) !== null, {
        message: 'encryptedData must be valid canonical Base64',
      }),
    nonce: z
      .string({ required_error: 'nonce is required' })
      .min(1, 'nonce is required')
      .max(64, 'nonce exceeds maximum encoded length')
      .refine((val) => decodeCanonicalBase64(val) !== null, {
        message: 'nonce must be valid canonical Base64',
      }),
    cryptoVersion: z.number().int('cryptoVersion must be an integer'),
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

    const nonceBuf = decodeCanonicalBase64(data.nonce);
    if (nonceBuf && nonceBuf.length !== profile.nonceLengthBytes) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['nonce'],
        message: `nonce must decode to exactly ${profile.nonceLengthBytes} bytes`,
      });
    }

    const dataBuf = decodeCanonicalBase64(data.encryptedData);
    if (dataBuf) {
      if (dataBuf.length < profile.minEntryCiphertextBytes) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['encryptedData'],
          message: 'encryptedData is too short to be valid ciphertext',
        });
      } else if (dataBuf.length > profile.maxEntryCiphertextBytes) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['encryptedData'],
          message: `encryptedData must not exceed ${profile.maxEntryCiphertextBytes} bytes`,
        });
      }
    }
  });

export const listEntriesQuerySchema = z.object({
  page: z.coerce.number().int().min(1).max(10000).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
});
