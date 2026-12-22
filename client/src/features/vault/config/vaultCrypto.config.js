// Versioned client-side cryptographic configuration for Umbra's zero-knowledge vault.
// Parameters must match the server's allowlist in server/src/config/vaultCrypto.js.

export const VAULT_CRYPTO_VERSION = 1;

export const KDF_ALGORITHM = 'Argon2id';
export const ENCRYPTION_ALGORITHM = 'AES-256-GCM';

// Argon2id parameters tuned for interactive browser key derivation:
// - memoryCost: 65536 KiB (64 MiB) — memory-hard resistance against GPU/ASIC cracking
// - timeCost: 3 iterations — balances strong brute-force resistance with responsive UX
// - parallelism: 1 lane — single-threaded WebAssembly compatibility across browsers
export const DEFAULT_KDF_PARAMETERS = Object.freeze({
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 1,
});

export const VAULT_CRYPTO_BYTE_LENGTHS = Object.freeze({
  vaultKey: 32, // 256-bit Vault Encryption Key (VEK)
  wrappingKey: 32, // 256-bit Key Encryption Key (KEK)
  salt: 16, // 128-bit random Argon2id salt
  nonce: 12, // 96-bit AES-GCM initialization vector (nonce)
  authTag: 16, // 128-bit AES-GCM authentication tag
});

export const MASTER_PASSWORD_MIN_LENGTH = 12;
export const MASTER_PASSWORD_MAX_LENGTH = 128;
export const MAX_ENTRY_CIPHERTEXT_BYTES = 64 * 1024;
