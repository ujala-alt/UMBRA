// Server-side allowlist of supported zero-knowledge vault cryptographic profiles.
// Enforces approved algorithms, byte lengths, and bounded KDF parameters so clients
// cannot weaken cryptography or submit DoS-level Argon2id parameters.

export const SUPPORTED_VAULT_CRYPTO_PROFILES = Object.freeze({
  1: Object.freeze({
    cryptoVersion: 1,
    kdfAlgorithm: 'Argon2id',
    saltLengthBytes: 16,
    kdfParameters: Object.freeze({
      memoryCost: 65536, // 64 MiB (KiB units per Argon2 spec)
      timeCost: 3, // 3 iterations
      parallelism: 1, // 1 lane (predictable across browsers)
    }),
    encryptionAlgorithm: 'AES-256-GCM',
    nonceLengthBytes: 12, // 96-bit GCM nonce
    vaultKeyLengthBytes: 32, // 256-bit VEK
    authTagLengthBytes: 16, // 128-bit GCM authentication tag
    wrappedKeyLengthBytes: 48, // 32-byte ciphertext + 16-byte GCM tag
    minEntryCiphertextBytes: 16, // Minimum GCM tag length
    maxEntryCiphertextBytes: 64 * 1024, // 64 KiB max encrypted entry payload
  }),
});

export const SUPPORTED_CRYPTO_VERSIONS = Object.freeze(
  Object.keys(SUPPORTED_VAULT_CRYPTO_PROFILES).map(Number),
);

export function getVaultCryptoProfile(version) {
  return SUPPORTED_VAULT_CRYPTO_PROFILES[version] || null;
}
