import { getVaultCryptoProfile } from '../config/vaultCrypto.js';
import * as userRepository from '../repositories/user.repository.js';
import * as vaultRepository from '../repositories/vault.repository.js';
import { AppError } from '../utils/AppError.js';

export async function getVaultStatus(userId) {
  const vaultInitialized = await vaultRepository.existsByUserId(userId);
  return { vaultInitialized };
}

// Returns ONLY non-secret KDF metadata and the encrypted/wrapped VEK so the client
// can derive the KEK and unwrap the VEK locally during vault unlock.
export async function getVaultMetadata(userId) {
  const vault = await vaultRepository.findByUserId(userId);
  if (!vault) {
    throw new AppError('Vault has not been initialized for this account', 404, 'VAULT_NOT_INITIALIZED');
  }
  return {
    cryptoVersion: vault.cryptoVersion,
    kdfAlgorithm: vault.kdfAlgorithm,
    kdfSalt: vault.kdfSalt.toString('base64'),
    kdfParameters: {
      memoryCost: vault.kdfParameters.memoryCost,
      timeCost: vault.kdfParameters.timeCost,
      parallelism: vault.kdfParameters.parallelism,
    },
    encryptionAlgorithm: vault.encryptionAlgorithm,
    encryptedVaultKey: vault.encryptedVaultKey.toString('base64'),
    wrappingNonce: vault.wrappingNonce.toString('base64'),
    initializedAt: vault.initializedAt,
  };
}

export async function initializeVault({
  userId,
  cryptoVersion,
  kdfAlgorithm,
  kdfSalt,
  kdfParameters,
  encryptionAlgorithm,
  encryptedVaultKey,
  wrappingNonce,
}) {
  const profile = getVaultCryptoProfile(cryptoVersion);
  if (!profile) {
    throw new AppError('Unsupported crypto version', 400, 'UNSUPPORTED_CRYPTO_VERSION');
  }

  // Fast pre-check for already-initialized vaults.
  const alreadyExists = await vaultRepository.existsByUserId(userId);
  if (alreadyExists) {
    throw new AppError('Vault is already initialized for this account', 409, 'VAULT_ALREADY_INITIALIZED');
  }

  // Decode canonical Base64 values into binary Buffers and double-check exact lengths.
  const saltBuffer = Buffer.from(kdfSalt, 'base64');
  const wrappedKeyBuffer = Buffer.from(encryptedVaultKey, 'base64');
  const nonceBuffer = Buffer.from(wrappingNonce, 'base64');

  if (
    saltBuffer.length !== profile.saltLengthBytes ||
    wrappedKeyBuffer.length !== profile.wrappedKeyLengthBytes ||
    nonceBuffer.length !== profile.nonceLengthBytes
  ) {
    throw new AppError('Invalid cryptographic metadata length', 400, 'INVALID_VAULT_METADATA');
  }

  let vault;
  try {
    vault = await vaultRepository.createVaultMetadata({
      userId,
      cryptoVersion: profile.cryptoVersion,
      kdfAlgorithm,
      kdfSalt: saltBuffer,
      kdfParameters: {
        memoryCost: kdfParameters.memoryCost,
        timeCost: kdfParameters.timeCost,
        parallelism: kdfParameters.parallelism,
      },
      encryptionAlgorithm,
      encryptedVaultKey: wrappedKeyBuffer,
      wrappingNonce: nonceBuffer,
      initializedAt: new Date(),
    });
  } catch (err) {
    // Handle concurrent initialization races safely via the unique index on userId.
    if (err?.code === 11000) {
      throw new AppError('Vault is already initialized for this account', 409, 'VAULT_ALREADY_INITIALIZED');
    }
    throw err;
  }

  // Keep User.vaultInitialized synchronized with the authoritative Vault collection.
  await userRepository.markVaultInitialized(userId);

  return {
    vaultInitialized: true,
    cryptoVersion: vault.cryptoVersion,
    initializedAt: vault.initializedAt,
  };
}
