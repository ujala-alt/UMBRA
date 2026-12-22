import apiClient from '../../../api/client.js';

export async function getVaultStatus() {
  const response = await apiClient.get('/vault/status');
  return response.data;
}

/**
 * Retrieves non-secret KDF metadata and the encrypted/wrapped VEK
 * so the frontend can derive the KEK and unwrap the VEK locally.
 */
export async function getVaultMetadata() {
  const response = await apiClient.get('/vault/metadata');
  return response.data;
}

/**
 * Sends ONLY encrypted key material and non-secret cryptographic metadata to the backend.
 * Plaintext master passwords and unwrapped VEKs are never accepted or transmitted.
 */
export async function initializeVault(vaultMetadataPayload) {
  const response = await apiClient.post('/vault/initialize', vaultMetadataPayload);
  return response.data;
}

export async function listVaultEntries({ page = 1, limit = 50 } = {}) {
  const response = await apiClient.get('/vault/entries', {
    params: { page, limit },
  });
  return response.data;
}

export async function getVaultEntry(id) {
  const response = await apiClient.get(`/vault/entries/${encodeURIComponent(id)}`);
  return response.data.entry;
}

/**
 * Sends ONLY encrypted entry ciphertext, 96-bit nonce, and cryptoVersion.
 * Never transmit plaintext titles, usernames, passwords, URLs, or notes.
 */
export async function createVaultEntry(encryptedPayload) {
  const response = await apiClient.post('/vault/entries', encryptedPayload);
  return response.data.entry;
}

export async function updateVaultEntry(id, encryptedPayload) {
  const response = await apiClient.put(
    `/vault/entries/${encodeURIComponent(id)}`,
    encryptedPayload,
  );
  return response.data.entry;
}

export async function deleteVaultEntry(id) {
  const response = await apiClient.delete(`/vault/entries/${encodeURIComponent(id)}`);
  return response.data;
}
