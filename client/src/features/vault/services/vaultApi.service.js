import apiClient from '../../../api/client.js';

export async function getVaultStatus() {
  const response = await apiClient.get('/vault/status');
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
