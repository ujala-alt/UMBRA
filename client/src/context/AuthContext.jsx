import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import apiClient, { clearAccessToken, setAccessToken } from '../api/client.js';
import { getVaultStatus } from '../features/vault/services/vaultApi.service.js';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [vaultInitialized, setVaultInitialized] = useState(null);
  const [loading, setLoading] = useState(true);

  const refreshVaultStatus = useCallback(async () => {
    const status = await getVaultStatus();
    setVaultInitialized(Boolean(status.vaultInitialized));
    return Boolean(status.vaultInitialized);
  }, []);

  const hydrateSession = useCallback(async () => {
    setLoading(true);
    try {
      // Attempt silent session restoration using the HttpOnly refresh cookie.
      const res = await apiClient.post('/auth/refresh');
      setAccessToken(res.data.accessToken);
      setUser(res.data.user);
      const status = await getVaultStatus();
      setVaultInitialized(Boolean(status.vaultInitialized));
    } catch {
      clearAccessToken();
      setUser(null);
      setVaultInitialized(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    hydrateSession();
  }, [hydrateSession]);

  const login = useCallback(async ({ email, password }) => {
    const res = await apiClient.post('/auth/login', { email, password });
    setAccessToken(res.data.accessToken);
    setUser(res.data.user);
    const status = await getVaultStatus();
    const isInitialized = Boolean(status.vaultInitialized);
    setVaultInitialized(isInitialized);
    return { user: res.data.user, vaultInitialized: isInitialized };
  }, []);

  const register = useCallback(async ({ email, displayName, password }) => {
    const res = await apiClient.post('/auth/register', { email, displayName, password });
    return res.data.user;
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiClient.post('/auth/logout');
    } finally {
      clearAccessToken();
      setUser(null);
      setVaultInitialized(null);
    }
  }, []);

  const markVaultInitialized = useCallback(() => {
    setVaultInitialized(true);
    setUser((prev) => (prev ? { ...prev, vaultInitialized: true } : prev));
  }, []);

  const value = useMemo(
    () => ({
      user,
      isAuthenticated: Boolean(user),
      vaultInitialized,
      loading,
      login,
      register,
      logout,
      refreshVaultStatus,
      markVaultInitialized,
    }),
    [
      user,
      vaultInitialized,
      loading,
      login,
      register,
      logout,
      refreshVaultStatus,
      markVaultInitialized,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
