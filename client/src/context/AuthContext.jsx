import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import apiClient, { clearAccessToken, setAccessToken } from '../api/client.js';
import {
  getVaultMetadata,
  getVaultStatus,
} from '../features/vault/services/vaultApi.service.js';
import { unlockVaultCrypto } from '../features/vault/services/vaultCrypto.service.js';

const AuthContext = createContext(null);

// Auto-lock the vault after 10 minutes of inactivity while unlocked.
const DEFAULT_INACTIVITY_TIMEOUT_MS = 10 * 60 * 1000;

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [vaultInitialized, setVaultInitialized] = useState(null);
  // Unlocked non-extractable VEK CryptoKey held strictly in JS memory (never persisted).
  const [vaultKey, setVaultKey] = useState(null);
  const [loading, setLoading] = useState(true);
  const inactivityTimerRef = useRef(null);

  const lockVault = useCallback(() => {
    setVaultKey(null);
    if (inactivityTimerRef.current) {
      clearTimeout(inactivityTimerRef.current);
      inactivityTimerRef.current = null;
    }
  }, []);

  const refreshVaultStatus = useCallback(async () => {
    const status = await getVaultStatus();
    setVaultInitialized(Boolean(status.vaultInitialized));
    return Boolean(status.vaultInitialized);
  }, []);

  const hydrateSession = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiClient.post('/auth/refresh');
      setAccessToken(res.data.accessToken);
      setUser(res.data.user);
      const status = await getVaultStatus();
      setVaultInitialized(Boolean(status.vaultInitialized));
    } catch {
      clearAccessToken();
      lockVault();
      setUser(null);
      setVaultInitialized(null);
    } finally {
      setLoading(false);
    }
  }, [lockVault]);

  useEffect(() => {
    hydrateSession();
  }, [hydrateSession]);

  // Reset inactivity auto-lock timer on meaningful user activity while unlocked.
  useEffect(() => {
    if (!vaultKey) {
      if (inactivityTimerRef.current) {
        clearTimeout(inactivityTimerRef.current);
        inactivityTimerRef.current = null;
      }
      return undefined;
    }

    const resetTimer = () => {
      if (inactivityTimerRef.current) {
        clearTimeout(inactivityTimerRef.current);
      }
      inactivityTimerRef.current = setTimeout(() => {
        lockVault();
      }, DEFAULT_INACTIVITY_TIMEOUT_MS);
    };

    const events = ['mousedown', 'keydown', 'scroll', 'touchstart'];
    events.forEach((evt) => window.addEventListener(evt, resetTimer, { passive: true }));
    resetTimer();

    return () => {
      events.forEach((evt) => window.removeEventListener(evt, resetTimer));
      if (inactivityTimerRef.current) {
        clearTimeout(inactivityTimerRef.current);
        inactivityTimerRef.current = null;
      }
    };
  }, [vaultKey, lockVault]);

  const login = useCallback(
    async ({ email, password }) => {
      const res = await apiClient.post('/auth/login', { email, password });
      setAccessToken(res.data.accessToken);
      lockVault();
      setUser(res.data.user);
      const status = await getVaultStatus();
      const isInitialized = Boolean(status.vaultInitialized);
      setVaultInitialized(isInitialized);
      return { user: res.data.user, vaultInitialized: isInitialized };
    },
    [lockVault],
  );

  const register = useCallback(async ({ email, displayName, password }) => {
    const res = await apiClient.post('/auth/register', { email, displayName, password });
    return res.data.user;
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiClient.post('/auth/logout');
    } finally {
      clearAccessToken();
      lockVault();
      setUser(null);
      setVaultInitialized(null);
    }
  }, [lockVault]);

  const unlockVault = useCallback(async (masterPassword) => {
    const metadata = await getVaultMetadata();
    const derivedVaultKey = await unlockVaultCrypto(masterPassword, metadata);
    setVaultKey(derivedVaultKey);
    return true;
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
      vaultKey,
      isVaultUnlocked: Boolean(vaultKey),
      loading,
      login,
      register,
      logout,
      unlockVault,
      lockVault,
      refreshVaultStatus,
      markVaultInitialized,
    }),
    [
      user,
      vaultInitialized,
      vaultKey,
      loading,
      login,
      register,
      logout,
      unlockVault,
      lockVault,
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
