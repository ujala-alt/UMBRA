import { Navigate, Route, Routes } from 'react-router-dom';
import { useAuth } from '../context/AuthContext.jsx';
import InitializeVaultPage from '../features/vault/pages/InitializeVaultPage.jsx';
import UnlockVaultPage from '../features/vault/pages/UnlockVaultPage.jsx';
import DashboardPage from '../pages/DashboardPage.jsx';
import HomePage from '../pages/HomePage.jsx';
import LoginPage from '../pages/LoginPage.jsx';
import NotFoundPage from '../pages/NotFoundPage.jsx';
import RegisterPage from '../pages/RegisterPage.jsx';

function AuthLoading() {
  return (
    <div style={{ textAlign: 'center', padding: '3rem 0', color: 'var(--color-text-muted)' }}>
      Verifying session…
    </div>
  );
}

function RequireUnauthenticated({ children }) {
  const { isAuthenticated, vaultInitialized, isVaultUnlocked, loading } = useAuth();
  if (loading) return <AuthLoading />;
  if (isAuthenticated) {
    if (!vaultInitialized) return <Navigate to="/vault/initialize" replace />;
    return <Navigate to={isVaultUnlocked ? '/dashboard' : '/vault/unlock'} replace />;
  }
  return children;
}

function RequireVaultSetup({ children }) {
  const { isAuthenticated, vaultInitialized, isVaultUnlocked, loading } = useAuth();
  if (loading) return <AuthLoading />;
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  if (vaultInitialized) {
    return <Navigate to={isVaultUnlocked ? '/dashboard' : '/vault/unlock'} replace />;
  }
  return children;
}

function RequireVaultUnlock({ children }) {
  const { isAuthenticated, vaultInitialized, isVaultUnlocked, loading } = useAuth();
  if (loading) return <AuthLoading />;
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  if (!vaultInitialized) return <Navigate to="/vault/initialize" replace />;
  if (isVaultUnlocked) return <Navigate to="/dashboard" replace />;
  return children;
}

function RequireUnlockedVault({ children }) {
  const { isAuthenticated, vaultInitialized, isVaultUnlocked, loading } = useAuth();
  if (loading) return <AuthLoading />;
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  if (!vaultInitialized) return <Navigate to="/vault/initialize" replace />;
  if (!isVaultUnlocked) return <Navigate to="/vault/unlock" replace />;
  return children;
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<HomePage />} />
      <Route
        path="/login"
        element={
          <RequireUnauthenticated>
            <LoginPage />
          </RequireUnauthenticated>
        }
      />
      <Route
        path="/register"
        element={
          <RequireUnauthenticated>
            <RegisterPage />
          </RequireUnauthenticated>
        }
      />
      <Route
        path="/vault/initialize"
        element={
          <RequireVaultSetup>
            <InitializeVaultPage />
          </RequireVaultSetup>
        }
      />
      <Route
        path="/vault/unlock"
        element={
          <RequireVaultUnlock>
            <UnlockVaultPage />
          </RequireVaultUnlock>
        }
      />
      <Route
        path="/dashboard"
        element={
          <RequireUnlockedVault>
            <DashboardPage />
          </RequireUnlockedVault>
        }
      />
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}

export default AppRoutes;
