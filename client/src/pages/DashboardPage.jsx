import { useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext.jsx';
import '../styles/pages/vault.css';

function DashboardPage() {
  const location = useLocation();
  const { user, vaultInitialized, logout } = useAuth();
  const vaultJustInitialized = Boolean(location.state?.vaultJustInitialized);

  return (
    <section className="vault-page">
      <div className="security-card">
        <div className="security-card__header">
          <span className="security-card__eyebrow">Protected Dashboard</span>
          <h1 className="security-card__title">
            Welcome, {user?.displayName || 'User'}
          </h1>
          <p className="security-card__subtitle">
            Your zero-knowledge vault is initialized and protected with client-side
            envelope encryption.
          </p>
        </div>

        {vaultJustInitialized && (
          <div className="alert alert--success" role="status">
            Vault initialized successfully. Only your wrapped encryption key and
            non-secret cryptographic metadata were sent to the server.
          </div>
        )}

        <div className="crypto-specs">
          <div className="crypto-specs__item">
            <span className="crypto-specs__label">Account</span>
            <span className="crypto-specs__value">{user?.email || '—'}</span>
          </div>
          <div className="crypto-specs__item">
            <span className="crypto-specs__label">Vault Status</span>
            <span className="crypto-specs__value">
              {vaultInitialized ? 'Initialized' : 'Not initialized'}
            </span>
          </div>
        </div>

        <button type="button" className="btn btn--secondary btn--full" onClick={logout}>
          Sign Out
        </button>
      </div>
    </section>
  );
}

export default DashboardPage;
