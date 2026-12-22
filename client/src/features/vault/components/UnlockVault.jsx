import { useState } from 'react';
import { useAuth } from '../../../context/AuthContext.jsx';

function UnlockVault({ onUnlocked }) {
  const { unlockVault, logout } = useAuth();
  const [masterPassword, setMasterPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError('');

    if (!masterPassword) {
      setError('Please enter your master password.');
      return;
    }

    let localPassword = masterPassword;
    setSubmitting(true);

    try {
      await unlockVault(localPassword);
      setMasterPassword('');
      if (typeof onUnlocked === 'function') {
        onUnlocked();
      }
    } catch (err) {
      setError(
        err?.response?.data?.error?.message ||
          err?.message ||
          'Unable to unlock vault. Please check your master password.',
      );
    } finally {
      localPassword = '';
      setSubmitting(false);
    }
  };

  return (
    <div className="security-card">
      <div className="security-card__header">
        <span className="security-card__eyebrow">Vault Locked</span>
        <h1 className="security-card__title">Unlock Your Vault</h1>
        <p className="security-card__subtitle">
          Enter your separate vault <strong>master password</strong>. Your encryption key
          is unwrapped locally in memory and is never sent to the server.
        </p>
      </div>

      {error && (
        <div className="alert alert--error" role="alert">
          {error}
        </div>
      )}

      <form className="form-stack" onSubmit={handleSubmit} noValidate>
        <div className="form-field">
          <label className="form-label" htmlFor="unlock-master-password">
            Master Password
          </label>
          <div className="input-group">
            <input
              id="unlock-master-password"
              name="masterPassword"
              type={showPassword ? 'text' : 'password'}
              className="form-input"
              autoComplete="current-password"
              value={masterPassword}
              onChange={(e) => setMasterPassword(e.target.value)}
              disabled={submitting}
              required
            />
            <button
              type="button"
              className="toggle-btn"
              onClick={() => setShowPassword((prev) => !prev)}
              disabled={submitting}
              aria-label={showPassword ? 'Hide master password' : 'Show master password'}
            >
              {showPassword ? 'Hide' : 'Show'}
            </button>
          </div>
        </div>

        <button type="submit" className="btn btn--full" disabled={submitting}>
          {submitting ? 'Deriving key (Argon2id)…' : 'Unlock Vault'}
        </button>
      </form>

      <div className="security-card__footer">
        <button
          type="button"
          className="btn btn--secondary btn--full"
          onClick={logout}
          disabled={submitting}
        >
          Sign Out
        </button>
      </div>
    </div>
  );
}

export default UnlockVault;
