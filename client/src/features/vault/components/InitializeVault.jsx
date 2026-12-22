import { useMemo, useState } from 'react';
import {
  DEFAULT_KDF_PARAMETERS,
  ENCRYPTION_ALGORITHM,
  KDF_ALGORITHM,
  MASTER_PASSWORD_MIN_LENGTH,
  VAULT_CRYPTO_VERSION,
} from '../config/vaultCrypto.config.js';
import { initializeVault } from '../services/vaultApi.service.js';
import { initializeVaultCrypto } from '../services/vaultCrypto.service.js';
import {
  evaluatePasswordStrength,
  validateMasterPassword,
} from '../utils/vaultCrypto.utils.js';

function InitializeVault({ onInitialized }) {
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showMasterPassword, setShowMasterPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [stageLabel, setStageLabel] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState(false);

  const strength = useMemo(
    () => evaluatePasswordStrength(masterPassword),
    [masterPassword],
  );

  const mismatchError =
    confirmPassword && masterPassword !== confirmPassword
      ? 'Master passwords do not match.'
      : '';

  const getSegmentClass = (index) => {
    if (strength.score <= index) {
      return 'strength-meter__segment';
    }
    if (strength.score <= 1) {
      return 'strength-meter__segment strength-meter__segment--weak';
    }
    if (strength.score <= 2) {
      return 'strength-meter__segment strength-meter__segment--fair';
    }
    return 'strength-meter__segment strength-meter__segment--strong';
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError('');

    const validationError = validateMasterPassword(masterPassword);
    if (validationError) {
      setError(validationError);
      return;
    }

    if (masterPassword !== confirmPassword) {
      setError('Master passwords do not match.');
      return;
    }

    // Copy into a local variable and clear React state references on a best-effort basis
    // once cryptographic wrapping finishes (JS engines cannot guarantee physical RAM zeroization).
    let localMasterPassword = masterPassword;
    setSubmitting(true);

    try {
      setStageLabel('Generating encryption key & deriving wrapping key (Argon2id)…');
      const encryptedPayload = await initializeVaultCrypto(localMasterPassword);

      setStageLabel('Sending encrypted vault metadata to server…');
      await initializeVault(encryptedPayload);

      setSuccess(true);
      setMasterPassword('');
      setConfirmPassword('');
      if (typeof onInitialized === 'function') {
        onInitialized();
      }
    } catch (err) {
      const serverCode = err?.response?.data?.error?.code;
      if (serverCode === 'VAULT_ALREADY_INITIALIZED') {
        setError('Your vault is already initialized. Please proceed to your dashboard.');
      } else {
        setError(
          err?.response?.data?.error?.message ||
            err?.message ||
            'Unable to initialize your vault. Please try again.',
        );
      }
    } finally {
      localMasterPassword = '';
      setStageLabel('');
      setSubmitting(false);
    }
  };

  if (success) {
    return (
      <div className="security-card">
        <div className="security-card__header">
          <span className="security-card__eyebrow">Zero-Knowledge Setup Complete</span>
          <h1 className="security-card__title">Vault Initialized</h1>
          <p className="security-card__subtitle">
            Your random 256-bit Vault Encryption Key has been wrapped locally with
            Argon2id and AES-256-GCM. Only the encrypted key and non-secret metadata
            were sent to the server.
          </p>
        </div>
        <div className="alert alert--success">
          Your master password never left this device and cannot be recovered by Umbra.
        </div>
      </div>
    );
  }

  return (
    <div className="security-card">
      <div className="security-card__header">
        <span className="security-card__eyebrow">Milestone 2.3 · Zero-Knowledge Vault</span>
        <h1 className="security-card__title">Initialize Your Vault</h1>
        <p className="security-card__subtitle">
          Create a dedicated <strong>master password</strong> separate from your Umbra
          account login password. All encryption runs locally in your browser.
        </p>
      </div>

      <div className="notice-box" role="note">
        <strong className="notice-box__title">No Password Recovery</strong>
        Umbra never receives or stores your master password or unwrapped vault key. If
        you forget your master password, the server cannot recover or decrypt your vault.
      </div>

      <div className="crypto-specs" aria-label="Vault cryptography specifications">
        <div className="crypto-specs__item">
          <span className="crypto-specs__label">Key Derivation</span>
          <span className="crypto-specs__value">
            {KDF_ALGORITHM} ({DEFAULT_KDF_PARAMETERS.memoryCost / 1024} MiB)
          </span>
        </div>
        <div className="crypto-specs__item">
          <span className="crypto-specs__label">Key Wrapping</span>
          <span className="crypto-specs__value">
            {ENCRYPTION_ALGORITHM} · v{VAULT_CRYPTO_VERSION}
          </span>
        </div>
      </div>

      {error && (
        <div className="alert alert--error" role="alert">
          {error}
        </div>
      )}

      <form className="form-stack" onSubmit={handleSubmit} noValidate>
        <div className="form-field">
          <label className="form-label" htmlFor="master-password">
            Master Password (minimum {MASTER_PASSWORD_MIN_LENGTH} characters)
          </label>
          <div className="input-group">
            <input
              id="master-password"
              name="masterPassword"
              type={showMasterPassword ? 'text' : 'password'}
              className="form-input"
              autoComplete="new-password"
              value={masterPassword}
              onChange={(e) => setMasterPassword(e.target.value)}
              disabled={submitting}
              required
            />
            <button
              type="button"
              className="toggle-btn"
              onClick={() => setShowMasterPassword((prev) => !prev)}
              disabled={submitting}
              aria-label={showMasterPassword ? 'Hide master password' : 'Show master password'}
            >
              {showMasterPassword ? 'Hide' : 'Show'}
            </button>
          </div>

          {masterPassword && (
            <div className="strength-meter" aria-live="polite">
              <div className="strength-meter__bar">
                {[0, 1, 2, 3].map((idx) => (
                  <span key={idx} className={getSegmentClass(idx)} />
                ))}
              </div>
              <div className="strength-meter__meta">
                <span>Strength: {strength.label}</span>
                <span>{masterPassword.length} chars</span>
              </div>
              {strength.feedback.length > 0 && (
                <ul className="strength-meter__tips">
                  {strength.feedback.map((tip) => (
                    <li key={tip}>{tip}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>

        <div className="form-field">
          <label className="form-label" htmlFor="confirm-master-password">
            Confirm Master Password
          </label>
          <div className="input-group">
            <input
              id="confirm-master-password"
              name="confirmMasterPassword"
              type={showConfirmPassword ? 'text' : 'password'}
              className="form-input"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              disabled={submitting}
              required
            />
            <button
              type="button"
              className="toggle-btn"
              onClick={() => setShowConfirmPassword((prev) => !prev)}
              disabled={submitting}
              aria-label={
                showConfirmPassword
                  ? 'Hide confirm master password'
                  : 'Show confirm master password'
              }
            >
              {showConfirmPassword ? 'Hide' : 'Show'}
            </button>
          </div>
          {mismatchError && <span className="field-error">{mismatchError}</span>}
        </div>

        <button type="submit" className="btn btn--full" disabled={submitting}>
          {submitting ? stageLabel || 'Initializing vault…' : 'Initialize Secure Vault'}
        </button>
      </form>
    </div>
  );
}

export default InitializeVault;
