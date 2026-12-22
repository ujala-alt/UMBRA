import { useState } from 'react';

function VaultEntryDetail({ entry, onEdit, onDelete, onClose }) {
  const [showPassword, setShowPassword] = useState(false);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const handleConfirmDelete = async () => {
    setDeleting(true);
    try {
      await onDelete(entry.id);
    } finally {
      setDeleting(false);
      setConfirmingDelete(false);
    }
  };

  return (
    <div className="form-stack">
      <div className="vault-panel__header">
        <div>
          <h2 className="vault-panel__title">{entry.title}</h2>
          {entry.website && (
            <span className="vault-entry-meta">{entry.website}</span>
          )}
        </div>
        <button type="button" className="btn btn--secondary" onClick={onClose}>
          Close
        </button>
      </div>

      <div className="crypto-specs vault-detail-grid">
        <div className="crypto-specs__item">
          <span className="crypto-specs__label">Username / Email</span>
          <span className="crypto-specs__value">{entry.username || '—'}</span>
        </div>

        <div className="crypto-specs__item">
          <span className="crypto-specs__label">Password</span>
          <div className="input-group">
            <span className="crypto-specs__value" style={{ flex: 1, wordBreak: 'break-all' }}>
              {entry.password ? (showPassword ? entry.password : '••••••••••••') : '—'}
            </span>
            {entry.password && (
              <button
                type="button"
                className="toggle-btn"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            )}
          </div>
        </div>

        <div className="crypto-specs__item vault-detail-full">
          <span className="crypto-specs__label">Website</span>
          <span className="crypto-specs__value">{entry.website || '—'}</span>
        </div>

        <div className="crypto-specs__item vault-detail-full">
          <span className="crypto-specs__label">Notes</span>
          <span className="crypto-specs__value" style={{ whiteSpace: 'pre-wrap' }}>
            {entry.notes || '—'}
          </span>
        </div>
      </div>

      {confirmingDelete ? (
        <div className="notice-box" role="alert">
          <strong className="notice-box__title">Delete this encrypted entry?</strong>
          This action permanently deletes the ciphertext record from the server.
          <div className="vault-actions" style={{ marginTop: '0.75rem' }}>
            <button
              type="button"
              className="btn btn--danger"
              onClick={handleConfirmDelete}
              disabled={deleting}
            >
              {deleting ? 'Deleting…' : 'Confirm Delete'}
            </button>
            <button
              type="button"
              className="btn btn--secondary"
              onClick={() => setConfirmingDelete(false)}
              disabled={deleting}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <div className="vault-actions">
          <button type="button" className="btn" onClick={onEdit}>
            Edit Entry
          </button>
          <button
            type="button"
            className="btn btn--secondary"
            onClick={() => setConfirmingDelete(true)}
          >
            Delete Entry
          </button>
        </div>
      )}
    </div>
  );
}

export default VaultEntryDetail;
