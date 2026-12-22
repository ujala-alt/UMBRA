import { useState } from 'react';

function VaultEntryForm({ initialValues, mode = 'create', onSubmit, onCancel }) {
  const [title, setTitle] = useState(initialValues?.title || '');
  const [username, setUsername] = useState(initialValues?.username || '');
  const [password, setPassword] = useState(initialValues?.password || '');
  const [website, setWebsite] = useState(initialValues?.website || '');
  const [notes, setNotes] = useState(initialValues?.notes || '');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError('');

    if (!title.trim()) {
      setError('Entry title is required.');
      return;
    }

    setSubmitting(true);
    try {
      await onSubmit({
        title: title.trim(),
        username: username.trim(),
        password,
        website: website.trim(),
        notes,
      });
      // Clear sensitive form fields on success.
      setTitle('');
      setUsername('');
      setPassword('');
      setWebsite('');
      setNotes('');
    } catch (err) {
      setError(
        err?.response?.data?.error?.message ||
          err?.message ||
          'Unable to save vault entry.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form className="form-stack" onSubmit={handleSubmit} noValidate>
      <div className="vault-panel__header">
        <h2 className="vault-panel__title">
          {mode === 'edit' ? 'Edit Encrypted Entry' : 'Add Encrypted Entry'}
        </h2>
        <span className="badge badge--ok">AES-256-GCM</span>
      </div>

      {error && (
        <div className="alert alert--error" role="alert">
          {error}
        </div>
      )}

      <div className="form-field">
        <label className="form-label" htmlFor="entry-title">
          Title *
        </label>
        <input
          id="entry-title"
          type="text"
          className="form-input"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          disabled={submitting}
          placeholder="e.g., GitHub"
          required
        />
      </div>

      <div className="form-field">
        <label className="form-label" htmlFor="entry-username">
          Username / Email
        </label>
        <input
          id="entry-username"
          type="text"
          className="form-input"
          autoComplete="off"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          disabled={submitting}
          placeholder="user@example.com"
        />
      </div>

      <div className="form-field">
        <label className="form-label" htmlFor="entry-password">
          Password
        </label>
        <div className="input-group">
          <input
            id="entry-password"
            type={showPassword ? 'text' : 'password'}
            className="form-input"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            disabled={submitting}
          />
          <button
            type="button"
            className="toggle-btn"
            onClick={() => setShowPassword((prev) => !prev)}
            disabled={submitting}
            aria-label={showPassword ? 'Hide password' : 'Show password'}
          >
            {showPassword ? 'Hide' : 'Show'}
          </button>
        </div>
      </div>

      <div className="form-field">
        <label className="form-label" htmlFor="entry-website">
          Website URL
        </label>
        <input
          id="entry-website"
          type="url"
          className="form-input"
          value={website}
          onChange={(e) => setWebsite(e.target.value)}
          disabled={submitting}
          placeholder="https://github.com"
        />
      </div>

      <div className="form-field">
        <label className="form-label" htmlFor="entry-notes">
          Notes
        </label>
        <textarea
          id="entry-notes"
          className="form-input form-textarea"
          rows={3}
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          disabled={submitting}
          placeholder="Optional encrypted notes"
        />
      </div>

      <div className="vault-actions">
        <button type="submit" className="btn" disabled={submitting}>
          {submitting
            ? 'Encrypting & saving…'
            : mode === 'edit'
              ? 'Save Changes'
              : 'Encrypt & Save'}
        </button>
        <button
          type="button"
          className="btn btn--secondary"
          onClick={onCancel}
          disabled={submitting}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}

export default VaultEntryForm;
