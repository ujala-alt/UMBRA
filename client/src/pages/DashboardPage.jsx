import { useCallback, useEffect, useMemo, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext.jsx';
import VaultEntryDetail from '../features/vault/components/VaultEntryDetail.jsx';
import VaultEntryForm from '../features/vault/components/VaultEntryForm.jsx';
import {
  createVaultEntry,
  deleteVaultEntry,
  getVaultEntry,
  listVaultEntries,
  updateVaultEntry,
} from '../features/vault/services/vaultApi.service.js';
import {
  decryptVaultEntry,
  encryptVaultEntry,
} from '../features/vault/services/vaultCrypto.service.js';
import '../styles/pages/vault.css';

function DashboardPage() {
  const location = useLocation();
  const { user, vaultKey, lockVault, logout } = useAuth();
  const vaultJustInitialized = Boolean(location.state?.vaultJustInitialized);

  const [entries, setEntries] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [mode, setMode] = useState('list'); // 'list' | 'create' | 'view' | 'edit'
  const [selectedEntry, setSelectedEntry] = useState(null);

  const loadEntries = useCallback(async () => {
    if (!vaultKey) {
      setEntries([]);
      setLoading(false);
      return;
    }

    setLoading(true);
    setError('');
    try {
      const response = await listVaultEntries({ page: 1, limit: 100 });
      const decrypted = [];
      let failedCount = 0;

      for (const record of response.entries || []) {
        try {
          const data = await decryptVaultEntry(record, vaultKey);
          decrypted.push({
            id: record.id,
            cryptoVersion: record.cryptoVersion,
            createdAt: record.createdAt,
            updatedAt: record.updatedAt,
            ...data,
          });
        } catch {
          failedCount += 1;
        }
      }

      setEntries(decrypted);
      if (failedCount > 0) {
        setError(
          `${failedCount} encrypted record(s) failed authentication and could not be decrypted.`,
        );
      }
    } catch (err) {
      setError(
        err?.response?.data?.error?.message ||
          err?.message ||
          'Unable to load encrypted vault entries.',
      );
    } finally {
      setLoading(false);
    }
  }, [vaultKey]);

  useEffect(() => {
    loadEntries();
  }, [loadEntries]);

  const filteredEntries = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!query) return entries;
    return entries.filter((entry) => entry.title.toLowerCase().includes(query));
  }, [entries, searchQuery]);

  const handleLock = () => {
    // Clear all decrypted entries and sensitive UI state before dropping VEK reference.
    setEntries([]);
    setSelectedEntry(null);
    setSearchQuery('');
    setMode('list');
    lockVault();
  };

  const handleLogout = async () => {
    setEntries([]);
    setSelectedEntry(null);
    setSearchQuery('');
    setMode('list');
    await logout();
  };

  const handleCreate = async (entryData) => {
    const encryptedPayload = await encryptVaultEntry(entryData, vaultKey);
    await createVaultEntry(encryptedPayload);
    setMode('list');
    await loadEntries();
  };

  const handleView = async (entrySummary) => {
    setError('');
    try {
      const record = await getVaultEntry(entrySummary.id);
      const decrypted = await decryptVaultEntry(record, vaultKey);
      setSelectedEntry({
        id: record.id,
        cryptoVersion: record.cryptoVersion,
        createdAt: record.createdAt,
        updatedAt: record.updatedAt,
        ...decrypted,
      });
      setMode('view');
    } catch (err) {
      setError(
        err?.response?.data?.error?.message ||
          err?.message ||
          'Unable to retrieve and decrypt this entry.',
      );
    }
  };

  const handleUpdate = async (entryData) => {
    const encryptedPayload = await encryptVaultEntry(entryData, vaultKey);
    const updatedRecord = await updateVaultEntry(selectedEntry.id, encryptedPayload);
    const decrypted = await decryptVaultEntry(updatedRecord, vaultKey);
    setSelectedEntry({
      id: updatedRecord.id,
      cryptoVersion: updatedRecord.cryptoVersion,
      createdAt: updatedRecord.createdAt,
      updatedAt: updatedRecord.updatedAt,
      ...decrypted,
    });
    setMode('view');
    await loadEntries();
  };

  const handleDelete = async (entryId) => {
    setError('');
    try {
      await deleteVaultEntry(entryId);
      setSelectedEntry(null);
      setMode('list');
      await loadEntries();
    } catch (err) {
      setError(
        err?.response?.data?.error?.message ||
          err?.message ||
          'Unable to delete vault entry.',
      );
    }
  };

  return (
    <section className="vault-dashboard">
      <div className="vault-dashboard__header">
        <div>
          <span className="security-card__eyebrow">Milestone 2.4 · Zero-Knowledge Vault</span>
          <h1 className="security-card__title">
            {user?.displayName ? `${user.displayName}'s Vault` : 'Your Vault'}
          </h1>
          <p className="security-card__subtitle">
            Entries are encrypted and decrypted locally in your browser using AES-256-GCM.
          </p>
        </div>

        <div className="vault-actions">
          <button
            type="button"
            className="btn"
            onClick={() => {
              setSelectedEntry(null);
              setMode('create');
            }}
          >
            + Add Entry
          </button>
          <button type="button" className="btn btn--secondary" onClick={handleLock}>
            Lock Vault
          </button>
          <button type="button" className="btn btn--secondary" onClick={handleLogout}>
            Sign Out
          </button>
        </div>
      </div>

      {vaultJustInitialized && (
        <div className="alert alert--success" role="status">
          Vault initialized and unlocked successfully.
        </div>
      )}

      {error && (
        <div className="alert alert--error" role="alert">
          {error}
        </div>
      )}

      <div className="vault-dashboard__grid">
        <div className="vault-panel">
          <div className="form-field" style={{ marginBottom: 'var(--space-4)' }}>
            <input
              type="search"
              className="form-input"
              placeholder="Search entries by title…"
              aria-label="Search entries by title"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>

          {loading ? (
            <p className="vault-empty">Decrypting vault entries…</p>
          ) : filteredEntries.length === 0 ? (
            <div className="vault-empty">
              <p>
                {entries.length === 0
                  ? 'Your vault is empty. Add your first encrypted password entry.'
                  : 'No entries match your search.'}
              </p>
            </div>
          ) : (
            <ul className="vault-entry-list">
              {filteredEntries.map((entry) => (
                <li key={entry.id}>
                  <button
                    type="button"
                    className={`vault-entry-item ${
                      selectedEntry?.id === entry.id && (mode === 'view' || mode === 'edit')
                        ? 'vault-entry-item--active'
                        : ''
                    }`}
                    onClick={() => handleView(entry)}
                  >
                    <span className="vault-entry-title">{entry.title}</span>
                    {entry.website && (
                      <span className="vault-entry-meta">{entry.website}</span>
                    )}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="vault-panel">
          {mode === 'create' && (
            <VaultEntryForm
              mode="create"
              onSubmit={handleCreate}
              onCancel={() => setMode('list')}
            />
          )}

          {mode === 'edit' && selectedEntry && (
            <VaultEntryForm
              mode="edit"
              initialValues={selectedEntry}
              onSubmit={handleUpdate}
              onCancel={() => setMode('view')}
            />
          )}

          {mode === 'view' && selectedEntry && (
            <VaultEntryDetail
              entry={selectedEntry}
              onEdit={() => setMode('edit')}
              onDelete={handleDelete}
              onClose={() => {
                setSelectedEntry(null);
                setMode('list');
              }}
            />
          )}

          {mode === 'list' && (
            <div className="vault-empty">
              <p>Select an entry to decrypt and view it, or click &ldquo;+ Add Entry&rdquo;.</p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

export default DashboardPage;
