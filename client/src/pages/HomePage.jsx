import { useCallback, useEffect, useState } from 'react';
import apiClient from '../api/client.js';
import '../styles/pages/home.css';

function HomePage() {
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const checkHealth = useCallback(async () => {
    setLoading(true);
    setError('');

    try {
      const response = await apiClient.get('/health');
      setHealth(response.data);
    } catch (err) {
      setHealth(err.response?.data || null);
      setError(
        err.response?.data?.error?.message ||
          err.message ||
          'Unable to reach the backend API.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    checkHealth();
  }, [checkHealth]);

  const badgeClass = loading
    ? 'badge badge--loading'
    : health?.status === 'ok'
      ? 'badge badge--ok'
      : 'badge badge--error';

  const badgeLabel = loading
    ? 'Checking'
    : health?.status === 'ok'
      ? 'Healthy'
      : 'Unavailable';

  return (
    <section className="home">
      <div className="home__hero">
        <h1 className="home__title">Project Foundation Ready</h1>
        <p className="home__subtitle">
          UMBRA&apos;s separated React frontend and Express backend are running.
          Authentication and client-side encryption will be added in upcoming
          milestones.
        </p>
      </div>

      <article className="status-card">
        <div className="status-card__header">
          <h2 className="status-card__title">Backend Health Check</h2>
          <span className={badgeClass}>{badgeLabel}</span>
        </div>

        {error && <div className="status-card__error">{error}</div>}

        <div className="status-card__grid">
          <div className="status-card__item">
            <span className="status-card__label">Service</span>
            <span className="status-card__value">{health?.service || '—'}</span>
          </div>
          <div className="status-card__item">
            <span className="status-card__label">API Version</span>
            <span className="status-card__value">{health?.version || '—'}</span>
          </div>
          <div className="status-card__item">
            <span className="status-card__label">Database</span>
            <span className="status-card__value">{health?.database || '—'}</span>
          </div>
          <div className="status-card__item">
            <span className="status-card__label">Uptime</span>
            <span className="status-card__value">
              {typeof health?.uptimeSeconds === 'number'
                ? `${health.uptimeSeconds}s`
                : '—'}
            </span>
          </div>
        </div>

        <div className="status-card__actions">
          <span className="status-card__hint">GET /api/v1/health</span>
          <button
            type="button"
            className="btn"
            onClick={checkHealth}
            disabled={loading}
          >
            {loading ? 'Checking…' : 'Refresh Status'}
          </button>
        </div>
      </article>
    </section>
  );
}

export default HomePage;
