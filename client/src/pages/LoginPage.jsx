import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext.jsx';
import '../styles/pages/vault.css';

function LoginPage() {
  const navigate = useNavigate();
  const { login } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError('');
    setSubmitting(true);

    try {
      const { vaultInitialized } = await login({ email, password });
      setPassword('');
      navigate(vaultInitialized ? '/vault/unlock' : '/vault/initialize', { replace: true });
    } catch (err) {
      setError(
        err?.response?.data?.error?.message ||
          'Login failed. Please check your credentials and try again.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="auth-page">
      <div className="security-card">
        <div className="security-card__header">
          <span className="security-card__eyebrow">Account Authentication</span>
          <h1 className="security-card__title">Sign in to Umbra</h1>
          <p className="security-card__subtitle">
            Use your account email and login password (separate from your vault master
            password).
          </p>
        </div>

        {error && (
          <div className="alert alert--error" role="alert">
            {error}
          </div>
        )}

        <form className="form-stack" onSubmit={handleSubmit}>
          <div className="form-field">
            <label className="form-label" htmlFor="login-email">
              Email
            </label>
            <input
              id="login-email"
              type="email"
              className="form-input"
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              disabled={submitting}
              required
            />
          </div>

          <div className="form-field">
            <label className="form-label" htmlFor="login-password">
              Account Password
            </label>
            <input
              id="login-password"
              type="password"
              className="form-input"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={submitting}
              required
            />
          </div>

          <button type="submit" className="btn btn--full" disabled={submitting}>
            {submitting ? 'Signing in…' : 'Sign In'}
          </button>
        </form>

        <div className="security-card__footer">
          Don&apos;t have an account?{' '}
          <Link className="security-card__link" to="/register">
            Create one
          </Link>
        </div>
      </div>
    </section>
  );
}

export default LoginPage;
