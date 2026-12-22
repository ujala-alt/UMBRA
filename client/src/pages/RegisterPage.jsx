import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext.jsx';
import '../styles/pages/vault.css';

function RegisterPage() {
  const navigate = useNavigate();
  const { register } = useAuth();
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError('');
    setSubmitting(true);

    try {
      await register({ email, displayName, password });
      setPassword('');
      navigate('/login', { replace: true });
    } catch (err) {
      setError(
        err?.response?.data?.error?.message ||
          'Registration failed. Please verify your details and try again.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="auth-page">
      <div className="security-card">
        <div className="security-card__header">
          <span className="security-card__eyebrow">Account Setup</span>
          <h1 className="security-card__title">Create your Umbra account</h1>
          <p className="security-card__subtitle">
            After signing in, you will create a separate master password to initialize
            your zero-knowledge vault.
          </p>
        </div>

        {error && (
          <div className="alert alert--error" role="alert">
            {error}
          </div>
        )}

        <form className="form-stack" onSubmit={handleSubmit}>
          <div className="form-field">
            <label className="form-label" htmlFor="register-name">
              Display Name
            </label>
            <input
              id="register-name"
              type="text"
              className="form-input"
              autoComplete="name"
              minLength={2}
              maxLength={60}
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              disabled={submitting}
              required
            />
          </div>

          <div className="form-field">
            <label className="form-label" htmlFor="register-email">
              Email
            </label>
            <input
              id="register-email"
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
            <label className="form-label" htmlFor="register-password">
              Account Password (minimum 10 characters)
            </label>
            <input
              id="register-password"
              type="password"
              className="form-input"
              autoComplete="new-password"
              minLength={10}
              maxLength={128}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={submitting}
              required
            />
          </div>

          <button type="submit" className="btn btn--full" disabled={submitting}>
            {submitting ? 'Creating account…' : 'Create Account'}
          </button>
        </form>

        <div className="security-card__footer">
          Already have an account?{' '}
          <Link className="security-card__link" to="/login">
            Sign in
          </Link>
        </div>
      </div>
    </section>
  );
}

export default RegisterPage;
