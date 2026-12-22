import { Link } from 'react-router-dom';
import '../styles/pages/home.css';

function NotFoundPage() {
  return (
    <section className="not-found">
      <div className="not-found__code">404</div>
      <p className="not-found__text">The page you requested does not exist.</p>
      <Link to="/" className="btn btn--secondary">
        Back to Home
      </Link>
    </section>
  );
}

export default NotFoundPage;
