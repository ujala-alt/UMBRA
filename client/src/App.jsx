import { BrowserRouter } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext.jsx';
import AppRoutes from './routes/AppRoutes.jsx';

function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <div className="app-shell">
          <header className="app-header">
            <span className="app-header__brand">UMBRA</span>
            <span className="app-header__tag">Milestone 2.3 · Zero-Knowledge Vault</span>
          </header>

          <main className="app-main">
            <AppRoutes />
          </main>
        </div>
      </AuthProvider>
    </BrowserRouter>
  );
}

export default App;
