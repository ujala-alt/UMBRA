import { useNavigate } from 'react-router-dom';
import { useAuth } from '../../../context/AuthContext.jsx';
import InitializeVault from '../components/InitializeVault.jsx';
import '../../../styles/pages/vault.css';

function InitializeVaultPage() {
  const navigate = useNavigate();
  const { markVaultInitialized } = useAuth();

  const handleInitialized = () => {
    markVaultInitialized();
    navigate('/dashboard', {
      replace: true,
      state: { vaultJustInitialized: true },
    });
  };

  return (
    <section className="vault-page">
      <InitializeVault onInitialized={handleInitialized} />
    </section>
  );
}

export default InitializeVaultPage;
