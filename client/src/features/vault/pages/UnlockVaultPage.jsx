import { useNavigate } from 'react-router-dom';
import UnlockVault from '../components/UnlockVault.jsx';
import '../../../styles/pages/vault.css';

function UnlockVaultPage() {
  const navigate = useNavigate();

  return (
    <section className="vault-page">
      <UnlockVault onUnlocked={() => navigate('/dashboard', { replace: true })} />
    </section>
  );
}

export default UnlockVaultPage;
