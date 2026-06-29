import { useState, useEffect } from 'react';
import { Container, Spinner } from 'react-bootstrap';
import 'bootstrap/dist/css/bootstrap.min.css';
import useAuth from './hooks/useAuth';
import Login from './components/Login';
import Register from './components/Register';
import Dashboard from './components/Dashboard';
import MFASetup from './components/MFASetup';
import BiometricSetup from './components/BiometricSetup';
import AuthAPI from './services/AuthAPI';

function App() {
  const {
    user,
    isAuthenticated,
    logout,
    login,
    register,
    verifyMFA,
    authenticateWithBiometric,
    setupBiometric,
    isLoading,
    error,
    mfaRequired,
    markMFAEnabled,
    e2eeKeys,
    isE2eeSynced
  } = useAuth();
  const [currentPage, setCurrentPage] = useState('login');
  const [mfaSetupData, setMfaSetupData] = useState(null);
  const [isInitializing, setIsInitializing] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem('authToken');
    if (token && isAuthenticated) {
      // Only redirect to dashboard from auth pages — don't override mfa-setup / biometric-setup
      setCurrentPage(prev =>
        prev === 'login' || prev === 'register' ? 'dashboard' : prev
      );
    } else {
      setCurrentPage('login');
    }
    setIsInitializing(false);
  }, [isAuthenticated]);

  const handleLoginSuccess = () => {
    setCurrentPage('dashboard');
  };

  const handleRegisterSuccess = () => {
    setCurrentPage('dashboard');
  };

  const handlePasswordLogin = (email, password) => {
    return login(email, password);
  };

  const handleRegister = (email, password, firstName, lastName) => {
    return register(email, password, firstName, lastName);
  };

  const handleMFAVerify = (token) => {
    return verifyMFA(token);
  };

  const handleBiometricLogin = (email) => {
    return authenticateWithBiometric(email);
  };

  const handleMFASetup = async () => {
    try {
      const response = await AuthAPI.setupMFA();
      setMfaSetupData(response);
      setCurrentPage('mfa-setup');
    } catch (error) {
      console.error('[App] MFA setup error:', error.message);
    }
  };

  const handleMFAEnabled = () => {
    markMFAEnabled();
    setCurrentPage('dashboard');
    setMfaSetupData(null);
  };

  const handleBiometricSetupClick = () => {
    setCurrentPage('biometric-setup');
  };

  const handleBiometricEnabled = () => {
    setCurrentPage('dashboard');
  };

  const handleBiometricSetup = () => {
    return setupBiometric();
  };

  const handleLogout = () => {
    logout();
    setCurrentPage('login');
  };

  if (isInitializing) {
    return (
      <div className="d-flex justify-content-center align-items-center" style={{ minHeight: '100vh', background: '#1a1d21' }}>
        <Spinner animation="border" variant="primary" />
      </div>
    );
  }

  if ((currentPage === 'dashboard' || currentPage === 'mfa-setup' || currentPage === 'biometric-setup') && isAuthenticated) {
    return (
      <>
        {currentPage === 'dashboard' && (
          <Dashboard
            user={user}
            e2eeKeys={e2eeKeys}
            isE2eeSynced={isE2eeSynced}
            onLogout={handleLogout}
            onMFASetup={handleMFASetup}
            onBiometricSetup={handleBiometricSetupClick}
          />
        )}
        {currentPage === 'mfa-setup' && mfaSetupData && (
          <MFASetup
            secret={mfaSetupData.secret}
            qrCode={mfaSetupData.qrCode}
            backupCodes={mfaSetupData.backupCodes}
            onMFAEnabled={handleMFAEnabled}
            onCancel={() => setCurrentPage('dashboard')}
          />
        )}
        {currentPage === 'biometric-setup' && (
          <BiometricSetup
            onSetupBiometric={handleBiometricSetup}
            onBiometricEnabled={handleBiometricEnabled}
            onCancel={() => setCurrentPage('dashboard')}
          />
        )}
      </>
    );
  }

  return (
    <div style={{ minHeight: '100vh', background: '#1a1d21', margin: 0, padding: 0 }}>
      <nav className="navbar navbar-dark sticky-top" style={{ background: '#101925', borderBottom: '1px solid #202d3c' }}>
        <Container fluid className="px-3 d-flex justify-content-between align-items-center">
          <span className="navbar-brand mb-0 h1" style={{ fontSize: '1.1rem' }}>
            🔐 Thesis App - Enterprise Security
          </span>
          {isAuthenticated && (
            <span className="text-light small">
              Welcome, {user?.firstName}!
            </span>
          )}
        </Container>
      </nav>

      <main className="py-4">
        {currentPage === 'login' && !isAuthenticated && (
          <Login
            onLogin={handlePasswordLogin}
            onVerifyMFA={handleMFAVerify}
            onBiometricLogin={handleBiometricLogin}
            isLoading={isLoading}
            error={error}
            mfaRequired={mfaRequired}
            onLoginSuccess={handleLoginSuccess}
            onNavigateToRegister={() => setCurrentPage('register')}
          />
        )}

        {currentPage === 'register' && !isAuthenticated && (
          <Register
            onRegister={handleRegister}
            isLoading={isLoading}
            error={error}
            onRegisterSuccess={handleRegisterSuccess}
            onNavigateToLogin={() => setCurrentPage('login')}
          />
        )}
      </main>
    </div>
  );
}

export default App;
