import { useState } from 'react';
import { Container, Row, Col, Card, Form, Button, Alert, Nav, Tab, Toast, ToastContainer } from 'react-bootstrap';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { zodResolver } from '@hookform/resolvers/zod';
import WebAuthnHelper from '../services/WebAuthnHelper';

// Validation schema
const loginSchema = z.object({
  email: z.string().email('Invalid email address'),
  password: z.string().min(1, 'Password is required')
});

const mfaSchema = z.object({
  totpToken: z
    .string()
    .min(6, 'Token must be 6 digits')
    .max(6, 'Token must be 6 digits')
    .regex(/^\d+$/, 'Token must contain only digits')
});

const Login = ({
  onLogin,
  onVerifyMFA,
  onBiometricLogin,
  isLoading,
  error,
  mfaRequired,
  onLoginSuccess,
  onNavigateToRegister
}) => {
  const [activeTab, setActiveTab] = useState('password');
  const [biometricError, setBiometricError] = useState(null);
  const [showEmailToast, setShowEmailToast] = useState(false);

  const {
    register,
    handleSubmit,
    formState: { errors },
    getValues
  } = useForm({
    resolver: zodResolver(loginSchema)
  });

  const {
    register: registerMFA,
    handleSubmit: handleMFASubmit,
    formState: { errors: mfaErrors }
  } = useForm({
    resolver: zodResolver(mfaSchema)
  });

  const onPasswordLogin = async (data) => {
    try {
      const result = await onLogin(data.email, data.password);

      if (result.mfaRequired) {
        setActiveTab('mfa');
        return;
      }

      if (onLoginSuccess) {
        onLoginSuccess(result.user);
      }
    } catch (err) {
      console.error('[Login] Error:', err.message);
    }
  };

  const onMFAVerify = async (data) => {
    try {
      const result = await onVerifyMFA(data.totpToken);

      if (onLoginSuccess) {
        onLoginSuccess(result.user);
      }
    } catch (err) {
      console.error('[Login MFA] Error:', err.message);
    }
  };

  const handleBiometricLoginClick = async () => {
    setBiometricError(null);
    setShowEmailToast(false);

    try {
      // Get identifier from the email input field
      const email = getValues('email')?.trim();
      if (!email) {
        setShowEmailToast(true);
        return;
      }

      const result = await onBiometricLogin(email);

      if (onLoginSuccess) {
        onLoginSuccess(result.user);
      }
    } catch (err) {
      setBiometricError(err.message || 'Biometric authentication failed');
      console.error('[Biometric Login] Error:', err.message);
    }
  };

  const isBiometricSupported = WebAuthnHelper.isWebAuthnSupported();

  // Show MFA verification screen
  if (mfaRequired) {
    return (
      <Container className="mt-5">
        <Row className="justify-content-center">
          <Col md={6}>
            <Card className="shadow-sm">
              <Card.Header className="bg-primary text-white">
                <h4 className="mb-0">🔐 Multi-Factor Authentication</h4>
              </Card.Header>

              <Card.Body>
                {error && <Alert variant="danger">{error}</Alert>}

                <p className="text-muted mb-4">
                  Enter the 6-digit code from your authenticator app
                </p>

                <Form onSubmit={handleMFASubmit(onMFAVerify)}>
                  <Form.Group className="mb-3">
                    <Form.Label>Authenticator Code</Form.Label>
                    <Form.Control
                      type="text"
                      placeholder="000000"
                      {...registerMFA('totpToken')}
                      isInvalid={!!mfaErrors.totpToken}
                      maxLength="6"
                      autoFocus
                    />
                    <Form.Control.Feedback type="invalid">
                      {mfaErrors.totpToken?.message}
                    </Form.Control.Feedback>
                  </Form.Group>

                  <Button
                    variant="primary"
                    type="submit"
                    className="w-100"
                    disabled={isLoading}
                  >
                    {isLoading ? '⏳ Verifying...' : '✓ Verify'}
                  </Button>
                </Form>

                <hr />

                <p className="text-muted small">
                  Don't have access to your authenticator? You can use one of your backup codes instead.
                </p>
              </Card.Body>
            </Card>
          </Col>
        </Row>
      </Container>
    );
  }

  return (
    <Container className="mt-5">
      <ToastContainer position="top-center" className="p-3">
        <Toast bg="warning" onClose={() => setShowEmailToast(false)} show={showEmailToast} delay={2500} autohide>
          <Toast.Body>Please enter your email to use biometric login</Toast.Body>
        </Toast>
      </ToastContainer>
      <Row className="justify-content-center">
        <Col md={6}>
          <Card className="shadow-sm">
            <Card.Header className="bg-primary text-white">
              <h4 className="mb-0">🔐 Login to Thesis App</h4>
            </Card.Header>

            <Card.Body>
              {error && <Alert variant="danger">{error}</Alert>}

              <Tab.Container activeKey={activeTab} onSelect={(tab) => setActiveTab(tab)}>
                <Nav variant="pills" className="mb-3 nav-justified">
                  <Nav.Item>
                    <Nav.Link eventKey="password">
                      🔑 Password
                    </Nav.Link>
                  </Nav.Item>
                  {isBiometricSupported && (
                    <Nav.Item>
                      <Nav.Link eventKey="biometric">
                        👆 Biometric
                      </Nav.Link>
                    </Nav.Item>
                  )}
                </Nav>

                <Form onSubmit={handleSubmit(onPasswordLogin)} className="login-stack">
                  <Form.Group>
                    <Form.Label>Email Address</Form.Label>
                    <Form.Control
                      type="email"
                      placeholder="your@email.com"
                      {...register('email')}
                      isInvalid={!!errors.email}
                    />
                    <Form.Control.Feedback type="invalid">
                      {errors.email?.message}
                    </Form.Control.Feedback>
                  </Form.Group>

                  {activeTab === 'password' && (
                    <Form.Group>
                      <Form.Label>Password</Form.Label>
                      <Form.Control
                        type="password"
                        placeholder="••••••••"
                        {...register('password')}
                        isInvalid={!!errors.password}
                      />
                      <Form.Control.Feedback type="invalid">
                        {errors.password?.message}
                      </Form.Control.Feedback>
                    </Form.Group>
                  )}

                  <Tab.Content>
                    {isBiometricSupported && (
                      <Tab.Pane eventKey="biometric">
                        {biometricError && <Alert variant="danger">{biometricError}</Alert>}
                        <p className="text-muted mb-0">
                          Use your device's biometric authentication (Face ID, fingerprint, Windows Hello, etc.)
                        </p>
                      </Tab.Pane>
                    )}
                  </Tab.Content>

                  <Button
                    variant="primary"
                    type={activeTab === 'password' ? 'submit' : 'button'}
                    className="w-100"
                    size="lg"
                    disabled={isLoading}
                    onClick={activeTab === 'biometric' ? handleBiometricLoginClick : undefined}
                  >
                    {activeTab === 'password'
                      ? (isLoading ? '⏳ Signing in...' : 'Sign In with Password')
                      : (isLoading ? '⏳ Authenticating...' : 'Sign In with Biometric')}
                  </Button>
                </Form>
              </Tab.Container>

              <hr />

              <div className="text-center">
                <p className="text-muted mb-0">
                  Don't have an account?{' '}
                  <Button
                    variant="link"
                    className="p-0"
                    onClick={onNavigateToRegister}
                  >
                    Register here
                  </Button>
                </p>
              </div>
            </Card.Body>
          </Card>

          <Alert variant="info" className="mt-4">
            <strong>🔒 Privacy:</strong> Biometric data is processed locally on your device and never sent to our servers.
          </Alert>

          <p className="text-center small mt-3 mb-0" style={{ color: 'rgba(255, 255, 255, 0.75)' }}>
            🎓 This application was developed by <strong>Arda İlker Bakırhan</strong> as a Bachelor's thesis project
            at <strong>The John Paul II Catholic University of Lublin (KUL)</strong> —
            <em> "Secure Internet Communication with Multi-Factor Authentication and End-to-End Encryption"</em>, Lublin 2026.
          </p>
        </Col>
      </Row>
    </Container>
  );
};

export default Login;
