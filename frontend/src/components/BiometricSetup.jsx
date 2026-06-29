import { useState, useEffect } from 'react';
import { Container, Row, Col, Card, Button, Alert, Spinner } from 'react-bootstrap';
import WebAuthnHelper from '../services/WebAuthnHelper';

const BiometricSetup = ({ onSetupBiometric, onBiometricEnabled, onCancel }) => {
  const [isSupported, setIsSupported] = useState(false);
  const [isPlatformAvailable, setIsPlatformAvailable] = useState(false);
  const [isRegistering, setIsRegistering] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(false);

  useEffect(() => {
    checkWebAuthnSupport();
  }, []);

  const checkWebAuthnSupport = async () => {
    const supported = WebAuthnHelper.isWebAuthnSupported();
    setIsSupported(supported);

    if (supported) {
      const platformAvailable = await WebAuthnHelper.isPlatformAuthenticatorAvailable();
      setIsPlatformAvailable(platformAvailable);
    }
  };

  const handleRegisterBiometric = async () => {
    setIsRegistering(true);
    setError(null);

    try {

      const response = await onSetupBiometric();

      setSuccess(true);

      setTimeout(() => {
        if (onBiometricEnabled) {
          onBiometricEnabled(response);
        }
      }, 1500);
    } catch (err) {
      const errorMessage = err.message || 'Biometric setup failed';
      setError(errorMessage);
      console.error('[BiometricSetup] Error:', errorMessage);
    } finally {
      setIsRegistering(false);
    }
  };

  if (!isSupported) {
    return (
      <Container className="mt-5">
        <Row className="justify-content-center">
          <Col md={6}>
            <Card className="shadow-sm border-warning">
              <Card.Header className="bg-warning text-dark">
                <h4 className="mb-0">⚠️ WebAuthn Not Supported</h4>
              </Card.Header>
              <Card.Body>
                <Alert variant="warning">
                  Your browser doesn't support WebAuthn/Passkeys. Biometric authentication is not available.
                </Alert>
                <Button variant="outline-secondary" onClick={onCancel}>
                  Back
                </Button>
              </Card.Body>
            </Card>
          </Col>
        </Row>
      </Container>
    );
  }

  return (
    <Container className="mt-5">
      <Row className="justify-content-center">
        <Col md={6}>
          <Card className="shadow-sm">
            <Card.Header className="bg-success text-white">
              <h4 className="mb-0">🔐 Biometric Authentication Setup</h4>
            </Card.Header>

            <Card.Body>
              {error && <Alert variant="danger">{error}</Alert>}

              {success && (
                <Alert variant="success">
                  ✓ Biometric authentication has been successfully enabled!
                </Alert>
              )}

              <div className="mb-4">
                <h5>About Biometric Authentication</h5>
                <p className="text-muted">
                  Use your device's built-in biometric capabilities (Face ID, fingerprint, Windows Hello, etc.) for fast and secure login.
                </p>
              </div>

              <div className="mb-4">
                <h6>Device Support:</h6>
                {isPlatformAvailable ? (
                  <Alert variant="success" className="mb-3">
                    ✓ Your device supports biometric authentication
                  </Alert>
                ) : (
                  <Alert variant="warning" className="mb-3">
                    ⚠️ Your device may not support biometric authentication
                  </Alert>
                )}
              </div>

              <div className="mb-4">
                <h6>Benefits:</h6>
                <ul>
                  <li>Fast and easy login</li>
                  <li>No need to remember passwords</li>
                  <li>More secure than traditional passwords</li>
                  <li>Works on most modern devices</li>
                </ul>
              </div>

              <div className="mb-4">
                <h6>How it works:</h6>
                <ol>
                  <li>Click "Setup Biometric" below</li>
                  <li>Your browser will prompt for biometric verification</li>
                  <li>Authenticate using your device's biometric method</li>
                  <li>Your biometric data is never sent to our servers</li>
                </ol>
              </div>

              <div className="d-flex gap-2">
                <Button
                  variant="success"
                  onClick={handleRegisterBiometric}
                  disabled={isRegistering || success}
                  className="flex-grow-1"
                >
                  {isRegistering && <Spinner as="span" animation="border" size="sm" className="me-2" />}
                  {isRegistering ? 'Setting up...' : success ? '✓ Enabled' : '🔐 Setup Biometric'}
                </Button>
                <Button
                  variant="outline-secondary"
                  onClick={onCancel}
                  disabled={isRegistering || success}
                >
                  Skip
                </Button>
              </div>

              <Alert variant="info" className="mt-4">
                <strong>🔒 Privacy & Security:</strong> Your biometric data is processed locally on your device. We only store a cryptographic reference to enable authentication, never the raw biometric data.
              </Alert>
            </Card.Body>
          </Card>
        </Col>
      </Row>
    </Container>
  );
};

export default BiometricSetup;
