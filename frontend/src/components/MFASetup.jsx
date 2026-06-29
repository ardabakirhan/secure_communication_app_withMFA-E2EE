import { useState } from 'react';
import { Container, Row, Col, Card, Form, Button, Alert } from 'react-bootstrap';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { zodResolver } from '@hookform/resolvers/zod';
import AuthAPI from '../services/AuthAPI';

// Validation schema
const mfaVerificationSchema = z.object({
  token: z
    .string()
    .min(6, 'Token must be 6 digits')
    .max(6, 'Token must be 6 digits')
    .regex(/^\d+$/, 'Token must contain only digits')
});

const MFASetup = ({ onMFAEnabled, onCancel, secret, qrCode, backupCodes }) => {
  const [isVerifying, setIsVerifying] = useState(false);
  const [error, setError] = useState(null);
  const [showBackupCodes, setShowBackupCodes] = useState(false);
  const [copiedCode, setCopiedCode] = useState(false);

  const { register, handleSubmit, formState: { errors } } = useForm({
    resolver: zodResolver(mfaVerificationSchema)
  });

  const onSubmit = async (data) => {
    setIsVerifying(true);
    setError(null);

    try {

      await AuthAPI.verifyMFASetup(secret, data.token, backupCodes);

      if (onMFAEnabled) {
        onMFAEnabled();
      }
    } catch (err) {
      const errorMessage = err.response?.data?.error || 'MFA verification failed';
      setError(errorMessage);
      console.error('[MFASetup] Error:', errorMessage);
    } finally {
      setIsVerifying(false);
    }
  };

  const copyBackupCode = (code) => {
    navigator.clipboard.writeText(code);
    setCopiedCode(true);
    setTimeout(() => setCopiedCode(false), 2000);
  };

  return (
    <Container className="mt-5">
      <Row className="justify-content-center">
        <Col md={6}>
          <Card className="shadow-sm">
            <Card.Header className="bg-primary text-white">
              <h4 className="mb-0">🔐 Multi-Factor Authentication Setup</h4>
            </Card.Header>

            <Card.Body>
              {error && <Alert variant="danger">{error}</Alert>}

              {/* Step 1: QR Code */}
              <div className="mb-4">
                <h5>Step 1: Scan QR Code</h5>
                <p className="text-muted">
                  Use an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, etc)
                </p>
                {qrCode && (
                  <div className="text-center mb-3">
                    <img src={qrCode} alt="QR Code" style={{ width: '200px', height: '200px' }} />
                  </div>
                )}
              </div>

              {/* Step 2: Manual Entry */}
              <div className="mb-4 p-3 bg-light rounded">
                <h5>Or enter manually:</h5>
                <code className="d-block p-2 bg-white border rounded">{secret}</code>
              </div>

              {/* Step 3: Verify Token */}
              <div className="mb-4">
                <h5>Step 2: Verify Token</h5>
                <Form onSubmit={handleSubmit(onSubmit)}>
                  <Form.Group className="mb-3">
                    <Form.Label>6-Digit Code</Form.Label>
                    <Form.Control
                      type="text"
                      placeholder="000000"
                      {...register('token')}
                      isInvalid={!!errors.token}
                      maxLength="6"
                    />
                    <Form.Control.Feedback type="invalid">
                      {errors.token?.message}
                    </Form.Control.Feedback>
                  </Form.Group>

                  <div className="d-flex gap-2">
                    <Button
                      variant="primary"
                      type="submit"
                      disabled={isVerifying}
                      className="flex-grow-1"
                    >
                      {isVerifying ? '⏳ Verifying...' : '✓ Verify & Enable MFA'}
                    </Button>
                    <Button variant="outline-secondary" onClick={onCancel}>
                      Cancel
                    </Button>
                  </div>
                </Form>
              </div>

              {/* Backup Codes */}
              <div className="mb-4">
                <h5>Step 3: Save Backup Codes</h5>
                <p className="text-muted">
                  Save these codes in a safe place. You can use them to access your account if you lose your authenticator device.
                </p>

                <Button
                  variant="outline-secondary"
                  size="sm"
                  onClick={() => setShowBackupCodes(!showBackupCodes)}
                  className="mb-3"
                >
                  {showBackupCodes ? '🙈 Hide Codes' : '👁️ Show Codes'}
                </Button>

                {showBackupCodes && (
                  <div className="p-3 bg-light border rounded">
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                      {backupCodes.map((code, index) => (
                        <div
                          key={index}
                          className="p-2 bg-white border rounded d-flex justify-content-between align-items-center"
                          style={{ cursor: 'pointer' }}
                          onClick={() => copyBackupCode(code)}
                        >
                          <code>{code}</code>
                          <small className="text-muted">📋</small>
                        </div>
                      ))}
                    </div>
                    {copiedCode && <small className="text-success mt-2">✓ Copied!</small>}
                  </div>
                )}
              </div>

              <Alert variant="info">
                <strong>💡 Tip:</strong> After enabling MFA, you'll need to enter a code from your authenticator app each time you log in.
              </Alert>
            </Card.Body>
          </Card>
        </Col>
      </Row>
    </Container>
  );
};

export default MFASetup;
