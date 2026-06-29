import { useState } from 'react';
import { Container, Row, Col, Card, Form, Button, Alert, ProgressBar } from 'react-bootstrap';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { zodResolver } from '@hookform/resolvers/zod';

// Validation schema
const registerSchema = z.object({
  firstName: z.string().min(1, 'First name is required'),
  lastName: z.string().min(1, 'Last name is required'),
  email: z.string().email('Invalid email address'),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters')
    .regex(/[A-Z]/, 'Password must contain at least one uppercase letter')
    .regex(/[a-z]/, 'Password must contain at least one lowercase letter')
    .regex(/[0-9]/, 'Password must contain at least one number'),
  confirmPassword: z.string()
}).refine((data) => data.password === data.confirmPassword, {
  message: "Passwords don't match",
  path: ["confirmPassword"],
});

const Register = ({ onRegister, isLoading, error, onRegisterSuccess, onNavigateToLogin }) => {
  const [step, setStep] = useState(1);
  const [registerError, setRegisterError] = useState(null);

  const {
    register,
    handleSubmit,
    formState: { errors, isValid }
  } = useForm({
    resolver: zodResolver(registerSchema),
    mode: 'onChange'
  });

  const onSubmit = async (data) => {
    setRegisterError(null);

    try {

      const result = await onRegister(
        data.email,
        data.password,
        data.firstName,
        data.lastName
      );

      // Show success message and redirect
      setStep(2);

      setTimeout(() => {
        if (onRegisterSuccess) {
          onRegisterSuccess(result.user);
        }
      }, 2000);
    } catch (err) {
      const errorMessage = err.response?.data?.error || 'Registration failed';
      setRegisterError(errorMessage);
      console.error('[Register] Error:', errorMessage);
    }
  };

  // Success screen
  if (step === 2) {
    return (
      <Container className="mt-5">
        <Row className="justify-content-center">
          <Col md={6}>
            <Card className="shadow-sm border-success">
              <Card.Header className="bg-success text-white">
                <h4 className="mb-0">✓ Registration Successful!</h4>
              </Card.Header>

              <Card.Body className="text-center">
                <div className="mb-4" style={{ fontSize: '48px' }}>
                  🎉
                </div>

                <Alert variant="success">
                  Your account has been created successfully!
                </Alert>

                <p className="mb-4">
                  Next, you can set up additional security features like:
                </p>

                <ul className="list-unstyled mb-4 text-start">
                  <li>✓ Multi-Factor Authentication (TOTP)</li>
                  <li>✓ Biometric Login (Face ID, Fingerprint)</li>
                  <li>✓ End-to-End Encryption</li>
                </ul>

                <Button
                  variant="primary"
                  size="lg"
                  className="w-100"
                  onClick={() => onNavigateToLogin && onNavigateToLogin()}
                >
                  Go to Dashboard
                </Button>
              </Card.Body>
            </Card>
          </Col>
        </Row>
      </Container>
    );
  }

  // Registration form
  return (
    <Container className="mt-5">
      <Row className="justify-content-center">
        <Col md={6}>
          <Card className="shadow-sm">
            <Card.Header className="bg-primary text-white">
              <h4 className="mb-0">📝 Create Account</h4>
            </Card.Header>

            <Card.Body>
              {registerError && <Alert variant="danger">{registerError}</Alert>}
              {error && <Alert variant="danger">{error}</Alert>}

              <ProgressBar now={50} className="mb-4" label="Step 1: Account Info" />

              <Form onSubmit={handleSubmit(onSubmit)}>
                <Row>
                  <Col md={6}>
                    <Form.Group className="mb-3">
                      <Form.Label>First Name</Form.Label>
                      <Form.Control
                        type="text"
                        placeholder="John"
                        {...register('firstName')}
                        isInvalid={!!errors.firstName}
                      />
                      <Form.Control.Feedback type="invalid">
                        {errors.firstName?.message}
                      </Form.Control.Feedback>
                    </Form.Group>
                  </Col>

                  <Col md={6}>
                    <Form.Group className="mb-3">
                      <Form.Label>Last Name</Form.Label>
                      <Form.Control
                        type="text"
                        placeholder="Doe"
                        {...register('lastName')}
                        isInvalid={!!errors.lastName}
                      />
                      <Form.Control.Feedback type="invalid">
                        {errors.lastName?.message}
                      </Form.Control.Feedback>
                    </Form.Group>
                  </Col>
                </Row>

                <Form.Group className="mb-3">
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

                <Form.Group className="mb-3">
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
                  <Form.Text className="d-block mt-2">
                    Password must contain: uppercase, lowercase, and numbers (min. 8 characters)
                  </Form.Text>
                </Form.Group>

                <Form.Group className="mb-4">
                  <Form.Label>Confirm Password</Form.Label>
                  <Form.Control
                    type="password"
                    placeholder="••••••••"
                    {...register('confirmPassword')}
                    isInvalid={!!errors.confirmPassword}
                  />
                  <Form.Control.Feedback type="invalid">
                    {errors.confirmPassword?.message}
                  </Form.Control.Feedback>
                </Form.Group>

                <Button
                  variant="primary"
                  type="submit"
                  className="w-100 mb-3"
                  disabled={isLoading || !isValid}
                >
                  {isLoading ? '⏳ Creating Account...' : '🚀 Create Account'}
                </Button>
              </Form>

              <hr />

              <div className="text-center">
                <p className="text-muted mb-0">
                  Already have an account?{' '}
                  <Button
                    variant="link"
                    className="p-0"
                    onClick={onNavigateToLogin}
                  >
                    Login here
                  </Button>
                </p>
              </div>
            </Card.Body>
          </Card>

          <Alert variant="info" className="mt-4">
            <strong>🔒 Security:</strong> Your password is hashed on the server and never stored in plaintext. After registration, you can optionally enable MFA and biometric authentication.
          </Alert>
        </Col>
      </Row>
    </Container>
  );
};

export default Register;
