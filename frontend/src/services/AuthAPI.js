import axios from 'axios';

const API_BASE_URL = 'http://localhost:5000/api';

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json'
  }
});

// Add token to requests
apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem('authToken');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Handle token expiration
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && error.response?.data?.code === 'TOKEN_EXPIRED') {
      localStorage.removeItem('authToken');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

class AuthAPI {
  /**
   * Register a new user
   */
  static async register(email, password, firstName, lastName) {
    const response = await apiClient.post('/auth/register', {
      email,
      password,
      firstName,
      lastName
    });
    return response.data;
  }

  /**
   * Login with email and password
   */
  static async login(email, password, e2eePublicKey = null) {
    const response = await apiClient.post('/auth/login', { email, password, e2eePublicKey });
    return response.data;
  }

  /**
   * Get MFA setup options
   */
  static async setupMFA() {
    const response = await apiClient.post('/auth/mfa/setup');
    return response.data;
  }

  /**
   * Verify TOTP and enable MFA
   */
  static async verifyMFASetup(secret, token, backupCodes) {
    const response = await apiClient.post('/auth/mfa/verify-setup', {
      secret,
      token,
      backupCodes
    });
    return response.data;
  }

  /**
   * Verify TOTP during login
   */
  static async verifyMFA(mfaToken, token) {
    const response = await apiClient.post('/auth/mfa/verify', {
      mfaToken,
      token
    });
    return response.data;
  }

  /**
   * Get WebAuthn registration options
   */
  static async getBiometricRegistrationOptions() {
    const response = await apiClient.post('/auth/biometric/register-options');
    return response.data;
  }

  /**
   * Verify WebAuthn registration
   */
  static async verifyBiometricRegistration(response) {
    const apiResponse = await apiClient.post('/auth/biometric/register-verify', {
      response
    });
    return apiResponse.data;
  }

  /**
   * Get WebAuthn authentication options
   */
  static async getBiometricAuthenticationOptions(email) {
    const response = await apiClient.post('/auth/biometric/authenticate-options', {
      identifier: email
    });
    return response.data;
  }

  /**
   * Verify WebAuthn authentication
   */
  static async verifyBiometricAuthentication(response, email, e2eePublicKey = null) {
    const apiResponse = await apiClient.post('/auth/biometric/authenticate-verify', {
      response,
      email,
      e2eePublicKey
    });
    return apiResponse.data;
  }

  static async getE2EEChallenge(email) {
    const response = await apiClient.post('/auth/biometric/e2ee-challenge', { email });
    return response.data;
  }

  static async verifyE2EEAuth(email, publicKey, signature) {
    const response = await apiClient.post('/auth/biometric/e2ee-verify', { email, publicKey, signature });
    return response.data;
  }

  /**
   * Update E2EE public key (for auto-generated keys)
   */
  static async updateE2EEPublicKey(publicKeyBase64) {
    const response = await apiClient.post('/auth/e2ee/update-public-key', {
      publicKeyBase64
    });
    return response.data;
  }
}

export default AuthAPI;
