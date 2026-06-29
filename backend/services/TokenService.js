const jwt = require('jsonwebtoken');

class TokenService {
  /**
   * Generate a JWT token for a user
   * @param {Object} user - User object
   * @param {Object} additionalPayload - Additional data to include in token
   * @returns {string} JWT token
   */
  static generateToken(user, additionalPayload = {}) {
    const payload = {
      userId: user.id,
      email: user.email,
      mfaEnabled: user.mfaEnabled,
      biometricEnabled: user.biometricEnabled,
      ...additionalPayload
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: process.env.JWT_EXPIRY || '24h',
      issuer: 'thesis-app',
      audience: 'thesis-app-users'
    });

    return token;
  }

  /**
   * Generate a short-lived token for MFA verification
   * @param {string} userId - User ID
   * @param {string} email - User email
   * @returns {string} MFA verification token
   */
  static generateMFAToken(userId, email) {
    const payload = {
      userId,
      email,
      type: 'mfa_verification',
      iat: Date.now()
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: '10m',
      issuer: 'thesis-app-mfa'
    });

    return token;
  }

  /**
   * Generate token for WebAuthn registration
   * @param {string} userId - User ID
   * @returns {string} WebAuthn registration token
   */
  static generateWebAuthnToken(userId) {
    const payload = {
      userId,
      type: 'webauthn_registration',
      iat: Date.now()
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: '15m',
      issuer: 'thesis-app-webauthn'
    });

    return token;
  }

  /**
   * Verify and decode a token
   * @param {string} token - JWT token
   * @returns {Object} Decoded token payload
   */
  static verifyToken(token) {
    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET, {
        issuer: 'thesis-app'
      });
      return decoded;
    } catch (error) {
      console.error('[Token] Token verification failed:', error.message);
      throw error;
    }
  }

  /**
   * Refresh a token
   * @param {string} oldToken - Old JWT token
   * @returns {string} New JWT token
   */
  static refreshToken(oldToken) {
    try {
      const decoded = jwt.verify(oldToken, process.env.JWT_SECRET, {
        ignoreExpiration: true
      });

      delete decoded.iat;
      delete decoded.exp;
      delete decoded.aud;

      const newToken = jwt.sign(decoded, process.env.JWT_SECRET, {
        expiresIn: process.env.JWT_EXPIRY || '24h',
        issuer: 'thesis-app',
        audience: 'thesis-app-users'
      });

      return newToken;
    } catch (error) {
      console.error('[Token] Token refresh failed:', error.message);
      throw error;
    }
  }

  /**
   * Extract user info from token without verification (for debugging)
   * @param {string} token - JWT token
   * @returns {Object} Decoded payload (unverified)
   */
  static decodeToken(token) {
    return jwt.decode(token);
  }
}

module.exports = TokenService;
