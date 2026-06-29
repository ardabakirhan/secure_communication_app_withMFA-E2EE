const TokenService = require('../services/TokenService');
const User = require('../models/User');

/**
 * Middleware to verify JWT token
 */
const verifyToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    console.warn('[Auth] Missing authorization token');
    return res.status(401).json({ error: 'Access token required' });
  }

  try {
    const decoded = TokenService.verifyToken(token);
    req.user = decoded;
    next();
  } catch (error) {
    console.warn('[Auth] Token verification failed:', error.message);
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'Token expired', code: 'TOKEN_EXPIRED' });
    }
    return res.status(403).json({ error: 'Invalid token' });
  }
};

/**
 * Middleware to require MFA to be enabled.
 *
 * Enforces the thesis's mandatory-MFA guarantee at the server (not just the UI):
 * no protected data route may be used unless the account has a verified second
 * factor (TOTP). The check reads the DATABASE as the source of truth rather than
 * the JWT claim, because a token minted at registration carries mfaEnabled=false
 * even though the user may complete MFA enrollment later in the same session —
 * a DB check lets that user proceed immediately without re-logging in, while an
 * account that never enrolled MFA stays blocked even with a valid token.
 */
const requireMFA = async (req, res, next) => {
  try {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }

    const user = await User.findByPk(req.user.userId, { attributes: ['id', 'email', 'mfaEnabled'] });
    const mfaEnabled = !!(user && (user.mfaEnabled === true || user.mfaEnabled === 1));

    if (!mfaEnabled) {
      console.warn('[Auth] MFA required but not enabled for user:', req.user?.email);
      return res.status(403).json({ error: 'Multi-Factor Authentication required', code: 'MFA_REQUIRED' });
    }

    next();
  } catch (error) {
    console.error('[Auth] requireMFA check failed:', error.message);
    return res.status(500).json({ error: 'Authorization check failed' });
  }
};

/**
 * Middleware to require biometric to be enabled
 */
const requireBiometric = (req, res, next) => {
  if (!req.user || !req.user.biometricEnabled) {
    console.warn('[Auth] Biometric required but not enabled for user:', req.user?.email);
    return res.status(403).json({ error: 'Biometric authentication required' });
  }
  next();
};

/**
 * Middleware to handle errors
 */
const errorHandler = (err, req, res, next) => {
  console.error('[Error]', err.message);

  if (err.name === 'JsonWebTokenError') {
    return res.status(403).json({ error: 'Invalid token' });
  }

  if (err.name === 'TokenExpiredError') {
    return res.status(401).json({ error: 'Token expired' });
  }

  res.status(500).json({
    error: 'Internal server error',
    message: process.env.NODE_ENV === 'development' ? err.message : undefined
  });
};

module.exports = {
  verifyToken,
  requireMFA,
  requireBiometric,
  errorHandler
};
