const express = require('express');
const router = express.Router();
const User = require('../models/User');
const bcrypt = require('bcryptjs');
const TokenService = require('../services/TokenService');
const MFAService = require('../services/MFAService');
const BiometricService = require('../services/BiometricService');
const E2EEService = require('../services/E2EEService');
const { verifyToken } = require('../middleware/authMiddleware');
const crypto = require('crypto');
const { Op } = require('sequelize');
const Message = require('../models/Message');
const GroupMessage = require('../models/GroupMessage');
const Contact = require('../models/Contact');
const GroupMember = require('../models/GroupMember');

function normalizeKey(key) {
  if (!key || typeof key !== 'string') return null;
  // Strip whitespace/newlines, then surrounding JSON quotes, then trailing base64 padding.
  // The e2eePublicKey column is declared JSON over a longtext column, so a plain base64 string
  // round-trips as a quoted value ("AAA="). Without removing those quotes the strict comparison
  // sees `"AAA="` !== `AAA` and falsely flags a new device on every login. Two cryptographically
  // identical keys must compare equal regardless of these encoding artifacts.
  return key
    .replace(/[\s\r\n]/g, '')
    .replace(/^"+|"+$/g, '')
    .replace(/=+$/, '') || null;
}

function extractPublicKeyBase64(stored) {
  if (!stored) return null;

  let raw;
  if (typeof stored === 'object') {
    // Already parsed — pick the first recognised property
    raw = stored.publicKeyBase64 || stored.key || stored.publicKey || null;
  } else if (typeof stored === 'string') {
    // May be a raw base64 string or a JSON-serialised object stored as text
    const trimmed = stored.trim();
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed);
        raw = parsed.publicKeyBase64 || parsed.key || parsed.publicKey || null;
      } catch {
        // Not valid JSON — treat the whole string as the raw key
        raw = trimmed;
      }
    } else {
      raw = trimmed;
    }
  }

  return normalizeKey(raw);
}

// DER header of an X25519 SubjectPublicKeyInfo: 12 bytes, followed by the raw 32-byte public key.
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

/**
 * Reduce ANY X25519 public-key representation to a canonical identity: the hex of the raw
 * 32-byte public key. Tolerant of JSON-quoted strings, base64 vs base64url, missing padding,
 * and SPKI (DER) wrapping — so a raw key and the same key wrapped as SPKI compare EQUAL.
 *
 * Returns null when the value cannot be confidently reduced to a raw PUBLIC key (e.g. a PKCS8
 * private key, or an unrecognised blob). Callers must treat null as "cannot decide" and must
 * NOT trigger the destructive new-device reset on it.
 */
function canonicalKeyId(value) {
  const s = extractPublicKeyBase64(value); // unwraps JSON bundles + strips quotes/padding
  if (!s) return null;
  let bytes;
  try {
    bytes = Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  } catch {
    return null;
  }
  if (bytes.length === 32) return bytes.toString('hex');                       // raw public key
  if (bytes.length === 44 && bytes.subarray(0, 12).equals(X25519_SPKI_PREFIX)) {
    return bytes.subarray(12).toString('hex');                                 // SPKI-wrapped public key
  }
  return null;                                                                 // private key / unknown — not a public identity
}

/**
 * Decide whether an incoming key represents a genuinely different device than the stored one.
 * Only an unambiguous difference between two valid raw public keys counts: if either side cannot
 * be canonicalised, we return isNew=false so the destructive chat reset never fires on ambiguity.
 */
function isDifferentDeviceKey(storedValue, incomingValue) {
  const storedId = canonicalKeyId(storedValue);
  const incomingId = canonicalKeyId(incomingValue);
  return { isNew: !!(storedId && incomingId && storedId !== incomingId), storedId, incomingId };
}

function computeHMAC(publicKeyBase64, message) {
  const keyBytes = Buffer.from(publicKeyBase64, 'base64');
  return crypto.createHmac('sha256', keyBytes).update(message).digest('base64');
}

// Constant-time comparison of two base64-encoded signatures.
function safeEqualBase64(a, b) {
  try {
    const ba = Buffer.from(String(a), 'base64');
    const bb = Buffer.from(String(b), 'base64');
    if (ba.length === 0 || ba.length !== bb.length) return false;
    return crypto.timingSafeEqual(ba, bb);
  } catch {
    return false;
  }
}

async function triggerNewDeviceProtocol(user) {
  const alertText =
    'Security Alert: Account owner has logged in from a new device/IP. ' +
    'Do not share sensitive information until identity is verified.';
  const userId = user.id;
  try {
    await Message.destroy({ where: { [Op.or]: [{ senderId: userId }, { receiverId: userId }] } });
    await GroupMessage.destroy({ where: { senderId: userId } });

    const contacts = await Contact.findAll({
      where: { [Op.or]: [{ ownerId: userId }, { contactId: userId }] }
    });
    const seen = new Set();
    for (const c of contacts) {
      const partnerId = c.ownerId === userId ? c.contactId : c.ownerId;
      if (seen.has(partnerId)) continue;
      seen.add(partnerId);
      await Message.create({
        senderId: userId,
        receiverId: partnerId,
        content: alertText,
        messageType: 'system',
        timestamp: new Date()
      });
    }

    const memberships = await GroupMember.findAll({ where: { userId } });
    for (const m of memberships) {
      await GroupMessage.create({ groupId: m.groupId, senderId: userId, content: alertText, timestamp: new Date() });
    }

  } catch (err) {
    console.error('[Security] New device protocol error:', err.message);
  }
}

/**
 * POST /auth/register
 * Register a new user with email and password
 * Automatically generates E2EE public key
 */
router.post('/register', async (req, res) => {
  try {
    const { email, password, firstName, lastName } = req.body;

    // Validate input
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }

    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters' });
    }

    // Check if user exists
    const existingUser = await User.findOne({ where: { email } });
    if (existingUser) {
      console.warn(`[Auth] Registration failed: User already exists (${email})`);
      return res.status(409).json({ error: 'User already exists' });
    }

    // Create user — E2EE key starts as null; the client generates and uploads its own key
    // immediately after registration via syncE2EEKeys. Storing a server-generated key here
    // would cause a mismatch when the client uploads its key, spuriously triggering new-device detection.
    let user;
    try {
      user = await User.create({
        email,
        password,
        firstName,
        lastName,
        e2eePublicKey: null,
        webauthnCredentials: '[]',
        mfaEnabled: false,
        biometricEnabled: false
      });
    } catch (createError) {
      console.error('[Auth] User create failed');
      console.error('[Auth] createError.message:', createError.message);
      console.error('[Auth] createError.name:', createError.name);
      console.error('[Auth] createError.parent:', createError.parent?.code || createError.parent?.sqlMessage || createError.parent);
      throw createError;
    }

    // Generate JWT token
    const token = TokenService.generateToken(user);

    res.status(201).json({
      message: 'Registration successful',
      user: {
        id: user.id,
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
        e2eePublicKey: user.e2eePublicKey
      },
      token,
      mfaEnabled: user.mfaEnabled,
      biometricEnabled: user.biometricEnabled
    });
  } catch (error) {
    console.error('[Auth] Registration error:', error.message);
    res.status(500).json({ error: 'Registration failed', details: error.message });
  }
});

/**
 * POST /auth/login
 * Login with email and password
 */
router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }

    // Find user
    const user = await User.findOne({ where: { email } });
    if (!user) {
      console.warn(`[Auth] Login failed: User not found (${email})`);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Verify password
    const isPasswordValid = await user.comparePassword(password);
    if (!isPasswordValid) {
      console.warn(`[Auth] Login failed: Invalid password (${email})`);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const mfaEnabled =
      user.mfa_enabled === 1 ||
      user.mfa_enabled === true ||
      user.mfaEnabled === 1 ||
      user.mfaEnabled === true;
    const biometricEnabled =
      user.biometric_enabled === 1 ||
      user.biometric_enabled === true ||
      user.biometricEnabled === 1 ||
      user.biometricEnabled === true;

    // Check if MFA is enabled
    if (mfaEnabled) {
      // Generate MFA token (short-lived, 10 minutes)
      const mfaToken = TokenService.generateMFAToken(user.id, user.email);

      return res.status(200).json({
        message: 'Password verified. MFA verification required.',
        mfaRequired: true,
        mfaToken,
        email: user.email
      });
    }

    // Generate full JWT token
    const token = TokenService.generateToken(user);

    // New device detection — compare incoming E2EE public key with stored one
    const { e2eePublicKey: incomingKey } = req.body;
    if (incomingKey) {
      const { isNew, storedId, incomingId } = isDifferentDeviceKey(user.e2eePublicKey, incomingKey);
      if (isNew) {
        console.warn(`[Security] New device detected on login for ${user.email} — triggering security protocol`);
        user.e2eePublicKey = incomingKey;
        triggerNewDeviceProtocol(user);
      }
    }

    // Update last login
    user.lastLogin = new Date();
    await user.save();

    res.status(200).json({
      message: 'Login successful',
      user: {
        id: user.id,
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
        mfaEnabled,
        biometricEnabled
      },
      token,
      mfaEnabled,
      biometricEnabled,
      e2eePublicKey: user.e2eePublicKey || null
    });
  } catch (error) {
    console.error('[Auth] Login error:', error.message);
    res.status(500).json({ error: 'Login failed' });
  }
});

/**
 * POST /auth/mfa/setup
 * Initialize MFA setup - Generate TOTP secret
 */
router.post('/mfa/setup', verifyToken, async (req, res) => {
  try {
    const user = await User.findByPk(req.user.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Generate TOTP secret
    const { secret, qrCode, manualEntryKey } = await MFAService.generateSecret(user.email);

    // Generate backup codes
    const backupCodes = MFAService.generateBackupCodes();

    res.status(200).json({
      message: 'MFA setup initialized',
      secret,
      qrCode,
      manualEntryKey,
      backupCodes,
      instructions: 'Scan the QR code with your authenticator app, then verify with a token'
    });
  } catch (error) {
    console.error('[MFA] Setup error:', error.message);
    res.status(500).json({ error: 'MFA setup failed' });
  }
});

/**
 * POST /auth/mfa/verify-setup
 * Verify TOTP token and enable MFA
 */
router.post('/mfa/verify-setup', verifyToken, async (req, res) => {
  try {
    const { secret, token, backupCodes } = req.body;

    if (!secret || !token || !backupCodes) {
      return res.status(400).json({ error: 'Secret, token, and backup codes required' });
    }

    if (!Array.isArray(backupCodes) || backupCodes.length === 0) {
      return res.status(400).json({ error: 'Backup codes must be a non-empty array' });
    }

    const user = await User.findByPk(req.user.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Verify the token
    const isValid = MFAService.verifyToken(secret, token);
    if (!isValid) {
      console.warn(`[MFA] Invalid TOTP token for user: ${user.email}`);
      return res.status(400).json({ error: 'Invalid TOTP token' });
    }

    // Hash backup codes before storage
    const hashedBackupCodes = await Promise.all(
      backupCodes.map((code) => bcrypt.hash(String(code), 10))
    );

    // Enable MFA
    user.mfaEnabled = true;
    user.mfaSecret = secret; // In production, encrypt this
    user.mfaBackupCodes = hashedBackupCodes;
    await user.save();

    res.status(200).json({
      message: 'MFA enabled successfully',
      mfaEnabled: true,
      backupCodesCount: backupCodes.length
    });
  } catch (error) {
    console.error('[MFA] Verification error:', error.message);
    res.status(500).json({ error: 'MFA verification failed' });
  }
});

/**
 * POST /auth/mfa/verify
 * Verify TOTP token during login
 */
router.post('/mfa/verify', async (req, res) => {
  try {
    const { mfaToken, token } = req.body;

    if (!mfaToken || !token) {
      return res.status(400).json({ error: 'MFA token and TOTP token required' });
    }

    // Verify MFA token
    const decoded = TokenService.decodeToken(mfaToken);
    if (!decoded || decoded.type !== 'mfa_verification') {
      return res.status(401).json({ error: 'Invalid MFA token' });
    }

    // Find user and verify TOTP
    const user = await User.findByPk(decoded.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    const isValid = MFAService.verifyToken(user.mfaSecret, token);
    if (!isValid) {
      console.warn(`[MFA] Invalid TOTP token for user: ${user.email}`);
      return res.status(400).json({ error: 'Invalid TOTP token' });
    }

    // Generate full JWT token
    const fullToken = TokenService.generateToken(user);

    // Update last login
    user.lastLogin = new Date();
    await user.save();

    const mfaEnabled =
      user.mfa_enabled === 1 ||
      user.mfa_enabled === true ||
      user.mfaEnabled === 1 ||
      user.mfaEnabled === true;
    const biometricEnabled =
      user.biometric_enabled === 1 ||
      user.biometric_enabled === true ||
      user.biometricEnabled === 1 ||
      user.biometricEnabled === true;

    res.status(200).json({
      message: 'MFA verification successful',
      token: fullToken,
      user: {
        id: user.id,
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
        mfaEnabled,
        biometricEnabled
      },
      mfaEnabled,
      biometricEnabled,
      e2eePublicKey: user.e2eePublicKey || null
    });
  } catch (error) {
    console.error('[MFA] Verification error:', error.message);
    res.status(500).json({ error: 'MFA verification failed' });
  }
});

/**
 * POST /auth/biometric/register-options
 * Generate WebAuthn registration options for passkey setup
 */
router.post('/biometric/register-options', verifyToken, async (req, res) => {
  try {
    const user = await User.findByPk(req.user.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    const { options, sessionId } = await BiometricService.generateRegistrationOptions(user);

    req.session.currentChallenge = options.challenge;
    req.session.webauthnRegistrationChallenge = options.challenge;
    req.session.webauthnRegistrationUserId = user.id;

    await new Promise((resolve, reject) => {
      req.session.save((error) => {
        if (error) {
          reject(error);
          return;
        }
        resolve();
      });
    });

    res.status(200).json({
      message: 'WebAuthn registration options generated',
      options,
      sessionId
    });
  } catch (error) {
    console.error('[Biometric] Registration options error:', error.message);
    res.status(500).json({ error: 'Failed to generate registration options' });
  }
});

/**
 * POST /auth/biometric/register-verify
 * Verify WebAuthn registration and store credential
 */
router.post('/biometric/register-verify', verifyToken, async (req, res) => {
  try {
    const { response } = req.body;

    if (!response) {
      return res.status(400).json({ error: 'WebAuthn response required' });
    }

    const user = await User.findByPk(req.user.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (!req.session) {
      console.error(
        `[Biometric] Registration verification aborted: session missing for user ${user.email}. ` +
        `Session ID: ${req.sessionID || 'unavailable'}`
      );
      return res.status(400).json({ error: 'WebAuthn registration challenge not found in session' });
    }

    const expectedChallenge = req.session.currentChallenge;

    if (!expectedChallenge) {
      console.error(
        `[Biometric] Registration verification aborted: req.session.currentChallenge is missing for user ${user.email}. ` +
        `Session ID: ${req.sessionID || 'unavailable'}`
      );
      return res.status(400).json({ error: 'WebAuthn registration challenge not found in session' });
    }

    let credential;
    try {
      // Verify the registration
      credential = await BiometricService.verifyRegistrationResponse(
        user,
        response,
        expectedChallenge,
        req.headers.origin
      );
    } catch (verifyError) {
      console.error('[Biometric] register-verify verification exception');
      console.error('[Biometric] verifyError.message:', verifyError.message);
      console.error('[Biometric] verifyError.stack:', verifyError.stack);
      console.error('[Biometric] verifyError.name:', verifyError.name);
      return res.status(400).json({ error: verifyError.message });
    }

    req.session.currentChallenge = null;
    req.session.webauthnRegistrationChallenge = null;
    req.session.webauthnRegistrationUserId = null;

    await new Promise((resolve, reject) => {
      req.session.save((error) => {
        if (error) {
          reject(error);
          return;
        }
        resolve();
      });
    });

    // Store credential — must reassign (not .push) to trigger Sequelize setter
    user.webauthnCredentials = [...user.webauthnCredentials, credential];
    user.biometricEnabled = true;

    try {
      await user.save();
    } catch (saveError) {
      console.error('[Biometric] Failed to save credential');
      console.error('[Biometric] saveError.message:', saveError.message);
      console.error('[Biometric] saveError.name:', saveError.name);
      console.error('[Biometric] saveError.parent:', saveError.parent?.code || saveError.parent?.sqlMessage || saveError.parent);
      throw saveError;
    }

    res.status(200).json({
      message: 'Biometric credential registered successfully',
      credentialId: credential.id,
      biometricEnabled: true
    });
  } catch (error) {
    console.error('[Biometric] Registration verification error:', error.message);
    console.error('[Biometric] Registration verification stack:', error.stack);
    res.status(400).json({ error: error.message });
  }
});

/**
 * POST /auth/biometric/authenticate-options
 * Generate WebAuthn authentication options for passkey login
 */
router.post('/biometric/authenticate-options', async (req, res) => {
  try {
    const { identifier } = req.body;

    if (!identifier || !String(identifier).trim()) {
      console.warn('[Biometric] authenticate-options missing identifier');
      return res.status(400).json({ error: 'Identifier (email) is required' });
    }

    const normalizedEmail = String(identifier).trim();
    const user = await User.findOne({ where: { email: normalizedEmail } });
    if (!user) {
      return res.status(404).json({
        error: 'User not found for identifier',
        identifier: normalizedEmail
      });
    }

    const credentialCount = Array.isArray(user.webauthnCredentials)
      ? user.webauthnCredentials.length
      : 0;

    if (!user.biometricEnabled || credentialCount === 0) {
      console.warn(`[Biometric] authenticate-options rejected for ${normalizedEmail}: biometricEnabled=${user.biometricEnabled}, credentialCount=${credentialCount}`);
      return res.status(400).json({
        error: 'No registered biometric credentials for this account. Please set up biometric authentication first.',
        identifier: normalizedEmail
      });
    }

    const options = await BiometricService.generateAuthenticationOptions(user);

    req.session.currentChallenge = options.challenge;
    req.session.webauthnAuthenticationChallenge = options.challenge;
    req.session.webauthnAuthenticationEmail = normalizedEmail;

    await new Promise((resolve, reject) => {
      req.session.save((error) => {
        if (error) {
          reject(error);
          return;
        }
        resolve();
      });
    });

    res.status(200).json({
      message: 'WebAuthn authentication options generated',
      options
    });
  } catch (error) {
    console.error('[Biometric] Authentication options error:', error.message);
    res.status(500).json({
      error: 'Failed to generate authentication options',
      details: error.message
    });
  }
});

/**
 * POST /auth/biometric/authenticate-verify
 * Verify WebAuthn authentication
 */
router.post('/biometric/authenticate-verify', async (req, res) => {
  try {
    const { response, email } = req.body;

    if (!response || !email) {
      console.error('[AUTH DEBUG] authenticate-verify 400: missing response or email', { hasResponse: !!response, hasEmail: !!email });
      return res.status(400).json({ error: 'WebAuthn response and email required' });
    }

    const user = await User.findOne({ where: { email } });
    if (!user) {
      console.error('[AUTH DEBUG] authenticate-verify 404: user not found', { email });
      return res.status(404).json({ error: 'User not found' });
    }

    const expectedChallenge = req.session.currentChallenge || req.session.webauthnAuthenticationChallenge;

    if (!expectedChallenge) {
      console.error('[AUTH DEBUG] authenticate-verify 400: no WebAuthn challenge in session', {
        sessionID: req.sessionID,
        hasCurrentChallenge: !!req.session.currentChallenge,
        hasAuthChallenge: !!req.session.webauthnAuthenticationChallenge,
        cookiePresent: !!req.headers.cookie
      });
      return res.status(400).json({ error: 'WebAuthn authentication challenge not found in session' });
    }

    const { verified, updatedCredential } = await BiometricService.verifyAuthenticationResponse(
      user,
      response,
      expectedChallenge,
      req.headers.origin
    );

    req.session.currentChallenge = null;
    req.session.webauthnAuthenticationChallenge = null;
    req.session.webauthnAuthenticationEmail = null;

    await new Promise((resolve, reject) => {
      req.session.save((error) => {
        if (error) {
          reject(error);
          return;
        }
        resolve();
      });
    });

    if (!verified) {
      console.error('[AUTH DEBUG] authenticate-verify 400: WebAuthn verification returned false', {
        email: user.email,
        responseId: response?.id,
        storedIds: (user.webauthnCredentials || []).map(c => c.id),
        origin: req.headers.origin
      });
      return res.status(400).json({ error: 'Authentication verification failed' });
    }

    // Update the credential counter — must reassign to trigger Sequelize setter
    const updatedCredentials = [...user.webauthnCredentials];
    const credentialIndex = updatedCredentials.findIndex(c => c.id === updatedCredential.id);
    if (credentialIndex >= 0) {
      updatedCredentials[credentialIndex] = updatedCredential;
      user.webauthnCredentials = updatedCredentials;
    }

    // New device detection via optional E2EE public key in request
    const { e2eePublicKey: incomingBiometricKey } = req.body;
    if (incomingBiometricKey) {
      const { isNew, storedId, incomingId } = isDifferentDeviceKey(user.e2eePublicKey, incomingBiometricKey);
      if (isNew) {
        console.warn(`[Security] New device detected via biometric for ${user.email} — triggering security protocol`);
        user.e2eePublicKey = incomingBiometricKey;
        triggerNewDeviceProtocol(user);
      }
    }

    // Update last login
    user.lastLogin = new Date();
    try {
      await user.save();
    } catch (saveError) {
      console.error('[Biometric] Failed to save updated credential');
      console.error('[Biometric] saveError.message:', saveError.message);
      console.error('[Biometric] saveError.name:', saveError.name);
      console.error('[Biometric] saveError.parent:', saveError.parent?.code || saveError.parent?.sqlMessage || saveError.parent);
      throw saveError;
    }

    // Generate JWT token
    const token = TokenService.generateToken(user);

    const mfaEnabled =
      user.mfa_enabled === 1 ||
      user.mfa_enabled === true ||
      user.mfaEnabled === 1 ||
      user.mfaEnabled === true;
    const biometricEnabled =
      user.biometric_enabled === 1 ||
      user.biometric_enabled === true ||
      user.biometricEnabled === 1 ||
      user.biometricEnabled === true;

    res.status(200).json({
      message: 'Biometric authentication successful',
      token,
      user: {
        id: user.id,
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
        mfaEnabled,
        biometricEnabled
      },
      mfaEnabled,
      biometricEnabled,
      e2eePublicKey: user.e2eePublicKey || null
    });
  } catch (error) {
    console.error('[AUTH DEBUG]', error);
    console.error('[Biometric] Authentication verification error:', error.message);
    res.status(400).json({ error: error.message });
  }
});

/**
 * POST /auth/e2ee/update-public-key
 * Update user's E2EE public key (for auto-generated keys)
 */
router.post('/e2ee/update-public-key', verifyToken, async (req, res) => {
  try {
    const { publicKeyBase64 } = req.body;

    if (!publicKeyBase64) {
      return res.status(400).json({ error: 'publicKeyBase64 is required' });
    }

    const user = await User.findByPk(req.user.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // New device detection — a genuinely different public key means a different device.
    const { isNew: isNewDevice, storedId, incomingId } = isDifferentDeviceKey(user.e2eePublicKey, publicKeyBase64);
    if (isNewDevice) {
      console.warn(`[Security] New device detected via key update for ${user.email} — triggering security protocol`);
      triggerNewDeviceProtocol(user);
    }

    // Update the public key
    user.e2eePublicKey = publicKeyBase64;
    await user.save();

    res.status(200).json({
      message: 'E2EE public key updated successfully',
      e2eePublicKey: user.e2eePublicKey,
      newDeviceDetected: !!isNewDevice
    });
  } catch (error) {
    console.error('[E2EE] Failed to update public key:', error.message);
    res.status(500).json({ error: 'Failed to update public key' });
  }
});

/**
 * POST /auth/biometric/e2ee-challenge
 * Issue a cryptographic nonce for E2EE key-based biometric fallback auth
 */
router.post('/biometric/e2ee-challenge', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'Email required' });

    const user = await User.findOne({ where: { email } });
    if (!user) return res.status(404).json({ error: 'User not found' });

    if (!extractPublicKeyBase64(user.e2eePublicKey)) {
      return res.status(400).json({ error: 'No E2EE key registered for this account' });
    }

    const challenge = crypto.randomUUID();
    req.session.e2eeFallbackChallenge = challenge;
    req.session.e2eeFallbackEmail = email;

    await new Promise((resolve, reject) => {
      req.session.save(err => (err ? reject(err) : resolve()));
    });

    res.status(200).json({ challenge });
  } catch (error) {
    console.error('[E2EE-Fallback] Challenge error:', error.message);
    res.status(500).json({ error: 'Failed to issue challenge' });
  }
});

/**
 * POST /auth/biometric/e2ee-verify
 * Verify E2EE key possession via HMAC challenge-response — fallback for localhost passkey restrictions
 */
router.post('/biometric/e2ee-verify', async (req, res) => {
  try {
    const { email, publicKey, signature } = req.body;
    if (!email || !publicKey || !signature) {
      console.error('[AUTH DEBUG] e2ee-verify 400: missing fields', { hasEmail: !!email, hasPublicKey: !!publicKey, hasSignature: !!signature });
      return res.status(400).json({ error: 'email, publicKey and signature required' });
    }

    const expectedChallenge = req.session.e2eeFallbackChallenge;
    const expectedEmail = req.session.e2eeFallbackEmail;

    if (!expectedChallenge || expectedEmail !== email) {
      console.error('[AUTH DEBUG] e2ee-verify 400: no/!matching challenge in session', {
        sessionID: req.sessionID,
        hasChallenge: !!expectedChallenge,
        expectedEmail,
        requestEmail: email,
        cookiePresent: !!req.headers.cookie
      });
      return res.status(400).json({ error: 'No valid challenge found — request a new challenge first' });
    }

    // Single-use: clear challenge immediately
    req.session.e2eeFallbackChallenge = null;
    req.session.e2eeFallbackEmail = null;
    await new Promise((resolve, reject) => {
      req.session.save(err => (err ? reject(err) : resolve()));
    });

    const user = await User.findOne({ where: { email } });
    if (!user) {
      console.error('[AUTH DEBUG] e2ee-verify 404: user not found', { email });
      return res.status(404).json({ error: 'User not found' });
    }

    const storedKey = extractPublicKeyBase64(user.e2eePublicKey);
    if (!storedKey) {
      console.error('[AUTH DEBUG] e2ee-verify 400: no E2EE key on account', {
        email,
        rawType: typeof user.e2eePublicKey,
        rawPreview: typeof user.e2eePublicKey === 'string' ? user.e2eePublicKey.slice(0, 24) : user.e2eePublicKey
      });
      return res.status(400).json({ error: 'No E2EE key registered on this account' });
    }

    // HMAC(key=storedPublicKey_bytes, msg=challenge) must equal client's HMAC
    const expectedSig = computeHMAC(storedKey, expectedChallenge);
    if (!safeEqualBase64(expectedSig, signature)) {
      // Most common cause: the browser's local E2EE key no longer matches the key stored on the
      // account (key desync), NOT a formatting bug. Log both key fingerprints to make that visible.
      console.error('[AUTH DEBUG] e2ee-verify 401: HMAC signature mismatch (likely key desync)', {
        email,
        storedKeyPreview: storedKey.slice(0, 16),
        incomingKeyPreview: normalizeKey(publicKey)?.slice(0, 16),
        keysEqual: normalizeKey(publicKey) === storedKey,
        expectedSigPreview: expectedSig.slice(0, 16),
        receivedSigPreview: String(signature).slice(0, 16)
      });
      return res.status(401).json({ error: 'E2EE key verification failed' });
    }

    // HMAC success proves the client holds the correct private key (same device).
    // Migrate the stored key to the client's exact format so subsequent comparisons
    // in update-public-key don't see a format mismatch and trigger new-device detection.
    user.e2eePublicKey = publicKey;
    user.lastLogin = new Date();
    await user.save();

    const token = TokenService.generateToken(user);
    const mfaEnabled = user.mfa_enabled === 1 || user.mfa_enabled === true || user.mfaEnabled === 1 || user.mfaEnabled === true;
    const biometricEnabled = user.biometric_enabled === 1 || user.biometric_enabled === true || user.biometricEnabled === 1 || user.biometricEnabled === true;

    res.status(200).json({
      message: 'E2EE key authentication successful',
      token,
      user: { id: user.id, email: user.email, firstName: user.firstName, lastName: user.lastName, mfaEnabled, biometricEnabled },
      mfaEnabled,
      biometricEnabled,
      e2eePublicKey: user.e2eePublicKey || null
    });
  } catch (error) {
    console.error('[AUTH DEBUG]', error);
    console.error('[E2EE-Fallback] Verify error:', error.message);
    res.status(500).json({ error: 'E2EE verification failed' });
  }
});

module.exports = router;
