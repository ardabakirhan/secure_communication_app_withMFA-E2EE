const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} = require('@simplewebauthn/server');

const crypto = require('crypto');

const rpID = process.env.RP_ID || 'localhost';
const rpName = process.env.RP_NAME || 'Thesis Application';
const origin = process.env.ORIGIN || 'http://localhost:5173';

class BiometricService {
  static base64urlToBuffer(value) {
    if (!value || typeof value !== 'string') {
      return Buffer.alloc(0);
    }
    const padding = '='.repeat((4 - (value.length % 4)) % 4);
    const base64 = (value + padding).replace(/-/g, '+').replace(/_/g, '/');
    return Buffer.from(base64, 'base64');
  }

  static bufferToBase64url(buffer) {
    if (!buffer || buffer.length === 0) {
      return '';
    }
    return Buffer.from(buffer)
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/g, '');
  }

  /**
   * Normalize a credential id/key field for storage.
   * SimpleWebAuthn v13 returns `credential.id` / `credential.publicKey` as a Base64URL
   * STRING already. Older versions returned raw bytes. Passing an already-encoded string
   * through bufferToBase64url() double-encodes it (Buffer.from(str) treats it as UTF-8),
   * which is exactly what made stored ids stop matching response.id at login. Only encode
   * when we actually hold bytes.
   */
  static toBase64urlString(value) {
    if (value == null) return '';
    if (typeof value === 'string') return value;          // already Base64URLString (v13)
    return BiometricService.bufferToBase64url(value);     // raw bytes (legacy shape)
  }

  /**
   * Match a stored credential id against the id returned by the browser at login.
   * Also recovers credentials saved by the legacy double-encoding bug, where
   * storedId === base64url(ascii(responseId)).
   */
  static credentialIdMatches(storedId, responseId) {
    if (!storedId || !responseId) return false;
    if (storedId === responseId) return true;
    try {
      const decoded = BiometricService.base64urlToBuffer(storedId).toString('utf8');
      if (decoded === responseId) return true;
    } catch {
      /* not a recoverable legacy id */
    }
    return false;
  }
  /**
   * Generate WebAuthn registration options for creating a new passkey
   * @param {Object} user - User object with id and email
   * @returns {Object} Registration options to send to client
   */
  static async generateRegistrationOptions(user) {
    try {
      const options = await generateRegistrationOptions({
        rpID,
        rpName,
        userID: Buffer.from(String(user.id)),
        userName: user.email,
        userDisplayName: `${user.firstName || ''} ${user.lastName || ''}`.trim() || user.email,
        attestationType: 'none',
        authenticatorSelection: {
          residentKey: 'required',
          requireResidentKey: true,
          userVerification: 'preferred'
        },
        supportedAlgorithmIDs: [-7, -257]
      });

      return {
        options,
        sessionId: crypto.randomUUID()
      };
    } catch (error) {
      console.error('[WebAuthn] Registration options generation failed:', error.message);
      throw error;
    }
  }

  /**
   * Verify the WebAuthn registration response and store the credential
   * @param {Object} user - User object
   * @param {Object} response - Response from client
   * @returns {Object} Verified credential to store
   */
  static async verifyRegistrationResponse(user, response, expectedChallenge, requestOrigin) {
    try {
      const expectedOrigins = Array.from(new Set([
        origin,
        requestOrigin
      ].filter(Boolean)));

      const verification = await verifyRegistrationResponse({
        response,
        expectedChallenge,
        expectedOrigin: expectedOrigins,
        expectedRPID: rpID
      });

      if (!verification.verified) {
        throw new Error('WebAuthn registration verification failed');
      }

      const registrationInfo = verification.registrationInfo || {};
      const registrationCredential = registrationInfo.credential || {};

      // Support both legacy (raw bytes) and current v13 (Base64URLString) response shapes.
      const credentialIdRaw = registrationCredential.id ?? registrationInfo.credentialID;
      const credentialPublicKeyRaw = registrationCredential.publicKey ?? registrationInfo.credentialPublicKey;
      const credentialCounter =
        registrationCredential.counter ?? registrationInfo.counter ?? 0;

      if (!credentialIdRaw || !credentialPublicKeyRaw) {
        throw new Error('WebAuthn registration response missing credential id/public key');
      }

      const credential = {
        // toBase64urlString keeps v13's already-encoded strings as-is (no double-encoding)
        // and encodes raw bytes only when an older library version supplies them.
        id: BiometricService.toBase64urlString(credentialIdRaw),
        publicKey: BiometricService.toBase64urlString(credentialPublicKeyRaw),
        counter: credentialCounter,
        transports: response.response.transports || [],
        aaguid: registrationInfo.aaguid,
        createdAt: new Date().toISOString(),
        credentialDeviceType:
          registrationCredential.credentialDeviceType || registrationInfo.credentialDeviceType,
        credentialBackedUp:
          registrationCredential.credentialBackedUp ?? registrationInfo.credentialBackedUp
      };

      return credential;
    } catch (error) {
      console.error('[WebAuthn] Registration verification failed');
      console.error('[WebAuthn] Reason:', error.message);
      console.error('[WebAuthn] Stack:', error.stack);
      console.error('[WebAuthn] expectedChallenge:', expectedChallenge);
      console.error('[WebAuthn] requestOrigin:', requestOrigin);
      console.error('[WebAuthn] configuredOrigin:', origin);
      console.error('[WebAuthn] expectedRPID:', rpID);
      throw error;
    }
  }

  /**
   * Generate WebAuthn authentication options for passkey login
   * @param {Object} user - User object
   * @returns {Object} Authentication options
   */
  static async generateAuthenticationOptions(user) {
    try {
      const options = await generateAuthenticationOptions({
        rpID,
        userVerification: 'preferred'
      });

      return options;
    } catch (error) {
      console.error('[WebAuthn] Authentication options generation failed:', error.message);
      throw error;
    }
  }

  /**
   * Verify the WebAuthn authentication response
   * @param {Object} user - User object
   * @param {Object} response - Response from client
   * @returns {Object} Verification result
   */
  static async verifyAuthenticationResponse(user, response, expectedChallenge, requestOrigin) {
    try {
      const storedIds = (user.webauthnCredentials || []).map(c => c.id);

      const credential = (user.webauthnCredentials || []).find(
        cred => BiometricService.credentialIdMatches(cred.id, response.id)
      );

      if (!credential) {
        console.error(`[WebAuthn] Credential not found. The passkey selected by the browser is not registered for this account. User must re-register.`);
        throw new Error('Credential not found');
      }

      if (!credential.publicKey) {
        throw new Error('Stored credential missing public key');
      }

      // Accept both the configured origin and the actual request origin (mirrors registration),
      // so a localhost/127.0.0.1 or alternate-host mismatch does not fail verification.
      const expectedOrigins = Array.from(new Set([origin, requestOrigin].filter(Boolean)));

      const verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge,
        expectedOrigin: expectedOrigins,
        expectedRPID: rpID,
        credential: {
          // Use the assertion's own id as the authoritative value: a credential stored by the
          // legacy double-encoding bug has a corrupted id, but its publicKey/counter are valid.
          id: response.id,
          publicKey: BiometricService.base64urlToBuffer(credential.publicKey),
          counter: credential.counter,
          transports: credential.transports
        }
      });

      if (!verification.verified) {
        throw new Error('WebAuthn authentication verification failed');
      }

      // Update counter to prevent cloning attacks
      credential.counter = verification.authenticationInfo.newCounter;

      return {
        verified: true,
        updatedCredential: credential
      };
    } catch (error) {
      console.error('[WebAuthn] Authentication verification failed:', error.message);
      throw error;
    }
  }
}

module.exports = BiometricService;
