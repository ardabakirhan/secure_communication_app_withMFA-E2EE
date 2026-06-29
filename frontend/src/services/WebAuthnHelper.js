import { startRegistration, startAuthentication } from '@simplewebauthn/browser';

class WebAuthnHelper {
  static isWebAuthnSupported() {
    const supported = window.PublicKeyCredential !== undefined &&
                     navigator.credentials !== undefined;
    return supported;
  }

  static async isPlatformAuthenticatorAvailable() {
    try {
      const available = await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      return available;
    } catch (error) {
      console.error('[WebAuthn] Error checking platform authenticator:', error.message);
      return false;
    }
  }

  static async registerPasskey(options) {
    try {
      if (!options || typeof options !== 'object') {
        throw new Error('Invalid WebAuthn registration options received from server');
      }
      const response = await startRegistration({ optionsJSON: options });
      return response;
    } catch (error) {
      console.error('[WebAuthn] Registration failed:', error.message);
      throw error;
    }
  }

  static async authenticateWithPasskey(options) {
    try {
      if (!options || typeof options !== 'object') {
        throw new Error('Invalid WebAuthn authentication options received from server');
      }
      const response = await startAuthentication({ optionsJSON: options });
      return response;
    } catch (error) {
      console.error('[WebAuthn] Authentication failed:', error.message);
      throw error;
    }
  }
}

export default WebAuthnHelper;
