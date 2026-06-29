import { useState, useCallback, useEffect } from 'react';
import AuthAPI from '../services/AuthAPI';
import E2EEClient from '../services/E2EEClient';
import WebAuthnHelper from '../services/WebAuthnHelper';

async function computeE2EESignature(publicKeyBase64, challenge) {
  const b64 = publicKeyBase64.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - b64.length % 4) % 4);
  const raw = atob(padded);
  const keyBytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) keyBytes[i] = raw.charCodeAt(i);
  const cryptoKey = await crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, new TextEncoder().encode(challenge));
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}

// Extract the raw base64 string from a server-stored key.
// Handles: plain string, JSON string wrapper {"publicKeyBase64":...} or {"key":...},
// and direct JS objects (e.g. old SPKI bundles returned as parsed JSON from the server).
function extractServerPublicKey(serverPublicKey) {
  if (!serverPublicKey) return null;
  if (typeof serverPublicKey === 'object') {
    // Old SPKI bundle: { algorithm, format, key } or { publicKeyBase64 }
    const raw = serverPublicKey.publicKeyBase64 || serverPublicKey.key || serverPublicKey.publicKey || null;
    return raw ? raw.trim() : null;
  }
  if (typeof serverPublicKey !== 'string') return null;
  const trimmed = serverPublicKey.trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      const raw = parsed.publicKeyBase64 || parsed.key || parsed.publicKey || null;
      if (raw && typeof raw === 'string') return raw.trim();
    } catch {
      // fall through to return as-is
    }
  }
  return trimmed;
}

export const useAuth = () => {
  const [user, setUser] = useState(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaToken, setMfaToken] = useState(null);
  const [e2eeKeys, setE2eeKeys] = useState(null);
  const [isE2eeSynced, setIsE2eeSynced] = useState(false);

  const toEnabledFlag = useCallback((value) => value === true || value === 1 || value === '1' || value === 'true', []);

  const normalizeUserWithSecurityFlags = useCallback((responseUser, responseData) => ({
    ...responseUser,
    mfaEnabled: toEnabledFlag(
      responseUser?.mfaEnabled ??
      responseUser?.mfa_enabled ??
      responseData?.mfaEnabled ??
      responseData?.mfa_enabled ??
      false
    ),
    biometricEnabled: toEnabledFlag(
      responseUser?.biometricEnabled ??
      responseUser?.biometric_enabled ??
      responseData?.biometricEnabled ??
      responseData?.biometric_enabled ??
      false
    )
  }), [toEnabledFlag]);

  /**
   * Ensure the local E2EE keypair is synced to the backend.
   * - If no local keys: generates a new pair and uploads it.
   * - If local key differs from the server key: uploads the local key.
   * - Records the last successfully synced key in localStorage so startups
   *   can skip the round-trip when nothing has changed.
   * IMPORTANT: must be called AFTER the auth token is stored in localStorage
   * so the axios interceptor can attach it.
   */
  const syncE2EEKeys = useCallback(async (serverPublicKey = null) => {
    // Load the durable key pair (localStorage → IndexedDB). Generation happens ONLY when the
    // device genuinely has no key in either store — preventing a fresh key (and false
    // new-device reset) every time localStorage happens to be empty.
    const storedKeys = await E2EEClient.loadKeys();
    const normalizedServerKey = extractServerPublicKey(serverPublicKey);

    if (!storedKeys?.publicKeyBase64 || !storedKeys?.privateKeyBase64) {
      // No durable keys anywhere — generate a fresh pair ONCE and persist it durably
      const generated = await E2EEClient.generateKeyPair();
      await E2EEClient.saveKeys(generated); // seals the private key in the encrypted IndexedDB vault
      await AuthAPI.updateE2EEPublicKey(generated.publicKeyBase64);
      localStorage.setItem('e2eeLastSyncedKey', generated.publicKeyBase64);
      setE2eeKeys(generated);
    } else {
      // Ensure the loaded key is mirrored to IndexedDB too, so a later localStorage clear
      // can be recovered instead of regenerating.
      await E2EEClient.saveKeys(storedKeys);
      const localKey = storedKeys.publicKeyBase64;
      const lastSyncedKey = localStorage.getItem('e2eeLastSyncedKey');

      const serverKeyDiffers = normalizedServerKey && normalizedServerKey !== localKey;
      const neverSynced = !lastSyncedKey || lastSyncedKey !== localKey;

      if (serverKeyDiffers) {
        // Server has a genuinely different key — upload local key (new device flow)
        await AuthAPI.updateE2EEPublicKey(localKey);
        localStorage.setItem('e2eeLastSyncedKey', localKey);
      } else if (neverSynced) {
        if (normalizedServerKey) {
          // Server confirmed it already has the same key — record locally, skip upload
          localStorage.setItem('e2eeLastSyncedKey', localKey);
        } else {
          // Server key unknown — upload to ensure backend is in sync
          await AuthAPI.updateE2EEPublicKey(localKey);
          localStorage.setItem('e2eeLastSyncedKey', localKey);
        }
      }

      setE2eeKeys(storedKeys);
    }

    setIsE2eeSynced(true);
  }, []);

  // Restore session on app startup
  useEffect(() => {
    const token = localStorage.getItem('authToken');
    const storedUser = localStorage.getItem('user');
    if (token && storedUser) {
      const parsedUser = JSON.parse(storedUser);
      const normalizedUser = normalizeUserWithSecurityFlags(parsedUser, parsedUser);
      setIsAuthenticated(true);
      setUser(normalizedUser);
      localStorage.setItem('user', JSON.stringify(normalizedUser));

      // Restore the E2EE key pair by decrypting the IndexedDB vault into memory.
      (async () => {
        try {
          const keys = await E2EEClient.loadKeys();
          if (keys?.privateKeyBase64 && keys?.publicKeyBase64) {
            setE2eeKeys(keys);
            const lastSyncedKey = localStorage.getItem('e2eeLastSyncedKey');
            if (lastSyncedKey === keys.publicKeyBase64) {
              // Keys are confirmed synced from a previous session — mark immediately
              setIsE2eeSynced(true);
            } else {
              // Keys exist but sync status is uncertain — re-upload to be sure
              await AuthAPI.updateE2EEPublicKey(keys.publicKeyBase64);
              localStorage.setItem('e2eeLastSyncedKey', keys.publicKeyBase64);
              setIsE2eeSynced(true);
            }
          } else {
            // Authenticated but no local keys — generate and sync in background
            await syncE2EEKeys(null);
          }
        } catch (err) {
          console.error('[Auth Hook] Startup E2EE restore failed:', err.message);
        }
      })();
    }
  }, [normalizeUserWithSecurityFlags, syncE2EEKeys]);

  const register = useCallback(async (email, password, firstName, lastName) => {
    setIsLoading(true);
    setError(null);

    try {

      const response = await AuthAPI.register(email, password, firstName, lastName);

      // Store token FIRST so syncE2EEKeys can authenticate its upload call
      localStorage.setItem('authToken', response.token);
      localStorage.setItem('user', JSON.stringify(response.user));
      localStorage.setItem('e2eePublicKey', JSON.stringify(response.user.e2eePublicKey ?? null));

      // Generate and sync E2EE keys before completing auth
      await syncE2EEKeys(response.user?.e2eePublicKey || null);

      setUser(response.user);
      setIsAuthenticated(true);

      return response;
    } catch (err) {
      const errorMessage = err.response?.data?.error || 'Registration failed';
      setError(errorMessage);
      console.error('[Auth Hook] Registration error:', errorMessage);
      throw err;
    } finally {
      setIsLoading(false);
    }
  }, [syncE2EEKeys]);

  const login = useCallback(async (email, password) => {
    setIsLoading(true);
    setError(null);
    setMfaRequired(false);

    try {

      // Send whatever local key we have so the backend can detect a new device
      const storedKeys = await E2EEClient.loadKeys();
      const response = await AuthAPI.login(email, password, storedKeys?.publicKeyBase64 || null);

      if (response.mfaRequired) {
        setMfaRequired(true);
        setMfaToken(response.mfaToken);
        return { mfaRequired: true };
      }

      const normalizedUser = normalizeUserWithSecurityFlags(response.user, response);

      // Store token FIRST so syncE2EEKeys can authenticate its upload call
      localStorage.setItem('authToken', response.token);
      localStorage.setItem('user', JSON.stringify(normalizedUser));
      localStorage.setItem('e2eePublicKey', JSON.stringify(normalizedUser.e2eePublicKey ?? null));

      // Sync E2EE keys — blocks completion until the public key is confirmed on the server
      await syncE2EEKeys(response.e2eePublicKey);

      setUser(normalizedUser);
      setIsAuthenticated(true);

      return response;
    } catch (err) {
      const errorMessage = err.response?.data?.error || 'Login failed';
      setError(errorMessage);
      console.error('[Auth Hook] Login error:', errorMessage);
      throw err;
    } finally {
      setIsLoading(false);
    }
  }, [normalizeUserWithSecurityFlags, syncE2EEKeys]);

  const verifyMFA = useCallback(async (totpToken) => {
    setIsLoading(true);
    setError(null);

    try {

      const response = await AuthAPI.verifyMFA(mfaToken, totpToken);

      const normalizedUser = normalizeUserWithSecurityFlags(response.user, response);

      // Store token FIRST so syncE2EEKeys can authenticate its upload call
      localStorage.setItem('authToken', response.token);
      localStorage.setItem('user', JSON.stringify(normalizedUser));

      // Sync E2EE keys before marking the session as ready
      await syncE2EEKeys(response.e2eePublicKey);

      setUser(normalizedUser);
      setIsAuthenticated(true);
      setMfaRequired(false);

      return response;
    } catch (err) {
      const errorMessage = err.response?.data?.error || 'MFA verification failed';
      setError(errorMessage);
      console.error('[Auth Hook] MFA verification error:', errorMessage);
      throw err;
    } finally {
      setIsLoading(false);
    }
  }, [mfaToken, normalizeUserWithSecurityFlags, syncE2EEKeys]);

  const authenticateWithBiometric = useCallback(async (email) => {
    setIsLoading(true);
    setError(null);

    const finalizeAuth = async (response) => {
      const normalizedUser = normalizeUserWithSecurityFlags(response.user, response);
      // Store token FIRST so syncE2EEKeys can authenticate its upload call
      localStorage.setItem('authToken', response.token);
      localStorage.setItem('user', JSON.stringify(normalizedUser));
      // Sync E2EE keys before marking the session as ready
      await syncE2EEKeys(response.e2eePublicKey);
      setUser(normalizedUser);
      setIsAuthenticated(true);
      return response;
    };

    try {

      try {
        const { options } = await AuthAPI.getBiometricAuthenticationOptions(email);
        const authResponse = await WebAuthnHelper.authenticateWithPasskey(options);
        // Load the EXISTING, stable key (localStorage → IndexedDB). Never generate here.
        const storedKeys = await E2EEClient.loadKeys();
        const response = await AuthAPI.verifyBiometricAuthentication(authResponse, email, storedKeys?.publicKeyBase64 || null);
        return await finalizeAuth(response);
      } catch (webAuthnErr) {
        // User explicitly cancelled or denied the prompt — do NOT fall back.
        // NotAllowedError covers: user dismissal, timeout, and policy denial.
        const msg = (webAuthnErr.message || '').toLowerCase();
        const isUserCancellation =
          webAuthnErr.name === 'NotAllowedError' ||
          msg.includes('cancel') ||
          msg.includes('not allowed') ||
          msg.includes('timed out') ||
          msg.includes('timeout');

        if (isUserCancellation) {
          console.warn('[Auth Hook] WebAuthn cancelled by user — fallback blocked');
          throw new Error('Authentication cancelled by user.');
        }

        // Genuine hardware/capability failure — allow HMAC fallback for localhost dev use
        console.warn('[Auth Hook] WebAuthn hardware failure, attempting E2EE key fallback:', webAuthnErr.message);

        const storedKeys = await E2EEClient.loadKeys();
        if (!storedKeys?.publicKeyBase64) {
          throw new Error('No passkey or local E2EE keys found. Please sign in with your password first.');
        }

        const { challenge } = await AuthAPI.getE2EEChallenge(email);
        const signature = await computeE2EESignature(storedKeys.publicKeyBase64, challenge);
        const response = await AuthAPI.verifyE2EEAuth(email, storedKeys.publicKeyBase64, signature);
        return await finalizeAuth(response);
      }
    } catch (err) {
      const errorMessage = err.response?.data?.error || err.message || 'Biometric authentication failed';
      setError(errorMessage);
      console.error('[Auth Hook] Biometric auth error:', errorMessage);
      throw err;
    } finally {
      setIsLoading(false);
    }
  }, [normalizeUserWithSecurityFlags, syncE2EEKeys]);

  const setupE2EE = useCallback(async () => {
    setIsLoading(true);
    setError(null);

    try {

      const generated = await E2EEClient.generateKeyPair();

      setE2eeKeys(generated);
      await E2EEClient.saveKeys(generated); // durable: encrypted IndexedDB vault

      return generated;
    } catch (err) {
      const errorMessage = 'Failed to setup E2EE keys';
      setError(errorMessage);
      console.error('[Auth Hook] E2EE setup error:', err.message);
      throw err;
    } finally {
      setIsLoading(false);
    }
  }, []);

  const setupBiometric = useCallback(async () => {
    setIsLoading(true);
    setError(null);

    try {

      if (!WebAuthnHelper.isWebAuthnSupported()) {
        throw new Error('WebAuthn not supported in this browser');
      }

      const { options } = await AuthAPI.getBiometricRegistrationOptions();
      const regResponse = await WebAuthnHelper.registerPasskey(options);
      const response = await AuthAPI.verifyBiometricRegistration(regResponse);

      if (user) {
        const updatedUser = { ...user, biometricEnabled: true };
        setUser(updatedUser);
        localStorage.setItem('user', JSON.stringify(updatedUser));
      }

      return response;
    } catch (err) {
      const errorMessage = err.message || 'Biometric setup failed';
      setError(errorMessage);
      console.error('[Auth Hook] Biometric setup error:', errorMessage);
      throw err;
    } finally {
      setIsLoading(false);
    }
  }, [user]);

  const markMFAEnabled = useCallback(() => {
    if (!user) return;
    const updatedUser = { ...user, mfaEnabled: true };
    setUser(updatedUser);
    localStorage.setItem('user', JSON.stringify(updatedUser));
  }, [user]);

  const logout = useCallback(() => {

    localStorage.removeItem('authToken');
    localStorage.removeItem('user');
    localStorage.removeItem('e2eePublicKey');
    // The encrypted IndexedDB key vault and e2eeLastSyncedKey are intentionally kept
    // so the same device can re-authenticate without triggering new-device detection.

    setUser(null);
    setIsAuthenticated(false);
    setIsE2eeSynced(false);
    setMfaRequired(false);
    setMfaToken(null);
    setE2eeKeys(null);
    setError(null);

  }, []);

  return {
    user,
    isAuthenticated,
    isLoading,
    error,
    mfaRequired,
    e2eeKeys,
    isE2eeSynced,
    register,
    login,
    verifyMFA,
    authenticateWithBiometric,
    setupE2EE,
    setupBiometric,
    markMFAEnabled,
    logout
  };
};

export default useAuth;
