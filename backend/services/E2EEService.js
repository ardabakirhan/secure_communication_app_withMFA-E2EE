const crypto = require('crypto');

class E2EEService {
  static normalizeKeyBundle(bundle) {
    if (typeof bundle === 'string') {
      return bundle;
    }

    if (bundle && typeof bundle === 'object' && bundle.key) {
      return bundle.key;
    }

    throw new Error('Invalid key bundle');
  }

  /**
   * Generate a Curve25519 (X25519) key pair for the user.
   * Keys are returned as base64-encoded DER bundles.
   */
  static generateKeyPair() {

    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519', {
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'der' }
    });

    const publicKeyBundle = {
      algorithm: 'X25519',
      format: 'spki',
      key: publicKey.toString('base64')
    };

    const privateKeyBundle = {
      algorithm: 'X25519',
      format: 'pkcs8',
      key: privateKey.toString('base64')
    };

    return {
      publicKey: publicKeyBundle,
      privateKey: privateKeyBundle
    };
  }

  /**
   * Derive a shared secret using X25519 key agreement.
   */
  static generateSharedSecret(privateKeyBundle, publicKeyBundle) {
    try {
      const privateKey = crypto.createPrivateKey({
        key: Buffer.from(this.normalizeKeyBundle(privateKeyBundle), 'base64'),
        format: 'der',
        type: 'pkcs8'
      });

      const publicKey = crypto.createPublicKey({
        key: Buffer.from(this.normalizeKeyBundle(publicKeyBundle), 'base64'),
        format: 'der',
        type: 'spki'
      });

      const sharedSecret = crypto.diffieHellman({ privateKey, publicKey });
      return sharedSecret;
    } catch (error) {
      console.error('[E2EE] Shared secret generation failed:', error.message);
      throw error;
    }
  }

  /**
   * Derive an AES-256 key from a shared secret using HKDF.
   */
  static deriveKey(sharedSecret, salt) {
    try {
      const saltBuffer = Buffer.isBuffer(salt) ? salt : Buffer.from(String(salt));
      const key = crypto.hkdfSync(
        'sha256',
        sharedSecret,
        saltBuffer,
        Buffer.from('thesis-e2ee'),
        32
      );
      return key;
    } catch (error) {
      console.error('[E2EE] Key derivation failed:', error.message);
      throw error;
    }
  }

  /**
   * Encrypt plaintext with AES-256-GCM using a Curve25519-derived key.
   */
  static encrypt(senderPrivateKeyBundle, recipientPublicKeyBundle, plaintext) {
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const sharedSecret = this.generateSharedSecret(senderPrivateKeyBundle, recipientPublicKeyBundle);
    const key = this.deriveKey(sharedSecret, salt);

    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([
      cipher.update(String(plaintext), 'utf8'),
      cipher.final()
    ]);
    const authTag = cipher.getAuthTag();

    return {
      algorithm: 'X25519-AES-256-GCM',
      ciphertext: ciphertext.toString('base64'),
      iv: iv.toString('base64'),
      salt: salt.toString('base64'),
      authTag: authTag.toString('base64')
    };
  }

  /**
   * Decrypt ciphertext with AES-256-GCM using a Curve25519-derived key.
   */
  static decrypt(recipientPrivateKeyBundle, senderPublicKeyBundle, payload) {
    try {
      const bundle = typeof payload === 'string' ? JSON.parse(payload) : payload;
      const salt = Buffer.from(bundle.salt, 'base64');
      const iv = Buffer.from(bundle.iv, 'base64');
      const authTag = Buffer.from(bundle.authTag, 'base64');
      const ciphertext = Buffer.from(bundle.ciphertext, 'base64');
      const sharedSecret = this.generateSharedSecret(recipientPrivateKeyBundle, senderPublicKeyBundle);
      const key = this.deriveKey(sharedSecret, salt);

      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAuthTag(authTag);

      const plaintext = Buffer.concat([
        decipher.update(ciphertext),
        decipher.final()
      ]).toString('utf8');

      return plaintext;
    } catch (error) {
      console.error('[E2EE] Decryption failed:', error.message);
      throw error;
    }
  }

  /**
   * Create a hash of data for integrity verification.
   */
  static hashData(data) {
    return crypto.createHash('sha256').update(data).digest('hex');
  }
}

module.exports = E2EEService;
