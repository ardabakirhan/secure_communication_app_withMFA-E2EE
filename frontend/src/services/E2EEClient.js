/**
 * E2EE Client Service
 * 
 * This service handles all encryption/decryption operations in the browser.
 * CRITICAL: Private keys are NEVER sent to the server.
 * All encryption/decryption happens only in the client-side browser.
 */

class E2EEClient {
  /**
   * Generate a Curve25519 (X25519) key pair in the browser
   * @returns {Promise<Object>} { publicKey: CryptoKey, privateKey: CryptoKey, publicKeyBase64: string }
   */
  static async generateKeyPair() {

    if (!window.crypto?.subtle) {
      throw new Error('Web Crypto API is not available in this browser');
    }

    const keyPair = await window.crypto.subtle.generateKey(
      {
        name: 'X25519'
      },
      true, // extractable
      ['deriveBits']
    );

    const publicKeyRaw = await window.crypto.subtle.exportKey('raw', keyPair.publicKey);
    const privateKeyPkcs8 = await window.crypto.subtle.exportKey('pkcs8', keyPair.privateKey);

    return {
      publicKey: keyPair.publicKey,
      privateKey: keyPair.privateKey,
      publicKeyBase64: this.arrayBufferToBase64(publicKeyRaw),
      privateKeyBase64: this.arrayBufferToBase64(privateKeyPkcs8)
    };
  }

  /**
   * Import a Curve25519 public key from base64 raw format
   * @param {string} publicKeyBase64 - Public key in base64 raw format OR JSON-wrapped format
   * @returns {Promise<CryptoKey>} Imported public key
   * @throws {Error} If base64 is invalid or import fails
   */
  static async importPublicKeyBase64(publicKeyBase64) {

    try {
      if (!publicKeyBase64 || typeof publicKeyBase64 !== 'string') {
        throw new Error('Public key must be a non-empty string');
      }

      // **CRITICAL FIX**: Handle JSON-wrapped keys
      // If the key is stored as {"algorithm":"X25519", "key":"MCowB..."}, extract the .key property
      let keyString = publicKeyBase64;
      if (keyString.trim().startsWith('{')) {
        try {
          const parsed = JSON.parse(keyString);
          if (parsed.key && typeof parsed.key === 'string') {
            keyString = parsed.key;
          }
        } catch (parseError) {
          console.warn('[E2EE] Failed to parse JSON-wrapped key, treating as raw Base64:', parseError.message);
        }
      }

      const bytes = new Uint8Array(this.base64ToArrayBuffer(keyString));

      const publicKey = await window.crypto.subtle.importKey(
        'raw',
        bytes.buffer,
        { name: 'X25519' },
        true,
        []
      );

      return publicKey;
    } catch (error) {
      console.error('[E2EE] Failed to import public key:', error.message);
      throw new Error(`importPublicKeyBase64 failed: ${error.message}`);
    }
  }

  /**
   * Derive an AES key from X25519 shared secret
   * @param {CryptoKey} privateKey - Private key
   * @param {CryptoKey} publicKey - Public key
   * @param {Uint8Array} salt - Salt value
   * @returns {Promise<CryptoKey>} Derived AES key
   */
  static async deriveAesKey(privateKey, publicKey, salt) {
    // Type guard: ensure both keys are valid CryptoKey objects
    if (!(publicKey instanceof CryptoKey)) {
      console.error('[E2EE] Type guard failed: publicKey is not a CryptoKey', {
        type: typeof publicKey,
        constructor: publicKey?.constructor?.name,
        isNull: publicKey === null,
        isUndefined: publicKey === undefined
      });
      throw new Error(`deriveBits requires a valid CryptoKey object, got ${typeof publicKey}`);
    }

    if (!(privateKey instanceof CryptoKey)) {
      console.error('[E2EE] Type guard failed: privateKey is not a CryptoKey', {
        type: typeof privateKey,
        constructor: privateKey?.constructor?.name
      });
      throw new Error(`deriveBits requires a valid CryptoKey privateKey object`);
    }

    // **CRITICAL**: Validate algorithm names match
    const privateAlgo = privateKey.algorithm?.name;
    const publicAlgo = publicKey.algorithm?.name;
    
    if (privateAlgo !== publicAlgo) {
      console.error('[E2EE] Algorithm mismatch:', {
        privateKeyAlgorithm: privateAlgo,
        publicKeyAlgorithm: publicAlgo
      });
      throw new Error(`Algorithm mismatch: private key uses ${privateAlgo}, public key uses ${publicAlgo}`);
    }

    if (privateAlgo !== 'X25519') {
      console.error('[E2EE] Unexpected algorithm:', privateAlgo);
      throw new Error(`Expected X25519 algorithm, got ${privateAlgo}`);
    }

    const sharedBits = await window.crypto.subtle.deriveBits(
      {
        name: 'X25519',
        public: publicKey
      },
      privateKey,
      256
    );

    const sharedKey = await window.crypto.subtle.importKey(
      'raw',
      sharedBits,
      'HKDF',
      false,
      ['deriveKey']
    );

    return window.crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt,
        info: new TextEncoder().encode('thesis-e2ee')
      },
      sharedKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Encrypt data using Curve25519-derived AES-256-GCM
   * @param {CryptoKey} privateKey - Private key
   * @param {CryptoKey|string} publicKey - Public key or base64 string
   * @param {string} plaintext - Data to encrypt
   * @returns {Promise<string>} JSON encoded ciphertext bundle
   * @throws {Error} If encryption fails
   */
  static async encrypt(privateKey, publicKey, plaintext) {

    try {
      // Validate inputs
      if (!privateKey) {
        throw new Error('Private key is required for encryption');
      }
      if (!publicKey) {
        throw new Error('Public key is required for encryption');
      }
      if (!plaintext) {
        throw new Error('Plaintext is required for encryption');
      }

      // Import public key if it's a string, otherwise use directly
      let importedPublicKey = publicKey;
      if (typeof publicKey === 'string') {
        importedPublicKey = await this.importPublicKeyBase64(publicKey);
      }

      // Type guard: ensure we have a valid CryptoKey before encryption
      if (!(importedPublicKey instanceof CryptoKey)) {
        throw new Error(`Expected CryptoKey for encryption, got ${typeof importedPublicKey} (${importedPublicKey?.constructor?.name})`);
      }

      const salt = window.crypto.getRandomValues(new Uint8Array(16));
      const iv = window.crypto.getRandomValues(new Uint8Array(12));
      const aesKey = await this.deriveAesKey(privateKey, importedPublicKey, salt);
      const data = new TextEncoder().encode(plaintext);
      const encrypted = await window.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        aesKey,
        data
      );

      const encryptedBase64 = this.arrayBufferToBase64(encrypted);

      return JSON.stringify({
        algorithm: 'X25519-AES-256-GCM',
        ciphertext: encryptedBase64,
        iv: this.arrayBufferToBase64(iv),
        salt: this.arrayBufferToBase64(salt)
      });
    } catch (error) {
      console.error('[E2EE] Encryption failed:', error.message);
      throw new Error(`Encryption failed: ${error.message}`);
    }
  }

  /**
   * Decrypt data using Curve25519-derived AES-256-GCM
   * CRITICAL: This is a local-only operation, private key never leaves the browser
   * @param {CryptoKey} privateKey - Private key
   * @param {CryptoKey|string} publicKey - Public key or base64 string
   * @param {string|Object} ciphertextBundle - JSON bundle or parsed object
   * @returns {Promise<string>} Decrypted plaintext
   */
  static async decrypt(privateKey, publicKey, ciphertextBundle) {

    try {
      const payload = typeof ciphertextBundle === 'string' ? JSON.parse(ciphertextBundle) : ciphertextBundle;
      
      // Import public key if it's a string, otherwise use directly
      let importedPublicKey = publicKey;
      if (typeof publicKey === 'string') {
        importedPublicKey = await this.importPublicKeyBase64(publicKey);
      }

      // Type guard: ensure we have a valid CryptoKey before decryption
      if (!(importedPublicKey instanceof CryptoKey)) {
        throw new Error(`Expected CryptoKey for decryption, got ${typeof importedPublicKey}`);
      }

      const salt = this.base64ToArrayBuffer(payload.salt);
      const iv = this.base64ToArrayBuffer(payload.iv);
      const encrypted = this.base64ToArrayBuffer(payload.ciphertext);
      const aesKey = await this.deriveAesKey(privateKey, importedPublicKey, new Uint8Array(salt));
      const decrypted = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: new Uint8Array(iv) },
        aesKey,
        encrypted
      );

      const plaintext = new TextDecoder().decode(decrypted);

      return plaintext;
    } catch (error) {
      console.error('[E2EE] Decryption failed:', error.message);
      throw error;
    }
  }

  /**
   * Encrypt binary data with a random AES-GCM key, then wrap that key using
   * X25519-derived AES-GCM for the recipient.
   * @param {CryptoKey} privateKey - Sender private key
   * @param {CryptoKey|string} publicKey - Recipient public key or base64 string
   * @param {ArrayBuffer} dataBuffer - Raw binary data
   * @returns {Promise<Object>} Encrypted payload + wrapped key metadata
   */
  static async encryptFileBundle(privateKey, publicKey, dataBuffer) {
    if (!dataBuffer || !(dataBuffer instanceof ArrayBuffer)) {
      throw new Error('encryptFileBundle requires an ArrayBuffer');
    }

    let importedPublicKey = publicKey;
    if (typeof publicKey === 'string') {
      importedPublicKey = await this.importPublicKeyBase64(publicKey);
    }

    if (!(importedPublicKey instanceof CryptoKey)) {
      throw new Error('Recipient public key is invalid for file encryption');
    }

    const fileKey = await window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
    const fileIv = window.crypto.getRandomValues(new Uint8Array(12));
    const encryptedFile = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: fileIv },
      fileKey,
      dataBuffer
    );

    const fileKeyRaw = await window.crypto.subtle.exportKey('raw', fileKey);
    const keySalt = window.crypto.getRandomValues(new Uint8Array(16));
    const keyIv = window.crypto.getRandomValues(new Uint8Array(12));
    const wrappingKey = await this.deriveAesKey(privateKey, importedPublicKey, keySalt);
    const wrappedKey = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: keyIv },
      wrappingKey,
      fileKeyRaw
    );

    return {
      encryptedFile,
      fileIv: this.arrayBufferToBase64(fileIv),
      wrappedKey: this.arrayBufferToBase64(wrappedKey),
      wrappedKeyIv: this.arrayBufferToBase64(keyIv),
      wrappedKeySalt: this.arrayBufferToBase64(keySalt),
      keyAlgorithm: 'X25519-AES-256-GCM',
      fileAlgorithm: 'AES-256-GCM'
    };
  }

  /**
   * Decrypt an encrypted file buffer using wrapped AES key metadata.
   * @param {CryptoKey} privateKey - Recipient private key
   * @param {CryptoKey|string} publicKey - Sender public key or base64 string
   * @param {ArrayBuffer} encryptedBuffer - Encrypted file data
   * @param {Object} metadata - Wrapped key metadata
   * @returns {Promise<ArrayBuffer>} Decrypted file buffer
   */
  static async decryptFileBundle(privateKey, publicKey, encryptedBuffer, metadata) {
    if (!encryptedBuffer || !(encryptedBuffer instanceof ArrayBuffer)) {
      throw new Error('decryptFileBundle requires an ArrayBuffer');
    }
    if (!metadata?.wrappedKey || !metadata?.wrappedKeyIv || !metadata?.wrappedKeySalt) {
      throw new Error('decryptFileBundle requires wrapped key metadata');
    }

    let importedPublicKey = publicKey;
    if (typeof publicKey === 'string') {
      importedPublicKey = await this.importPublicKeyBase64(publicKey);
    }

    if (!(importedPublicKey instanceof CryptoKey)) {
      throw new Error('Sender public key is invalid for file decryption');
    }

    const keySalt = new Uint8Array(this.base64ToArrayBuffer(metadata.wrappedKeySalt));
    const keyIv = new Uint8Array(this.base64ToArrayBuffer(metadata.wrappedKeyIv));
    const wrappedKeyBytes = this.base64ToArrayBuffer(metadata.wrappedKey);

    const wrappingKey = await this.deriveAesKey(privateKey, importedPublicKey, keySalt);
    const rawFileKey = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: keyIv },
      wrappingKey,
      wrappedKeyBytes
    );

    const fileKey = await window.crypto.subtle.importKey(
      'raw',
      rawFileKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );

    const fileIv = new Uint8Array(this.base64ToArrayBuffer(metadata.fileIv));
    return window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fileIv },
      fileKey,
      encryptedBuffer
    );
  }

  /**
   * Generate a random group AES-256-GCM key and return base64 form.
   * @returns {Promise<string>} Base64-encoded raw group key
   */
  static async generateGroupKey() {
    const key = await window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
    const raw = await window.crypto.subtle.exportKey('raw', key);
    return this.arrayBufferToBase64(raw);
  }

  /**
   * Encrypt the group key for a member using X25519-derived AES-GCM.
   * @param {CryptoKey} senderPrivateKey
   * @param {CryptoKey|string} memberPublicKey
   * @param {string} groupKeyBase64
   * @param {string} senderPublicKeyBase64
   * @returns {Promise<Object>} Encrypted group key bundle
   */
  static async encryptGroupKeyForMember(senderPrivateKey, memberPublicKey, groupKeyBase64, senderPublicKeyBase64) {
    if (!groupKeyBase64) {
      throw new Error('Group key is required');
    }

    let importedPublicKey = memberPublicKey;
    if (typeof memberPublicKey === 'string') {
      importedPublicKey = await this.importPublicKeyBase64(memberPublicKey);
    }

    if (!(importedPublicKey instanceof CryptoKey)) {
      throw new Error('Member public key is invalid');
    }

    const groupKeyRaw = this.base64ToArrayBuffer(groupKeyBase64);
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const wrappingKey = await this.deriveAesKey(senderPrivateKey, importedPublicKey, salt);
    const wrappedKey = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      wrappingKey,
      groupKeyRaw
    );

    return {
      wrappedKey: this.arrayBufferToBase64(wrappedKey),
      wrappedKeyIv: this.arrayBufferToBase64(iv),
      wrappedKeySalt: this.arrayBufferToBase64(salt),
      senderPublicKey: senderPublicKeyBase64 || '',
      // Record which member public key this copy was wrapped for, so an active
      // member can later detect when a member's key changed and silently re-wrap.
      memberPublicKey: typeof memberPublicKey === 'string' ? memberPublicKey : ''
    };
  }

  /**
   * Decrypt the group key using member private key and sender public key.
   * @param {CryptoKey} memberPrivateKey
   * @param {CryptoKey|string} senderPublicKey
   * @param {Object} encryptedBundle
   * @returns {Promise<string>} Base64-encoded raw group key
   */
  static async decryptGroupKeyForMember(memberPrivateKey, senderPublicKey, encryptedBundle) {
    if (!encryptedBundle?.wrappedKey || !encryptedBundle?.wrappedKeyIv || !encryptedBundle?.wrappedKeySalt) {
      throw new Error('Encrypted group key bundle is incomplete');
    }

    let importedPublicKey = senderPublicKey;
    if (typeof senderPublicKey === 'string') {
      importedPublicKey = await this.importPublicKeyBase64(senderPublicKey);
    }

    if (!(importedPublicKey instanceof CryptoKey)) {
      throw new Error('Sender public key is invalid');
    }

    const salt = new Uint8Array(this.base64ToArrayBuffer(encryptedBundle.wrappedKeySalt));
    const iv = new Uint8Array(this.base64ToArrayBuffer(encryptedBundle.wrappedKeyIv));
    const wrappedKeyBytes = this.base64ToArrayBuffer(encryptedBundle.wrappedKey);

    const wrappingKey = await this.deriveAesKey(memberPrivateKey, importedPublicKey, salt);
    const groupKeyRaw = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      wrappingKey,
      wrappedKeyBytes
    );

    return this.arrayBufferToBase64(groupKeyRaw);
  }

  /**
   * Encrypt plaintext with a group AES key (base64 or CryptoKey).
   * @param {string|CryptoKey} groupKey
   * @param {string} plaintext
   * @returns {Promise<Object>} Ciphertext bundle
   */
  static async encryptWithGroupKey(groupKey, plaintext) {
    let key = groupKey;
    if (typeof groupKey === 'string') {
      const raw = this.base64ToArrayBuffer(groupKey);
      key = await window.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    }

    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const data = new TextEncoder().encode(plaintext);
    const encrypted = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);

    return {
      algorithm: 'AES-256-GCM',
      ciphertext: this.arrayBufferToBase64(encrypted),
      iv: this.arrayBufferToBase64(iv)
    };
  }

  /**
   * Decrypt ciphertext with a group AES key (base64 or CryptoKey).
   * @param {string|CryptoKey} groupKey
   * @param {Object} bundle
   * @returns {Promise<string>} Decrypted plaintext
   */
  static async decryptWithGroupKey(groupKey, bundle) {
    let key = groupKey;
    if (typeof groupKey === 'string') {
      const raw = this.base64ToArrayBuffer(groupKey);
      key = await window.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    }

    const iv = new Uint8Array(this.base64ToArrayBuffer(bundle.iv));
    const encrypted = this.base64ToArrayBuffer(bundle.ciphertext);
    const decrypted = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, encrypted);
    return new TextDecoder().decode(decrypted);
  }

  // ─────────────────────────────────────────────────────────────────────────
  // Encrypted private-key vault (PBKDF2 100k + AES-256-GCM, persisted in IndexedDB)
  //
  // The X25519 private key is NEVER written to localStorage or IndexedDB in
  // plaintext. At rest it is sealed with AES-256-GCM under a key derived via
  // PBKDF2-HMAC-SHA-256 (100,000 iterations) from a high-entropy, per-device
  // secret. That device secret is itself encrypted with a *non-extractable*
  // AES-GCM CryptoKey kept in IndexedDB, whose raw bytes the browser never
  // exposes to script — so copying the on-disk IndexedDB files reveals neither
  // the secret, the derived key, nor the private key. Being password-less, the
  // vault unlocks transparently across the password-login, MFA, biometric
  // (WebAuthn) and session-restore flows, none of which carry the account
  // password.
  // ─────────────────────────────────────────────────────────────────────────

  /** Number of PBKDF2 iterations used to derive the vault key. */
  static VAULT_ITERATIONS = 100000;

  /** In-memory copy of the decrypted key pair for the active session. */
  static _memoryKeys = null;

  /** Synchronous accessor for the active session's decrypted key pair (or null). */
  static getCachedKeys() {
    return this._memoryKeys;
  }

  /** Promise wrapper: read a single record from the 'keys' object store. */
  static _idbGet(db, id) {
    return new Promise((resolve, reject) => {
      const req = db.transaction(['keys'], 'readonly').objectStore('keys').get(id);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  }

  /** Promise wrapper: write a single record to the 'keys' object store. */
  static _idbPut(db, record) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(['keys'], 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
      tx.objectStore('keys').put(record);
    });
  }

  /** Promise wrapper: delete a single record (best-effort) from the store. */
  static _idbDelete(db, id) {
    return new Promise((resolve) => {
      const tx = db.transaction(['keys'], 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
      tx.objectStore('keys').delete(id);
    });
  }

  /**
   * Get (or lazily create) the non-extractable AES-GCM device key. Its raw
   * bytes never leave the browser keystore, so it can seal the device secret
   * at rest without itself being recoverable from a stolen IndexedDB file.
   * @param {IDBDatabase} db
   * @returns {Promise<CryptoKey>}
   */
  static async _getDeviceKey(db) {
    const existing = await this._idbGet(db, 'e2ee-device-key');
    if (existing?.key) return existing.key;
    const key = await window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable
      ['encrypt', 'decrypt']
    );
    await this._idbPut(db, { id: 'e2ee-device-key', key });
    return key;
  }

  /**
   * Get (or lazily create) the per-device 256-bit secret that feeds PBKDF2.
   * Stored only as AES-GCM ciphertext sealed by the non-extractable device key.
   * @param {IDBDatabase} db
   * @param {CryptoKey} deviceKey
   * @returns {Promise<Uint8Array>}
   */
  static async _getDeviceSecret(db, deviceKey) {
    const existing = await this._idbGet(db, 'e2ee-device-secret');
    if (existing?.ciphertext && existing?.iv) {
      const iv = new Uint8Array(this.base64ToArrayBuffer(existing.iv));
      const plain = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv },
        deviceKey,
        this.base64ToArrayBuffer(existing.ciphertext)
      );
      return new Uint8Array(plain);
    }
    const secret = window.crypto.getRandomValues(new Uint8Array(32));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, deviceKey, secret);
    await this._idbPut(db, {
      id: 'e2ee-device-secret',
      ciphertext: this.arrayBufferToBase64(ciphertext),
      iv: this.arrayBufferToBase64(iv)
    });
    return secret;
  }

  /**
   * Derive the AES-256-GCM vault key from the device secret using
   * PBKDF2-HMAC-SHA-256 with VAULT_ITERATIONS (100,000) iterations.
   * @param {BufferSource} secretBytes
   * @param {Uint8Array} salt
   * @returns {Promise<CryptoKey>}
   */
  static async _deriveVaultKey(secretBytes, salt) {
    const baseKey = await window.crypto.subtle.importKey(
      'raw',
      secretBytes,
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return window.crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: this.VAULT_ITERATIONS, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Open IndexedDB database for key storage
   * @returns {Promise<IDBDatabase>} IndexedDB instance
   */
  static openIndexedDB() {
    return new Promise((resolve, reject) => {
      const request = window.indexedDB.open('ThesisApp', 1);

      request.onerror = () => reject(request.error);
      request.onsuccess = () => resolve(request.result);

      request.onupgradeneeded = (event) => {
        const db = event.target.result;
        if (!db.objectStoreNames.contains('keys')) {
          db.createObjectStore('keys', { keyPath: 'id' });
        }
      };
    });
  }

  /**
   * Durable read of THIS device's E2EE key pair from the encrypted IndexedDB vault.
   * Returns { publicKeyBase64, privateKeyBase64 } or null if the device has no key yet.
   * The private key is decrypted in memory only (PBKDF2 100k + AES-256-GCM); it is never
   * read back from any plaintext store. NEVER generates a key — the caller decides when
   * generation is appropriate. As long as the vault exists, the same stable key is
   * returned and re-sent to the backend (fix for the false "new device / chat reset" bug).
   * Legacy plaintext key material from earlier builds is transparently migrated into the
   * encrypted vault and then deleted, so existing users are not forced through a reset.
   */
  static async loadKeys() {
    // 0) Active session cache (already decrypted into memory)
    if (this._memoryKeys?.publicKeyBase64 && this._memoryKeys?.privateKeyBase64) {
      return this._memoryKeys;
    }

    // 1) One-time migration: legacy PLAINTEXT localStorage keys → encrypted vault
    try {
      const legacy = JSON.parse(localStorage.getItem('e2eeKeys') || 'null');
      if (legacy?.publicKeyBase64 && legacy?.privateKeyBase64) {
        await this.saveKeys(legacy); // encrypts into the vault and removes the plaintext copy
        return this._memoryKeys;
      }
    } catch {
      /* corrupted legacy cache — ignore */
    }

    try {
      const db = await this.openIndexedDB();

      // 1b) One-time migration: legacy PLAINTEXT IndexedDB keypair record → encrypted vault
      const legacyRecord = await this._idbGet(db, 'e2ee-keypair');
      if (legacyRecord?.publicKeyBase64 && legacyRecord?.privateKeyBase64) {
        await this.saveKeys({
          publicKeyBase64: legacyRecord.publicKeyBase64,
          privateKeyBase64: legacyRecord.privateKeyBase64
        });
        return this._memoryKeys;
      }

      // 2) Decrypt the vault
      const vault = await this._idbGet(db, 'e2ee-vault');
      if (!vault?.ciphertext) return null;

      const deviceKey = await this._getDeviceKey(db);
      const secret = await this._getDeviceSecret(db, deviceKey);
      const salt = new Uint8Array(this.base64ToArrayBuffer(vault.salt));
      const iv = new Uint8Array(this.base64ToArrayBuffer(vault.iv));
      const vaultKey = await this._deriveVaultKey(secret, salt);
      const plain = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv },
        vaultKey,
        this.base64ToArrayBuffer(vault.ciphertext)
      );
      const privateKeyBase64 = new TextDecoder().decode(plain);
      this._memoryKeys = { publicKeyBase64: vault.publicKeyBase64, privateKeyBase64 };
      return this._memoryKeys;
    } catch (error) {
      console.warn('[E2EE] loadKeys: vault unavailable/undecryptable:', error.message);
      return null;
    }
  }

  /**
   * Durably persist the device E2EE key pair, encrypting the private key at rest.
   * The public key (not secret) is stored in cleartext within the vault record; the
   * private key is sealed with AES-256-GCM under a PBKDF2-derived (100k) key (see the
   * vault notes above). The decrypted pair is cached in memory for the active session.
   * No plaintext private key is ever written to localStorage or IndexedDB.
   */
  static async saveKeys(keys) {
    if (!keys?.publicKeyBase64 || !keys?.privateKeyBase64) {
      throw new Error('saveKeys: both publicKeyBase64 and privateKeyBase64 are required');
    }
    const payload = {
      publicKeyBase64: keys.publicKeyBase64,
      privateKeyBase64: keys.privateKeyBase64
    };
    // Keep the decrypted pair in memory for this session (in-memory only).
    this._memoryKeys = payload;

    const db = await this.openIndexedDB();
    const deviceKey = await this._getDeviceKey(db);
    const secret = await this._getDeviceSecret(db, deviceKey);
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const vaultKey = await this._deriveVaultKey(secret, salt);
    const ciphertext = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      vaultKey,
      new TextEncoder().encode(payload.privateKeyBase64)
    );

    await this._idbPut(db, {
      id: 'e2ee-vault',
      alg: 'PBKDF2-SHA256-100000+AES-256-GCM',
      iterations: this.VAULT_ITERATIONS,
      publicKeyBase64: payload.publicKeyBase64,
      ciphertext: this.arrayBufferToBase64(ciphertext),
      iv: this.arrayBufferToBase64(iv),
      salt: this.arrayBufferToBase64(salt),
      updatedAt: new Date().toISOString()
    });

    // Purge any legacy PLAINTEXT key material left by earlier builds.
    try { localStorage.removeItem('e2eeKeys'); } catch { /* ignore */ }
    await this._idbDelete(db, 'e2ee-keypair');

    return true;
  }

  /**
   * Convert ArrayBuffer to Base64
   * @param {ArrayBuffer} buffer - Buffer to convert
   * @returns {string} Base64 string
   */
  static arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  /**
   * Convert Base64 to ArrayBuffer with sanitization
   * Handles whitespace, newlines, and data-URI prefixes
   * @param {string} base64 - Base64 string (may contain whitespace or prefixes)
   * @returns {ArrayBuffer} ArrayBuffer
   * @throws {Error} If input is not a valid string or cannot be decoded
   */
  static base64ToArrayBuffer(base64) {
    // Type check: ensure we have a string
    if (typeof base64 !== 'string') {
      throw new Error(`base64ToArrayBuffer: Expected string, got ${typeof base64}`);
    }

    if (!base64) {
      throw new Error('base64ToArrayBuffer: Input string is empty');
    }

    try {
      // Sanitize the base64 string (more forgiving approach)
      let sanitized = base64
        .trim()                    // Remove leading/trailing whitespace
        .replace(/\s/g, '')        // Remove all whitespace (spaces, tabs, newlines)
        .replace(/["']/g, '')      // Remove any quotes (single or double)
        .replace(/^data:[^,]+,/, ''); // Remove data-URI prefix if present (e.g., "data:application/octet-stream;base64,...")

      if (!sanitized) {
        throw new Error('base64ToArrayBuffer: String is empty after sanitization');
      }

      // Debug logging to see what we're processing

      // Validate base64 format (more forgiving - allow standard and URL-safe variants)
      // Base64: A-Z a-z 0-9 + /
      // URL-safe base64: A-Z a-z 0-9 - _
      // Padding: =
      if (!/^[A-Za-z0-9+/\-_]*={0,2}$/.test(sanitized)) {
        console.error('[E2EE] Invalid base64 format. Pattern check failed:', {
          length: sanitized.length,
          firstChars: sanitized.substring(0, 20),
          lastChars: sanitized.substring(sanitized.length - 5)
        });
        throw new Error('base64ToArrayBuffer: String contains invalid base64 characters');
      }

      const binary = atob(sanitized);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes.buffer;
    } catch (error) {
      console.error('[E2EE] base64ToArrayBuffer error:', error.message);
      throw new Error(`base64ToArrayBuffer failed: ${error.message}`);
    }
  }

  /**
   * Create a hash of data for integrity verification
   * @param {string} data - Data to hash
   * @returns {Promise<string>} Hex encoded hash
   */
  static async hashData(data) {
    const encoder = new TextEncoder();
    const dataBuffer = encoder.encode(data);
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', dataBuffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  }

  /**
   * Sign data using HMAC-SHA256 with derived key from private key
   * CRITICAL: This operation happens entirely in the browser, private key never sent to server
   * @param {CryptoKey} privateKey - Private key for signing
   * @param {string} plaintext - Data to sign
   * @returns {Promise<string>} Base64-encoded HMAC-SHA256 signature
   */
  static async sign(privateKey, plaintext) {

    try {
      // Export private key to use its material for HMAC key derivation
      const privateKeyPkcs8 = await window.crypto.subtle.exportKey('pkcs8', privateKey);
      const keyMaterial = privateKeyPkcs8.slice(0, 32); // Use first 32 bytes for HMAC key

      // Import as HMAC key
      const hmacKey = await window.crypto.subtle.importKey(
        'raw',
        keyMaterial,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      );

      // Sign the plaintext
      const data = new TextEncoder().encode(plaintext);
      const signature = await window.crypto.subtle.sign('HMAC', hmacKey, data);

      const signatureBase64 = this.arrayBufferToBase64(signature);

      return signatureBase64;
    } catch (error) {
      console.error('[E2EE] Signing failed:', error.message);
      throw error;
    }
  }

  /**
   * Verify a signature using HMAC-SHA256
   * @param {CryptoKey} privateKey - Private key used for signing
   * @param {string} plaintext - Original plaintext
   * @param {string} signatureBase64 - Base64-encoded signature to verify
   * @returns {Promise<boolean>} Verification result
   */
  static async verifySignature(privateKey, plaintext, signatureBase64) {

    try {
      // Export private key to use its material for HMAC key derivation
      const privateKeyPkcs8 = await window.crypto.subtle.exportKey('pkcs8', privateKey);
      const keyMaterial = privateKeyPkcs8.slice(0, 32); // Use first 32 bytes for HMAC key

      // Import as HMAC key
      const hmacKey = await window.crypto.subtle.importKey(
        'raw',
        keyMaterial,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['verify']
      );

      // Verify signature
      const data = new TextEncoder().encode(plaintext);
      const signatureBuffer = this.base64ToArrayBuffer(signatureBase64);
      const isValid = await window.crypto.subtle.verify('HMAC', hmacKey, signatureBuffer, data);

      return isValid;
    } catch (error) {
      console.error('[E2EE] Signature verification failed:', error.message);
      return false;
    }
  }
}

export default E2EEClient;
