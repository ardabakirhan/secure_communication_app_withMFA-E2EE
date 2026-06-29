const speakeasy = require('speakeasy');
const QRCode = require('qrcode');

class MFAService {
  /**
   * Generate a new TOTP secret for the user
   * @returns {Object} Secret and QR code data
   */
  static async generateSecret(email) {
    const secret = speakeasy.generateSecret({
      name: `Thesis App (${email})`,
      issuer: 'Thesis Application',
      length: 32
    });

    // Generate QR Code
    const qrCodeDataUrl = await QRCode.toDataURL(secret.otpauth_url);

    return {
      secret: secret.base32,
      qrCode: qrCodeDataUrl,
      manualEntryKey: secret.base32,
      otpauth_url: secret.otpauth_url
    };
  }

  /**
   * Verify a TOTP token
   * @param {string} secret - The base32 encoded secret
   * @param {string} token - The 6-digit token to verify
   * @returns {boolean} Whether the token is valid
   */
  static verifyToken(secret, token) {
    const verified = speakeasy.totp.verify({
      secret: secret,
      encoding: 'base32',
      token: token,
      window: parseInt(process.env.TOTP_WINDOW || 1)
    });

    return verified;
  }

  /**
   * Generate backup codes for MFA recovery
   * @returns {Array} Array of 10 backup codes
   */
  static generateBackupCodes() {
    const codes = [];
    for (let i = 0; i < 10; i++) {
      const code = Math.random()
        .toString(36)
        .substring(2, 10)
        .toUpperCase()
        .padEnd(8, '0');
      codes.push(code);
    }
    return codes;
  }

  /**
   * Verify a backup code and remove it from the list
   * @param {Array} codes - List of backup codes
   * @param {string} code - Code to verify
   * @returns {Object} Updated codes array and boolean indicating if code was valid
   */
  static verifyBackupCode(codes, code) {
    const index = codes.indexOf(code.toUpperCase());
    if (index === -1) {
      return { valid: false, codes };
    }

    codes.splice(index, 1);
    return { valid: true, codes };
  }
}

module.exports = MFAService;
