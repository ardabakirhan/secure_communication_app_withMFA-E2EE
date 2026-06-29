const { DataTypes } = require('sequelize');
const sequelize = require('../config/database');
const bcrypt = require('bcryptjs');

const User = sequelize.define('User', {
  id: {
    type: DataTypes.INTEGER,
    autoIncrement: true,
    primaryKey: true,
    field: 'id'
  },
  email: {
    type: DataTypes.STRING,
    allowNull: false,
    unique: true,
    field: 'username',
    validate: {
      isEmail: true
    }
  },
  password: {
    type: DataTypes.STRING,
    allowNull: false,
    field: 'password_hash'
  },
  firstName: {
    type: DataTypes.STRING,
    allowNull: true,
    field: 'first_name'
  },
  lastName: {
    type: DataTypes.STRING,
    allowNull: true,
    field: 'last_name'
  },
  mfaEnabled: {
    type: DataTypes.BOOLEAN,
    defaultValue: false,
    field: 'mfa_enabled'
  },
  mfaSecret: {
    type: DataTypes.STRING,
    allowNull: true,
    field: 'mfa_secret',
    comment: 'TOTP secret (encrypted)'
  },
  mfaBackupCodes: {
    type: DataTypes.JSON,
    defaultValue: [],
    field: 'mfa_backup_codes',
    comment: 'Backup codes for MFA recovery'
  },
  biometricEnabled: {
    type: DataTypes.BOOLEAN,
    defaultValue: false,
    field: 'biometric_enabled'
  },
  webauthnCredentials: {
    type: DataTypes.TEXT,
    allowNull: false,
    defaultValue: '[]',
    field: 'webauthn_devices',
    comment: 'Stored WebAuthn/Passkey credentials',
    get() {
      const rawValue = this.getDataValue('webauthnCredentials');
      if (!rawValue) {
        return [];
      }

      if (Array.isArray(rawValue)) {
        return rawValue;
      }

      try {
        return JSON.parse(rawValue);
      } catch {
        return [];
      }
    },
    set(value) {
      if (Array.isArray(value)) {
        this.setDataValue('webauthnCredentials', JSON.stringify(value));
        return;
      }

      this.setDataValue('webauthnCredentials', typeof value === 'string' ? value : '[]');
    }
  },
  e2eePublicKey: {
    type: DataTypes.JSON,
    allowNull: true,
    field: 'public_key_bundle',
    comment: 'User public key bundle for E2EE/Signal'
  },
  // Zero-Trust: the server stores ONLY the public key. The private key never
  // leaves the client (sealed in the browser's encrypted IndexedDB vault), so
  // there is deliberately no private-key column on the Users table.
  lastLogin: {
    type: DataTypes.DATE,
    allowNull: true,
    field: 'last_login'
  },
  isActive: {
    type: DataTypes.BOOLEAN,
    defaultValue: true,
    field: 'is_active'
  },
  createdAt: {
    type: DataTypes.DATE,
    defaultValue: DataTypes.NOW,
    field: 'createdAt'
  },
  updatedAt: {
    type: DataTypes.DATE,
    defaultValue: DataTypes.NOW,
    field: 'updatedAt'
  }
}, {
  tableName: 'Users',
  underscored: false,
  timestamps: true,
  hooks: {
    beforeCreate: async (user) => {
      if (user.password) {
        const salt = await bcrypt.genSalt(10);
        user.password = await bcrypt.hash(user.password, salt);
      }
    },
    beforeUpdate: async (user) => {
      if (user.changed('password')) {
        const salt = await bcrypt.genSalt(10);
        user.password = await bcrypt.hash(user.password, salt);
      }
    }
  }
});

// Method to compare passwords
User.prototype.comparePassword = async function(password) {
  return bcrypt.compare(password, this.password);
};

module.exports = User;
