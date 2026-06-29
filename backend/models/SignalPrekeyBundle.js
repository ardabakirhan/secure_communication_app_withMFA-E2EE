const { DataTypes } = require('sequelize');
const sequelize = require('../config/database');
const User = require('./User');

const SignalPrekeyBundle = sequelize.define('SignalPrekeyBundle', {
  id: {
    type: DataTypes.BIGINT.UNSIGNED,
    autoIncrement: true,
    primaryKey: true,
    field: 'id'
  },
  userId: {
    type: DataTypes.INTEGER,
    allowNull: false,
    field: 'user_id'
  },
  deviceId: {
    type: DataTypes.STRING(100),
    allowNull: false,
    field: 'device_id'
  },
  registrationId: {
    type: DataTypes.INTEGER.UNSIGNED,
    allowNull: false,
    field: 'registration_id'
  },
  identityKeyPublic: {
    type: DataTypes.TEXT('long'),
    allowNull: false,
    field: 'identity_key_public'
  },
  signedPreKey: {
    type: DataTypes.JSON,
    allowNull: false,
    field: 'signed_pre_key'
  },
  oneTimePreKeys: {
    type: DataTypes.JSON,
    allowNull: true,
    field: 'one_time_pre_keys'
  },
  isActive: {
    type: DataTypes.BOOLEAN,
    allowNull: false,
    defaultValue: true,
    field: 'is_active'
  },
  createdAt: {
    type: DataTypes.DATE,
    allowNull: false,
    defaultValue: DataTypes.NOW,
    field: 'created_at'
  },
  updatedAt: {
    type: DataTypes.DATE,
    allowNull: false,
    defaultValue: DataTypes.NOW,
    field: 'updated_at'
  }
}, {
  tableName: 'signal_prekey_bundles',
  underscored: true,
  timestamps: true
});

SignalPrekeyBundle.belongsTo(User, {
  foreignKey: 'userId',
  targetKey: 'id',
  as: 'user'
});

module.exports = SignalPrekeyBundle;
