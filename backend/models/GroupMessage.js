const { DataTypes } = require('sequelize');
const sequelize = require('../config/database');

const GroupMessage = sequelize.define('GroupMessage', {
  id: {
    type: DataTypes.INTEGER,
    autoIncrement: true,
    primaryKey: true,
    field: 'id'
  },
  groupId: {
    type: DataTypes.INTEGER,
    allowNull: false,
    field: 'group_id'
  },
  senderId: {
    type: DataTypes.INTEGER,
    allowNull: false,
    field: 'sender_id'
  },
  content: {
    type: DataTypes.TEXT('long'),
    allowNull: false,
    field: 'content'
  },
  signature: {
    type: DataTypes.TEXT('long'),
    allowNull: true,
    field: 'signature'
  },
  timestamp: {
    type: DataTypes.DATE,
    allowNull: false,
    defaultValue: DataTypes.NOW,
    field: 'timestamp'
  }
}, {
  tableName: 'GroupMessages',
  underscored: true,
  timestamps: false
});

module.exports = GroupMessage;
