const { DataTypes } = require('sequelize');
const sequelize = require('../config/database');
const User = require('./User');

const Message = sequelize.define('Message', {
  id: {
    type: DataTypes.INTEGER,
    autoIncrement: true,
    primaryKey: true,
    field: 'id'
  },
  senderId: {
    type: DataTypes.INTEGER,
    allowNull: false,
    field: 'sender_id'
  },
  receiverId: {
    type: DataTypes.INTEGER,
    allowNull: false,
    field: 'receiver_id'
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
  fileUrl: {
    type: DataTypes.TEXT,
    allowNull: true,
    field: 'file_url'
  },
  fileName: {
    type: DataTypes.TEXT,
    allowNull: true,
    field: 'file_name'
  },
  messageType: {
    type: DataTypes.STRING(20),
    allowNull: false,
    defaultValue: 'text',
    field: 'message_type'
  },
  timestamp: {
    type: DataTypes.DATE,
    allowNull: false,
    defaultValue: DataTypes.NOW,
    field: 'timestamp'
  }
}, {
  tableName: 'Messages',
  underscored: true,
  timestamps: false
});

Message.belongsTo(User, { foreignKey: 'senderId', as: 'sender' });
Message.belongsTo(User, { foreignKey: 'receiverId', as: 'receiver' });

module.exports = Message;
