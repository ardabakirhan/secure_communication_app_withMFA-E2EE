const { DataTypes } = require('sequelize');
const sequelize = require('../config/database');

const GroupMember = sequelize.define('GroupMember', {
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
  userId: {
    type: DataTypes.INTEGER,
    allowNull: false,
    field: 'user_id'
  },
  encryptedGroupKey: {
    type: DataTypes.TEXT('long'),
    allowNull: false,
    field: 'encrypted_group_key'
  }
}, {
  tableName: 'GroupMembers',
  underscored: true,
  timestamps: false
});

module.exports = GroupMember;
