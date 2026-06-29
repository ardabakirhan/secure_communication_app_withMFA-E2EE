const express = require('express');
const multer = require('multer');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const { Op } = require('sequelize');
const sequelize = require('../config/database');
const { verifyToken, requireMFA } = require('../middleware/authMiddleware');
const Group = require('../models/Group');
const GroupMember = require('../models/GroupMember');
const GroupMessage = require('../models/GroupMessage');
const User = require('../models/User');

const router = express.Router();

// Zero-Trust / mandatory-MFA enforcement: every group-data endpoint in this
// router requires a valid session AND a server-verified second factor (TOTP).
// A password-only or registration token (mfaEnabled=false) is rejected here.
router.use(verifyToken, requireMFA);

const uploadsDir = path.join(__dirname, '..', 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    cb(null, uploadsDir);
  },
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '');
    const safeExt = ext && ext.length <= 10 ? ext : '';
    const uniqueName = `${Date.now()}-${crypto.randomUUID()}${safeExt || '.bin'}`;
    cb(null, uniqueName);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 50 * 1024 * 1024 }
});
/**
 * GET /api/groups
 * List groups for the authenticated user
 */
router.get('/groups', verifyToken, async (req, res) => {
  try {
    const userId = req.user.userId;
    const memberships = await GroupMember.findAll({
      where: { userId }
    });

    const groupIds = memberships.map((membership) => membership.groupId);
    if (groupIds.length === 0) {
      return res.status(200).json({ groups: [] });
    }

    const groups = await Group.findAll({
      where: { id: { [Op.in]: groupIds } },
      order: [['createdAt', 'DESC']]
    });

    const memberCounts = await GroupMember.findAll({
      where: { groupId: { [Op.in]: groupIds } },
      attributes: [
        'groupId',
        [sequelize.fn('COUNT', sequelize.col('user_id')), 'memberCount']
      ],
      group: ['groupId']
    });
    const memberCountMap = new Map(
      memberCounts.map((row) => [Number(row.groupId), Number(row.get('memberCount'))])
    );

    res.status(200).json({
      groups: groups.map((group) => ({
        id: group.id,
        name: group.name,
        description: group.description,
        creator_id: group.createdBy,
        createdBy: group.createdBy,
        createdAt: group.createdAt,
        memberCount: memberCountMap.get(Number(group.id)) || 0
      }))
    });
  } catch (error) {
    console.error('[Groups] Failed to fetch groups:', error.message);
    res.status(500).json({ error: 'Failed to fetch groups' });
  }
});

/**
 * GET /api/groups/keys
 * Return encrypted group keys for the authenticated user
 */
router.get('/groups/keys', verifyToken, async (req, res) => {
  try {
    const userId = req.user.userId;
    const memberships = await GroupMember.findAll({
      where: { userId }
    });

    res.status(200).json({
      keys: memberships.map((membership) => ({
        groupId: membership.groupId,
        encryptedGroupKey: membership.encryptedGroupKey
      }))
    });
  } catch (error) {
    console.error('[Groups] Failed to fetch group keys:', error.message);
    res.status(500).json({ error: 'Failed to fetch group keys' });
  }
});

/**
 * GET /api/groups/:id
 * Return group members and count
 */
router.get('/groups/:id', verifyToken, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const userId = req.user.userId;

    if (!groupId || Number.isNaN(groupId)) {
      return res.status(400).json({ error: 'Valid group id is required' });
    }

    const isMember = await ensureGroupMember(groupId, userId);
    if (!isMember) {
      return res.status(403).json({ error: 'You are not a member of this group' });
    }

    const members = await GroupMember.findAll({
      where: { groupId },
      order: [['userId', 'ASC']]
    });

    const memberIds = members.map((member) => member.userId);
    const users = await User.findAll({
      where: { id: { [Op.in]: memberIds } },
      attributes: ['id', 'firstName', 'lastName', 'email', 'e2eePublicKey']
    });

    const userMap = new Map(users.map((user) => [Number(user.id), user]));
    const normalizedMembers = members
      .map((member) => {
        const mappedUser = userMap.get(Number(member.userId));
        if (!mappedUser) {
          return null;
        }

        return {
          id: mappedUser.id,
          firstName: mappedUser.firstName,
          lastName: mappedUser.lastName,
          email: mappedUser.email,
          e2eePublicKey: mappedUser.e2eePublicKey || null,
          // Each member's own wrapped group-key copy. It is decryptable only by
          // that member's private key, so exposing it to fellow members is safe;
          // it lets an active member detect & silently re-wrap a stale copy.
          encryptedGroupKey: member.encryptedGroupKey || null,
          joinedAt: member.createdAt || null
        };
      })
      .filter(Boolean);

    res.status(200).json({
      groupId,
      memberCount: normalizedMembers.length,
      members: normalizedMembers
    });
  } catch (error) {
    console.error('[Groups] Failed to fetch group members:', error.message);
    res.status(500).json({ error: 'Failed to fetch group members' });
  }
});

const ensureGroupMember = async (groupId, userId) => {
  const membership = await GroupMember.findOne({
    where: { groupId, userId }
  });
  return Boolean(membership);
};

const ensureGroupAdmin = async (groupId, userId) => {
  const group = await Group.findByPk(groupId);
  if (!group) {
    return false;
  }
  return Number(group.createdBy) === Number(userId);
};

/**
 * POST /api/groups/:id/members
 * Add a member to a group (admin only)
 */
router.post('/groups/:id/members', verifyToken, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const requesterId = req.user.userId;
    const { userId, encryptedGroupKey } = req.body;

    if (!groupId || Number.isNaN(groupId)) {
      return res.status(400).json({ error: 'Valid group id is required' });
    }

    if (!userId || !encryptedGroupKey) {
      return res.status(400).json({ error: 'userId and encryptedGroupKey are required' });
    }

    const isAdmin = await ensureGroupAdmin(groupId, requesterId);
    if (!isAdmin) {
      return res.status(403).json({ error: 'Only group admin can add members' });
    }

    const existing = await GroupMember.findOne({
      where: { groupId, userId }
    });
    if (existing) {
      return res.status(409).json({ error: 'User already in group' });
    }

    const user = await User.findByPk(userId, {
      attributes: ['id', 'firstName', 'lastName', 'email']
    });
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    await GroupMember.create({
      groupId,
      userId,
      encryptedGroupKey
    });

    const io = req.app.get('io');
    if (io) {
      io.to(`group_${groupId}`).emit('group_members_updated', { groupId });
    }

    const memberCount = await GroupMember.count({ where: { groupId } });

    res.status(201).json({
      member: {
        id: user.id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email
      },
      memberCount
    });
  } catch (error) {
    console.error('[Groups] Failed to add member:', error.message);
    res.status(500).json({ error: 'Failed to add group member' });
  }
});

/**
 * DELETE /api/groups/:id/members/me
 * Leave group as current authenticated user
 */
router.delete('/groups/:id/members/me', verifyToken, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const requesterId = req.user.userId;

    if (!groupId || Number.isNaN(groupId)) {
      return res.status(400).json({ error: 'Valid group id is required' });
    }

    const deletedCount = await GroupMember.destroy({
      where: { groupId, userId: requesterId }
    });

    if (!deletedCount) {
      return res.status(404).json({ error: 'You are not a member of this group' });
    }

    const memberCount = await GroupMember.count({ where: { groupId } });
    const io = req.app.get('io');
    if (io) {
      io.to(`group_${groupId}`).emit('group_members_updated', { groupId });
      io.to(`user_${requesterId}`).emit('group_left', { groupId });
    }

    res.status(200).json({
      success: true,
      memberCount
    });
  } catch (error) {
    console.error('[Groups] Failed to leave group:', error.message);
    res.status(500).json({ error: 'Failed to leave group' });
  }
});

/**
 * DELETE /api/groups/:id/members/:userId
 * Remove a member from a group (admin only, or self leave)
 */
router.delete('/groups/:id/members/:userId', verifyToken, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const targetUserId = Number(req.params.userId);
    const requesterId = req.user.userId;

    if (!groupId || Number.isNaN(groupId)) {
      return res.status(400).json({ error: 'Valid group id is required' });
    }

    if (!targetUserId || Number.isNaN(targetUserId)) {
      return res.status(400).json({ error: 'Valid user id is required' });
    }

    const isAdmin = await ensureGroupAdmin(groupId, requesterId);
    const isSelf = Number(requesterId) === Number(targetUserId);
    if (!isAdmin && !isSelf) {
      return res.status(403).json({ error: 'Only group admin can remove other members' });
    }

    const deletedCount = await GroupMember.destroy({
      where: { groupId, userId: targetUserId }
    });

    if (!deletedCount) {
      return res.status(404).json({ error: 'Member not found' });
    }

    const memberCount = await GroupMember.count({ where: { groupId } });

    const io = req.app.get('io');
    if (io) {
      io.to(`group_${groupId}`).emit('group_members_updated', { groupId });
      io.to(`user_${targetUserId}`).emit('group_removed', { groupId });
    }

    res.status(200).json({
      success: true,
      memberCount
    });
  } catch (error) {
    console.error('[Groups] Failed to remove member:', error.message);
    res.status(500).json({ error: 'Failed to remove group member' });
  }
});

/**
 * DELETE /api/groups/:id
 * Delete a group (admin only)
 */
router.delete('/groups/:id', verifyToken, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const requesterId = req.user.userId;

    if (!groupId || Number.isNaN(groupId)) {
      return res.status(400).json({ error: 'Valid group id is required' });
    }

    const group = await Group.findByPk(groupId);
    if (!group) {
      return res.status(404).json({ error: 'Group not found' });
    }

    if (Number(group.createdBy) !== Number(requesterId)) {
      return res.status(403).json({ error: 'Only group admin can delete this group' });
    }

    const memberships = await GroupMember.findAll({
      where: { groupId },
      attributes: ['userId']
    });
    const memberIds = memberships.map((entry) => Number(entry.userId));

    await sequelize.transaction(async (transaction) => {
      await GroupMessage.destroy({ where: { groupId }, transaction });
      await GroupMember.destroy({ where: { groupId }, transaction });
      await Group.destroy({ where: { id: groupId }, transaction });
    });

    const io = req.app.get('io');
    if (io) {
      io.to(`group_${groupId}`).emit('group_deleted', { groupId });
      memberIds.forEach((memberId) => {
        io.to(`user_${memberId}`).emit('group_deleted', { groupId });
      });
    }

    res.status(200).json({
      success: true,
      groupId
    });
  } catch (error) {
    console.error('[Groups] Failed to delete group:', error.message);
    res.status(500).json({ error: 'Failed to delete group' });
  }
});

/**
 * POST /api/groups
 * Create a group and store encrypted group keys per member
 */
router.post('/groups', verifyToken, async (req, res) => {
  try {
    const creatorId = req.user.userId;
    const { name, description, members } = req.body;

    if (!name || !Array.isArray(members) || members.length === 0) {
      return res.status(400).json({ error: 'name and members are required' });
    }

    const group = await Group.create({
      name,
      description: description || null,
      createdBy: creatorId,
      createdAt: new Date()
    });

    const memberRows = [];
    const memberIds = new Set();

    members.forEach((member) => {
      if (!member?.userId || !member?.encryptedGroupKey) {
        return;
      }
      memberIds.add(Number(member.userId));
      memberRows.push({
        groupId: group.id,
        userId: member.userId,
        encryptedGroupKey: member.encryptedGroupKey
      });
    });

    if (!memberIds.has(Number(creatorId))) {
      return res.status(400).json({ error: 'Creator must be included in members with encryptedGroupKey' });
    }

    if (memberRows.length === 0) {
      return res.status(400).json({ error: 'No valid members provided' });
    }

    await GroupMember.bulkCreate(memberRows);

    res.status(201).json({
      group: {
        id: group.id,
        name: group.name,
        description: group.description,
        creator_id: group.createdBy,
        createdBy: group.createdBy,
        createdAt: group.createdAt
      }
    });
  } catch (error) {
    console.error('[Groups] Failed to create group:', error.message);
    res.status(500).json({ error: 'Failed to create group' });
  }
});

/**
 * GET /api/groups/:id/messages
 * Fetch encrypted group message history
 */
router.get('/groups/:id/messages', verifyToken, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const userId = req.user.userId;

    if (!groupId || Number.isNaN(groupId)) {
      return res.status(400).json({ error: 'Valid group id is required' });
    }

    const isMember = await ensureGroupMember(groupId, userId);
    if (!isMember) {
      return res.status(403).json({ error: 'You are not a member of this group' });
    }

    const messages = await GroupMessage.findAll({
      where: { groupId },
      order: [['timestamp', 'ASC']]
    });

    const senderIds = [...new Set(messages.map((msg) => msg.senderId))];
    const users = await User.findAll({
      where: { id: { [Op.in]: senderIds } },
      attributes: ['id', 'firstName', 'lastName', 'email']
    });
    const senderMap = new Map(users.map((user) => [Number(user.id), user]));

    res.status(200).json({
      messages: messages.map((msg) => {
        const sender = senderMap.get(Number(msg.senderId));
        return {
          id: msg.id,
          groupId: msg.groupId,
          senderId: msg.senderId,
          senderName: sender ? `${sender.firstName || ''} ${sender.lastName || ''}`.trim() || sender.email : 'Unknown',
          content: msg.content,
          signature: msg.signature,
          timestamp: msg.timestamp
        };
      })
    });
  } catch (error) {
    console.error('[Groups] Failed to fetch group messages:', error.message);
    res.status(500).json({ error: 'Failed to fetch group messages' });
  }
});

/**
 * POST /api/groups/:id/upload
 * Store encrypted group file blob and return a public URL
 */
router.post('/groups/:id/upload', verifyToken, async (req, res) => {
  const groupId = Number(req.params.id);
  const userId = req.user.userId;

  if (!groupId || Number.isNaN(groupId)) {
    return res.status(400).json({ error: 'Valid group id is required' });
  }

  const isMember = await ensureGroupMember(groupId, userId);
  if (!isMember) {
    return res.status(403).json({ error: 'You are not a member of this group' });
  }

  upload.single('file')(req, res, (error) => {
    if (error) {
      console.error('[Groups] Upload error:', error.message);
      return res.status(400).json({ error: 'Upload failed', details: error.message });
    }

    if (!req.file) {
      return res.status(400).json({ error: 'File is required' });
    }

    const fileUrl = `${req.protocol}://${req.get('host')}/uploads/${req.file.filename}`;
    return res.status(201).json({
      fileUrl,
      fileName: req.file.originalname
    });
  });
});

/**
 * PATCH /api/groups/:id/rekey
 * Re-encrypt group key for all members (admin only)
 */
router.patch('/groups/:id/rekey', verifyToken, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const requesterId = req.user.userId;
    const { members } = req.body;

    if (!groupId || Number.isNaN(groupId)) {
      return res.status(400).json({ error: 'Valid group id is required' });
    }

    if (!Array.isArray(members) || members.length === 0) {
      return res.status(400).json({ error: 'members array is required' });
    }

    const isAdmin = await ensureGroupAdmin(groupId, requesterId);
    if (!isAdmin) {
      return res.status(403).json({ error: 'Only group admin can re-key the group' });
    }

    await Promise.all(
      members.map(({ userId, encryptedGroupKey }) => {
        if (!userId || !encryptedGroupKey) return Promise.resolve();
        return GroupMember.update(
          { encryptedGroupKey },
          { where: { groupId, userId } }
        );
      })
    );

    res.status(200).json({ success: true });
  } catch (error) {
    console.error('[Groups] Failed to rekey group:', error.message);
    res.status(500).json({ error: 'Failed to rekey group' });
  }
});

/**
 * POST /api/groups/:id/messages
 * Persist an encrypted group message
 */
router.post('/groups/:id/messages', verifyToken, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const senderId = req.user.userId;
    const { content, signature, newGroupKeyShares } = req.body;

    if (!groupId || Number.isNaN(groupId)) {
      return res.status(400).json({ error: 'Valid group id is required' });
    }

    if (!content) {
      return res.status(400).json({ error: 'content is required' });
    }

    const isMember = await ensureGroupMember(groupId, senderId);
    if (!isMember) {
      return res.status(403).json({ error: 'You are not a member of this group' });
    }

    // Self-healing group key rotation: if the sender (who had lost their key)
    // rotated it, persist the new wrapped key for EVERY member BEFORE storing the
    // message, so the whole group converges on the new key in one atomic step.
    let rotated = false;
    if (Array.isArray(newGroupKeyShares) && newGroupKeyShares.length > 0) {
      await Promise.all(
        newGroupKeyShares.map(({ userId, encryptedGroupKey }) => {
          if (!userId || !encryptedGroupKey) return Promise.resolve();
          return GroupMember.update(
            { encryptedGroupKey },
            { where: { groupId, userId } }
          );
        })
      );
      rotated = true;
    }

    const message = await GroupMessage.create({
      groupId,
      senderId,
      content,
      signature: signature || null,
      timestamp: new Date()
    });

    const io = req.app.get('io');
    if (io) {
      // Tell every member to refresh their (now rotated) group key first, so the
      // message that follows decrypts seamlessly under the new key.
      if (rotated) {
        io.to(`group_${groupId}`).emit('group_key_rotated', { groupId });
      }
      io.to(`group_${groupId}`).emit('new_group_message', {
        id: message.id,
        groupId: message.groupId,
        senderId: message.senderId,
        content: message.content,
        signature: message.signature,
        timestamp: message.timestamp
      });
    }

    res.status(201).json({
      message: {
        id: message.id,
        groupId: message.groupId,
        senderId: message.senderId,
        content: message.content,
        signature: message.signature,
        timestamp: message.timestamp
      }
    });
  } catch (error) {
    console.error('[Groups] Failed to save group message:', error.message);
    res.status(500).json({ error: 'Failed to save group message' });
  }
});

/**
 * PUT /api/groups/:id/members/:userId/rewrap-key
 * Silent key synchronization (background only, no UI surface).
 * Any current member of the group (who already holds the shared group key) may
 * re-issue that SAME group key to another member whose public key changed after
 * a device/session reset. This keeps the group readable for that member going
 * forward without re-keying the whole group or destroying anyone's history.
 */
router.put('/groups/:id/members/:userId/rewrap-key', verifyToken, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const targetUserId = Number(req.params.userId);
    const requesterId = req.user.userId;
    const { encryptedGroupKey } = req.body;

    if (!groupId || Number.isNaN(groupId) || !targetUserId || Number.isNaN(targetUserId)) {
      return res.status(400).json({ error: 'Valid group id and user id are required' });
    }

    if (!encryptedGroupKey) {
      return res.status(400).json({ error: 'encryptedGroupKey is required' });
    }

    // Only a current member (who legitimately holds the group key) may re-wrap.
    const isMember = await ensureGroupMember(groupId, requesterId);
    if (!isMember) {
      return res.status(403).json({ error: 'You are not a member of this group' });
    }

    const [updated] = await GroupMember.update(
      { encryptedGroupKey },
      { where: { groupId, userId: targetUserId } }
    );

    if (!updated) {
      return res.status(404).json({ error: 'Target member not found in group' });
    }

    const io = req.app.get('io');
    if (io) {
      // Nudge the target member's client to re-fetch its (now valid) group key.
      io.to(`user_${targetUserId}`).emit('group_members_updated', { groupId });
    }

    res.status(200).json({ success: true });
  } catch (error) {
    console.error('[Groups] Failed to rewrap member key:', error.message);
    res.status(500).json({ error: 'Failed to rewrap member key' });
  }
});

module.exports = router;
