const express = require('express');
const { Op } = require('sequelize');
const multer = require('multer');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const { verifyToken, requireMFA } = require('../middleware/authMiddleware');
const User = require('../models/User');
const Message = require('../models/Message');
const Contact = require('../models/Contact');

const router = express.Router();

// Zero-Trust / mandatory-MFA enforcement: every messaging-data endpoint in this
// router requires a valid session AND a server-verified second factor (TOTP).
// A password-only or registration token (mfaEnabled=false) is rejected here,
// so no message/contact data can be accessed without passing MFA.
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
 * POST /api/uploadsendpoint
 * Store encrypted file blob and return a public URL
 */
router.post('/uploadsendpoint', verifyToken, (req, res, next) => {
  upload.single('file')(req, res, (error) => {
    if (error) {
      console.error('[Upload] Multer error:', error.message);
      console.error('[Upload] Multer error name:', error.name);
      return res.status(400).json({ error: 'Upload failed', details: error.message });
    }

    if (!req.file) {
      console.error('[Upload] No file received (expected key: file)');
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
 * GET /api/users/search?query=...
 * Search users by username/email (email maps to username field)
 */
router.get('/users/search', verifyToken, async (req, res) => {
  try {
    const currentUserId = req.user.userId;
    const query = (req.query.query || '').trim();

    if (!query) {
      return res.status(200).json({ users: [] });
    }

    const users = await User.findAll({
      where: {
        id: { [Op.ne]: currentUserId },
        isActive: true,
        [Op.or]: [
          { email: { [Op.like]: `%${query}%` } },
          { firstName: { [Op.like]: `%${query}%` } },
          { lastName: { [Op.like]: `%${query}%` } }
        ]
      },
      attributes: ['id', 'email', 'firstName', 'lastName', 'e2eePublicKey'],
      order: [['firstName', 'ASC'], ['lastName', 'ASC'], ['email', 'ASC']],
      limit: 20
    });

    res.status(200).json({ users });
  } catch (error) {
    console.error('[Messages] Failed to search users:', error.message);
    res.status(500).json({ error: 'Failed to search users' });
  }
});

/**
 * GET /api/contacts
 * Return contacts added by the authenticated user
 */
router.get('/contacts', verifyToken, async (req, res) => {
  try {
    const currentUserId = req.user.userId;

    const contacts = await Contact.findAll({
      where: { ownerId: currentUserId },
      include: [
        {
          model: User,
          as: 'contact',
          attributes: ['id', 'email', 'firstName', 'lastName', 'e2eePublicKey']
        }
      ],
      order: [['createdAt', 'ASC']]
    });

    res.status(200).json({
      contacts: contacts
        .map((entry) => entry.contact)
        .filter(Boolean)
    });
  } catch (error) {
    console.error('[Messages] Failed to fetch contacts:', error.message);
    res.status(500).json({ error: 'Failed to fetch contacts' });
  }
});

/**
 * POST /api/contacts
 * Add a user to authenticated user's contacts
 */
router.post('/contacts', verifyToken, async (req, res) => {
  try {
    const ownerId = req.user.userId;
    const { contactId } = req.body;

    if (!contactId) {
      return res.status(400).json({ error: 'contactId is required' });
    }

    if (Number(ownerId) === Number(contactId)) {
      return res.status(400).json({ error: 'You cannot add yourself as a contact' });
    }

    const contactUser = await User.findByPk(contactId);
    if (!contactUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    await Contact.findOrCreate({
      where: { ownerId, contactId }
    });

    res.status(201).json({
      contact: {
        id: contactUser.id,
        email: contactUser.email,
        firstName: contactUser.firstName,
        lastName: contactUser.lastName
      }
    });
  } catch (error) {
    console.error('[Messages] Failed to add contact:', error.message);
    res.status(500).json({ error: 'Failed to add contact' });
  }
});

const ensureContactConnection = async (userIdA, userIdB) => {
  const connection = await Contact.findOne({
    where: {
      [Op.or]: [
        { ownerId: userIdA, contactId: userIdB },
        { ownerId: userIdB, contactId: userIdA }
      ]
    }
  });

  return Boolean(connection);
};

/**
 * POST /api/messages
 * Persist an encrypted message
 */
router.post('/messages', verifyToken, async (req, res) => {
  try {
    const senderId = req.user.userId;
    const { receiverId, content, signature, fileUrl, fileName, messageType } = req.body;

    if (!receiverId || !content) {
      return res.status(400).json({ error: 'receiverId and content are required' });
    }

    if (Number(receiverId) === Number(senderId)) {
      return res.status(400).json({ error: 'Cannot send messages to yourself' });
    }

    const receiver = await User.findByPk(receiverId);
    if (!receiver) {
      return res.status(404).json({ error: 'Receiver not found' });
    }

    const hasContactConnection = await ensureContactConnection(senderId, Number(receiverId));
    if (!hasContactConnection) {
      return res.status(403).json({ error: 'Add this user to contacts before messaging' });
    }

    const message = await Message.create({
      senderId,
      receiverId,
      content,
      signature: signature || null,
      fileUrl: fileUrl || null,
      fileName: fileName || null,
      messageType: messageType || 'text',
      timestamp: new Date()
    });

    const io = req.app.get('io');
    if (io) {
      const roomId = `user_${receiverId}`;
      io.to(roomId).emit('private_message', {
        id: message.id,
        senderId: message.senderId,
        receiverId: message.receiverId,
        content: message.content,
        signature: message.signature,
        fileUrl: message.fileUrl,
        fileName: message.fileName,
        messageType: message.messageType,
        timestamp: message.timestamp
      });
    }

    res.status(201).json({
      message: {
        id: message.id,
        senderId: message.senderId,
        receiverId: message.receiverId,
        content: message.content,
        signature: message.signature,
        fileUrl: message.fileUrl,
        fileName: message.fileName,
        messageType: message.messageType,
        timestamp: message.timestamp
      }
    });
  } catch (error) {
    console.error('[Messages] Failed to save message:', error.message);
    res.status(500).json({ error: 'Failed to save message' });
  }
});

/**
 * GET /api/messages/:contactId
 * Fetch conversation history between authenticated user and contact
 */
router.get('/messages/:contactId', verifyToken, async (req, res) => {
  try {
    const currentUserId = req.user.userId;
    const contactId = Number(req.params.contactId);

    if (!contactId || Number.isNaN(contactId)) {
      return res.status(400).json({ error: 'Valid contactId is required' });
    }

    const contact = await User.findByPk(contactId);
    if (!contact) {
      return res.status(404).json({ error: 'Contact not found' });
    }

    const hasContactConnection = await ensureContactConnection(currentUserId, contactId);
    if (!hasContactConnection) {
      return res.status(403).json({ error: 'Add this user to contacts before viewing messages' });
    }

    const messages = await Message.findAll({
      where: {
        [Op.or]: [
          { senderId: currentUserId, receiverId: contactId },
          { senderId: contactId, receiverId: currentUserId }
        ]
      },
      order: [['timestamp', 'ASC']]
    });

    res.status(200).json({
      messages: messages.map((msg) => ({
        id: msg.id,
        senderId: msg.senderId,
        receiverId: msg.receiverId,
        content: msg.content,
        signature: msg.signature,
        fileUrl: msg.fileUrl,
        fileName: msg.fileName,
        messageType: msg.messageType,
        timestamp: msg.timestamp
      }))
    });
  } catch (error) {
    console.error('[Messages] Failed to fetch conversation:', error.message);
    res.status(500).json({ error: 'Failed to fetch conversation' });
  }
});

/**
 * DELETE /api/messages/:id
 * Delete a message for everyone (WhatsApp-style). Only the original sender may
 * delete their own message; the row is removed from the database and both
 * participants are notified in real time so it disappears from their chats.
 */
router.delete('/messages/:id', verifyToken, async (req, res) => {
  try {
    const userId = req.user.userId;
    const messageId = Number(req.params.id);

    if (!messageId || Number.isNaN(messageId)) {
      return res.status(400).json({ error: 'Valid message id is required' });
    }

    const message = await Message.findByPk(messageId);
    if (!message) {
      return res.status(404).json({ error: 'Message not found' });
    }

    // WhatsApp "delete for everyone" semantics: only the sender can unsend.
    if (Number(message.senderId) !== Number(userId)) {
      return res.status(403).json({ error: 'You can only delete your own messages' });
    }

    const receiverId = message.receiverId;
    await message.destroy();

    const io = req.app.get('io');
    if (io) {
      io.to(`user_${receiverId}`).emit('message_deleted', { id: messageId });
      io.to(`user_${userId}`).emit('message_deleted', { id: messageId });
    }

    res.status(200).json({ success: true, id: messageId });
  } catch (error) {
    console.error('[Messages] Failed to delete message:', error.message);
    res.status(500).json({ error: 'Failed to delete message' });
  }
});

module.exports = router;
