require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { Server } = require('socket.io');
const passport = require('passport');
const session = require('express-session');
const sequelize = require('./config/database');
const passportConfig = require('./config/passport');
const authRoutes = require('./routes/authRoutes');
const messageRoutes = require('./routes/messageRoutes');
const groupRoutes = require('./routes/groupRoutes');
require('./models/User');
require('./models/Message');
require('./models/Contact');
require('./models/Group');
require('./models/GroupMember');
require('./models/GroupMessage');
const { errorHandler } = require('./middleware/authMiddleware');
const TokenService = require('./services/TokenService');
const User = require('./models/User');

const app = express();
let server;
let io;

process.on('unhandledRejection', (reason, promise) => {
  console.error('Unhandled Rejection at:', promise, 'reason:', reason);
});

// ============================================
// Security Middleware
// ============================================
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' }
}));
const allowedOrigins = [
  'http://localhost:5173',
  'http://127.0.0.1:5173',
  ...(process.env.CORS_ORIGIN || '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean)
];

app.use(cors({
  origin: (origin, callback) => {
    if (!origin) {
      callback(null, true);
      return;
    }

    if (allowedOrigins.includes(origin)) {
      callback(null, true);
      return;
    }

    console.error(`[CORS] Blocked origin: ${origin}`);
    callback(new Error('CORS origin not allowed'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Cache-Control']
}));

// ============================================
// Body Parser Middleware
// ============================================
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));

// ============================================
// Static Uploads
// ============================================
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}
app.use('/uploads', express.static(uploadsDir));

// ============================================
// Session Middleware
// ============================================
app.use(session({
  secret: process.env.SESSION_SECRET || process.env.JWT_SECRET,
  resave: true,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    secure: false,
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
  }
}));

// ============================================
// Passport.js Authentication
// ============================================
passportConfig(passport);
app.use(passport.initialize());
app.use(passport.session());

// ============================================
// Database Synchronization
// ============================================
sequelize.sync({ alter: false }).catch((err) => {
  console.error('[Database] ✗ Sync failed:', err.message);
});

// ============================================
// API Routes
// ============================================
app.use('/api/auth', authRoutes);
app.use('/api', messageRoutes);
app.use('/api', groupRoutes);

// ============================================
// Health Check Endpoint
// ============================================
app.get('/api/health', (req, res) => {
  res.status(200).json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    uptime: process.uptime()
  });
});

// ============================================
// Error Handling Middleware
// ============================================
app.use(errorHandler);

// ============================================
// 404 Handler
// ============================================
app.use((req, res) => {
  res.status(404).json({
    error: 'Endpoint not found',
    path: req.path,
    method: req.method
  });
});

// ============================================
// Graceful Shutdown
// ============================================
process.on('SIGTERM', () => {
  if (server) {
    server.close();
  }

  sequelize.close().catch((err) => {
    console.error('[Database] Error closing connection:', err);
  });
});

module.exports = app;

// ============================================
// Server Startup
// ============================================
const PORT = process.env.PORT || 5000;
const HOST = '0.0.0.0';

try {
  server = http.createServer(app);
  io = new Server(server, {
    cors: {
      origin: allowedOrigins,
      credentials: true
    }
  });

  app.set('io', io);

  // Socket.io authentication gate: every real-time connection must present a
  // valid session JWT AND have a server-verified second factor (TOTP) enabled.
  // This mirrors the REST data routes so the "blind relay" only ever talks to
  // authenticated, MFA-passed clients (thesis §3.4.6 / mandatory-MFA guarantee).
  // MFA status is read from the database (source of truth), not the JWT claim,
  // so a token minted before MFA enrollment is rejected until enrollment completes.
  io.use(async (socket, next) => {
    try {
      const token =
        socket.handshake.auth?.token ||
        (socket.handshake.headers?.authorization || '').split(' ')[1];

      if (!token) {
        return next(new Error('Authentication required'));
      }

      const decoded = TokenService.verifyToken(token);
      const user = await User.findByPk(decoded.userId, { attributes: ['id', 'email', 'mfaEnabled'] });
      const mfaEnabled = !!(user && (user.mfaEnabled === true || user.mfaEnabled === 1));

      if (!mfaEnabled) {
        return next(new Error('Multi-Factor Authentication required'));
      }

      socket.user = { id: decoded.userId, email: decoded.email };
      next();
    } catch (error) {
      console.warn('[Socket] Authentication rejected:', error.message);
      next(new Error('Invalid token'));
    }
  });

  io.on('connection', (socket) => {
    socket.on('join_room', (roomId) => {
      if (!roomId) {
        return;
      }
      socket.join(roomId);
    });

    socket.on('join_group', (groupId) => {
      if (!groupId) {
        return;
      }
      socket.join(`group_${groupId}`);
    });
  });

  server.listen(PORT, HOST, () => {
    console.log(`Server running on port ${PORT}`);
  });
} catch (error) {
  console.error('[Server] Startup failed:', error);
}
