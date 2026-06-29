# 🚀 Quick Start Guide

Get the Secure Communication website up and running in 5 minutes!

## Prerequisites
- Node.js 16+ and npm 8+
- MySQL 8.0+ running locally
- Modern browser (Chrome, Firefox, Safari, Edge)

## 1️⃣ Database Setup (1 minute)

```bash
# Open MySQL terminal
mysql -u root -p

# Create database
CREATE DATABASE hotiehu_ardadbthesis CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
EXIT;
```

## 2️⃣ Backend Setup (2 minutes)

```bash
cd backend

# Copy and configure environment
cp .env.example .env

# Update .env with your MySQL password
# DB_PASS=your_actual_password

# Install and start
npm install
npm run dev
```

**Expected output:**
```
🔐 Thesis Application - Backend Server
Server running on: http://localhost:5000
```

## 3️⃣ Frontend Setup (2 minutes)

```bash
# In a new terminal window
cd frontend

# Install and start
npm install
npm run dev
```

**Expected output:**
```
VITE v... ready in ... ms

➜  Local: http://localhost:5173/
```

## 4️⃣ Test the Application

### ✅ Register a New Account
1. Go to http://localhost:5173
2. Click "Register here"
3. Fill in form with:
   - Email: `test@example.com`
   - Password: `SecurePass123`
   - First Name: `John`
   - Last Name: `Doe`
4. Click "Create Account"

### ✅ Test MFA Setup
1. Click "Setup MFA" button
2. Scan QR code with authenticator app
   - Google Authenticator
   - Microsoft Authenticator
   - Authy
   - Any TOTP app
3. Enter 6-digit code
4. Save backup codes safely
5. ✓ MFA is now enabled!

### ✅ Test Biometric Login
1. Click "Setup Biometric"
2. Click "Use Biometric"
3. Authenticate with:
   - Face ID (Mac/iOS)
   - Fingerprint (Windows/Android)
   - Windows Hello (Windows)
4. Biometric is now enabled!

### ✅ Test Login Methods

**Password Login:**
```
Email: test@example.com
Password: SecurePass123
6-digit code from authenticator
```

**Biometric Login:**
1. Click "Biometric" tab
2. Click "Use Biometric"
3. Use your device's biometric authentication
4. ✓ Logged in instantly!

## 📊 View Logs

### Backend Logs
Watch the backend terminal to see cryptographic operations:
```
[Auth] Register attempt for email: test@example.com
[E2EE] Generating RSA-2048 key pair...
[E2EE] ✓ Key pair generated successfully
[MFA] Setup initiated for user: test@example.com
[Token] Generated JWT for user: test@example.com
```

### Frontend Logs
Open browser DevTools (F12) → Console to see:
```
[Auth Hook] Registering user: test@example.com
[E2EE] Generating RSA-2048 key pair in browser...
[WebAuthn] Starting passkey registration...
```

## 🛠️ Common Issues

### ❌ "Cannot connect to database"
```bash
# Verify MySQL is running
mysql -u root -p -e "SELECT 1;"

# Check .env credentials
cat backend/.env | grep DB_
```

### ❌ "Port 5000 already in use"
```bash
# Change port in .env
PORT=3000

# Restart backend
npm run dev
```

### ❌ "CORS error in console"
Check frontend URL matches in backend `.env`:
```
CORS_ORIGIN=http://localhost:5173
```

### ❌ "WebAuthn not available"
- Use Chrome, Firefox, Safari, or Edge (latest)
- WebAuthn requires HTTPS in production
- Localhost works in development

## 📁 Key Files to Explore

### Backend
- `backend/server.js` - Main entry point
- `backend/routes/authRoutes.js` - All authentication endpoints
- `backend/services/` - MFA, E2EE, WebAuthn logic
- `backend/models/User.js` - User database model

### Frontend
- `frontend/src/App.jsx` - Main application
- `frontend/src/components/` - Login, Register, MFA, Biometric
- `frontend/src/services/` - API client and E2EE
- `frontend/src/hooks/useAuth.js` - Authentication state

## 🔐 Test Credentials

After registration, you can use:
```
Email: test@example.com
Password: SecurePass123
```

Or register additional test accounts:
```
test2@example.com | SecurePass456
admin@example.com | AdminPass789
```

## 📊 Architecture at a Glance

```
┌─────────────────────────────────────────────┐
│    Frontend (Vite + React)                  │
│  Port: 5173                                 │
│  - Login/Register                           │
│  - MFA Setup                                │
│  - Biometric Setup                          │
│  - E2EE Key Generation & Storage            │
└──────────────────┬──────────────────────────┘
                   │ HTTP/HTTPS
                   │ API calls
┌──────────────────▼──────────────────────────┐
│    Backend (Express + Node.js)              │
│  Port: 5000                                 │
│  - User Authentication                      │
│  - MFA Verification                         │
│  - WebAuthn Processing                      │
│  - JWT Token Management                     │
└──────────────────┬──────────────────────────┘
                   │
                   │ SQL queries
┌──────────────────▼──────────────────────────┐
│    Database (MySQL 8.0+)                    │
│  - User Data                                │
│  - MFA Secrets                              │
│  - WebAuthn Credentials                     │
│  - E2EE Public Keys                         │
└─────────────────────────────────────────────┘
```

## 🎯 Next Steps

1. ✅ Explore the dashboard
2. ✅ Test all authentication methods
3. ✅ Check browser DevTools → Application → Storage → IndexedDB
   - View encrypted private key storage
4. ✅ Review logs in backend terminal
5. ✅ Read the full README.md for detailed documentation

## 📞 Support

For issues:
1. Check the Troubleshooting section in README.md
2. Review browser console for error messages
3. Check backend terminal for detailed logs
4. Verify all prerequisites are met

---

**Happy testing! 🔐**
