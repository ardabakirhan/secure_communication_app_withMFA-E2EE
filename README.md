# Secure Internet Communication with Multi-Factor Authentication and End-to-End Encryption

**Bachelor's Thesis Project**
Author: Arda İlker Bakırhan
Supervisor: Dr. Viktor Melnyk
The John Paul II Catholic University of Lublin (KUL)
Lublin, 2026

---

## 1. Academic Purpose

This repository contains the reference implementation accompanying the bachelor's
thesis *"Secure Internet Communication with Multi-Factor Authentication and
End-to-End Encryption."* The application is a real-time messaging platform built to
demonstrate, in a working system, the security properties argued in the thesis:
that confidential communication can be achieved by combining strong multi-factor
authentication at the perimeter with end-to-end encryption that excludes the server
itself from the trust boundary.

The system is implemented as a decoupled web application: a Node.js/Express REST and
WebSocket backend, a React single-page frontend, and a MySQL relational database
accessed through the Sequelize ORM.

## 2. System Architecture

| Layer        | Technology                                             |
|--------------|--------------------------------------------------------|
| Frontend     | React 18, Vite, React-Bootstrap, Socket.IO client      |
| Backend      | Node.js, Express, Socket.IO, Passport.js               |
| Database     | MySQL 8.0+ via Sequelize ORM                            |
| Cryptography | Web Crypto API (client), Node.js `crypto` (server)     |

```
Arda_thesis_WEB/
├── backend/          Node.js / Express API and WebSocket server
│   ├── config/       Database and authentication configuration
│   ├── models/       Sequelize data models
│   ├── routes/       REST API route handlers
│   ├── services/     Token, MFA, biometric and E2EE service logic
│   ├── middleware/   Authentication and mandatory-MFA enforcement
│   └── server.js     Application entry point
└── frontend/         React single-page application
    └── src/
        ├── components/   UI views (Login, Register, Dashboard, setup flows)
        ├── services/     API client and client-side cryptography
        └── hooks/        Authentication state management
```

## 3. End-to-End Encryption (E2EE)

Message confidentiality is enforced entirely on the client. The server stores and
relays ciphertext only and is never in possession of any key capable of decrypting
user messages.

- **Key agreement:** X25519 (Elliptic Curve Diffie–Hellman) key pairs are generated
  in the browser through the Web Crypto API.
- **Key derivation:** A shared secret is derived per conversation and expanded with
  HKDF-SHA-256 into a symmetric message key.
- **Message encryption:** AES-256-GCM with a 96-bit initialization vector provides
  confidentiality and integrity for every message.
- **Private-key custody (Zero-Trust):** The private key never leaves the client. It
  is sealed in the browser's IndexedDB inside an encrypted vault: a 256-bit device
  secret is held by a non-extractable AES-GCM key and expanded through PBKDF2-SHA-256
  (100,000 iterations) to derive the vault key that encrypts the stored private key.
  The `Users` table deliberately contains **no** private-key column — only the public
  key bundle is persisted server-side.

## 4. Mandatory Multi-Factor Authentication

Authentication is layered and MFA is enforced on the server, not merely in the user
interface.

- **Credentials:** Passwords are hashed with bcrypt (cost factor 10). Plaintext
  passwords are never stored.
- **Second factor (TOTP):** Time-based one-time passwords (RFC 6238) are verified
  with a tolerance window of one time step (±30 s). QR provisioning and single-use
  backup codes are supported.
- **Biometric authentication (WebAuthn/FIDO2):** Platform authenticators (Windows
  Hello, Touch ID, Face ID) are supported through the `@simplewebauthn` libraries.
  Biometric data never leaves the device; only a credential identifier, public key
  and signature counter are stored server-side, the latter providing clone detection.
- **Server-side enforcement:** A database-backed `requireMFA` middleware guards all
  protected REST routes, and an authentication gate on the Socket.IO connection
  rejects any session from an account that has not completed multi-factor
  authentication. Because the check reads the database rather than the token claim,
  no protected route or real-time channel can be used until MFA is enabled. Short-lived
  JWTs (24 h access tokens; 10 min MFA challenge tokens) bind each stage of the flow.

## 5. Setup and Evaluation

The application is pre-configured to connect to a live remote MySQL instance for
immediate evaluation. Full setup, run and offline-database instructions are provided
in [INSTALLATION_AND_RUNNING_GUIDE.md](INSTALLATION_AND_RUNNING_GUIDE.md). A
self-contained schema and sample dataset for offline testing is provided in
[sample_input_data.sql](sample_input_data.sql).

## 6. License

This project was developed for academic purposes as part of a bachelor's thesis at
The John Paul II Catholic University of Lublin (KUL).
