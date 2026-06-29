# Installation and Running Guide

**Project:** Secure Internet Communication with Multi-Factor Authentication and End-to-End Encryption
**Author:** Arda İlker Bakırhan — The John Paul II Catholic University of Lublin (KUL), 2026

This guide describes how to run and evaluate the application.

---

## 1. Prerequisites

- **Node.js 18+** and **npm 9+**
- A modern browser with WebAuthn support (Chrome, Edge, Firefox or Safari)

No local database installation is required for the standard evaluation path.

---

## 2. Quick Start (Recommended — Live Remote Database)

The application is pre-configured to connect to a highly available, live remote
MySQL database. The evaluator does **not** need to install, create or seed any
database: the connection details are already present in `backend/.env`, so the
project runs immediately out of the box.

### Step 1 — Start the backend

```bash
cd backend
npm install
npm start          # or: npm run dev   (auto-reload during development)
```

The API server starts on **http://localhost:5000** and connects automatically to
the remote database.

### Step 2 — Start the frontend

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

The web application is served at **http://localhost:5173**.

### Step 3 — Evaluate

Open **http://localhost:5173** in the browser, then register a new account or sign
in. The complete authentication and end-to-end-encrypted messaging flow is available
immediately.

---

## 3. Configuration Reference

Runtime configuration lives in `backend/.env`. The default values are ready for
evaluation; the keys are documented in `backend/.env.example`.

| Variable        | Purpose                                    |
|-----------------|--------------------------------------------|
| `DB_HOST`       | Database host                              |
| `DB_PORT`       | Database port                              |
| `DB_NAME`       | Database name                              |
| `DB_USER`       | Database user                              |
| `DB_PASS`       | Database password                          |
| `JWT_SECRET`    | Secret used to sign JWT access tokens      |
| `JWT_EXPIRY`    | Access-token lifetime (default `24h`)      |
| `TOTP_WINDOW`   | TOTP tolerance in time steps (default `1`) |
| `PORT`          | Backend listening port (default `5000`)    |
| `CORS_ORIGIN`   | Allowed frontend origin                    |

---

## 4. Offline Evaluation (Optional — Local Database)

The file [sample_input_data.sql](sample_input_data.sql) is provided strictly to
satisfy the academic offline-testing requirement. It is **not** needed for the
quick-start path above. Use it only if you prefer to override the live connection
and run the application against a local MySQL instance.

1. Create a local database and import the sample dataset:

   ```bash
   mysql -u root -p -e "CREATE DATABASE thesis_app CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
   mysql -u root -p thesis_app < sample_input_data.sql
   ```

2. In `backend/.env`, point the database variables at the local instance:

   ```env
   DB_HOST=localhost
   DB_PORT=3306
   DB_NAME=thesis_app
   DB_USER=root
   DB_PASS=your_local_password
   ```

3. Start the backend and frontend as described in Section 2.

The sample dataset includes three users for offline sign-in (credentials are listed
in the header comments of `sample_input_data.sql`).
