# Thesis Technical Structure

## Multer

Multer is a Node.js middleware for handling multipart/form-data, which is the standard encoding used for file uploads in HTTP requests. It parses incoming file streams and writes them to disk or memory based on configured storage engines.

Role in this Project: Multer handles encrypted file uploads from the client and stores the encrypted blobs in the server-side uploads folder without inspecting or modifying the contents.

Why it was chosen: Multer is a widely adopted, stable, and well-documented upload middleware for Express, with clear disk storage support and size limits suitable for secure file handling.

## @simplewebauthn/server

@simplewebauthn/server is a WebAuthn server-side library that generates registration/authentication options and verifies WebAuthn responses against expected challenges and relying party settings.

Role in this Project: It validates passkey/biometric registration and authentication flows for secure login, ensuring the server can safely verify the cryptographic assertions produced by the browser.

Why it was chosen: It is an industry-standard WebAuthn implementation with strong defaults, active maintenance, and clear integration guidance for Node.js backends.

## @simplewebauthn/browser

@simplewebauthn/browser is a client-side WebAuthn helper library that wraps the browser WebAuthn APIs and provides safe, consistent request/response handling across browsers.

Role in this Project: It powers biometric registration and authentication in the frontend, creating and validating passkeys through the browser while keeping private material on the device.

Why it was chosen: It is the official companion to @simplewebauthn/server, ensuring compatibility and reducing implementation risk for WebAuthn flows.
