-- =============================================================================
-- Sample Input Data File
-- Project : Secure Internet Communication with MFA and End-to-End Encryption
-- Author  : Arda Ilker Bakirhan — The John Paul II Catholic University of Lublin
-- Purpose : Self-contained schema and sample dataset for offline evaluation.
-- Engine  : MySQL 8.0+ / InnoDB / utf8mb4
--
-- Usage:
--   mysql -u <user> -p <database_name> < sample_input_data.sql
--
-- NOTE: The `content` columns below contain MOCK ciphertext (illustrative
-- Base64 strings). In the running application these values are produced by the
-- client through X25519 + HKDF-SHA-256 + AES-256-GCM; the server never holds a
-- key able to decrypt them. The plaintext shown in comments is for reference only.
-- =============================================================================

SET FOREIGN_KEY_CHECKS = 0;

DROP TABLE IF EXISTS `Contacts`;
DROP TABLE IF EXISTS `GroupMessages`;
DROP TABLE IF EXISTS `GroupMembers`;
DROP TABLE IF EXISTS `Groups`;
DROP TABLE IF EXISTS `Messages`;
DROP TABLE IF EXISTS `signal_prekey_bundles`;
DROP TABLE IF EXISTS `Users`;

SET FOREIGN_KEY_CHECKS = 1;

-- -----------------------------------------------------------------------------
-- Schema
-- -----------------------------------------------------------------------------

CREATE TABLE `Users` (
  `id` INT NOT NULL AUTO_INCREMENT,
  `username` VARCHAR(255) NOT NULL UNIQUE,
  `password_hash` VARCHAR(255) NOT NULL,
  `first_name` VARCHAR(100) DEFAULT NULL,
  `last_name` VARCHAR(100) DEFAULT NULL,
  `mfa_secret` VARCHAR(255) DEFAULT NULL,
  `mfa_enabled` TINYINT(1) DEFAULT 0,
  `mfa_backup_codes` JSON DEFAULT NULL,
  `biometric_enabled` TINYINT(1) DEFAULT 0,
  `webauthn_devices` TEXT DEFAULT NULL,
  `public_key_bundle` JSON DEFAULT NULL,
  -- Zero-Trust: no private-key column. The private key never leaves the client.
  `last_login` DATETIME DEFAULT NULL,
  `is_active` TINYINT(1) DEFAULT 1,
  `createdAt` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updatedAt` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `signal_prekey_bundles` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` INT NOT NULL,
  `device_id` VARCHAR(100) NOT NULL,
  `registration_id` INT UNSIGNED NOT NULL,
  `identity_key_public` LONGTEXT NOT NULL,
  `signed_pre_key` JSON NOT NULL,
  `one_time_pre_keys` JSON DEFAULT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_signal_user_device` (`user_id`, `device_id`),
  KEY `idx_signal_user_id` (`user_id`),
  CONSTRAINT `fk_signal_prekey_user`
    FOREIGN KEY (`user_id`) REFERENCES `Users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `Messages` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `sender_id` INT NOT NULL,
  `receiver_id` INT NOT NULL,
  `content` LONGTEXT NOT NULL,
  `signature` LONGTEXT DEFAULT NULL,
  `file_url` LONGTEXT DEFAULT NULL,
  `file_name` LONGTEXT DEFAULT NULL,
  `message_type` VARCHAR(20) NOT NULL DEFAULT 'text',
  `timestamp` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_messages_sender` (`sender_id`),
  KEY `idx_messages_receiver` (`receiver_id`),
  KEY `idx_messages_timestamp` (`timestamp`),
  CONSTRAINT `fk_messages_sender`
    FOREIGN KEY (`sender_id`) REFERENCES `Users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `fk_messages_receiver`
    FOREIGN KEY (`receiver_id`) REFERENCES `Users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `Groups` (
  `id` INT NOT NULL AUTO_INCREMENT,
  `name` VARCHAR(120) NOT NULL,
  `description` TEXT DEFAULT NULL,
  `created_by` INT NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_groups_created_by` (`created_by`),
  CONSTRAINT `fk_groups_created_by`
    FOREIGN KEY (`created_by`) REFERENCES `Users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `GroupMembers` (
  `id` INT NOT NULL AUTO_INCREMENT,
  `group_id` INT NOT NULL,
  `user_id` INT NOT NULL,
  `encrypted_group_key` LONGTEXT NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_group_member` (`group_id`, `user_id`),
  KEY `idx_group_members_group` (`group_id`),
  KEY `idx_group_members_user` (`user_id`),
  CONSTRAINT `fk_group_members_group`
    FOREIGN KEY (`group_id`) REFERENCES `Groups` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `fk_group_members_user`
    FOREIGN KEY (`user_id`) REFERENCES `Users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `GroupMessages` (
  `id` INT NOT NULL AUTO_INCREMENT,
  `group_id` INT NOT NULL,
  `sender_id` INT NOT NULL,
  `content` LONGTEXT NOT NULL,
  `signature` LONGTEXT DEFAULT NULL,
  `timestamp` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_group_messages_group` (`group_id`),
  KEY `idx_group_messages_sender` (`sender_id`),
  KEY `idx_group_messages_timestamp` (`timestamp`),
  CONSTRAINT `fk_group_messages_group`
    FOREIGN KEY (`group_id`) REFERENCES `Groups` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `fk_group_messages_sender`
    FOREIGN KEY (`sender_id`) REFERENCES `Users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `Contacts` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `owner_id` INT NOT NULL,
  `contact_id` INT NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_contacts_owner_contact` (`owner_id`, `contact_id`),
  KEY `idx_contacts_owner` (`owner_id`),
  KEY `idx_contacts_contact` (`contact_id`),
  CONSTRAINT `fk_contacts_owner`
    FOREIGN KEY (`owner_id`) REFERENCES `Users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `fk_contacts_contact`
    FOREIGN KEY (`contact_id`) REFERENCES `Users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- Sample users
-- Login credentials (plaintext shown here ONLY for offline evaluation):
--   alice@example.com   password: Password123   (MFA disabled — direct login)
--   bob@example.com     password: Secure456      (MFA disabled — direct login)
--   carol@example.com   password: Thesis789      (MFA enabled  — requires TOTP)
-- The password_hash values below are genuine bcrypt (cost 10) hashes of the
-- passwords above, so these accounts authenticate against the running backend.
-- -----------------------------------------------------------------------------

INSERT INTO `Users`
  (`id`, `username`, `password_hash`, `first_name`, `last_name`, `mfa_enabled`, `biometric_enabled`, `public_key_bundle`, `is_active`)
VALUES
  (1, 'alice@example.com', '$2b$10$tF6zMkWAHmZVwSssFYLQZ.zj50GqNqbDUEeV9n4Iwlty.8j4EmTUO', 'Alice', 'Anderson', 0, 0,
     JSON_OBJECT('identityKey', 'MOCK_X25519_PUB_ALICE_b64', 'algorithm', 'X25519'), 1),
  (2, 'bob@example.com',   '$2b$10$8XLzW.LxC.O9xXKW6keGbevcM/sSd9nLcrIp4L4ZjIhY.qkWrtdwi', 'Bob',   'Brown',    0, 0,
     JSON_OBJECT('identityKey', 'MOCK_X25519_PUB_BOB_b64',   'algorithm', 'X25519'), 1),
  (3, 'carol@example.com', '$2b$10$dyYUrBsr1O7dcSLgGU45d./pSP0MP02rpKwxdcLx/nnMGy5cRjpai', 'Carol', 'Clark',    1, 0,
     JSON_OBJECT('identityKey', 'MOCK_X25519_PUB_CAROL_b64', 'algorithm', 'X25519'), 1);

-- -----------------------------------------------------------------------------
-- Sample contacts (mutual)
-- -----------------------------------------------------------------------------

INSERT INTO `Contacts` (`owner_id`, `contact_id`) VALUES
  (1, 2), (2, 1),
  (1, 3), (3, 1),
  (2, 3), (3, 2);

-- -----------------------------------------------------------------------------
-- Sample direct messages (mock ciphertext)
-- Reference plaintext is given in the trailing comment of each row.
-- -----------------------------------------------------------------------------

INSERT INTO `Messages` (`sender_id`, `receiver_id`, `content`, `message_type`, `timestamp`) VALUES
  (1, 2, 'gAAAAB1xMOCK0ciphertext0alice0to0bob0R2x5YlhrPQ==', 'text', '2026-06-10 09:15:00'), -- "Hi Bob, did you review the thesis draft?"
  (2, 1, 'gAAAAB2qMOCK0ciphertext0bob0to0alice0c3VyZVRoaW5n', 'text', '2026-06-10 09:16:42'), -- "Yes, looks solid. The E2EE section is strong."
  (3, 1, 'gAAAAB3zMOCK0ciphertext0carol0to0alice0aGVsbG8x', 'text', '2026-06-10 10:02:11'), -- "Alice, can you add me to the project group?"
  (1, 3, 'gAAAAB4kMOCK0ciphertext0alice0to0carol0b2tEb25l', 'text', '2026-06-10 10:03:50'); -- "Done — invitation sent."

-- -----------------------------------------------------------------------------
-- Sample group, membership (wrapped group keys) and group message
-- -----------------------------------------------------------------------------

INSERT INTO `Groups` (`id`, `name`, `description`, `created_by`, `created_at`) VALUES
  (1, 'Thesis Project', 'Coordination channel for the thesis project', 1, '2026-06-09 14:00:00');

INSERT INTO `GroupMembers` (`group_id`, `user_id`, `encrypted_group_key`) VALUES
  (1, 1, 'MOCK_WRAPPED_GROUPKEY_FOR_ALICE_b64'),
  (1, 2, 'MOCK_WRAPPED_GROUPKEY_FOR_BOB_b64'),
  (1, 3, 'MOCK_WRAPPED_GROUPKEY_FOR_CAROL_b64');

INSERT INTO `GroupMessages` (`group_id`, `sender_id`, `content`, `timestamp`) VALUES
  (1, 1, 'gAAAAB5mMOCK0group0ciphertext0d2VsY29tZQ==', '2026-06-09 14:05:00'); -- "Welcome to the Thesis Project group."
