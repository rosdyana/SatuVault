-- Password rotation reminders (per item) and one-time secure shares.
-- Rotation: rotate_days is the chosen interval (NULL = never); secret_changed_at is when the password or
-- secret text last changed. Both are plaintext on purpose: the due-date count runs in SQL without decrypting.

ALTER TABLE items ADD COLUMN rotate_days INT NULL, ADD COLUMN secret_changed_at DATETIME(6) NULL;
UPDATE items SET secret_changed_at = updated_at;
ALTER TABLE items MODIFY secret_changed_at DATETIME(6) NOT NULL;

ALTER TABLE personal_items ADD COLUMN rotate_days INT NULL, ADD COLUMN secret_changed_at DATETIME(6) NULL;
UPDATE personal_items SET secret_changed_at = updated_at;
ALTER TABLE personal_items MODIFY secret_changed_at DATETIME(6) NOT NULL;

-- One-time secure share. The browser encrypts the text (AES-GCM); the key lives only in the link's #fragment.
-- payload_enc holds base64(iv || ciphertext) wrapped by FieldCipher and is NULLed on open, revoke or expiry.
CREATE TABLE shares (
    id          CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    created_by  CHAR(36) CHARACTER SET ascii NOT NULL,
    label_enc   VARBINARY(1024) NULL,
    payload_enc MEDIUMBLOB NULL,
    created_at  DATETIME(6) NOT NULL,
    expires_at  DATETIME(6) NOT NULL,
    opened_at   DATETIME(6) NULL,
    revoked_at  DATETIME(6) NULL,
    KEY shares_owner (created_by, created_at),
    CONSTRAINT fk_shares_user FOREIGN KEY (created_by) REFERENCES users (id)
) ENGINE=InnoDB;
