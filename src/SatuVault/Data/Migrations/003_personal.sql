-- Personal Space: private credentials and secret notes, visible only to their owner (admins included).
-- Encrypted exactly like items, with the owner id bound into the associated data. No cascade: users are never hard-deleted.

CREATE TABLE personal_items (
    id         CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    owner_id   CHAR(36) CHARACTER SET ascii NOT NULL,
    kind       ENUM('credential', 'note') NOT NULL,
    meta_enc   BLOB NOT NULL,
    secret_enc MEDIUMBLOB NOT NULL,
    version    INT NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    deleted_at DATETIME(6),
    KEY personal_items_owner (owner_id, deleted_at),
    CONSTRAINT fk_personal_items_owner FOREIGN KEY (owner_id) REFERENCES users (id)
) ENGINE=InnoDB;

-- Previous versions of a personal item (encrypted exactly like personal_items), written before every update.
CREATE TABLE personal_item_versions (
    item_id    CHAR(36) CHARACTER SET ascii NOT NULL,
    version    INT NOT NULL,
    meta_enc   BLOB NOT NULL,
    secret_enc MEDIUMBLOB NOT NULL,
    changed_at DATETIME(6) NOT NULL,
    changed_by CHAR(36) CHARACTER SET ascii NOT NULL,
    PRIMARY KEY (item_id, version),
    CONSTRAINT fk_piv_item FOREIGN KEY (item_id) REFERENCES personal_items (id)
) ENGINE=InnoDB;
