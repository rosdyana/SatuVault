-- Database inventory (instances, not credentials; credentials stay in items, linked by database_id).
-- "databases" is a reserved word in MySQL, so the table is db_instances.

CREATE TABLE db_instances (
    id         CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    team_id    CHAR(36) CHARACTER SET ascii NOT NULL,
    server_id  CHAR(36) CHARACTER SET ascii,
    data_enc   BLOB NOT NULL,
    version    INT NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL,
    created_by CHAR(36) CHARACTER SET ascii NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    updated_by CHAR(36) CHARACTER SET ascii NOT NULL,
    deleted_at DATETIME(6),
    KEY db_instances_team (team_id),
    KEY db_instances_server (server_id),
    CONSTRAINT fk_db_instances_team FOREIGN KEY (team_id) REFERENCES teams (id),
    CONSTRAINT fk_db_instances_server FOREIGN KEY (server_id) REFERENCES servers (id)
) ENGINE=InnoDB;

ALTER TABLE items
    ADD COLUMN database_id CHAR(36) CHARACTER SET ascii NULL AFTER server_id,
    ADD KEY items_database (database_id),
    ADD CONSTRAINT fk_items_database FOREIGN KEY (database_id) REFERENCES db_instances (id);
