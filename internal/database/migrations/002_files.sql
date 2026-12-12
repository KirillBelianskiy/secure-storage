CREATE TABLE files (
    id          TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 36),
    owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    path        TEXT NOT NULL CHECK (length(path) BETWEEN 2 AND 1024 AND substr(path, 1, 1) = '/'),
    storage_key TEXT NOT NULL UNIQUE CHECK (length(storage_key) = 36),
    size        INTEGER NOT NULL CHECK (typeof(size) = 'integer' AND size >= 0),
    created_at  INTEGER NOT NULL,
    deleting    INTEGER NOT NULL DEFAULT 0 CHECK (deleting IN (0, 1)),
    UNIQUE (owner_id, path)
);

CREATE INDEX idx_files_owner_id ON files(owner_id);
