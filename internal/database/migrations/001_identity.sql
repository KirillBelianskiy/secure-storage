CREATE TABLE IF NOT EXISTS users (
                                     id INTEGER PRIMARY KEY,
                                     login TEXT NOT NULL UNIQUE,
                                     password_hash TEXT NOT NULL,
                                     created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
                                        token_hash TEXT NOT NULL PRIMARY KEY,
                                        user_id INTEGER NOT NULL,
                                        created_at INTEGER NOT NULL,
                                        expires_at INTEGER NOT NULL,

                                        FOREIGN KEY (user_id)
    REFERENCES users(id)
    ON DELETE CASCADE,

    CHECK (expires_at > created_at)
    );

CREATE INDEX IF NOT EXISTS idx_sessions_user_id
    ON sessions(user_id);