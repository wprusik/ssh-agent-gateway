CREATE TABLE IF NOT EXISTS vault_check (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
    address TEXT PRIMARY KEY NOT NULL,
    failures INTEGER NOT NULL,
    blocked_until INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT UNIQUE NOT NULL,
    address TEXT NOT NULL,
    port INTEGER NOT NULL,
    username TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    auth_type TEXT NOT NULL CHECK (auth_type IN ('password', 'key')),
    credential BLOB NOT NULL,
    passphrase BLOB
);
CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT UNIQUE NOT NULL,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT UNIQUE NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    id TEXT PRIMARY KEY NOT NULL,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    digest TEXT UNIQUE NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY NOT NULL,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    host_id TEXT NOT NULL REFERENCES hosts(id),
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('command', 'upload')),
    command TEXT,
    file_id TEXT REFERENCES files(id),
    remote_path TEXT,
    UNIQUE (profile_id, name),
    CHECK ((kind = 'command' AND command IS NOT NULL AND file_id IS NULL AND remote_path IS NULL)
        OR (kind = 'upload' AND command IS NULL AND file_id IS NOT NULL AND remote_path IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    occurred_at INTEGER NOT NULL,
    profile_name TEXT NOT NULL,
    token_id TEXT NOT NULL,
    token_name TEXT NOT NULL,
    action_name TEXT NOT NULL,
    status TEXT NOT NULL
);
