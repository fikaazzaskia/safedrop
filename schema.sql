-- SafeDrop - Skema Database SQLite
-- Hak cipta (c) 2026 Fika Azzaskia
-- Catatan: Jangan pernah menyimpan alamat IP, user-agent, atau kunci dekripsi di tabel ini.

CREATE TABLE IF NOT EXISTS secrets (
    id TEXT PRIMARY KEY,
    ciphertext BLOB NULL,
    iv TEXT NOT NULL,
    verifier TEXT NOT NULL,
    verifier_iv TEXT NOT NULL,
    salt TEXT NULL,
    kdf_iterations INTEGER NULL,
    delete_token_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active', 'opened', 'revoked')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    opened_at INTEGER NULL
);

CREATE INDEX IF NOT EXISTS idx_secrets_expires_at ON secrets(expires_at);
