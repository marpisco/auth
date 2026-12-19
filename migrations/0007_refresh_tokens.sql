-- Migration number: 0007 	 refresh tokens for MCP clients only (auth v2 review M9). Rotated on every use; reusing a
-- spent one revokes its whole family.
CREATE TABLE refresh_tokens (
  token_hash TEXT PRIMARY KEY,                           -- SHA-256 hex of the token; the token goes to the client once
  family_id TEXT NOT NULL,                               -- every rotation of one sign-in shares it
  client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX refresh_tokens_family ON refresh_tokens(family_id);
