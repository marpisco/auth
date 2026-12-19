-- Migration number: 0004 	 admin API keys and the audit log (auth v2).
CREATE TABLE api_keys (
  id TEXT PRIMARY KEY,                                   -- key_…
  owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  key_prefix TEXT NOT NULL,                              -- first characters after "ak_", to recognise a key in lists
  key_hash TEXT NOT NULL UNIQUE,                         -- SHA-256 hex of the whole key; the key is shown once
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX api_keys_owner ON api_keys(owner_id);

-- Every write through the API or MCP: who, through what, which action on which target. Never secrets.
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT NOT NULL,                                   -- user id
  via TEXT NOT NULL,                                     -- "api-key:<key id>" or "oauth:<client id>"
  action TEXT NOT NULL,                                  -- e.g. "user.create"
  target TEXT NOT NULL,                                  -- id of what changed
  created_at INTEGER NOT NULL
);
CREATE INDEX audit_log_created ON audit_log(created_at);
