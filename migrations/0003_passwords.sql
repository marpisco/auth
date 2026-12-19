-- Migration number: 0003 	 opt-in passwords (auth v2). Passkeys stay the default; an admin allows a password per user.
ALTER TABLE users ADD COLUMN password_allowed INTEGER NOT NULL DEFAULT 0 CHECK (password_allowed IN (0, 1));
-- argon2id PHC string (m=65536, t=3, p=4, 16-byte salt), or NULL.
ALTER TABLE users ADD COLUMN password_hash TEXT;
