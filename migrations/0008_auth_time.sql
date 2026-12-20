-- Migration number: 0008 	 auth_time on authorization codes: when the session behind the code signed in (the
-- session's created_at), so the ID token can carry auth_time (OIDC Core 2, needed for max_age). NULL for codes issued
-- before this migration; their ID token has no auth_time.
ALTER TABLE auth_codes ADD COLUMN auth_time INTEGER;
