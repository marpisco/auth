-- Migration number: 0008 	 the session an authorization code was issued in, so the ID token can carry a `sid` and
-- logout can tell a hint from the current session from an old one (issue #3). NULL for codes issued before this.
ALTER TABLE auth_codes ADD COLUMN session_id TEXT;
