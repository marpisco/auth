-- Migration number: 0002 	 usernames (auth v2). Sign-in accepts a username or an email.
ALTER TABLE users ADD COLUMN username TEXT;

-- Existing users get the email's local part, lowercased, with every character outside [a-z0-9._-] (non-ASCII too)
-- replaced by "-", cut to 32, "user" when empty. Collisions are resolved on the final names: the first user (by
-- created_at, id) keeps the name, the next ones get the lowest free "-2", "-3"… that is nobody else's name.
-- Every CTE reads all rows (all NULL here), so re-evaluating it per updated row gives the same answer.
-- backfill:start
WITH RECURSIVE
  src(id, created_at, local) AS (
    SELECT id, created_at, lower(substr(email, 1, instr(email, '@') - 1)) FROM users
  ),
  chars(id, i, out) AS (
    SELECT id, 1, '' FROM src
    UNION ALL
    SELECT chars.id, chars.i + 1,
      chars.out || CASE WHEN substr(src.local, chars.i, 1) GLOB '[a-z0-9._-]' THEN substr(src.local, chars.i, 1) ELSE '-' END
    FROM chars JOIN src ON src.id = chars.id
    WHERE chars.i <= length(src.local)
  ),
  base(id, created_at, b) AS (
    SELECT src.id, src.created_at, CASE WHEN chars.out = '' THEN 'user' ELSE substr(chars.out, 1, 32) END
    FROM src JOIN chars ON chars.id = src.id AND chars.i = length(src.local) + 1
  ),
  ranked(id, b, n) AS (
    SELECT id, b, row_number() OVER (PARTITION BY b ORDER BY created_at, id) FROM base
  ),
  seq(k) AS (
    SELECT 2 UNION ALL SELECT k + 1 FROM seq WHERE k <= (SELECT count(*) FROM users) + 1
  ),
  free(b, cand, rn) AS (
    SELECT c.b, c.cand, row_number() OVER (PARTITION BY c.b ORDER BY c.k)
    FROM (
      SELECT d.b AS b, seq.k AS k, substr(d.b, 1, 32 - length('-' || seq.k)) || '-' || seq.k AS cand
      FROM (SELECT DISTINCT b FROM ranked WHERE n > 1) d, seq
    ) c
    WHERE c.cand NOT IN (SELECT b FROM base)
  ),
  final(id, username) AS (
    SELECT r.id, CASE WHEN r.n = 1 THEN r.b ELSE (SELECT cand FROM free WHERE free.b = r.b AND free.rn = r.n - 1) END
    FROM ranked r
  )
UPDATE users
SET username = (SELECT username FROM final WHERE final.id = users.id)
WHERE username IS NULL;
-- backfill:end

CREATE UNIQUE INDEX users_username ON users(username);

-- users.username can't become NOT NULL without rebuilding the table (and cascading every child row), so triggers
-- enforce "present and ^[a-z0-9._-]{1,32}$".
CREATE TRIGGER users_username_insert BEFORE INSERT ON users
WHEN NEW.username IS NULL OR length(NEW.username) NOT BETWEEN 1 AND 32 OR NEW.username GLOB '*[^a-z0-9._-]*'
BEGIN
  SELECT RAISE(ABORT, 'invalid username');
END;
CREATE TRIGGER users_username_update BEFORE UPDATE OF username ON users
WHEN NEW.username IS NULL OR length(NEW.username) NOT BETWEEN 1 AND 32 OR NEW.username GLOB '*[^a-z0-9._-]*'
BEGIN
  SELECT RAISE(ABORT, 'invalid username');
END;
