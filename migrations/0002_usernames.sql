-- Migration number: 0002 	 usernames (auth v2). Sign-in accepts a username or an email.
ALTER TABLE users ADD COLUMN username TEXT;

-- Existing users get the email's local part, lowercased, other characters replaced by "-", cut to 28 characters
-- so a "-2", "-3"... suffix for collisions still fits 32. The ranking reads every row (all NULL at this point):
-- filtering on NULL inside the CTE would change the ranks while the UPDATE runs.
-- backfill:start
WITH base AS (
  SELECT id, created_at,
    substr(
      replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(
        lower(substr(email, 1, instr(email, '@') - 1)),
        '+', '-'), '!', '-'), '#', '-'), '$', '-'), '%', '-'), '&', '-'), '''', '-'), '*', '-'),
        '/', '-'), '=', '-'), '?', '-'), '^', '-'), '`', '-'), '{', '-'), '|', '-'), '}', '-'),
      1, 28) AS b
  FROM users
),
ranked AS (
  SELECT id, b, row_number() OVER (PARTITION BY b ORDER BY created_at, id) AS n FROM base
)
UPDATE users
SET username = (SELECT CASE WHEN n = 1 THEN b ELSE b || '-' || n END FROM ranked WHERE ranked.id = users.id)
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
