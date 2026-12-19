-- Migration number: 0006 	 app directory (auth v2): a launch link and logo per app, and apps open to every active user.
ALTER TABLE clients ADD COLUMN launch_url TEXT;
-- data:image/(png|svg+xml|webp);base64,… of at most 64 KB, served from /apps/<id>/logo
ALTER TABLE clients ADD COLUMN logo TEXT;
-- 1: any active user may sign in (allowed_group_id is then not used)
ALTER TABLE clients ADD COLUMN everyone INTEGER NOT NULL DEFAULT 0 CHECK (everyone IN (0, 1));
