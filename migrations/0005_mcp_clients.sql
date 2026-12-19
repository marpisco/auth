-- Migration number: 0005 	 MCP clients (auth v2). An app marked mcp may sign in admins only and needs no openid/nonce;
-- its access tokens are accepted on /mcp.
ALTER TABLE clients ADD COLUMN mcp INTEGER NOT NULL DEFAULT 0 CHECK (mcp IN (0, 1));
