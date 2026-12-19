// SQL for `wrangler d1 execute --command`, which takes no bind parameters: every value goes through
// sqlString (strings) or int (numbers).
import { SETUP_LINK_TTL_S } from "../../src/config";
import { normalizeEmail, usernameFromEmail } from "../../src/db/users";

export function sqlString(value: string): string {
  if (value.includes("\0")) throw new Error("NUL byte in SQL value");
  return `'${value.replace(/'/g, "''")}'`;
}

function int(n: number): string {
  if (!Number.isSafeInteger(n)) throw new Error(`not an integer: ${n}`);
  return String(n);
}

export function setupLinkStatements(input: { userId: string; linkId: string; tokenHash: string; now: number }): string[] {
  const userId = sqlString(input.userId);
  return [
    `INSERT INTO setup_links (id, user_id, token_hash, created_by, created_at, expires_at) ` +
      `SELECT ${sqlString(input.linkId)}, ${userId}, ${sqlString(input.tokenHash)}, 'cli', ${int(input.now)}, ${int(input.now + SETUP_LINK_TTL_S)} ` +
      `WHERE EXISTS (SELECT 1 FROM users WHERE id = ${userId})`,
  ];
}

/** First admin + setup link; does nothing when any admin exists. */
export function bootstrapAdminStatements(input: {
  userId: string; email: string; name: string; linkId: string; tokenHash: string; now: number;
}): string[] {
  return [
    `INSERT INTO users (id, email, username, name, is_admin, disabled, created_at) ` +
      `SELECT ${sqlString(input.userId)}, ${sqlString(normalizeEmail(input.email))}, ${sqlString(usernameFromEmail(input.email))}, ${sqlString(input.name.trim())}, 1, 0, ${int(input.now)} ` +
      `WHERE NOT EXISTS (SELECT 1 FROM users WHERE is_admin = 1)`,
    ...setupLinkStatements(input),
  ];
}
