import type { Client } from "../db/clients";
import { isMember } from "../db/groups";
import type { User } from "../db/users";

export const MCP_SCOPE = "mcp";

/** Who may sign in to an app: MCP clients take admins only; "everyone" apps any active user; others their group. */
export async function canUseApp(db: D1Database, user: User, client: Client): Promise<boolean> {
  if (user.disabled) return false;
  if (client.mcp) return user.isAdmin;
  if (client.everyone) return true;
  return isMember(db, user.id, client.allowedGroupId);
}
