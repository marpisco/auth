import { nowS } from "../lib/time";

export interface Actor {
  userId: string;
  /** "api-key:<key id>" or "oauth:<client id>" */
  via: string;
}

/** One row per write through the API or MCP. Targets are ids, never secrets. */
export async function audit(db: D1Database, actor: Actor, action: string, target: string): Promise<void> {
  await db
    .prepare("INSERT INTO audit_log (actor, via, action, target, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(actor.userId, actor.via, action, target, nowS())
    .run();
}
