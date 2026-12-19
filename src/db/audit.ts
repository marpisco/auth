import { nowS } from "../lib/time";

export interface Actor {
  userId: string;
  /** "api-key:<key id>", "oauth:<client id>" or "session" */
  via: string;
}

/** The audit row as a statement, to run in one db.batch with the write it records. Targets are ids, never secrets. */
export function auditStatement(db: D1Database, actor: Actor, action: string, target: string): D1PreparedStatement {
  return db
    .prepare("INSERT INTO audit_log (actor, via, action, target, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(actor.userId, actor.via, action, target, nowS());
}

/** One row per admin write (API, MCP, or a session for API keys). */
export async function audit(db: D1Database, actor: Actor, action: string, target: string): Promise<void> {
  await auditStatement(db, actor, action, target).run();
}
