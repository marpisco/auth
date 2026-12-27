// Rows for the seed scripts (dev-seed, seed-preview), as SQL text for `wrangler d1 execute --command`.
import { hashToken, randomToken } from "../../src/lib/tokens";
import { sqlString } from "./sql";

type Value = string | number | null | Uint8Array;

function literal(v: Value): string {
  if (v === null) return "NULL";
  if (typeof v === "string") return sqlString(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error(`not an integer: ${v}`);
    return String(v);
  }
  return `X'${[...v].map((b) => b.toString(16).padStart(2, "0")).join("")}'`;
}

/**
 * One INSERT. With `keep`, a row that conflicts with an existing one is skipped, and so is a row whose parent
 * (`requires`: [table, id]) isn't there, which would otherwise fail on its foreign key.
 */
export function insertRow(table: string, row: Record<string, Value>, opts: { keep?: boolean; requires?: [string, string][] } = {}): string {
  const columns = Object.keys(row).join(", ");
  const values = Object.values(row).map(literal).join(", ");
  if (!opts.keep) return `INSERT INTO ${table} (${columns}) VALUES (${values})`;
  const where = (opts.requires ?? []).map(([t, id]) => `EXISTS (SELECT 1 FROM ${t} WHERE id = ${sqlString(id)})`).join(" AND ") || "true";
  return `INSERT INTO ${table} (${columns}) SELECT ${values} WHERE ${where} ON CONFLICT DO NOTHING`;
}

/** The hash of a random token nobody keeps: a secret or key that can't be used. */
export const unusableHash = (): Promise<string> => hashToken(randomToken());

export const svgLogo = (glyph: string, color: string): string =>
  `data:image/svg+xml;base64,${btoa(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="4" fill="#161a17" stroke="#2f3630"/><text x="16" y="21" text-anchor="middle" font-family="monospace" font-size="13" fill="${color}">${glyph}</text></svg>`)}`;

export const USER_AGENTS = {
  chrome: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0 Safari/537.36",
  iphone: "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) Mobile/15E148 Safari/604.1",
  edge: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.3650.66",
  firefox: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
  curl: "curl/8.5.0",
} as const;
