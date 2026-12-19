// Values for the Bun scripts, read from wrangler.jsonc (no second copy of the config).
import { readFileSync } from "node:fs";
export const LOCAL_ISSUER = "http://localhost:18788"; // `bun run dev` port; 8787 is reserved on Marco's PC

export function readVars(): { ISSUER: string; RP_ID: string } {
  const text = readFileSync("wrangler.jsonc", "utf8");
  const config = Bun.JSONC.parse(text) as { vars: { ISSUER: string; RP_ID: string } };
  return config.vars;
}

export function issuerFor(target: "local" | "remote"): string {
  return target === "remote" ? readVars().ISSUER : LOCAL_ISSUER;
}

/** --local or --remote (default remote). */
export function targetFrom(args: { local?: boolean; remote?: boolean }): "local" | "remote" {
  if (args.local && args.remote) throw new Error("pick one of --local and --remote");
  return args.local ? "local" : "remote";
}
