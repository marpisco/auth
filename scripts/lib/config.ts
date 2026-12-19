// Values for the Bun scripts, read from wrangler.jsonc (no second copy of the config).
import { readFileSync } from "node:fs";
import { setupUrl } from "../../src/db/setupLinks";
export const LOCAL_ISSUER = "http://localhost:18788"; // `bun run dev` port; 8787 is reserved on Marco's PC

type Vars = { ISSUER: string; RP_ID: string };

/** The vars of the top level, or of a named environment (`--env production`). */
export function readVars(env?: string): Vars {
  const text = readFileSync("wrangler.jsonc", "utf8");
  const config = Bun.JSONC.parse(text) as { vars: Vars; env?: Record<string, { vars?: Vars }> };
  if (!env) return config.vars;
  const vars = config.env?.[env]?.vars;
  if (!vars) throw new Error(`wrangler.jsonc has no env.${env}.vars`);
  return vars;
}

/** Empty when the deploy leaves ISSUER unset (the Worker then uses its own origin). */
export function issuerFor(target: "local" | "remote", env?: string): string {
  return target === "remote" ? readVars(env).ISSUER : LOCAL_ISSUER;
}

/** Prints a new setup link. Without an issuer it is a path to open on the Worker's own address. */
export function printSetupLink(email: string, issuer: string, token: string): void {
  console.log(`setup link for ${email} (valid 7 days, single use):`);
  console.log(setupUrl(issuer, token));
  if (!issuer) console.log("ISSUER is not set in wrangler.jsonc: open that path on your Worker's address.");
}

/** --local or --remote (default remote). */
export function targetFrom(args: { local?: boolean; remote?: boolean }): "local" | "remote" {
  if (args.local && args.remote) throw new Error("pick one of --local and --remote");
  return args.local ? "local" : "remote";
}
