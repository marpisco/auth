import { expect, it } from "vitest";
import raw from "../wrangler.jsonc?raw";
import devVars from "../.dev.vars.example?raw";

// wrangler.jsonc only has whole-line comments.
const config = JSON.parse((raw as string).replace(/^\s*\/\/.*$/gm, ""));
const production = config.env.production;

it("invocation logs and traces are off (both record request URLs with setup tokens); own logs stay on", () => {
  expect(config.observability.logs).toMatchObject({ enabled: true, invocation_logs: false });
  expect(config.observability.traces.enabled).toBe(false);
});
it("no preview URLs, cpu limit set", () => {
  expect(config.preview_urls).toBe(false);
  expect(production.preview_urls).toBeUndefined(); // inherited: false
  expect(config.limits.cpu_ms).toBeGreaterThan(0);
});

it("template: workers.dev, no routes, no resource IDs, neutral vars", () => {
  expect(config.workers_dev).toBe(true);
  expect(config.routes).toBeUndefined();
  expect(config.route).toBeUndefined();
  expect(config.d1_databases).toEqual([{ binding: "DB", database_name: "auth", migrations_dir: "migrations" }]);
  expect(config.vars).toEqual({ ISSUER: "", RP_ID: "", SITE_NAME: "", ADMIN_CONTACT: "" });
});
it("production: Worker `auth` on its custom domain, live D1, its own vars and the non-inheritable keys", () => {
  expect(production.name).toBe("auth");
  expect(production.workers_dev).toBe(false);
  expect(production.routes).toEqual([{ pattern: "auth.marcopisco.com", custom_domain: true }]);
  expect(production.d1_databases).toEqual([
    { binding: "DB", database_name: "auth", database_id: "d0152db7-3369-4d35-b09a-dd52a403c449", migrations_dir: "migrations" },
  ]);
  expect(production.vars).toEqual({ ISSUER: "https://auth.marcopisco.com", RP_ID: "auth.marcopisco.com", SITE_NAME: "marcopisco.com", ADMIN_CONTACT: "Marco" });
  expect(production.secrets).toEqual(config.secrets);
  expect(production.ratelimits).toEqual(config.ratelimits);
});
it(".dev.vars.example lists the secrets by name, with no values", () => {
  const lines = (devVars as string).split("\n").filter((l) => l.trim() && !l.trim().startsWith("#"));
  expect(lines).toEqual(["SIGNING_KEY="]);
  expect(config.secrets.required).toEqual(["SIGNING_KEY"]);
});

import pkg from "../package.json?raw";
it("M11: argon2-wasm-edge is pinned to an exact version", () => {
  expect(JSON.parse(pkg as string).dependencies["argon2-wasm-edge"]).toMatch(/^\d+\.\d+\.\d+$/);
});
it("deploy applies migrations through the binding name, then deploys", () => {
  expect(JSON.parse(pkg as string).scripts.deploy).toBe("wrangler d1 migrations apply DB --remote && wrangler deploy");
});
