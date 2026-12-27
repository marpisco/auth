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
  expect(production.routes).toEqual([
    { pattern: "auth.marcopisco.com", custom_domain: true },
    { pattern: "auth-preview.marcopisco.com", custom_domain: true, enabled: false, previews_enabled: true },
  ]);
  expect(production.d1_databases).toEqual([
    { binding: "DB", database_name: "auth", database_id: "d0152db7-3369-4d35-b09a-dd52a403c449", migrations_dir: "migrations" },
  ]);
  expect(production.vars).toEqual({ ISSUER: "https://auth.marcopisco.com", RP_ID: "auth.marcopisco.com", SITE_NAME: "marcopisco.com", ADMIN_CONTACT: "Marco" });
  expect(production.secrets).toEqual(config.secrets);
  expect(production.ratelimits).toEqual(config.ratelimits);
});
const previews = production.previews;
const previewEnv = config.env.preview;
const names = (list: { binding?: string; name?: string }[]) => list.map((b) => b.binding ?? b.name).sort();

it("previews bind the same D1, rate limiter and var names as production", () => {
  expect(names(previews.d1_databases)).toEqual(names(production.d1_databases));
  expect(names(previews.ratelimits)).toEqual(names(production.ratelimits));
  expect(Object.keys(previews.vars).sort()).toEqual(Object.keys(production.vars).sort());
});
it("previews use only test data, their own limiter namespaces and empty vars", () => {
  expect(previews.d1_databases).toEqual([
    { binding: "DB", database_name: "auth-preview", database_id: "2ae50380-ec62-464b-a5fe-678ee3c426ed", migrations_dir: "migrations" },
  ]);
  expect(previews.ratelimits).toEqual([
    { name: "SIGNIN_IP_LIMITER", namespace_id: "2101", simple: { limit: 5, period: 60 } },
    { name: "SIGNIN_ACCOUNT_LIMITER", namespace_id: "2102", simple: { limit: 20, period: 60 } },
  ]);
  expect(previews.vars).toEqual(config.vars);
  expect(previews.limits).toEqual(config.limits);
  expect(JSON.stringify([previews, previewEnv])).not.toMatch(/d0152db7|marcopisco\.com/);
});
it("previews keep invocation logs and traces off", () => {
  expect(previews.observability).toEqual(config.observability);
});
it("env.preview, for migrations and scripts, names the previews database and has empty vars", () => {
  expect(previewEnv.d1_databases).toEqual(previews.d1_databases);
  expect(previewEnv.vars).toEqual(config.vars);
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
