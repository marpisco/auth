import { expect, it } from "vitest";
import raw from "../wrangler.jsonc?raw";

// wrangler.jsonc only has whole-line comments.
const config = JSON.parse((raw as string).replace(/^\s*\/\/.*$/gm, ""));

it("invocation logs and traces are off (both record request URLs with setup tokens); own logs stay on", () => {
  expect(config.observability.logs).toMatchObject({ enabled: true, invocation_logs: false });
  expect(config.observability.traces.enabled).toBe(false);
});
it("no workers.dev or preview URLs, cpu limit set", () => {
  expect(config.workers_dev).toBe(false);
  expect(config.preview_urls).toBe(false);
  expect(config.limits.cpu_ms).toBeGreaterThan(0);
});

import pkg from "../package.json?raw";
it("M11: argon2-wasm-edge is pinned to an exact version", () => {
  expect(JSON.parse(pkg as string).dependencies["argon2-wasm-edge"]).toMatch(/^\d+\.\d+\.\d+$/);
});
