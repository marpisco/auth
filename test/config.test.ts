import { expect, it } from "vitest";
import raw from "../wrangler.jsonc?raw";

// wrangler.jsonc only has whole-line comments.
const config = JSON.parse((raw as string).replace(/^\s*\/\/.*$/gm, ""));

it("invocation logs are off (they would record setup-link URLs); own logs and traces stay on", () => {
  expect(config.observability.logs).toMatchObject({ enabled: true, invocation_logs: false });
  expect(config.observability.traces.enabled).toBe(true);
});
it("no workers.dev or preview URLs, cpu limit set", () => {
  expect(config.workers_dev).toBe(false);
  expect(config.preview_urls).toBe(false);
  expect(config.limits.cpu_ms).toBeGreaterThan(0);
});
