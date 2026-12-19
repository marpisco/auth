import { env } from "cloudflare:workers";
import { expect, it, vi } from "vitest";
import { createSetupLink } from "../src/db/setupLinks";
import { TestBrowser } from "./helpers/browser";
import { seedUser } from "./helpers/seed";

// Own file: the test breaks the schema to force a 500.
it("a 500 on a setup URL logs the route, never the token", async () => {
  const u = await seedUser(); const { token } = await createSetupLink(env.DB, u.id, "cli");
  await env.DB.prepare("DROP TABLE passkeys").run();
  const spy = vi.spyOn(console, "error").mockImplementation(() => {});
  const r = await new TestBrowser().postJson(`/setup/${token}/options`, {});
  expect(r.status).toBe(500);
  const logged = spy.mock.calls.map((c) => c.join(" ")).join("\n");
  spy.mockRestore();
  expect(logged).toContain("/setup/:token/options");
  expect(logged).not.toContain(token);
});
