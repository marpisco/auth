import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { bootstrapAdminStatements, setupLinkStatements, sqlString } from "../scripts/lib/sql";
import { newId } from "../src/lib/ids";
import { nowS } from "../src/lib/time";
import { hashToken, randomToken } from "../src/lib/tokens";
import { TestBrowser } from "./helpers/browser";
import { seedUser } from "./helpers/seed";

const run = (sql: string[]) => env.DB.batch(sql.map((s) => env.DB.prepare(s)));
const count = (sql: string) => env.DB.prepare(sql).first("n");

it("sqlString escapes quotes", () => {
  expect(sqlString("O'Brien")).toBe("'O''Brien'");
  expect(sqlString("a\\b")).toBe("'a\\b'");
  expect(() => sqlString("a\0b")).toThrow();
});
it("bootstrap creates admin + setup link once, refuses a second admin", async () => {
  const mk = async (email: string) => bootstrapAdminStatements({ userId: newId("usr"), email, name: "M'arco", linkId: newId("sul"), tokenHash: await hashToken(randomToken()), now: nowS() });
  await run(await mk("marco@x.test"));
  expect(await count("SELECT count(*) n FROM users WHERE is_admin = 1")).toBe(1);
  expect(await count("SELECT count(*) n FROM setup_links")).toBe(1);
  expect(await env.DB.prepare("SELECT name FROM users").first("name")).toBe("M'arco");
  await run(await mk("other@x.test"));
  expect(await count("SELECT count(*) n FROM users")).toBe(1);
  expect(await count("SELECT count(*) n FROM setup_links")).toBe(1);
});
it("setup link from the script works in the app", async () => {
  const token = randomToken(); const now = nowS();
  await run(bootstrapAdminStatements({ userId: newId("usr"), email: " Marco@X.test ", name: "Marco", linkId: newId("sul"), tokenHash: await hashToken(token), now }));
  expect(await env.DB.prepare("SELECT email FROM users").first("email")).toBe("marco@x.test");
  expect((await new TestBrowser().get(`/setup/${token}`)).status).toBe(200);
  const row = await env.DB.prepare("SELECT created_by, expires_at - created_at AS ttl FROM setup_links").first<{ created_by: string; ttl: number }>();
  expect(row).toEqual({ created_by: "cli", ttl: 604800 });
});
it("break-glass setup link for an existing user", async () => {
  const u = await seedUser(); const token = randomToken();
  await run(setupLinkStatements({ userId: u.id, linkId: newId("sul"), tokenHash: await hashToken(token), now: nowS() }));
  expect((await new TestBrowser().get(`/setup/${token}`)).status).toBe(200);
  await run(setupLinkStatements({ userId: "usr_missing", linkId: newId("sul"), tokenHash: await hashToken(randomToken()), now: nowS() }));
  expect(await count("SELECT count(*) n FROM setup_links")).toBe(1);
});
it("injection attempt in name is stored literally", async () => {
  const name = "x'); DROP TABLE users;--";
  await run(bootstrapAdminStatements({ userId: newId("usr"), email: "i@x.test", name, linkId: newId("sul"), tokenHash: await hashToken(randomToken()), now: nowS() }));
  expect(await env.DB.prepare("SELECT name FROM users").first("name")).toBe(name);
  expect(await count("SELECT count(*) n FROM users")).toBe(1);
});
it("non-integer time is refused", () => {
  expect(() => setupLinkStatements({ userId: "u", linkId: "l", tokenHash: "h", now: 1.5 })).toThrow();
});
