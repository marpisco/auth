import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { createSession } from "../src/db/sessions";
import { summarizeUserAgent, userAgentDetails } from "../src/views/userAgent";
import { TestBrowser } from "./helpers/browser";
import { seedUser, signIn } from "./helpers/seed";

const CASES: [string, string][] = [
  ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Chrome 143 · Windows"],
  ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.3650.66", "Edge 143 · Windows"],
  ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari 18 · iPhone"],
  ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", "Safari 18 · macOS"],
  ["Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox 133 · Linux"],
  ["Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox 133 · Windows"],
  ["Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36", "Chrome 143 · Android"],
  ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0.7499.92 Mobile/15E148 Safari/604.1", "Chrome 143 · iPhone"],
  ["Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/133.0 Mobile/15E148 Safari/605.1.15", "Firefox 133 · iPad"],
  ["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 OPR/120.0.0.0", "Opera 120 · Linux"],
  ["curl/8.5.0", "curl/8.5"],
  ["python-requests/2.31.0", "python-requests/2.31"],
];

it.each(CASES)("summarizes %s", (ua, summary) => expect(summarizeUserAgent(ua)).toBe(summary));

it("falls back to the first 24 characters, then to 'unknown' for empty", () => {
  expect(summarizeUserAgent("Mozilla/5.0 (compatible; SomeBot; +https://example.test/bot)")).toBe("Mozilla/5.0 (compatible;…");
  expect(summarizeUserAgent("1234567890123456789012345678")).toBe("123456789012345678901234…");
  expect(summarizeUserAgent("short thing")).toBe("short thing");
  expect(summarizeUserAgent("")).toBe("unknown");
});

it("puts the summary in <summary> and the escaped full user agent inside the details", () => {
  const ua = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0 <script>"x"</script>';
  const out = userAgentDetails(ua);
  expect(out).toBe(
    '<details class="d-details"><summary>Firefox 133 · Linux</summary>' +
      "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0 &lt;script&gt;&quot;x&quot;&lt;/script&gt;</details>",
  );
  expect(out).not.toContain("<script>");
});

it("admin sessions page lists the summary and keeps the raw user agent only inside details", async () => {
  const admin = await seedUser({ admin: true, email: "ua-admin@x.test" });
  const b = new TestBrowser(); await signIn(b, admin);
  const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 <i>";
  await createSession(env.DB, (await seedUser()).id, ua);
  const page = await (await b.get("/admin/sessions")).text();
  expect(page).toContain("<summary>Chrome 143 · Windows</summary>");
  const details = [...page.matchAll(/<details class="d-details">.*?<\/details>/g)].map((m) => m[0]);
  expect(details.some((d) => d.includes("Chrome/143.0.0.0 Safari/537.36 &lt;i&gt;"))).toBe(true);
  const outside = page.replace(/<details class="d-details">.*?<\/details>/g, "");
  expect(outside).not.toContain("Chrome/143");
  expect(outside).not.toContain("<i>");
});
