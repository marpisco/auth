import { expect, it } from "vitest";
import { newId } from "../src/lib/ids";
import { hashToken, randomToken, safeEqual } from "../src/lib/tokens";
import { serializeCookie, parseCookies, clearCookie } from "../src/lib/cookies";
import { html, json, redirect, safeReturnTo } from "../src/lib/http";
import { matchRoute, type Route } from "../src/lib/router";
import { csrfOk, isSameOrigin } from "../src/lib/guard";

it("newId has prefix + 26 Crockford chars and sorts by time", () => {
  const a = newId("usr", 1_700_000_000_000), b = newId("usr", 1_700_000_000_001);
  expect(a).toMatch(/^usr_[0-9A-HJKMNP-TV-Z]{26}$/);
  expect(a < b).toBe(true);
});
it("randomToken is 43 base64url chars and unique", () => {
  const t = randomToken();
  expect(t).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(randomToken()).not.toBe(t);
});
it("hashToken is SHA-256 hex", async () => {
  expect(await hashToken("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});
it("safeEqual", () => { expect(safeEqual("a", "a")).toBe(true); expect(safeEqual("a", "b")).toBe(false); expect(safeEqual("a", "ab")).toBe(false); });
it("serializeCookie sets the __Host- attributes", () => {
  expect(serializeCookie("__Host-session", "v", 60)).toBe("__Host-session=v; Max-Age=60; Path=/; Secure; HttpOnly; SameSite=Lax");
});
it("clearCookie expires the cookie, parseCookies reads them", () => {
  expect(clearCookie("__Host-csrf")).toBe("__Host-csrf=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax");
  expect(parseCookies("a=1; __Host-b=x=y").get("__Host-b")).toBe("x=y");
  expect(parseCookies(null).size).toBe(0);
});
it("html sets security headers", () => {
  const r = html("<p>x</p>");
  expect(r.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
  // same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on form posts, which the Origin check refuses.
  expect(r.headers.get("referrer-policy")).toBe("same-origin");
  expect(redirect("/x").headers.get("referrer-policy")).toBe("same-origin");
  expect(r.headers.get("cache-control")).toBe("no-store");
});
it("html adds form-action origins, json and redirect are no-store", () => {
  expect(html("x", { formActionOrigins: ["https://ss.nvld.dev"] }).headers.get("content-security-policy")).toContain("form-action 'self' https://ss.nvld.dev");
  expect(json({}).headers.get("cache-control")).toBe("no-store");
  const r = redirect("/a");
  expect(r.status).toBe(303);
  expect(r.headers.get("location")).toBe("/a");
  expect(r.headers.get("cache-control")).toBe("no-store");
});
it.each(["//evil.example", "https://evil.example/x", "/\\evil.example", "javascript:alert(1)", "", null,
  "/./\\evil.example", "/.//evil.example", "/a/..//evil.example", "/%2e//evil.example"])(
  "safeReturnTo(%s) falls back to /account", (v) => expect(safeReturnTo(v, "https://auth.example.test")).toBe("/account"));
it("safeReturnTo keeps a local path with query", () =>
  expect(safeReturnTo("/oauth2/authorize?client_id=ss&x=1", "https://auth.example.test")).toBe("/oauth2/authorize?client_id=ss&x=1"));
it("matchRoute matches params and reports wrong method", () => {
  const routes: Route[] = [{ method: "POST", path: "/admin/users/:id/disable", handler: async () => new Response() }];
  const u = new URL("https://x/admin/users/usr_1/disable");
  expect(matchRoute(routes, "POST", u)).toMatchObject({ params: { id: "usr_1" } });
  expect(matchRoute(routes, "GET", u)).toBe("method_not_allowed");
  expect(matchRoute(routes, "GET", new URL("https://x/none"))).toBeNull();
});
it("isSameOrigin / csrfOk", () => {
  const req = (o?: string) => new Request("https://auth.example.test/x", { method: "POST", headers: o ? { Origin: o } : {} });
  expect(isSameOrigin(req("https://auth.example.test"), "https://auth.example.test")).toBe(true);
  expect(isSameOrigin(req("https://evil.example"), "https://auth.example.test")).toBe(false);
  expect(isSameOrigin(req(), "https://auth.example.test")).toBe(false);
  expect(csrfOk("t", "t")).toBe(true); expect(csrfOk("t", null)).toBe(false); expect(csrfOk(undefined, "t")).toBe(false);
});
