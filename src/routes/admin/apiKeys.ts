import { button, escapeHtml, field, notice, section, table } from "@marpisco/design";
import { apiKeyExists, listApiKeys, prepareApiKey, revokeApiKeyStatement } from "../../db/apiKeys";
import { auditStatement, type Actor } from "../../db/audit";
import { readForm } from "../../lib/body";
import { adminReverifyRedirect, recentlyVerified } from "../../lib/guard";
import { redirect } from "../../lib/http";
import type { Ctx, Route } from "../../lib/router";
import { adminPage } from "../../views/admin";
import { formatTime, type NoticeMap } from "../../views/format";
import { csrfField, errorPage, postButton } from "../../views/layout";

const sessionActor = (c: Ctx): Actor => ({ userId: c.session!.userId, via: "session" });

const NOTICES: NoticeMap = { revoked: { kind: "success", text: "key revoked." } };

async function list(c: Ctx): Promise<Response> {
  const keys = await listApiKeys(c.env.DB);
  const rows = keys.map((k) => [
    `${escapeHtml(k.label)}<br><span class="muted">ak_${escapeHtml(k.keyPrefix)}… · ${escapeHtml(k.ownerEmail)}</span>`,
    formatTime(k.createdAt),
    formatTime(k.lastUsedAt),
    k.revokedAt !== null
      ? `<span class="muted">revoked ${formatTime(k.revokedAt).slice(0, 10)}</span>`
      : postButton({ action: `/admin/api-keys/${encodeURIComponent(k.id)}/revoke`, label: "revoke", csrf: c.csrf, variant: "danger" }),
  ]);
  const create =
    `<p>keys act as you on /api/v1 and /mcp, while you are an admin. send them as <code>Authorization: Bearer ak_…</code>.</p>` +
    `<form method="post" action="/admin/api-keys">${csrfField(c.csrf)}` +
    field({ label: "label", name: "label", required: true, autocomplete: "off", hint: "what uses it, e.g. claude code on laptop" }) +
    `${button({ label: "create key", type: "submit", variant: "primary" })}</form>`;
  const body = table({ columns: ["key", "created", "last used", ""], rows, empty: "no api keys" }) + section({ command: "api-key add", html: create });
  return adminPage(c, { title: "api keys", section: "api keys", body, notices: NOTICES, wide: true });
}

async function create(c: Ctx): Promise<Response> {
  // An API key is a permanent admin credential: a stale (possibly stolen) session may not mint one.
  if (!recentlyVerified(c.session!)) return adminReverifyRedirect();
  const label = (await readForm(c.request)).get("label") ?? "";
  const { key, apiKey, statement } = await prepareApiKey(c.env.DB, { ownerId: c.session!.userId, label });
  await c.env.DB.batch([statement, auditStatement(c.env.DB, sessionActor(c), "api_key.create", apiKey.id)]);
  const body =
    notice({ kind: "info", html: "<p>copy the key now, it is shown only once.</p>" }) +
    section({
      command: `api-key show ${apiKey.label}`,
      html: `<p><code data-secret="${escapeHtml(key)}">${escapeHtml(key)}</code></p>`,
    }) +
    `<p><a href="/admin/api-keys">back to api keys</a></p>`;
  return adminPage(c, { title: "api key", section: "api keys", body });
}

async function revoke(c: Ctx): Promise<Response> {
  if (!(await apiKeyExists(c.env.DB, c.params.id))) return errorPage(c, 404, "not found", "that key doesn't exist.");
  await c.env.DB.batch([revokeApiKeyStatement(c.env.DB, c.params.id), auditStatement(c.env.DB, sessionActor(c), "api_key.revoke", c.params.id)]);
  return redirect("/admin/api-keys?notice=revoked");
}

export const adminApiKeyRoutes: Route[] = [
  { method: "GET", path: "/admin/api-keys", auth: "admin", handler: list },
  { method: "POST", path: "/admin/api-keys", auth: "admin", handler: create },
  { method: "POST", path: "/admin/api-keys/:id/revoke", auth: "admin", handler: revoke },
];
