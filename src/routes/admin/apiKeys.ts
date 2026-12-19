import { button, escapeHtml, field, notice, section, table } from "@marpisco/design";
import { createApiKey, listApiKeys, revokeApiKey } from "../../db/apiKeys";
import { readForm } from "../../lib/body";
import { redirect } from "../../lib/http";
import type { Ctx, Route } from "../../lib/router";
import { adminPage } from "../../views/admin";
import { formatTime, type NoticeMap } from "../../views/format";
import { csrfField, postButton } from "../../views/layout";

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
    `<p>${button({ label: "create key", type: "submit", variant: "primary" })}</p></form>`;
  const body = table({ columns: ["key", "created", "last used", ""], rows, empty: "no api keys" }) + section({ command: "api-key add", html: create });
  return adminPage(c, { title: "api keys", section: "api keys", body, notices: NOTICES });
}

async function create(c: Ctx): Promise<Response> {
  const label = (await readForm(c.request)).get("label") ?? "";
  const { key, apiKey } = await createApiKey(c.env.DB, { ownerId: c.session!.userId, label });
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
  await revokeApiKey(c.env.DB, c.params.id);
  return redirect("/admin/api-keys?notice=revoked");
}

export const adminApiKeyRoutes: Route[] = [
  { method: "GET", path: "/admin/api-keys", auth: "admin", handler: list },
  { method: "POST", path: "/admin/api-keys", auth: "admin", handler: create },
  { method: "POST", path: "/admin/api-keys/:id/revoke", auth: "admin", handler: revoke },
];
