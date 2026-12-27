import { button, escapeHtml, field, notice, table, section } from "@marpisco/design";
import {
  createClient, deleteClient, getClient, InvalidClientError, listClients, rotateClientSecret, updateClient, type Client,
} from "../../db/clients";
import { listGroups } from "../../db/groups";
import { readMultipart } from "../../lib/body";
import { LOGO_MAX_BYTES, logoDataUrl, logoVersion } from "../../lib/logo";
import { redirect } from "../../lib/http";
import type { Ctx, Route } from "../../lib/router";
import { adminReverifyRedirect, recentlyVerified } from "../../lib/guard";
import { adminPage, checkboxField, selectField, textareaField } from "../../views/admin";
import { type NoticeMap } from "../../views/format";
import { csrfField, errorPage, postButton } from "../../views/layout";

const NOTICES: NoticeMap = {
  "invalid-client": { kind: "error", text: "client ids use a-z, 0-9 and -, 2 to 32 characters." },
  "invalid-name": { kind: "error", text: "enter a name, up to 100 characters." },
  "invalid-redirect": { kind: "error", text: "every redirect uri must be an absolute https url (http only on localhost), without # or user:password@. one * may stand for part of the first host label when three labels follow (not for mcp apps). at least one return address is needed." },
  "invalid-group": { kind: "error", text: "pick an existing group." },
  "duplicate-client": { kind: "error", text: "a client with that id already exists." },
  "invalid-launch": { kind: "error", text: "the launch url must be an absolute https url (http only on localhost)." },
  "invalid-logo": { kind: "error", text: "the logo must be a png, svg or webp of at most 64 KB." },
  updated: { kind: "success", text: "client updated." },
  deleted: { kind: "success", text: "client deleted." },
};

function lines(v: string | File | null): string[] {
  return (typeof v === "string" ? v : "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

function text(form: FormData, name: string): string {
  const v = form.get(name);
  return typeof v === "string" ? v : "";
}

/** The uploaded logo as a data URL; undefined when no file was sent. Throws for a wrong type or size. */
async function uploadedLogo(form: FormData): Promise<string | undefined> {
  const file = form.get("logo");
  if (!(file instanceof File) || file.size === 0) return undefined;
  if (file.size > LOGO_MAX_BYTES) throw new InvalidClientError("invalid-logo");
  const logo = logoDataUrl(file.type, new Uint8Array(await file.arrayBuffer()));
  if (!logo) throw new InvalidClientError("invalid-logo");
  return logo;
}

/** Fields shared by create and update; the form posts multipart because of the logo file. */
async function readClientFields(form: FormData) {
  return {
    name: text(form, "name"),
    redirectUris: lines(form.get("redirect_uris")),
    postLogoutRedirectUris: lines(form.get("post_logout_redirect_uris")),
    allowedGroupId: text(form, "group_id"),
    mcp: text(form, "mcp") === "1",
    everyone: text(form, "everyone") === "1",
    launchUrl: text(form, "launch_url").trim() || null,
  };
}

async function clientForm(c: Ctx, action: string, client: Client | null): Promise<string> {
  const groups = await listGroups(c.env.DB);
  const id = client ? "" : field({ label: "client id", name: "client_id", required: true, hint: "a-z, 0-9 and -, e.g. ss", autocomplete: "off" });
  return (
    `<form method="post" action="${escapeHtml(action)}" enctype="multipart/form-data">${csrfField(c.csrf)}${id}` +
    field({ label: "name", name: "name", value: client?.name, required: true, autocomplete: "off" }) +
    textareaField({ label: "redirect uris", name: "redirect_uris", value: client?.redirectUris.join("\n"), hint: "one per line, exact match; * for part of the first host label, as in https://*-app.me.workers.dev/cb" }) +
    textareaField({ label: "post-logout redirect uris", name: "post_logout_redirect_uris", value: client?.postLogoutRedirectUris.join("\n"), hint: "one per line, optional" }) +
    checkboxField({ label: "open to everyone (any active user)", name: "everyone", checked: client?.everyone }) +
    // Hidden while "everyone" is ticked (CSS :has); still sent, since the app keeps a group internally.
    `<div class="auth-group-field">` +
    selectField({ label: "allowed group", name: "group_id", options: groups.map((g) => ({ value: g.id, label: g.name, selected: g.id === client?.allowedGroupId })) }) +
    `</div>` +
    checkboxField({ label: "mcp client (admins only; its access tokens open /mcp)", name: "mcp", checked: client?.mcp }) +
    field({ label: "launch url", name: "launch_url", value: client?.launchUrl ?? undefined, autocomplete: "off", hint: "optional; listed on users' account page" }) +
    `<div class="d-field"><label class="d-label" for="f-logo">logo</label><input class="d-input" id="f-logo" name="logo" type="file" accept="image/png,image/svg+xml,image/webp" aria-describedby="f-logo-hint"><p class="d-hint" id="f-logo-hint">png, svg or webp, up to 64 KB</p></div>` +
    (client?.logo
      ? `<p><img class="auth-logo" src="/apps/${encodeURIComponent(client.id)}/logo?v=${await logoVersion(client.logo)}" alt=""></p>` +
        checkboxField({ label: "remove logo", name: "remove_logo" })
      : "") +
    `${button({ label: client ? "save" : "create client", type: "submit", variant: "primary" })}</form>`
  );
}

function secretPage(c: Ctx, client: { id: string }, secret: string): Response {
  const body =
    notice({ kind: "info", html: "<p>copy the client secret now, it is shown only once. store it as the app's secret.</p>" }) +
    section({
      command: `client show ${client.id}`,
      html: `<p><span class="muted">client_id</span> <code>${escapeHtml(client.id)}</code></p><p><span class="muted">client_secret</span> <code data-secret="${escapeHtml(secret)}">${escapeHtml(secret)}</code></p>`,
    }) +
    `<p><a href="/admin/clients">back to clients</a></p>`;
  return adminPage(c, { title: "client secret", section: "clients", body });
}

async function list(c: Ctx): Promise<Response> {
  const clients = await listClients(c.env.DB);
  const rows = clients.map((cl) => [
    `<a href="/admin/clients/${encodeURIComponent(cl.id)}"><code>${escapeHtml(cl.id)}</code></a>`,
    escapeHtml(cl.name),
    cl.redirectUris.map(escapeHtml).join("<br>"),
    cl.everyone ? "everyone" : `<code>${escapeHtml(cl.groupName)}</code>`,
  ]);
  const body =
    table({ columns: ["client id", "name", "redirect uris", "group"], rows, empty: "no clients" }) +
    section({ command: "client add", html: await clientForm(c, "/admin/clients", null) });
  return adminPage(c, { title: "clients", section: "clients", body, notices: NOTICES, wide: true });
}

// A client secret (an MCP one most of all) leads to a permanent grant: create, update and re-secret need a recent check.
async function create(c: Ctx): Promise<Response> {
  if (!recentlyVerified(c.session!)) return adminReverifyRedirect();
  const form = await readMultipart(c.request);
  try {
    const { client, secret } = await createClient(c.env.DB, {
      ...(await readClientFields(form)),
      id: text(form, "client_id").trim(),
      logo: (await uploadedLogo(form)) ?? null,
    });
    return secretPage(c, client, secret);
  } catch (err) {
    if (err instanceof InvalidClientError) return redirect(`/admin/clients?notice=${err.key}`);
    throw err;
  }
}

async function edit(c: Ctx): Promise<Response> {
  const client = await getClient(c.env.DB, c.params.id);
  if (!client) return errorPage(c, 404, "not found", "that client doesn't exist.");
  const base = `/admin/clients/${encodeURIComponent(client.id)}`;
  const body =
    section({ command: "client edit", html: await clientForm(c, base, client) }) +
    section({
      command: "client secret",
      html: `<p>the secret is stored hashed and can't be shown again. a new one replaces it at once.</p>${postButton({ action: `${base}/secret`, label: "new secret", csrf: c.csrf })}`,
    }) +
    section({ command: "client rm", html: postButton({ action: `${base}/delete`, label: "delete client", csrf: c.csrf, variant: "danger" }) });
  return adminPage(c, { title: `client ${client.id}`, section: "clients", body, notices: NOTICES });
}

async function update(c: Ctx): Promise<Response> {
  if (!recentlyVerified(c.session!)) return adminReverifyRedirect();
  const client = await getClient(c.env.DB, c.params.id);
  if (!client) return errorPage(c, 404, "not found", "that client doesn't exist.");
  const base = `/admin/clients/${encodeURIComponent(client.id)}`;
  const form = await readMultipart(c.request);
  try {
    const logo = text(form, "remove_logo") === "1" ? null : await uploadedLogo(form);
    await updateClient(c.env.DB, client.id, { ...(await readClientFields(form)), logo });
  } catch (err) {
    if (err instanceof InvalidClientError) return redirect(`${base}?notice=${err.key}`);
    throw err;
  }
  return redirect(`${base}?notice=updated`);
}

async function rotate(c: Ctx): Promise<Response> {
  if (!recentlyVerified(c.session!)) return adminReverifyRedirect();
  const client = await getClient(c.env.DB, c.params.id);
  if (!client) return errorPage(c, 404, "not found", "that client doesn't exist.");
  return secretPage(c, client, await rotateClientSecret(c.env.DB, client.id));
}

async function remove(c: Ctx): Promise<Response> {
  await deleteClient(c.env.DB, c.params.id);
  return redirect("/admin/clients?notice=deleted");
}

export const adminClientRoutes: Route[] = [
  { method: "GET", path: "/admin/clients", auth: "admin", handler: list },
  { method: "POST", path: "/admin/clients", auth: "admin", handler: create },
  { method: "GET", path: "/admin/clients/:id", auth: "admin", handler: edit },
  { method: "POST", path: "/admin/clients/:id", auth: "admin", handler: update },
  { method: "POST", path: "/admin/clients/:id/secret", auth: "admin", handler: rotate },
  { method: "POST", path: "/admin/clients/:id/delete", auth: "admin", handler: remove },
];
