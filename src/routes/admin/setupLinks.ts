import { escapeHtml, table } from "@marpisco/design";
import { deleteSetupLink, listSetupLinks } from "../../db/setupLinks";
import { listUsers } from "../../db/users";
import { redirect } from "../../lib/http";
import type { Ctx, Route } from "../../lib/router";
import { nowS } from "../../lib/time";
import { adminPage } from "../../views/admin";
import { formatTime, type NoticeMap } from "../../views/format";
import { postButton } from "../../views/layout";

const NOTICES: NoticeMap = { deleted: { kind: "success", text: "setup link deleted." } };

async function list(c: Ctx): Promise<Response> {
  const [links, users] = await Promise.all([listSetupLinks(c.env.DB), listUsers(c.env.DB)]);
  const emails = new Map(users.map((u) => [u.id, u.email]));
  const now = nowS();
  const rows = links.map((l) => [
    escapeHtml(l.email),
    escapeHtml(emails.get(l.createdBy) ?? l.createdBy),
    formatTime(l.createdAt),
    formatTime(l.expiresAt),
    l.usedAt !== null ? `<span class="muted">used</span>` : l.expiresAt <= now ? `<span class="muted">expired</span>` : "open",
    postButton({ action: `/admin/setup-links/${encodeURIComponent(l.id)}/delete`, label: "delete", csrf: c.csrf, variant: "danger" }),
  ]);
  const body = table({ columns: ["user", "created by", "created", "expires", "status", ""], rows, empty: "no setup links" });
  return adminPage(c, { title: "setup links", section: "setup links", body, notices: NOTICES, wide: true });
}

async function remove(c: Ctx): Promise<Response> {
  await deleteSetupLink(c.env.DB, c.params.id);
  return redirect("/admin/setup-links?notice=deleted");
}

export const adminSetupLinkRoutes: Route[] = [
  { method: "GET", path: "/admin/setup-links", auth: "admin", handler: list },
  { method: "POST", path: "/admin/setup-links/:id/delete", auth: "admin", handler: remove },
];
