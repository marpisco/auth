import { escapeHtml, table } from "@marpisco/design";
import { deleteSession, listSessions } from "../../db/sessions";
import { redirect } from "../../lib/http";
import type { Ctx, Route } from "../../lib/router";
import { adminPage } from "../../views/admin";
import { formatTime, type NoticeMap } from "../../views/format";
import { postButton } from "../../views/layout";
import { userAgentDetails } from "../../views/userAgent";

const NOTICES: NoticeMap = { revoked: { kind: "success", text: "session revoked." } };

async function list(c: Ctx): Promise<Response> {
  const sessions = await listSessions(c.env.DB);
  const rows = sessions.map((s) => [
    escapeHtml(s.user.email) + (s.id === c.session!.id ? ` <span class="muted">(this session)</span>` : ""),
    formatTime(s.createdAt),
    formatTime(s.lastSeenAt),
    userAgentDetails(s.userAgent),
    postButton({ action: `/admin/sessions/${encodeURIComponent(s.id)}/revoke`, label: "revoke", csrf: c.csrf, variant: "danger" }),
  ]);
  const body = table({ columns: ["user", "created", "last seen", "user agent", ""], rows, empty: "no sessions" });
  return adminPage(c, { title: "sessions", section: "sessions", body, notices: NOTICES, wide: true });
}

async function revoke(c: Ctx): Promise<Response> {
  await deleteSession(c.env.DB, c.params.id);
  return redirect("/admin/sessions?notice=revoked");
}

export const adminSessionRoutes: Route[] = [
  { method: "GET", path: "/admin/sessions", auth: "admin", handler: list },
  { method: "POST", path: "/admin/sessions/:id/revoke", auth: "admin", handler: revoke },
];
