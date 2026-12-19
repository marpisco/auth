import { button, escapeHtml, field, table, terminalWindow } from "@marpisco/design";
import {
  addMember, createGroup, deleteGroup, DuplicateGroupError, getGroup, GroupInUseError,
  InvalidGroupNameError, listGroups, listMembers, removeMember,
} from "../../db/groups";
import { getUser, listUsers } from "../../db/users";
import { readForm } from "../../lib/body";
import { redirect } from "../../lib/http";
import type { Ctx, Route } from "../../lib/router";
import { adminPage, selectField } from "../../views/admin";
import { type NoticeMap } from "../../views/format";
import { csrfField, errorPage, postButton } from "../../views/layout";

const NOTICES: NoticeMap = {
  created: { kind: "success", text: "group created." },
  deleted: { kind: "success", text: "group deleted." },
  "duplicate-group": { kind: "error", text: "a group with that name already exists." },
  "invalid-group": { kind: "error", text: "group names use a-z, 0-9 and -, up to 32 characters." },
  "group-in-use": { kind: "error", text: "an app still uses this group. change the app's group first." },
  "member-added": { kind: "success", text: "member added." },
  "member-removed": { kind: "success", text: "member removed." },
};

async function list(c: Ctx): Promise<Response> {
  const groups = await listGroups(c.env.DB);
  const rows = groups.map((g) => [
    `<a href="/admin/groups/${encodeURIComponent(g.id)}">${escapeHtml(g.name)}</a>`,
    escapeHtml(g.description),
    String(g.memberCount),
  ]);
  const create =
    `<form method="post" action="/admin/groups">${csrfField(c.csrf)}` +
    field({ label: "name", name: "name", required: true, hint: "a-z, 0-9 and -, up to 32 characters; apps see it in the groups claim", autocomplete: "off" }) +
    field({ label: "description", name: "description", autocomplete: "off" }) +
    `<p>${button({ label: "create group", type: "submit", variant: "primary" })}</p></form>`;
  const body = table({ columns: ["name", "description", "members"], rows, empty: "no groups" }) + terminalWindow({ title: "new group", html: create });
  return adminPage(c, { title: "groups", section: "groups", body, notices: NOTICES });
}

async function create(c: Ctx): Promise<Response> {
  const form = await readForm(c.request);
  try {
    await createGroup(c.env.DB, { name: (form.get("name") ?? "").trim(), description: (form.get("description") ?? "").slice(0, 200) });
  } catch (err) {
    if (err instanceof InvalidGroupNameError) return redirect("/admin/groups?notice=invalid-group");
    if (err instanceof DuplicateGroupError) return redirect("/admin/groups?notice=duplicate-group");
    throw err;
  }
  return redirect("/admin/groups?notice=created");
}

async function detail(c: Ctx): Promise<Response> {
  const group = await getGroup(c.env.DB, c.params.id);
  if (!group) return errorPage(c, 404, "not found", "that group doesn't exist.");
  const [members, users] = await Promise.all([listMembers(c.env.DB, group.id), listUsers(c.env.DB)]);
  const base = `/admin/groups/${encodeURIComponent(group.id)}`;
  const rows = members.map((u) => [
    escapeHtml(u.email),
    escapeHtml(u.name),
    postButton({ action: `${base}/members/${encodeURIComponent(u.id)}/delete`, label: "remove", csrf: c.csrf, variant: "danger" }),
  ]);
  const memberIds = new Set(members.map((m) => m.id));
  const candidates = users.filter((u) => !memberIds.has(u.id));
  const add = candidates.length
    ? `<form method="post" action="${base}/members">${csrfField(c.csrf)}` +
      selectField({ label: "user", name: "user_id", options: candidates.map((u) => ({ value: u.id, label: `${u.email} (${u.name})` })) }) +
      `<p>${button({ label: "add member", type: "submit", variant: "primary" })}</p></form>`
    : `<p class="muted">every user is already a member.</p>`;
  const body =
    (group.description ? `<p>${escapeHtml(group.description)}</p>` : "") +
    table({ columns: ["email", "name", ""], rows, empty: "no members" }) +
    terminalWindow({ title: "add member", html: add }) +
    terminalWindow({ title: "delete group", html: postButton({ action: `${base}/delete`, label: "delete group", csrf: c.csrf, variant: "danger" }) });
  return adminPage(c, { title: `group ${group.name}`, section: "groups", body, notices: NOTICES });
}

async function addMemberRoute(c: Ctx): Promise<Response> {
  const group = await getGroup(c.env.DB, c.params.id);
  const user = await getUser(c.env.DB, (await readForm(c.request)).get("user_id") ?? "");
  if (!group || !user) return errorPage(c, 404, "not found", "that group or user doesn't exist.");
  await addMember(c.env.DB, group.id, user.id);
  return redirect(`/admin/groups/${encodeURIComponent(group.id)}?notice=member-added`);
}

async function removeMemberRoute(c: Ctx): Promise<Response> {
  await removeMember(c.env.DB, c.params.id, c.params.userId);
  return redirect(`/admin/groups/${encodeURIComponent(c.params.id)}?notice=member-removed`);
}

async function remove(c: Ctx): Promise<Response> {
  try {
    await deleteGroup(c.env.DB, c.params.id);
  } catch (err) {
    if (err instanceof GroupInUseError) return redirect(`/admin/groups/${encodeURIComponent(c.params.id)}?notice=group-in-use`);
    throw err;
  }
  return redirect("/admin/groups?notice=deleted");
}

export const adminGroupRoutes: Route[] = [
  { method: "GET", path: "/admin/groups", auth: "admin", handler: list },
  { method: "POST", path: "/admin/groups", auth: "admin", handler: create },
  { method: "GET", path: "/admin/groups/:id", auth: "admin", handler: detail },
  { method: "POST", path: "/admin/groups/:id/members", auth: "admin", handler: addMemberRoute },
  { method: "POST", path: "/admin/groups/:id/members/:userId/delete", auth: "admin", handler: removeMemberRoute },
  { method: "POST", path: "/admin/groups/:id/delete", auth: "admin", handler: remove },
];
