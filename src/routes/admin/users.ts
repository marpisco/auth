import { button, escapeHtml, field, notice, table, section } from "@marpisco/design";
import { deleteSessionsForUser } from "../../db/sessions";
import { setUserDisabled } from "../../admin/service";
import { createSetupLink, setupUrl } from "../../db/setupLinks";
import {
  clearPassword, createUser, DuplicateEmailError, DuplicateUsernameError, getUser, InvalidUsernameError, listUsers, setPasswordAllowed,
  setUserFlags, updateUser,
  type User,
} from "../../db/users";
import { readForm } from "../../lib/body";
import { adminReverifyRedirect, recentlyVerified } from "../../lib/guard";
import { redirect } from "../../lib/http";
import type { Ctx, Route } from "../../lib/router";
import { adminPage, checkboxField } from "../../views/admin";
import { formatTime, type NoticeMap } from "../../views/format";
import { actionButtons, csrfField, errorPage } from "../../views/layout";

export { adminNav } from "../../views/admin";

const NOTICES: NoticeMap = {
  "duplicate-email": { kind: "error", text: "a user with that email already exists." },
  "invalid-user": { kind: "error", text: "enter a valid email and a name." },
  self: { kind: "error", text: "you can't disable or remove admin from your own account." },
  updated: { kind: "success", text: "user updated." },
  "disabled-link": { kind: "error", text: "that user is disabled. enable them before you make a setup link." },
  "duplicate-username": { kind: "error", text: "that username is taken." },
  "invalid-username": { kind: "error", text: "usernames use a-z, 0-9, ., _ and -, up to 32 characters." },
  "invalid-name": { kind: "error", text: "enter a name, up to 100 characters." },
};

const EMAIL = /^[^\s@]+@[^\s@]+$/;

function oneTimeLink(c: Ctx, user: User, url: string): Response {
  const body =
    notice({ kind: "info", html: "<p>copy it now, it is shown only once. it works once and expires in 7 days.</p>" }) +
    section({ command: `setup-link ${user.email}`, html: `<p><code data-setup-url>${escapeHtml(url)}</code></p>` }) +
    `<p><a href="/admin/users">back to users</a></p>`;
  return adminPage(c, { title: "setup link", section: "users", body });
}

async function list(c: Ctx): Promise<Response> {
  const me = c.session!.userId;
  const users = await listUsers(c.env.DB);
  const rows = users.map((u) => {
    const act = (path: string, label: string, variant?: "danger" | "ghost") =>
      ({ action: `/admin/users/${encodeURIComponent(u.id)}/${path}`, label, variant });
    const self = u.id === me;
    const actions = actionButtons(c.csrf, [
      ...(u.disabled ? [act("enable", "enable")] : self ? [] : [act("disable", "disable", "danger")]),
      ...(u.isAdmin ? (self ? [] : [act("unadmin", "remove admin")]) : [act("admin", "make admin")]),
      act("setup-link", "setup link"),
    ]);
    const role = [u.isAdmin ? "admin" : "user", u.disabled ? "disabled" : "active"].join(", ");
    return [
      `<a href="/admin/users/${encodeURIComponent(u.id)}">${escapeHtml(u.username)}</a>${self ? " (you)" : ""}<br><span class="muted">${escapeHtml(u.email)} · ${escapeHtml(u.name)} · since ${formatTime(u.createdAt).slice(0, 10)}</span>`,
      u.disabled ? `<span class="muted">${role}</span>` : role,
      actions,
    ];
  });
  const create =
    `<form method="post" action="/admin/users">${csrfField(c.csrf)}` +
    field({ label: "email", name: "email", type: "email", required: true, autocomplete: "off" }) +
    field({ label: "name", name: "name", required: true, autocomplete: "off" }) +
    field({ label: "username", name: "username", autocomplete: "off", hint: "optional; a-z, 0-9, ., _ and -. empty: the email's first part" }) +
    checkboxField({ label: "admin", name: "admin" }) +
    `${button({ label: "create user and setup link", type: "submit", variant: "primary" })}</form>`;
  const body =
    table({ columns: ["user", "role", ""], rows, empty: "no users" }) +
    section({ command: "user add", html: create });
  return adminPage(c, { title: "users", section: "users", body, notices: NOTICES, wide: true });
}

async function create(c: Ctx): Promise<Response> {
  // A new user comes with a setup link: a permanent credential, like newSetupLink.
  if (!recentlyVerified(c.session!)) return adminReverifyRedirect();
  const form = await readForm(c.request);
  const email = (form.get("email") ?? "").trim();
  const name = (form.get("name") ?? "").trim();
  if (!EMAIL.test(email) || email.length > 254 || !name || name.length > 100) return redirect("/admin/users?notice=invalid-user");
  let user: User;
  try {
    user = await createUser(c.env.DB, { email, name, isAdmin: form.get("admin") === "1", username: form.get("username") ?? undefined });
  } catch (err) {
    if (err instanceof DuplicateEmailError) return redirect("/admin/users?notice=duplicate-email");
    if (err instanceof DuplicateUsernameError) return redirect("/admin/users?notice=duplicate-username");
    if (err instanceof InvalidUsernameError) return redirect("/admin/users?notice=invalid-username");
    throw err;
  }
  const { token } = await createSetupLink(c.env.DB, user.id, c.session!.userId);
  return oneTimeLink(c, user, setupUrl(c.env.ISSUER, token));
}

async function detail(c: Ctx): Promise<Response> {
  const user = await getUser(c.env.DB, c.params.id);
  if (!user) return errorPage(c, 404, "not found", "that user doesn't exist.");
  const base = `/admin/users/${encodeURIComponent(user.id)}`;
  const info =
    `<p><span class="muted">email</span> ${escapeHtml(user.email)}</p>` +
    `<p><span class="muted">role</span> ${user.isAdmin ? "admin" : "user"}, ${user.disabled ? "disabled" : "active"}</p>` +
    `<p><span class="muted">since</span> ${formatTime(user.createdAt)}</p>`;
  const edit =
    `<form method="post" action="${base}">${csrfField(c.csrf)}` +
    field({ label: "username", name: "username", value: user.username, required: true, autocomplete: "off" }) +
    field({ label: "name", name: "name", value: user.name, required: true, autocomplete: "off" }) +
    `${button({ label: "save", type: "submit", variant: "primary" })}</form>`;
  const act = (path: string, label: string, variant?: "danger" | "ghost") => ({ action: `${base}/${path}`, label, variant });
  const passwd =
    `<p><span class="muted">password</span> ${user.passwordAllowed ? (user.hasPassword ? "allowed, set" : "allowed, not set yet") : "not allowed (passkeys only)"}</p>` +
    (user.passwordAllowed ? `<p class="muted">clearing or revoking the password signs the user out everywhere.</p>` : "") +
    actionButtons(
      c.csrf,
      user.passwordAllowed
        ? [...(user.hasPassword ? [act("password-clear", "clear password")] : []), act("password-revoke", "revoke password", "danger")]
        : [act("password-allow", "allow a password")],
    );
  const body =
    section({ command: `id ${user.username}`, html: info }) +
    section({ command: "usermod", html: edit }) +
    section({ command: `passwd --status ${user.username}`, html: passwd });
  return adminPage(c, { title: `user ${user.username}`, section: "users", body, notices: NOTICES });
}

async function update(c: Ctx): Promise<Response> {
  const user = await getUser(c.env.DB, c.params.id);
  if (!user) return errorPage(c, 404, "not found", "that user doesn't exist.");
  const base = `/admin/users/${encodeURIComponent(user.id)}`;
  const form = await readForm(c.request);
  const name = (form.get("name") ?? "").trim();
  if (!name || name.length > 100) return redirect(`${base}?notice=invalid-name`);
  try {
    await updateUser(c.env.DB, user.id, { username: form.get("username") ?? "", name });
  } catch (err) {
    if (err instanceof DuplicateUsernameError) return redirect(`${base}?notice=duplicate-username`);
    if (err instanceof InvalidUsernameError) return redirect(`${base}?notice=invalid-username`);
    throw err;
  }
  return redirect(`${base}?notice=updated`);
}

function passwordAction(kind: "allow" | "revoke" | "clear"): Route["handler"] {
  return async (c) => {
    const user = await getUser(c.env.DB, c.params.id);
    if (!user) return errorPage(c, 404, "not found", "that user doesn't exist.");
    if (kind === "allow") await setPasswordAllowed(c.env.DB, user.id, true);
    if (kind === "clear") {
      // Sessions may have started with that password: they end with it.
      await clearPassword(c.env.DB, user.id);
      await deleteSessionsForUser(c.env.DB, user.id);
    }
    if (kind === "revoke") {
      // Revoking clears the hash and ends the user's sessions (some may have started with the password).
      await setPasswordAllowed(c.env.DB, user.id, false);
      await deleteSessionsForUser(c.env.DB, user.id);
    }
    return redirect(`/admin/users/${encodeURIComponent(user.id)}?notice=updated`);
  };
}

function flagAction(flag: "disable" | "enable" | "admin" | "unadmin"): Route["handler"] {
  return async (c) => {
    const user = await getUser(c.env.DB, c.params.id);
    if (!user) return errorPage(c, 404, "not found", "that user doesn't exist.");
    const self = user.id === c.session!.userId;
    if (self && (flag === "disable" || flag === "unadmin")) return redirect("/admin/users?notice=self");
    if (flag === "disable" || flag === "enable") {
      await setUserDisabled(c.env.DB, user, flag === "disable");
    } else {
      await setUserFlags(c.env.DB, user.id, { isAdmin: flag === "admin" });
    }
    return redirect("/admin/users?notice=updated");
  };
}

async function newSetupLink(c: Ctx): Promise<Response> {
  if (!recentlyVerified(c.session!)) return adminReverifyRedirect();
  const user = await getUser(c.env.DB, c.params.id);
  if (!user) return errorPage(c, 404, "not found", "that user doesn't exist.");
  if (user.disabled) return redirect("/admin/users?notice=disabled-link");
  const { token } = await createSetupLink(c.env.DB, user.id, c.session!.userId);
  return oneTimeLink(c, user, setupUrl(c.env.ISSUER, token));
}

export const adminUserRoutes: Route[] = [
  { method: "GET", path: "/admin/users", auth: "admin", handler: list },
  { method: "POST", path: "/admin/users", auth: "admin", handler: create },
  { method: "GET", path: "/admin/users/:id", auth: "admin", handler: detail },
  { method: "POST", path: "/admin/users/:id/password-allow", auth: "admin", handler: passwordAction("allow") },
  { method: "POST", path: "/admin/users/:id/password-revoke", auth: "admin", handler: passwordAction("revoke") },
  { method: "POST", path: "/admin/users/:id/password-clear", auth: "admin", handler: passwordAction("clear") },
  { method: "POST", path: "/admin/users/:id", auth: "admin", handler: update },
  { method: "POST", path: "/admin/users/:id/disable", auth: "admin", handler: flagAction("disable") },
  { method: "POST", path: "/admin/users/:id/enable", auth: "admin", handler: flagAction("enable") },
  { method: "POST", path: "/admin/users/:id/admin", auth: "admin", handler: flagAction("admin") },
  { method: "POST", path: "/admin/users/:id/unadmin", auth: "admin", handler: flagAction("unadmin") },
  { method: "POST", path: "/admin/users/:id/setup-link", auth: "admin", handler: newSetupLink },
];
