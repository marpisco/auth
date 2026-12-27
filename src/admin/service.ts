// Admin operations shared by the JSON API (/api/v1) and the MCP tools. Inputs are untrusted JSON; every write is
// audited (actor, how, action, target id — never secrets). Errors are ApiErrors with an HTTP status.
import { audit, auditStatement, type Actor } from "../db/audit";
import {
  createClient, deleteClient, getClient, InvalidClientError, listClients, rotateClientSecret, updateClient, type Client,
} from "../db/clients";
import {
  addMemberStatement, createGroup, deleteGroup, DuplicateGroupError, getGroup, GroupInUseError, InvalidGroupNameError, isMember,
  listGroups, listMembers, removeMemberStatement, type Group,
} from "../db/groups";
import { endGrantsForSessionUserStatements } from "../db/refreshTokens";
import { deleteSessionStatement, deleteSessionsForUser, listSessions, sessionExists } from "../db/sessions";
import { createSetupLink, deleteOpenSetupLinksForUser, deleteSetupLinkStatement, listSetupLinks, setupLinkExists, setupUrl } from "../db/setupLinks";
import {
  createUser, DuplicateEmailError, DuplicateUsernameError, getUser, InvalidUsernameError, listUsers, setPasswordAllowed,
  setUserFlags, updateUser, type User,
} from "../db/users";
import { nowS } from "../lib/time";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: "invalid_request" | "not_found" | "conflict" | "forbidden",
    message: string,
  ) {
    super(message);
  }
}

export interface ServiceContext {
  db: D1Database;
  issuer: string;
  actor: Actor;
}

type Input = Record<string, unknown>;

const EMAIL = /^[^\s@]+@[^\s@]+$/;

function bad(message: string): never {
  throw new ApiError(400, "invalid_request", message);
}
function notFound(what: string): never {
  throw new ApiError(404, "not_found", `${what} not found`);
}
function conflict(message: string): never {
  throw new ApiError(409, "conflict", message);
}

function str(input: Input, key: string, opts: { required?: boolean; max?: number } = {}): string | undefined {
  const v = input[key];
  if (v === undefined || v === null) {
    if (opts.required) bad(`${key} is required`);
    return undefined;
  }
  if (typeof v !== "string") bad(`${key} must be a string`);
  if (opts.max !== undefined && v.length > opts.max) bad(`${key} is too long`);
  return v;
}
function bool(input: Input, key: string): boolean | undefined {
  const v = input[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "boolean") bad(`${key} must be true or false`);
  return v;
}
function strList(input: Input, key: string): string[] | undefined {
  const v = input[key];
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) bad(`${key} must be a list of strings`);
  return v as string[];
}

// ---- JSON shapes (no hashes, no secrets) ----

export function userJson(u: User) {
  return {
    id: u.id,
    email: u.email,
    username: u.username,
    name: u.name,
    admin: u.isAdmin,
    disabled: u.disabled,
    password_allowed: u.passwordAllowed,
    has_password: u.hasPassword,
    created_at: u.createdAt,
  };
}
function groupJson(g: Group & { memberCount?: number }) {
  return { id: g.id, name: g.name, description: g.description, member_count: g.memberCount, created_at: g.createdAt };
}
export function appJson(c: Client & { groupName?: string }) {
  return {
    client_id: c.id,
    name: c.name,
    redirect_uris: c.redirectUris,
    post_logout_redirect_uris: c.postLogoutRedirectUris,
    group_id: c.allowedGroupId,
    group_name: c.groupName,
    mcp: c.mcp,
    everyone: c.everyone,
    launch_url: c.launchUrl,
    has_logo: c.logo !== null,
    created_at: c.createdAt,
  };
}

// ---- users ----

export async function apiListUsers(ctx: ServiceContext) {
  return { users: (await listUsers(ctx.db)).map(userJson) };
}

export async function apiCreateUser(ctx: ServiceContext, input: Input) {
  const email = str(input, "email", { required: true, max: 254 })!.trim();
  const name = str(input, "name", { required: true, max: 100 })!.trim();
  if (!EMAIL.test(email) || !name) bad("enter a valid email and a name");
  let user: User;
  try {
    user = await createUser(ctx.db, { email, name, username: str(input, "username", { max: 64 }), isAdmin: bool(input, "admin") ?? false });
  } catch (err) {
    if (err instanceof DuplicateEmailError) conflict("a user with that email already exists");
    if (err instanceof DuplicateUsernameError) conflict("that username is taken");
    if (err instanceof InvalidUsernameError) bad("usernames use a-z, 0-9, ., _ and -, up to 32 characters");
    throw err;
  }
  const { token } = await createSetupLink(ctx.db, user.id, ctx.actor.userId);
  await audit(ctx.db, ctx.actor, user.isAdmin ? "user.create:admin" : "user.create", user.id);
  return { user: userJson(user), setup_url: setupUrl(ctx.issuer, token) };
}

/**
 * Disables or enables a user, for the admin page and the API (and so MCP). Both transitions clear the user's open
 * setup links and sessions: on disable so they stop working, on enable so nothing created or left over while the user
 * was disabled (a link, or a session racing the disable) comes back. Enable cleans up before it flips the flag, so if
 * the cleanup fails the user stays disabled and every leftover stays inert.
 */
export async function setUserDisabled(db: D1Database, user: User, disabled: boolean): Promise<void> {
  if (disabled) {
    await setUserFlags(db, user.id, { disabled: true });
    await clearUserLeftovers(db, user.id);
  } else if (user.disabled) {
    await clearUserLeftovers(db, user.id);
    await setUserFlags(db, user.id, { disabled: false });
  }
}

async function clearUserLeftovers(db: D1Database, userId: string): Promise<void> {
  await deleteOpenSetupLinksForUser(db, userId);
  await deleteSessionsForUser(db, userId);
}

export async function apiUpdateUser(ctx: ServiceContext, id: string, input: Input) {
  const user = (await getUser(ctx.db, id)) ?? notFound("user");
  const name = str(input, "name", { max: 100 });
  const username = str(input, "username", { max: 64 });
  const admin = bool(input, "admin");
  const disabled = bool(input, "disabled");
  const passwordAllowed = bool(input, "password_allowed");
  if (name !== undefined && !name.trim()) bad("name can't be empty");
  if (user.id === ctx.actor.userId && (disabled === true || admin === false)) {
    conflict("you can't disable or remove admin from your own account");
  }
  try {
    if (name !== undefined || username !== undefined) await updateUser(ctx.db, user.id, { name, username });
  } catch (err) {
    if (err instanceof DuplicateUsernameError) conflict("that username is taken");
    if (err instanceof InvalidUsernameError) bad("usernames use a-z, 0-9, ., _ and -, up to 32 characters");
    throw err;
  }
  if (admin !== undefined) await setUserFlags(ctx.db, user.id, { isAdmin: admin });
  if (disabled !== undefined) await setUserDisabled(ctx.db, user, disabled);
  if (passwordAllowed !== undefined) {
    await setPasswordAllowed(ctx.db, user.id, passwordAllowed);
    if (!passwordAllowed) await deleteSessionsForUser(ctx.db, user.id);
  }
  const changed = Object.entries({ name, username, admin, disabled, password_allowed: passwordAllowed })
    .filter(([, v]) => v !== undefined)
    .map(([k]) => k);
  await audit(ctx.db, ctx.actor, `user.update:${changed.join(",")}`, user.id);
  return { user: userJson((await getUser(ctx.db, user.id))!) };
}

export async function apiCreateSetupLink(ctx: ServiceContext, userId: string) {
  const user = (await getUser(ctx.db, userId)) ?? notFound("user");
  if (user.disabled) conflict("that user is disabled. enable them first");
  const { token, link } = await createSetupLink(ctx.db, user.id, ctx.actor.userId);
  await audit(ctx.db, ctx.actor, "setup_link.create", link.id);
  return { setup_url: setupUrl(ctx.issuer, token), expires_at: link.expiresAt };
}

// ---- groups ----

export async function apiListGroups(ctx: ServiceContext) {
  return { groups: (await listGroups(ctx.db)).map(groupJson) };
}

export async function apiCreateGroup(ctx: ServiceContext, input: Input) {
  try {
    const group = await createGroup(ctx.db, {
      name: str(input, "name", { required: true, max: 64 })!.trim(),
      description: str(input, "description", { max: 200 }),
    });
    await audit(ctx.db, ctx.actor, "group.create", group.id);
    return { group: groupJson(group) };
  } catch (err) {
    if (err instanceof InvalidGroupNameError) bad("group names use a-z, 0-9 and -, up to 32 characters");
    if (err instanceof DuplicateGroupError) conflict("a group with that name already exists");
    throw err;
  }
}

export async function apiDeleteGroup(ctx: ServiceContext, id: string) {
  (await getGroup(ctx.db, id)) ?? notFound("group");
  try {
    await deleteGroup(ctx.db, id);
  } catch (err) {
    if (err instanceof GroupInUseError) conflict("an app still uses this group");
    throw err;
  }
  await audit(ctx.db, ctx.actor, "group.delete", id);
  return { deleted: true };
}

export async function apiListMembers(ctx: ServiceContext, groupId: string) {
  (await getGroup(ctx.db, groupId)) ?? notFound("group");
  return { members: (await listMembers(ctx.db, groupId)).map(userJson) };
}

export async function apiAddMember(ctx: ServiceContext, groupId: string, input: Input) {
  (await getGroup(ctx.db, groupId)) ?? notFound("group");
  const user = (await getUser(ctx.db, str(input, "user_id", { required: true, max: 64 })!)) ?? notFound("user");
  await ctx.db.batch([addMemberStatement(ctx.db, groupId, user.id), auditStatement(ctx.db, ctx.actor, "member.add", `${groupId}/${user.id}`)]);
  return { added: true };
}

export async function apiRemoveMember(ctx: ServiceContext, groupId: string, userId: string) {
  (await getGroup(ctx.db, groupId)) ?? notFound("group");
  if (!(await isMember(ctx.db, userId, groupId))) notFound("member");
  await ctx.db.batch([removeMemberStatement(ctx.db, groupId, userId), auditStatement(ctx.db, ctx.actor, "member.remove", `${groupId}/${userId}`)]);
  return { removed: true };
}

// ---- apps (OIDC clients) ----

function clientError(err: unknown): never {
  if (err instanceof InvalidClientError) {
    if (err.key === "duplicate-client") conflict("an app with that client_id already exists");
    bad(
      {
        "invalid-client": "client_id uses a-z, 0-9 and -, 2 to 32 characters",
        "invalid-name": "name is required, up to 100 characters",
        "invalid-redirect": "redirect URIs must be absolute https URLs (http only on localhost), without # or user:password@; one * may stand for part of the first host label when three labels follow (not for MCP apps)",
        "invalid-group": "group_id must be an existing group",
        "invalid-launch": "launch_url must be an absolute https URL (http only on localhost)",
        "invalid-logo": "logo must be a data: URL of a PNG, SVG or WebP up to 64 KB",
      }[err.key as string] ?? "invalid app",
    );
  }
  throw err;
}

export async function apiListApps(ctx: ServiceContext) {
  return { apps: (await listClients(ctx.db)).map(appJson) };
}

export async function apiCreateApp(ctx: ServiceContext, input: Input) {
  try {
    const { client, secret } = await createClient(ctx.db, {
      id: str(input, "client_id", { required: true, max: 64 })!.trim(),
      name: str(input, "name", { required: true, max: 100 })!,
      redirectUris: strList(input, "redirect_uris") ?? bad("redirect_uris is required"),
      postLogoutRedirectUris: strList(input, "post_logout_redirect_uris") ?? [],
      allowedGroupId: str(input, "group_id", { required: true, max: 64 })!,
      mcp: bool(input, "mcp") ?? false,
      everyone: bool(input, "everyone") ?? false,
      launchUrl: str(input, "launch_url", { max: 2048 }) ?? null,
      logo: str(input, "logo", { max: 100_000 }) ?? null,
    });
    await audit(ctx.db, ctx.actor, "app.create", client.id);
    return { app: appJson(client), client_secret: secret };
  } catch (err) {
    clientError(err);
  }
}

export async function apiUpdateApp(ctx: ServiceContext, id: string, input: Input) {
  const client = (await getClient(ctx.db, id)) ?? notFound("app");
  try {
    await updateClient(ctx.db, client.id, {
      name: str(input, "name", { max: 100 }) ?? client.name,
      redirectUris: strList(input, "redirect_uris") ?? client.redirectUris,
      postLogoutRedirectUris: strList(input, "post_logout_redirect_uris") ?? client.postLogoutRedirectUris,
      allowedGroupId: str(input, "group_id", { max: 64 }) ?? client.allowedGroupId,
      mcp: bool(input, "mcp") ?? client.mcp,
      everyone: bool(input, "everyone") ?? client.everyone,
      launchUrl: input.launch_url === null ? null : (str(input, "launch_url", { max: 2048 }) ?? client.launchUrl),
      logo: input.logo === null ? null : str(input, "logo", { max: 100_000 }),
    });
  } catch (err) {
    clientError(err);
  }
  await audit(ctx.db, ctx.actor, "app.update", client.id);
  return { app: appJson((await getClient(ctx.db, client.id))!) };
}

export async function apiRotateAppSecret(ctx: ServiceContext, id: string) {
  const client = (await getClient(ctx.db, id)) ?? notFound("app");
  const secret = await rotateClientSecret(ctx.db, client.id);
  await audit(ctx.db, ctx.actor, "app.secret_rotate", client.id);
  return { client_secret: secret };
}

export async function apiDeleteApp(ctx: ServiceContext, id: string) {
  (await getClient(ctx.db, id)) ?? notFound("app");
  await deleteClient(ctx.db, id);
  await audit(ctx.db, ctx.actor, "app.delete", id);
  return { deleted: true };
}

// ---- setup links and sessions ----

export async function apiListSetupLinks(ctx: ServiceContext) {
  const now = nowS();
  return {
    setup_links: (await listSetupLinks(ctx.db)).map((l) => ({
      id: l.id,
      user_id: l.userId,
      email: l.email,
      created_by: l.createdBy,
      created_at: l.createdAt,
      expires_at: l.expiresAt,
      used_at: l.usedAt,
      status: l.usedAt !== null ? "used" : l.expiresAt <= now ? "expired" : "open",
    })),
  };
}

export async function apiDeleteSetupLink(ctx: ServiceContext, id: string) {
  if (!(await setupLinkExists(ctx.db, id))) notFound("setup link");
  await ctx.db.batch([deleteSetupLinkStatement(ctx.db, id), auditStatement(ctx.db, ctx.actor, "setup_link.delete", id)]);
  return { deleted: true };
}

export async function apiListSessions(ctx: ServiceContext) {
  return {
    sessions: (await listSessions(ctx.db)).map((s) => ({
      id: s.id,
      user_id: s.userId,
      email: s.user.email,
      user_agent: s.userAgent,
      created_at: s.createdAt,
      last_seen_at: s.lastSeenAt,
      expires_at: s.expiresAt,
    })),
  };
}

export async function apiRevokeSession(ctx: ServiceContext, id: string) {
  if (!(await sessionExists(ctx.db, id))) notFound("session");
  await ctx.db.batch([
    ...endGrantsForSessionUserStatements(ctx.db, id, nowS()),
    deleteSessionStatement(ctx.db, id),
    auditStatement(ctx.db, ctx.actor, "session.revoke", id),
  ]);
  return { revoked: true };
}
