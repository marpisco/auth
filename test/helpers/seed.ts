import { env } from "cloudflare:workers";
import { createClient, type Client } from "../../src/db/clients";
import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/server";
import { createSetupLink } from "../../src/db/setupLinks";
import { SoftAuthenticator } from "./authenticator";
import { createSession } from "../../src/db/sessions";
import { addMember, createGroup, getGroupByName } from "../../src/db/groups";
import { createUser, setUserFlags, type User } from "../../src/db/users";
import { randomToken } from "../../src/lib/tokens";
import type { TestBrowser } from "./browser";

export async function ensureGroup(name: string) {
  return (await getGroupByName(env.DB, name)) ?? (await createGroup(env.DB, { name }));
}

export async function seedUser(
  opts: { email?: string; name?: string; admin?: boolean; groups?: string[]; disabled?: boolean } = {},
): Promise<User> {
  const email = opts.email ?? `user-${randomToken(6).toLowerCase()}@x.test`;
  const user = await createUser(env.DB, { email, name: opts.name ?? "Test User", isAdmin: opts.admin ?? false });
  for (const g of opts.groups ?? []) await addMember(env.DB, (await ensureGroup(g)).id, user.id);
  if (opts.disabled) {
    await setUserFlags(env.DB, user.id, { disabled: true });
    user.disabled = true;
  }
  return user;
}

/** Signs `user` in on `browser` without a passkey (direct session row). Returns the session id. */
export async function signIn(browser: TestBrowser, user: User): Promise<string> {
  const { token, session } = await createSession(env.DB, user.id, "test");
  browser.setCookie("__Host-session", token);
  return session.id;
}

/** Enrolls a passkey for `user` through a fresh setup link on `browser` (which ends signed in as `user`). */
export async function enroll(browser: TestBrowser, user: User, auth?: SoftAuthenticator): Promise<SoftAuthenticator> {
  const a = auth ?? new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const { token } = await createSetupLink(env.DB, user.id, "cli");
  const opts = await (await browser.postJson(`/setup/${token}/options`, {})).json<PublicKeyCredentialCreationOptionsJSON>();
  const res = await browser.postJson(`/setup/${token}/verify`, { response: await a.register(opts), name: "passkey" });
  if (res.status !== 200) throw new Error(`enroll failed: ${res.status}`);
  return a;
}

export async function seedClient(
  opts: { id?: string; group?: string; redirectUris?: string[]; postLogoutRedirectUris?: string[] } = {},
): Promise<{ client: Client; secret: string }> {
  const group = await ensureGroup(opts.group ?? "ss");
  return createClient(env.DB, {
    id: opts.id ?? "ss",
    name: opts.id ?? "screenshots",
    redirectUris: opts.redirectUris ?? ["https://ss.nvld.dev/auth/callback"],
    postLogoutRedirectUris: opts.postLogoutRedirectUris ?? ["https://ss.nvld.dev/"],
    allowedGroupId: group.id,
  });
}
