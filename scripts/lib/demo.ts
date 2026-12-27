// Demo data for the branch previews. Every id is fixed and every INSERT keeps what is already there, so running it
// again adds nothing and never changes a row. Nothing here can be used to sign in: keys, secrets, sessions and links
// are hashes of random tokens nobody keeps, and the demo users get their password from the caller.
import { SESSION_TTL_S, SETUP_LINK_TTL_S } from "../../src/config";
import { randomToken } from "../../src/lib/tokens";
import { insertRow, svgLogo, unusableHash, USER_AGENTS } from "./rows";

export const DEMO_ADMIN_ID = "usr_demo_admin";
export const DEMO_USER_ID = "usr_demo_user";

const DAY = 86_400;

interface DemoUser {
  key: string;
  name: string;
  admin?: boolean;
  disabled?: boolean;
  /** Groups besides demo-everyone; null: no group at all. */
  groups?: string[] | null;
}

// username "demo-<key>", id "usr_demo_<key>"
const PEOPLE: DemoUser[] = [
  { key: "admin", name: "Demo Admin", admin: true, groups: ["admins", "engineering"] },
  { key: "user", name: "Demo User", groups: ["family", "photos"] },
  { key: "ana", name: "Ana Martins", groups: ["family"] },
  { key: "bruno", name: "Bruno Costa", groups: ["engineering"] },
  { key: "carla", name: "Carla Ferreira", groups: ["photos"] },
  { key: "david", name: "David Sousa", groups: ["engineering", "photos"] },
  { key: "eva", name: "Eva Lindqvist", groups: ["guests"] },
  { key: "filipe", name: "Filipe Rocha", groups: ["family"] },
  { key: "gina", name: "Gina Moretti" },
  { key: "hugo", name: "Hugo Pinto", groups: ["engineering"] },
  { key: "ines", name: "Inês Gonçalves", groups: ["family", "photos"] },
  { key: "joao", name: "João Simões da Conceição", groups: ["family"] },
  { key: "zoe", name: "Zoë Müller-Brändström", groups: ["photos"] },
  { key: "soren", name: "Søren Ødegård", groups: ["engineering"] },
  { key: "lukasz", name: "Łukasz Żółć", groups: ["guests"] },
  { key: "francois", name: "François Lefèvre" },
  { key: "long-name", name: "Maximiliana Alexandrina Theodora Wolfeschlegelsteinhausen-Bergerdorff de Vasconcelos e Albuquerque", groups: ["guests"] },
  { key: "long-username-for-layouts", name: "Bartholomew Featherstonehaugh", groups: ["engineering"] },
  { key: "disabled", name: "Disabled Example", disabled: true, groups: ["guests"] },
  { key: "nogroup", name: "Nora Nogroup", groups: null },
  { key: "second-admin", name: "Sofia Admin", admin: true, groups: ["admins"] },
  { key: "kira", name: "Kira Tanaka", groups: ["photos"] },
  { key: "liam", name: "Liam O'Brien" },
  { key: "marta", name: "Marta Nunes", groups: ["family"] },
  { key: "nuno", name: "Nuno Alves", groups: ["engineering"] },
  { key: "olga", name: "Olga Petrova", groups: ["guests"] },
  { key: "pedro", name: "Pedro Silva" },
];

const GROUPS = [
  { key: "admins", description: "people who run the demo" },
  { key: "everyone", description: "every demo user but one" },
  { key: "family", description: "home apps" },
  { key: "engineering", description: "wiki, git and dashboards" },
  { key: "photos", description: "photo library" },
  { key: "guests", description: "visitors with limited access" },
  { key: "empty", description: "a group with no members" },
];

interface DemoApp {
  id: string;
  name: string;
  redirects: string[];
  postLogout?: string[];
  group: string;
  everyone?: boolean;
  mcp?: boolean;
  launch?: string;
  logo?: string;
}

export const DEMO_APPS: DemoApp[] = [
  { id: "demo-wiki", name: "demo wiki", redirects: ["https://wiki.example.test/auth/callback"], postLogout: ["https://wiki.example.test/"], group: "engineering", launch: "https://wiki.example.test/", logo: svgLogo("wk", "#7ee787") },
  { id: "demo-photos", name: "demo photos", redirects: ["https://photos.example.test/auth/callback"], group: "photos", launch: "https://photos.example.test/library" },
  { id: "demo-status", name: "demo status page", redirects: ["https://status.example.test/auth/callback"], group: "everyone", everyone: true, launch: "https://status.example.test/" },
  { id: "demo-previews", name: "demo previews (wildcard)", redirects: ["https://*-demo.previews.example.test/cb"], group: "engineering" },
  { id: "demo-home", name: "demo home", redirects: ["https://home.example.test/oidc/callback", "http://localhost:3000/oidc/callback"], group: "family", launch: "https://home.example.test/dashboard" },
  { id: "demo-mcp", name: "demo assistant (mcp)", redirects: ["https://assistant.example.test/mcp/callback"], group: "admins", mcp: true },
];

export async function demoStatements(now: number): Promise<string[]> {
  const sql: string[] = [];
  const userId = (key: string) => `usr_demo_${key}`;
  const groupId = (key: string) => `grp_demo_${key}`;
  const add = (table: string, row: Parameters<typeof insertRow>[1], requires: [string, string][] = []) =>
    sql.push(insertRow(table, row, { keep: true, requires }));

  for (const [i, p] of PEOPLE.entries()) {
    add("users", {
      id: userId(p.key), email: `demo-${p.key}@example.test`, username: `demo-${p.key}`, name: p.name,
      is_admin: p.admin ? 1 : 0, disabled: p.disabled ? 1 : 0,
      password_allowed: userId(p.key) === DEMO_ADMIN_ID || userId(p.key) === DEMO_USER_ID ? 1 : 0,
      created_at: now - (60 - i) * DAY,
    });
  }
  for (const g of GROUPS) add("groups", { id: groupId(g.key), name: `demo-${g.key}`, description: g.description, created_at: now - 60 * DAY });
  for (const p of PEOPLE) {
    if (p.groups === null) continue;
    for (const g of ["everyone", ...(p.groups ?? [])]) {
      add("memberships", { user_id: userId(p.key), group_id: groupId(g), created_at: now - 30 * DAY }, [["users", userId(p.key)], ["groups", groupId(g)]]);
    }
  }
  for (const [i, a] of DEMO_APPS.entries()) {
    add("clients", {
      id: a.id, name: a.name, secret_hash: await unusableHash(), redirect_uris: JSON.stringify(a.redirects),
      post_logout_redirect_uris: JSON.stringify(a.postLogout ?? []), allowed_group_id: groupId(a.group),
      mcp: a.mcp ? 1 : 0, everyone: a.everyone ? 1 : 0, launch_url: a.launch ?? null, logo: a.logo ?? null,
      created_at: now - (20 - i) * DAY,
    }, [["groups", groupId(a.group)]]);
  }

  const keys = [
    { key: "used", label: "demo: claude code on laptop", last: now - 3600, revoked: null },
    { key: "unused", label: "demo: backup script, never used", last: null, revoked: null },
    { key: "revoked", label: "demo: old ci key", last: now - 9 * DAY, revoked: now - 8 * DAY },
  ];
  for (const k of keys) {
    add("api_keys", {
      id: `key_demo_${k.key}`, owner_id: DEMO_ADMIN_ID, label: k.label, key_prefix: randomToken(6), key_hash: await unusableHash(),
      created_at: now - 12 * DAY, last_used_at: k.last, revoked_at: k.revoked,
    }, [["users", DEMO_ADMIN_ID]]);
  }

  const links = [
    { key: "open", user: userId("ana"), by: DEMO_ADMIN_ID, created: now, used: null },
    { key: "used", user: DEMO_USER_ID, by: DEMO_ADMIN_ID, created: now - 2 * DAY, used: now - DAY },
    { key: "expired", user: userId("bruno"), by: "cli", created: now - 20 * DAY, used: null },
  ];
  for (const l of links) {
    add("setup_links", {
      id: `sul_demo_${l.key}`, user_id: l.user, token_hash: await unusableHash(), created_by: l.by,
      created_at: l.created, expires_at: l.created + SETUP_LINK_TTL_S, used_at: l.used,
    }, [["users", l.user]]);
  }

  const sessions: [string, string, keyof typeof USER_AGENTS, number][] = [
    ["admin-chrome", DEMO_ADMIN_ID, "chrome", 0],
    ["admin-curl", DEMO_ADMIN_ID, "curl", 3],
    ["user-iphone", DEMO_USER_ID, "iphone", 0],
    ["user-edge", DEMO_USER_ID, "edge", 1],
    ["user-firefox", DEMO_USER_ID, "firefox", 5],
  ];
  for (const [key, user, agent, age] of sessions) {
    const at = now - age * DAY;
    add("sessions", {
      id: `ses_demo_${key}`, token_hash: await unusableHash(), user_id: user, user_agent: USER_AGENTS[agent],
      created_at: at, verified_at: at, expires_at: at + SESSION_TTL_S, last_seen_at: at,
    }, [["users", user]]);
  }

  // Display only: the key is one zero byte, which can't verify any signature.
  const passkeys: [string, string, string, string, number][] = [
    ["admin-laptop", DEMO_ADMIN_ID, "laptop", '["internal"]', 1],
    ["admin-yubikey", DEMO_ADMIN_ID, "security key", '["usb","nfc"]', 0],
    ["user-phone", DEMO_USER_ID, "phone", '["internal","hybrid"]', 1],
  ];
  for (const [key, user, name, transports, backedUp] of passkeys) {
    add("passkeys", {
      id: `pk_demo_${key}`, user_id: user, credential_id: randomToken(16), public_key: new Uint8Array(1), counter: 0,
      transports, name, backed_up: backedUp, created_at: now - 30 * DAY, last_used_at: now - DAY,
    }, [["users", user]]);
  }

  // Negative ids: fixed, and they leave the AUTOINCREMENT counter of real entries alone.
  const audit: [string, string, string][] = [
    ["session", "user.create", userId("ana")],
    ["session", "group.create", groupId("engineering")],
    ["api-key:key_demo_used", "member.add", `${groupId("engineering")}/${userId("bruno")}`],
    ["api-key:key_demo_used", "app.create", "demo-wiki"],
    ["oauth:demo-mcp", "setup_link.create", "sul_demo_open"],
    ["session", "user.update:disabled", userId("disabled")],
    ["oauth:demo-mcp", "app.secret_rotate", "demo-photos"],
    ["session", "session.revoke", "ses_demo_gone"],
  ];
  for (const [i, [via, action, target]] of audit.entries()) {
    add("audit_log", { id: -(i + 1), actor: DEMO_ADMIN_ID, via, action, target, created_at: now - (audit.length - i) * DAY });
  }
  return sql;
}
