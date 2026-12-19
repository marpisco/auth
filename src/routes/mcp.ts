// /mcp: the admin operations as MCP tools (Streamable HTTP, stateless: a fresh server per request, no Durable Object).
// Auth: an admin's API key, or an access token auth issued to an app marked MCP (see src/admin/bearer.ts).
import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler } from "agents/mcp/server";
import { z } from "zod";
import { authenticateMcp } from "../admin/bearer";
import * as svc from "../admin/service";
import { ApiError, type ServiceContext } from "../admin/service";
import type { Ctx, Route } from "../lib/router";

type ToolResult = { content: { type: "text"; text: string }[]; isError?: boolean };

/** Runs a service call and returns its JSON as text; refusals become tool errors the model can read. */
async function run(op: () => Promise<unknown>): Promise<ToolResult> {
  try {
    return { content: [{ type: "text", text: JSON.stringify(await op()) }] };
  } catch (err) {
    if (err instanceof ApiError) {
      return { content: [{ type: "text", text: JSON.stringify({ error: err.code, message: err.message }) }], isError: true };
    }
    throw err;
  }
}

const id = z.string().min(1).max(64);

function buildServer(s: ServiceContext): McpServer {
  const server = new McpServer({ name: "auth", version: "2.0.0" });
  // The SDK's overloads don't infer through a generic helper; each call site below is still checked against its schema.
  const tool = <T extends z.ZodObject>(name: string, description: string, input: T, op: (args: z.infer<T>) => Promise<unknown>) =>
    server.registerTool(name, { description, inputSchema: input as never }, (async (args: z.infer<T>) => run(() => op(args))) as never);
  const none = z.object({});

  tool("list_users", "List every user with username, email, admin and disabled flags and password settings.", none, () =>
    svc.apiListUsers(s));
  tool(
    "create_user",
    "Create a user and return a one-time setup link (valid 7 days) that registers their passkey.",
    z.object({ email: z.string(), name: z.string(), username: z.string().optional(), admin: z.boolean().optional() }),
    (a) => svc.apiCreateUser(s, a),
  );
  tool(
    "update_user",
    "Change a user's name, username, admin flag, disabled flag or password permission. Disabling ends their sessions.",
    z.object({
      id,
      name: z.string().optional(),
      username: z.string().optional(),
      admin: z.boolean().optional(),
      disabled: z.boolean().optional(),
      password_allowed: z.boolean().optional(),
    }),
    ({ id: userId, ...rest }) => svc.apiUpdateUser(s, userId, rest),
  );
  tool("create_setup_link", "Create a new one-time setup link for an existing user.", z.object({ user_id: id }), (a) =>
    svc.apiCreateSetupLink(s, a.user_id));
  tool(
    "set_password_allowed",
    "Allow or forbid a password for a user. Forbidding clears their password and ends their sessions.",
    z.object({ user_id: id, allowed: z.boolean() }),
    (a) => svc.apiUpdateUser(s, a.user_id, { password_allowed: a.allowed }),
  );
  tool("list_groups", "List groups with member counts.", none, () => svc.apiListGroups(s));
  tool(
    "create_group",
    "Create a group (name: a-z, 0-9 and -, up to 32).",
    z.object({ name: z.string(), description: z.string().optional() }),
    (a) => svc.apiCreateGroup(s, a),
  );
  tool("add_member", "Add a user to a group.", z.object({ group_id: id, user_id: id }), (a) =>
    svc.apiAddMember(s, a.group_id, { user_id: a.user_id }));
  tool("remove_member", "Remove a user from a group.", z.object({ group_id: id, user_id: id }), (a) =>
    svc.apiRemoveMember(s, a.group_id, a.user_id));
  tool("list_apps", "List apps (OIDC clients) with redirect URIs and their group.", none, () => svc.apiListApps(s));
  tool(
    "create_app",
    "Register an app (OIDC client). Returns its client secret once.",
    z.object({
      client_id: z.string(),
      name: z.string(),
      redirect_uris: z.array(z.string()).min(1),
      post_logout_redirect_uris: z.array(z.string()).optional(),
      group_id: id,
    }),
    (a) => svc.apiCreateApp(s, a),
  );
  tool("list_sessions", "List active sign-in sessions.", none, () => svc.apiListSessions(s));
  tool("revoke_session", "End a session.", z.object({ id }), (a) => svc.apiRevokeSession(s, a.id));
  return server;
}

async function handle(c: Ctx): Promise<Response> {
  const auth = await authenticateMcp(c.env, c.request);
  if (!auth.ok) return auth.response;
  const ctx: ServiceContext = { db: c.env.DB, issuer: c.env.ISSUER, actor: auth.actor };
  const res = await createMcpHandler(() => buildServer(ctx), { route: "/mcp", corsOptions: false })(c.request, c.env, c.exec);
  const out = new Response(res.body, res);
  out.headers.set("Cache-Control", "no-store");
  return out;
}

export const mcpRoutes: Route[] = (["GET", "POST", "DELETE"] as const).map((method) => ({
  method,
  path: "/mcp",
  csrf: false,
  handler: handle,
}));
