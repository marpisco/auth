import { getUser, groupNamesForUser } from "../db/users";
import { json } from "../lib/http";
import type { Ctx, Route } from "../lib/router";
import { userClaims } from "./claims";
import { verifyOwnJwt } from "./keys";

function invalidToken(): Response {
  return json({ error: "invalid_token" }, { status: 401, headers: { "WWW-Authenticate": 'Bearer error="invalid_token"' } });
}

async function userinfo(c: Ctx): Promise<Response> {
  const header = c.request.headers.get("Authorization") ?? "";
  const match = /^Bearer (\S+)$/i.exec(header);
  if (!match) return invalidToken();
  const payload = await verifyOwnJwt(c.env, match[1], { typ: "at+jwt" });
  if (!payload?.sub || typeof payload.scope !== "string") return invalidToken();
  const user = await getUser(c.env.DB, payload.sub);
  if (!user || user.disabled) return invalidToken();
  return json(userClaims(user, await groupNamesForUser(c.env.DB, user.id), payload.scope.split(" ")));
}

export const userinfoRoutes: Route[] = [
  { method: "GET", path: "/oauth2/userinfo", csrf: false, handler: userinfo },
  { method: "POST", path: "/oauth2/userinfo", csrf: false, handler: userinfo },
];
