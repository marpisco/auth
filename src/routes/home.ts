import { COOKIES } from "../config";
import { deleteSession } from "../db/sessions";
import { clearCookie } from "../lib/cookies";
import { redirect } from "../lib/http";
import type { Route } from "../lib/router";

export const homeRoutes: Route[] = [
  {
    method: "GET",
    path: "/",
    handler: async (c) => redirect(c.session ? "/account" : "/signin"),
  },
  {
    method: "POST",
    path: "/signout",
    auth: "user",
    handler: async (c) => {
      await deleteSession(c.env.DB, c.session!.id);
      const res = redirect("/signin");
      res.headers.append("Set-Cookie", clearCookie(COOKIES.session));
      return res;
    },
  },
];
