import { html } from "../lib/http";
import type { Route } from "../lib/router";
import { layout } from "../views/layout";

// Placeholder until the passkey sign-in (Task 6).
export const signinRoutes: Route[] = [
  {
    method: "GET",
    path: "/signin",
    handler: async (c) => html(layout({ title: "sign in", body: "<h1>sign in</h1>", path: "/signin", csrf: c.csrf })),
  },
];
