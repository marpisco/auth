import { handleRequest } from "./app";
import { cleanup } from "./db/cleanup";
import { nowS } from "./lib/time";

export default {
  fetch: (request, env, ctx) => handleRequest(request, env, ctx),
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(cleanup(env.DB, nowS()));
  },
} satisfies ExportedHandler<Env>;
