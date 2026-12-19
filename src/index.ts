import { handleRequest } from "./app";

export default {
  fetch: (request, env, ctx) => handleRequest(request, env, ctx),
  async scheduled() {},
} satisfies ExportedHandler<Env>;
