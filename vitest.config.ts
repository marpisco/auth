import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";
import { generateSigningJwk } from "./scripts/lib/keygen.ts";

export default defineConfig({
  plugins: [
    cloudflareTest({
      remoteBindings: false,
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          TEST_MIGRATIONS: await readD1Migrations("./migrations"),
          // Throwaway key per test run; never the production SIGNING_KEY.
          SIGNING_KEY: JSON.stringify(await generateSigningJwk()),
          ISSUER: "https://auth.example.test",
          RP_ID: "auth.example.test",
        },
      },
    }),
  ],
  test: { setupFiles: ["./test/apply-migrations.ts"] },
});
