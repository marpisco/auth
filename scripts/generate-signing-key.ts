// Prints a new ES256 private JWK to stdout, nothing else. Pipe it straight into the secret:
//   bun scripts/generate-signing-key.ts | bunx wrangler secret put SIGNING_KEY
import { generateSigningJwk } from "./lib/keygen";

process.stdout.write(JSON.stringify(await generateSigningJwk()));
