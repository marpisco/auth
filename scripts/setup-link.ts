// Break-glass: prints a new one-time setup link for an existing, enabled user. Older links stay valid until used or
// expired. Refuses a disabled user.
//   bun scripts/setup-link.ts --email <email> [--local] [--env <name>]
import { parseArgs } from "node:util";
import { normalizeEmail } from "../src/db/users";
import { newId } from "../src/lib/ids";
import { nowS } from "../src/lib/time";
import { hashToken, randomToken } from "../src/lib/tokens";
import { issuerFor, printSetupLink, targetFrom } from "./lib/config";
import { d1Execute } from "./lib/d1";
import { setupLinkStatements, sqlString } from "./lib/sql";

const { values } = parseArgs({ options: { email: { type: "string" }, local: { type: "boolean" }, remote: { type: "boolean" }, env: { type: "string" } } });
if (!values.email) {
  console.error("usage: bun scripts/setup-link.ts --email <email> [--local] [--env <name>]");
  process.exit(1);
}
const target = targetFrom(values);
const env = values.env;
const email = normalizeEmail(values.email);
const [rows] = await d1Execute([`SELECT id, disabled FROM users WHERE email = ${sqlString(email)}`], target, env);
const userId = rows[0]?.id;
if (typeof userId !== "string") {
  console.error(`no user with email ${email}.`);
  process.exit(1);
}
if (rows[0]?.disabled) {
  // A link made now would only start working once the user is enabled, and enabling deletes it anyway.
  console.error(`${email} is disabled. enable them in /admin/users first.`);
  process.exit(1);
}
const token = randomToken();
await d1Execute(setupLinkStatements({ userId, linkId: newId("sul"), tokenHash: await hashToken(token), now: nowS() }), target, env);
printSetupLink(email, issuerFor(target, env), token);
