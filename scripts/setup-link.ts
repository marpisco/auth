// Break-glass: prints a new one-time setup link for an existing user. Older links stay valid until used or expired.
//   bun scripts/setup-link.ts --email <email> [--local]
import { parseArgs } from "node:util";
import { setupUrl } from "../src/db/setupLinks";
import { normalizeEmail } from "../src/db/users";
import { newId } from "../src/lib/ids";
import { nowS } from "../src/lib/time";
import { hashToken, randomToken } from "../src/lib/tokens";
import { issuerFor, targetFrom } from "./lib/config";
import { d1Execute } from "./lib/d1";
import { setupLinkStatements, sqlString } from "./lib/sql";

const { values } = parseArgs({ options: { email: { type: "string" }, local: { type: "boolean" }, remote: { type: "boolean" } } });
if (!values.email) {
  console.error("usage: bun scripts/setup-link.ts --email <email> [--local]");
  process.exit(1);
}
const target = targetFrom(values);
const email = normalizeEmail(values.email);
const [rows] = await d1Execute([`SELECT id FROM users WHERE email = ${sqlString(email)}`], target);
const userId = rows[0]?.id;
if (typeof userId !== "string") {
  console.error(`no user with email ${email}.`);
  process.exit(1);
}
const token = randomToken();
await d1Execute(setupLinkStatements({ userId, linkId: newId("sul"), tokenHash: await hashToken(token), now: nowS() }), target);
console.log(`setup link for ${email} (valid 7 days, single use):`);
console.log(setupUrl(issuerFor(target), token));
