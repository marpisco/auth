// Creates the first admin and prints a one-time setup link. Refuses when an admin exists.
//   bun scripts/bootstrap-admin.ts --email <email> --name <name> [--local]
import { parseArgs } from "node:util";
import { normalizeEmail } from "../src/db/users";
import { newId } from "../src/lib/ids";
import { nowS } from "../src/lib/time";
import { hashToken, randomToken } from "../src/lib/tokens";
import { setupUrl } from "../src/db/setupLinks";
import { issuerFor, targetFrom } from "./lib/config";
import { d1Execute } from "./lib/d1";
import { bootstrapAdminStatements, sqlString } from "./lib/sql";

const { values } = parseArgs({ options: { email: { type: "string" }, name: { type: "string" }, local: { type: "boolean" }, remote: { type: "boolean" } } });
if (!values.email?.includes("@") || !values.name?.trim()) {
  console.error("usage: bun scripts/bootstrap-admin.ts --email <email> --name <name> [--local]");
  process.exit(1);
}
const target = targetFrom(values);
const email = normalizeEmail(values.email);

const [[existing]] = await d1Execute(["SELECT count(*) AS n FROM users WHERE is_admin = 1"], target);
if (Number(existing?.n) > 0) {
  console.error("an admin already exists. use scripts/setup-link.ts.");
  process.exit(1);
}

const token = randomToken();
await d1Execute(
  bootstrapAdminStatements({ userId: newId("usr"), email, name: values.name, linkId: newId("sul"), tokenHash: await hashToken(token), now: nowS() }),
  target,
);
const results = await d1Execute([`SELECT id FROM users WHERE email = ${sqlString(email)} AND is_admin = 1`], target);
if (results[0].length !== 1) {
  console.error("the admin was not created (another admin may have appeared meanwhile).");
  process.exit(1);
}
console.log(`setup link for ${email} (valid 7 days, single use):`);
console.log(setupUrl(issuerFor(target), token));
