// Fills the PREVIEWS database with demo data, keeping whatever is there. Never touches another database.
//   bun run seed:preview [--local] [--dry-run]
// PREVIEW_PASSWORD (16 to 128 characters) is the password of demo-admin and demo-user; without it they get none.
import { readFileSync } from "node:fs";
import { setWASMModules } from "argon2-wasm-edge";
import { parseArgs } from "node:util";
import { nowS } from "../src/lib/time";
import { targetFrom } from "./lib/config";
import { d1Execute } from "./lib/d1";
import { DEMO_ADMIN_ID, DEMO_USER_ID, demoStatements } from "./lib/demo";
import { passwordStatements } from "./lib/demoPassword";
import { checkPreviewTarget, type WranglerConfig } from "./lib/previewTarget";
import { sqlString } from "./lib/sql";

/** Characters per `d1 execute` call: a command line has a limit (32 k on Windows). */
const BATCH = 20_000;

const { values } = parseArgs({ options: { local: { type: "boolean" }, remote: { type: "boolean" }, "dry-run": { type: "boolean" } } });
const target = targetFrom(values);
let database: { name: string; id: string };
try {
  database = checkPreviewTarget(Bun.JSONC.parse(readFileSync("wrangler.jsonc", "utf8")) as WranglerConfig);
} catch (err) {
  console.error(`refusing to seed: ${(err as Error).message}`);
  process.exit(1);
}
const password = process.env.PREVIEW_PASSWORD ?? "";
if (password && (password.length < 16 || password.length > 128)) {
  console.error("PREVIEW_PASSWORD must be 16 to 128 characters.");
  process.exit(1);
}
const noPassword = "PREVIEW_PASSWORD is not set: demo-admin and demo-user get no password (an earlier one stays).";

const statements = await demoStatements(nowS());

if (values["dry-run"]) {
  const rows = new Map<string, number>();
  for (const s of statements) {
    const table = s.split(" ")[2]!;
    rows.set(table, (rows.get(table) ?? 0) + 1);
  }
  console.log(`dry run: would seed ${target} D1 ${database.name} (${database.id}), skipping rows that exist:`);
  for (const [table, n] of rows) console.log(`  ${table}: ${n}`);
  console.log(password ? "would set the password of demo-admin and demo-user where it differs." : noPassword);
  process.exit(0);
}

const batches: string[][] = [[]];
let size = 0;
for (const s of statements) {
  if (size + s.length > BATCH) {
    batches.push([]);
    size = 0;
  }
  batches.at(-1)!.push(s);
  size += s.length;
}
for (const batch of batches) await d1Execute(batch, target, "preview");
console.log(`seeded ${target} D1 ${database.name} with demo data (existing rows kept).`);

if (!password) {
  console.log(noPassword);
  process.exit(0);
}
const wasm = (name: string) => WebAssembly.compile(readFileSync(Bun.resolveSync(`argon2-wasm-edge/wasm/${name}.wasm`, import.meta.dir)));
setWASMModules({ argon2WASM: await wasm("argon2"), blake2bWASM: await wasm("blake2b") });
const [users] = await d1Execute(
  [`SELECT id, password_hash FROM users WHERE id IN (${sqlString(DEMO_ADMIN_ID)}, ${sqlString(DEMO_USER_ID)}) AND password_allowed = 1`],
  target,
  "preview",
);
const updates = await passwordStatements(users as { id: string; password_hash: string | null }[], password);
if (updates.length) {
  try {
    await d1Execute(updates, target, "preview");
  } catch {
    // the error could quote the statement, and with it the hash
    console.error("setting the demo passwords failed.");
    process.exit(1);
  }
}
console.log(`demo passwords: ${updates.length} set, ${users!.length - updates.length} already current.`);
