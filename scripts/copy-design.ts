// Copies the shared design CSS and fonts into public/_design/<DESIGN_VERSION>/ (served as static assets).
import { cp, mkdir, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { DESIGN_VERSION } from "@marpisco/design";

const source = join("node_modules", "@marpisco", "design", "dist");
const target = join("public", "_design", DESIGN_VERSION);

try {
  await stat(join(source, "design.css"));
} catch {
  console.error("@marpisco/design is not installed. Run `bun install` first.");
  process.exit(1);
}

await rm(join("public", "_design"), { recursive: true, force: true });
await mkdir(target, { recursive: true });
await cp(join(source, "design.css"), join(target, "design.css"));
await cp(join(source, "fonts"), join(target, "fonts"), { recursive: true });
console.log(`design ${DESIGN_VERSION} copied to ${target}`);
