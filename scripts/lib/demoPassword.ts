// Password hashes for the demo users, made with the Worker's argon2 library and parameters (src/lib/password.ts).
// The caller loads the WASM modules (setWASMModules): Bun and workerd get them in different ways.
import { argon2id, argon2Verify } from "argon2-wasm-edge";
import { sqlString } from "./sql";

const PARAMS = { parallelism: 4, iterations: 3, memorySize: 65536, hashLength: 32 } as const;

export function hashDemoPassword(password: string): Promise<string> {
  return argon2id({ ...PARAMS, password, salt: crypto.getRandomValues(new Uint8Array(16)), outputType: "encoded" });
}

/** UPDATEs for the users whose stored hash isn't one of `password`. */
export async function passwordStatements(users: { id: string; password_hash: string | null }[], password: string): Promise<string[]> {
  const statements: string[] = [];
  for (const u of users) {
    if (u.password_hash && (await argon2Verify({ password, hash: u.password_hash }).catch(() => false))) continue;
    statements.push(`UPDATE users SET password_hash = ${sqlString(await hashDemoPassword(password))} WHERE id = ${sqlString(u.id)} AND password_allowed = 1`);
  }
  return statements;
}
