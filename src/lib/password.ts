import { argon2Verify, argon2id, setWASMModules } from "argon2-wasm-edge";
import argon2WASM from "argon2-wasm-edge/wasm/argon2.wasm";
import blake2bWASM from "argon2-wasm-edge/wasm/blake2b.wasm";

setWASMModules({ argon2WASM, blake2bWASM });

// argon2id, m=65536 KiB, t=3, p=4, 32-byte hash, 16-byte random salt (spec "auth v2 additions"; same as ss).
const PARAMS = { parallelism: 4, iterations: 3, memorySize: 65536, hashLength: 32 } as const;

/**
 * Checked instead of a real hash for unknown, disabled or password-less users, so they take as long as a wrong
 * password. A hash of a random password nobody kept; not a secret.
 */
export const DUMMY_PHC = "$argon2id$v=19$m=65536,t=3,p=4$PAcyXfpmh8FYMKq30mr4Dw$gnypZgd+EmpfHIOGrpic2Cr6MrhBTil/CaqbBtlK1q4";

// Per-isolate queue: each argon2 run takes 64 MiB in a fresh WASM instance, so two at once could pass the
// isolate's 128 MB limit. A module-level promise chain is a lock, not request state.
let queue: Promise<unknown> = Promise.resolve();

/** Runs `fn` after every earlier argon2 run in this isolate has finished, failed or not. */
export function withArgon2Lock<T>(fn: () => Promise<T>): Promise<T> {
  const run = queue.then(fn, fn);
  queue = run.catch(() => undefined);
  return run;
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return withArgon2Lock(() => argon2id({ ...PARAMS, password, salt, outputType: "encoded" }));
}

/** Never throws: a malformed hash is just a mismatch. */
export async function verifyPassword(password: string, phc: string): Promise<boolean> {
  try {
    return await withArgon2Lock(() => argon2Verify({ password, hash: phc }));
  } catch {
    return false;
  }
}

/** What the routes call, as an object so tests can watch which hash was checked. */
export const passwordHasher = { hash: hashPassword, verify: verifyPassword };
