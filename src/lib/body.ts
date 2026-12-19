/** JSON request body as a plain object, or null when it isn't one. */
export async function readJson(request: Request): Promise<Record<string, unknown> | null> {
  try {
    const v: unknown = await request.json();
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

/** Passkey name from user input: trimmed, at most 64 chars, "passkey" when empty. */
export function passkeyName(v: unknown): string {
  const name = (str(v) ?? "").trim().slice(0, 64);
  return name || "passkey";
}
