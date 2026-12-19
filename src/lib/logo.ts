
export const LOGO_MAX_BYTES = 64 * 1024;
const TYPES = ["image/png", "image/svg+xml", "image/webp"] as const;
export type LogoType = (typeof TYPES)[number];

function bytesToBase64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

/** The bytes must match the type: PNG signature, RIFF…WEBP, or an <svg element. */
function looksLike(type: LogoType, bytes: Uint8Array): boolean {
  if (type === "image/png") return [0x89, 0x50, 0x4e, 0x47].every((b, i) => bytes[i] === b);
  if (type === "image/webp") {
    const ascii = (from: number, to: number) => String.fromCharCode(...bytes.slice(from, to));
    return ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP";
  }
  return /<svg[\s>]/i.test(new TextDecoder().decode(bytes.slice(0, 4096)));
}

/** A data URL for a PNG, SVG or WebP of at most 64 KB whose bytes match its type, or null. */
export function logoDataUrl(type: string, bytes: Uint8Array): string | null {
  if (!(TYPES as readonly string[]).includes(type) || bytes.length === 0 || bytes.length > LOGO_MAX_BYTES) return null;
  if (!looksLike(type as LogoType, bytes)) return null;
  return `data:${type};base64,${bytesToBase64(bytes)}`;
}

/** Splits a stored logo back into type and bytes (null when malformed). */
export function parseLogo(dataUrl: string): { type: LogoType; bytes: Uint8Array } | null {
  const m = /^data:(image\/png|image\/svg\+xml|image\/webp);base64,([A-Za-z0-9+/]+=*)$/.exec(dataUrl);
  if (!m) return null;
  try {
    const bytes = Uint8Array.from(atob(m[2]), (c) => c.charCodeAt(0));
    return { type: m[1] as LogoType, bytes };
  } catch {
    return null;
  }
}

/** Re-checks a data URL given through the API. */
export function validLogoDataUrl(dataUrl: string): boolean {
  const logo = parseLogo(dataUrl);
  return logo !== null && logoDataUrl(logo.type, logo.bytes) !== null;
}

/** Short content hash for cache-busting logo URLs. */
export async function logoVersion(dataUrl: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(dataUrl)));
  return [...digest.slice(0, 6)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

