/** Rate-limit key for a client IP: IPv4 as is; IPv6 by its /64, since one machine usually holds a whole /64. */
export function ipBucket(ip: string): string {
  if (!ip.includes(":")) return ip;
  if (ip.includes(".")) return ip.slice(ip.lastIndexOf(":") + 1); // IPv4-mapped, e.g. ::ffff:192.0.2.1
  const halves = ip.toLowerCase().split("::");
  if (halves.length > 2) return ip;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const zeros = halves.length === 2 ? Array<string>(Math.max(0, 8 - left.length - right.length)).fill("0") : [];
  const groups = [...left, ...zeros, ...right].slice(0, 4).map((g) => g.replace(/^0+(?=.)/, ""));
  return `${groups.join(":")}::/64`;
}

/** The bucket of the request's client (Cloudflare's CF-Connecting-IP). */
export function clientBucket(request: Request): string {
  return ipBucket(request.headers.get("CF-Connecting-IP") ?? "unknown");
}
