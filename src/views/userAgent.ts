import { escapeHtml } from "@marpisco/design";

const UNKNOWN_LENGTH = 24;

/** [pattern for the version, browser name]; order matters: Edge, Opera and Chrome on iOS also say "Chrome" or "Safari". */
const BROWSERS: [RegExp, string][] = [
  [/\bEdg(?:e|A|iOS)?\/(\d+)/, "Edge"],
  [/\bOPR\/(\d+)/, "Opera"],
  [/\b(?:Firefox|FxiOS)\/(\d+)/, "Firefox"],
  [/\b(?:Chrome|CriOS)\/(\d+)/, "Chrome"],
  [/\bVersion\/(\d+)[^]*\bSafari\//, "Safari"],
];

/** [pattern, name]; iPhone and Android come before the desktop systems their UAs also mention. */
const SYSTEMS: [RegExp, string][] = [
  [/\biPhone\b/, "iPhone"],
  [/\biPad\b/, "iPad"],
  [/\bAndroid\b/, "Android"],
  [/\bWindows\b/, "Windows"],
  [/\bCrOS\b/, "ChromeOS"],
  [/\bMac OS X\b|\bMacintosh\b/, "macOS"],
  [/\bLinux\b|\bX11\b/, "Linux"],
];

/** The summary on one line; the full user agent opens below it. */
export function userAgentDetails(ua: string): string {
  return `<details class="d-details"><summary>${escapeHtml(summarizeUserAgent(ua))}</summary>${escapeHtml(ua)}</details>`;
}

/** "Chrome 143 · Windows", "curl/8.5", or the first 24 characters of anything not recognised. */
export function summarizeUserAgent(ua: string): string {
  const text = ua.trim();
  if (!text) return "unknown";
  if (text.startsWith("Mozilla/")) {
    for (const [pattern, name] of BROWSERS) {
      const version = text.match(pattern)?.[1];
      if (!version) continue;
      const system = SYSTEMS.find(([p]) => p.test(text))?.[1];
      return system ? `${name} ${version} · ${system}` : `${name} ${version}`;
    }
  } else {
    const tool = text.match(/^([A-Za-z][\w.-]*)\/(\d+(?:\.\d+)?)/);
    if (tool) return `${tool[1]}/${tool[2]}`;
  }
  return text.length > UNKNOWN_LENGTH ? `${text.slice(0, UNKNOWN_LENGTH)}…` : text;
}
