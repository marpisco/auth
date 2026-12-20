import { escapeHtml, notice } from "@marpisco/design";
import type { Ctx } from "../lib/router";

/** yyyy-mm-dd hh:mm (UTC) from unix seconds. */
export function formatTime(s: number | null): string {
  if (s === null) return "never";
  return new Date(s * 1000).toISOString().slice(0, 16).replace("T", " ");
}

export type NoticeMap = Record<string, { kind: "info" | "error" | "success"; text: string }>;

/** The notice for `?notice=<key>`; only fixed messages, the query value is never echoed. */
export function noticeFromQuery(c: Ctx, messages: NoticeMap): string {
  const key = c.url.searchParams.get("notice");
  const m = key && Object.hasOwn(messages, key) ? messages[key] : undefined;
  return m ? notice({ kind: m.kind, html: `<p>${escapeHtml(m.text)}</p>` }) : "";
}
