import { escapeHtml } from "@marpisco/design";
import { html } from "../lib/http";
import type { Ctx } from "../lib/router";
import { noticeFromQuery, type NoticeMap } from "./format";
import { layout } from "./layout";

const SECTIONS = [
  ["users", "/admin/users"],
  ["groups", "/admin/groups"],
  ["clients", "/admin/clients"],
  ["setup links", "/admin/setup-links"],
  ["sessions", "/admin/sessions"],
  ["api keys", "/admin/api-keys"],
] as const;

export function adminNav(current: string): string {
  const links = SECTIONS.map(([label, href]) =>
    label === current ? `<a href="${href}" aria-current="page"><strong>${label}</strong></a>` : `<a href="${href}">${label}</a>`,
  ).join(" · ");
  return `<nav aria-label="admin"><p>${links}</p></nav>`;
}

/** Listing pages (tables) are wide; detail, edit and one-time pages keep the normal 820 px width. */
export function adminPage(
  c: Ctx,
  opts: { title: string; section: string; body: string; notices?: NoticeMap; wide?: boolean },
): Response {
  const inner = `${adminNav(opts.section)}<h1>${escapeHtml(opts.title)}</h1>${opts.notices ? noticeFromQuery(c, opts.notices) : ""}${opts.body}`;
  const body = opts.wide ? `<div class="auth-wide">${inner}</div>` : inner;
  return html(layout({ title: opts.title, body, user: c.session!.user, path: c.url.pathname, csrf: c.csrf }));
}

/** Select input styled like the design's text inputs. */
export function selectField(opts: { label: string; name: string; options: { value: string; label: string; selected?: boolean }[] }): string {
  const id = `f-${opts.name.replace(/[^A-Za-z0-9_-]/g, "_")}`;
  const options = opts.options
    .map((o) => `<option value="${escapeHtml(o.value)}"${o.selected ? " selected" : ""}>${escapeHtml(o.label)}</option>`)
    .join("");
  return `<div class="d-field"><label class="d-label" for="${id}">${escapeHtml(opts.label)}</label><select class="d-input" id="${id}" name="${escapeHtml(opts.name)}" required>${options}</select></div>`;
}

export function textareaField(opts: { label: string; name: string; value?: string; hint?: string; rows?: number }): string {
  const id = `f-${opts.name.replace(/[^A-Za-z0-9_-]/g, "_")}`;
  const hint = opts.hint ? `<p class="d-hint" id="${id}-hint">${escapeHtml(opts.hint)}</p>` : "";
  const describedBy = opts.hint ? ` aria-describedby="${id}-hint"` : "";
  return `<div class="d-field"><label class="d-label" for="${id}">${escapeHtml(opts.label)}</label><textarea class="d-input" id="${id}" name="${escapeHtml(opts.name)}" rows="${opts.rows ?? 3}"${describedBy}>${escapeHtml(opts.value ?? "")}</textarea>${hint}</div>`;
}

export function checkboxField(opts: { label: string; name: string; checked?: boolean }): string {
  return `<div class="d-field"><label class="d-label"><input type="checkbox" name="${escapeHtml(opts.name)}" value="1"${opts.checked ? " checked" : ""}> ${escapeHtml(opts.label)}</label></div>`;
}
