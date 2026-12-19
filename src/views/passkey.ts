import { escapeHtml } from "@marpisco/design";

/** The button `public/js/passkey.js` binds to, plus the status line it writes into. */
export function passkeyButton(opts: { kind: "create" | "get"; label: string; options: string; verify: string }): string {
  return (
    `<p><button class="d-btn d-btn--primary" type="button" data-passkey="${opts.kind}" data-options="${escapeHtml(opts.options)}" data-verify="${escapeHtml(opts.verify)}">${escapeHtml(opts.label)}</button></p>` +
    `<div data-passkey-status aria-live="polite"></div>`
  );
}

export const PASSKEY_SCRIPT = "/js/passkey.js";
