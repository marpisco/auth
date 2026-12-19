// Passkey ceremonies in the browser. No dependencies: uses the browser's WebAuthn JSON helpers.

const UNSUPPORTED = "this browser can't use passkeys here. update it or use another device.";
const MESSAGES = {
  NotAllowedError: "the passkey prompt was closed or timed out. try again.",
  InvalidStateError: "this device already has a passkey for this account.",
  SecurityError: "passkeys don't work on this address.",
  AbortError: "the passkey prompt was closed or timed out. try again.",
  NotSupportedError: UNSUPPORTED,
};
const GENERIC = "something went wrong. try again.";

class ServerError extends Error {}

/** @param {unknown} err */
export function errorMessage(err) {
  if (err instanceof ServerError) return err.message;
  if (err && typeof err === "object" && "name" in err && typeof err.name === "string" && err.name in MESSAGES) {
    return MESSAGES[/** @type {keyof typeof MESSAGES} */ (err.name)];
  }
  return GENERIC;
}

function csrfToken() {
  return document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") ?? "";
}

/** @param {string} url @param {unknown} body */
async function post(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
    body: JSON.stringify(body),
    credentials: "same-origin",
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ServerError(typeof data.error === "string" ? data.error : GENERIC);
  return data;
}

/**
 * @param {"create" | "get"} kind
 * @param {string} optionsUrl
 * @param {string} verifyUrl
 * @param {Record<string, string>} extra
 */
export async function ceremony(kind, optionsUrl, verifyUrl, extra) {
  const PKC = globalThis.PublicKeyCredential;
  const parse = kind === "create" ? PKC?.parseCreationOptionsFromJSON : PKC?.parseRequestOptionsFromJSON;
  if (typeof parse !== "function") throw new ServerError(UNSUPPORTED);
  const options = await post(optionsUrl, extra);
  const publicKey = parse.call(PKC, options);
  const credential = kind === "create" ? await navigator.credentials.create({ publicKey }) : await navigator.credentials.get({ publicKey });
  if (!credential) throw new ServerError(GENERIC);
  const result = await post(verifyUrl, { ...extra, response: /** @type {any} */ (credential).toJSON() });
  location.assign(result.redirect);
}

/** @param {HTMLButtonElement} button */
function bind(button) {
  const status = document.querySelector("[data-passkey-status]");
  button.addEventListener("click", async () => {
    const form = document.querySelector("form[data-passkey-form]");
    /** @type {Record<string, string>} */
    const extra = {};
    if (form instanceof HTMLFormElement) {
      for (const [k, v] of new FormData(form)) if (typeof v === "string" && k !== "csrf") extra[k] = v;
    }
    button.disabled = true;
    if (status) status.innerHTML = "";
    try {
      await ceremony(/** @type {"create" | "get"} */ (button.dataset.passkey), button.dataset.options ?? "", button.dataset.verify ?? "", extra);
    } catch (err) {
      if (status) {
        const box = document.createElement("div");
        box.className = "d-notice d-notice--error";
        box.setAttribute("role", "alert");
        const p = document.createElement("p");
        p.textContent = errorMessage(err);
        box.append(p);
        status.replaceChildren(box);
      }
      button.disabled = false;
      button.focus();
    }
  });
}

if (typeof document !== "undefined") {
  for (const b of document.querySelectorAll("button[data-passkey]")) bind(/** @type {HTMLButtonElement} */ (b));
  // Enter in a passkey form starts the ceremony instead of a plain submit.
  document.querySelector("form[data-passkey-form]")?.addEventListener("submit", (e) => {
    e.preventDefault();
    /** @type {HTMLButtonElement | null} */ (document.querySelector("button[data-passkey]"))?.click();
  });
}
