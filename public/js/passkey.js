// Passkey ceremonies in the browser. No dependencies: uses the browser's WebAuthn JSON helpers.
// Messages are always written as text (textContent), never as HTML.

const UNSUPPORTED = "this browser can't use passkeys here. update it or use another device.";
const MESSAGES = {
  NotAllowedError: "the passkey prompt was closed or timed out. try again.",
  InvalidStateError: "this device already has a passkey for this account.",
  SecurityError: "passkeys don't work on this address.",
  AbortError: "the passkey prompt was closed or timed out. try again.",
  NotSupportedError: UNSUPPORTED,
};
const GENERIC = "something went wrong. try again.";

// The sign-in page is an ssh session; its output lines read like ssh's.
const SSH_MESSAGES = {
  NotAllowedError: "Permission denied (passkey).",
  AbortError: "Permission denied (passkey).",
  NotSupportedError: "This browser can't use passkeys.",
};
const SSH_GENERIC = "Connection closed by marcopisco.com.";

class ServerError extends Error {}
class UnsupportedError extends Error {
  name = "NotSupportedError";
}

/** @param {unknown} err @returns {string | null} */
function errorName(err) {
  return err && typeof err === "object" && "name" in err && typeof err.name === "string" ? err.name : null;
}

/** Message for the setup and account pages. @param {unknown} err */
export function errorMessage(err) {
  if (err instanceof UnsupportedError) return UNSUPPORTED;
  if (err instanceof ServerError) return err.message;
  const name = errorName(err);
  return name && name in MESSAGES ? MESSAGES[/** @type {keyof typeof MESSAGES} */ (name)] : GENERIC;
}

/** Output line for the ssh-style sign-in page. @param {unknown} err */
export function sshMessage(err) {
  const name = errorName(err);
  return name && name in SSH_MESSAGES ? SSH_MESSAGES[/** @type {keyof typeof SSH_MESSAGES} */ (name)] : SSH_GENERIC;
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
 * Runs one ceremony and returns the server's answer ({ redirect, name? }).
 * @param {"create" | "get"} kind
 * @param {string} optionsUrl
 * @param {string} verifyUrl
 * @param {Record<string, string>} extra
 */
export async function ceremony(kind, optionsUrl, verifyUrl, extra) {
  const PKC = globalThis.PublicKeyCredential;
  const parse = kind === "create" ? PKC?.parseCreationOptionsFromJSON : PKC?.parseRequestOptionsFromJSON;
  if (typeof parse !== "function") throw new UnsupportedError("unsupported");
  const options = await post(optionsUrl, extra);
  const publicKey = parse.call(PKC, options);
  const credential = kind === "create" ? await navigator.credentials.create({ publicKey }) : await navigator.credentials.get({ publicKey });
  if (!credential) throw new ServerError(GENERIC);
  return post(verifyUrl, { ...extra, response: /** @type {any} */ (credential).toJSON() });
}

/** @param {HTMLFormElement | null} form */
function formFields(form) {
  /** @type {Record<string, string>} */
  const extra = {};
  if (form) for (const [k, v] of new FormData(form)) if (typeof v === "string" && k !== "csrf") extra[k] = v;
  return extra;
}

/** @param {string} text */
function outputLine(text) {
  const p = document.createElement("p");
  p.className = "ssh-out";
  p.textContent = text;
  return p;
}

/**
 * Setup and account pages: a button, and an error notice under it.
 * @param {HTMLButtonElement} button @param {Element | null} status @param {HTMLFormElement | null} form
 */
function bindNotice(button, status, form) {
  button.addEventListener("click", async () => {
    button.disabled = true;
    status?.replaceChildren();
    try {
      const result = await ceremony(/** @type {"create" | "get"} */ (button.dataset.passkey), button.dataset.options ?? "", button.dataset.verify ?? "", formFields(form));
      location.assign(result.redirect);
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

/**
 * Sign-in page: each attempt prints the command and its output above a fresh prompt.
 * @param {HTMLButtonElement} button @param {Element} log @param {HTMLFormElement} form
 */
function bindSsh(button, log, form) {
  const prompt = form.querySelector(".d-prompt");
  const input = /** @type {HTMLInputElement | null} */ (form.querySelector(".ssh-user"));
  // The box grows with its text so the block cursor sits right after it (placeholder "user" = 4).
  input?.addEventListener("input", () => {
    input.size = input.value ? input.value.length : 4;
  });
  button.addEventListener("click", async () => {
    if (form.hidden || !prompt) return;
    // Echo the command as plain text: the live input and the [enter] button become text.
    const echo = /** @type {HTMLElement} */ (prompt.cloneNode(true));
    const user = input?.value.trim() ?? "";
    echo.querySelector(".ssh-user")?.replaceWith(document.createTextNode(user));
    echo.querySelector(".ssh-enter")?.remove();
    const host = echo.querySelectorAll(".d-prompt-cmd")[1];
    if (host && !user) host.textContent = "marcopisco.com";
    log.append(echo, outputLine("Authenticating with passkey..."));
    form.hidden = true;
    try {
      const result = await ceremony("get", button.dataset.options ?? "", button.dataset.verify ?? "", formFields(form));
      log.append(outputLine(typeof result.name === "string" && result.name ? `Welcome, ${result.name}.` : "Welcome."));
      location.assign(result.redirect);
    } catch (err) {
      log.append(outputLine(sshMessage(err)));
      form.hidden = false;
      input?.focus();
    }
  });
}

if (typeof document !== "undefined") {
  const form = /** @type {HTMLFormElement | null} */ (document.querySelector("form[data-passkey-form]"));
  const log = document.querySelector("[data-ssh-log]");
  const status = document.querySelector("[data-passkey-status]");
  for (const b of document.querySelectorAll("button[data-passkey]")) {
    const button = /** @type {HTMLButtonElement} */ (b);
    if (log && form) bindSsh(button, log, form);
    else bindNotice(button, status, form);
  }
  // Enter in a passkey form starts the ceremony instead of a plain submit.
  form?.addEventListener("submit", (e) => {
    e.preventDefault();
    /** @type {HTMLButtonElement | null} */ (document.querySelector("button[data-passkey]"))?.click();
  });
}
