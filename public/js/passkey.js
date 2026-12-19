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
/** @param {string} site */
const sshClosed = (site) => `Connection closed by ${site}.`;

class ServerError extends Error {
  /** @param {string} message @param {number} status */
  constructor(message, status = 0) {
    super(message);
    this.status = status;
  }
}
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

/** Output line for the ssh-style sign-in page. @param {unknown} err @param {string} site the host shown in the prompt */
export function sshMessage(err, site) {
  if (err instanceof ServerError && err.status === 401) return "Permission denied (password).";
  if (err instanceof ServerError && err.status === 429) return "Too many attempts. Wait a minute and try again.";
  const name = errorName(err);
  return name && name in SSH_MESSAGES ? SSH_MESSAGES[/** @type {keyof typeof SSH_MESSAGES} */ (name)] : sshClosed(site);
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
  if (!res.ok) throw new ServerError(typeof data.error === "string" ? data.error : GENERIC, res.status);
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
 * Sign-in page as an ssh session. Enter with a user asks /signin/start which method that user has; an empty user, or
 * the "use passkey" button, goes straight to discoverable passkey sign-in. Each attempt prints the command and its
 * output above a fresh prompt.
 * @param {HTMLButtonElement} passkeyButton @param {Element} log @param {HTMLFormElement} form
 */
function bindSsh(passkeyButton, log, form) {
  const prompt = form.querySelector(".d-prompt");
  const input = /** @type {HTMLInputElement | null} */ (form.querySelector(".ssh-user"));
  const actions = document.querySelector(".ssh-actions");
  // The host in the prompt (SITE_NAME), rendered by the server.
  const site = form.dataset.site ?? "";
  // The box is exactly as wide as its text, so the block cursor sits right after it (placeholder "user" = 4ch).
  input?.addEventListener("input", () => {
    input.style.width = `${input.value ? input.value.length : 4}ch`;
  });

  /** Prints the command line as text: the live input and the [enter] button become plain text. @param {string} user */
  function echo(user) {
    if (!prompt) return;
    const line = /** @type {HTMLElement} */ (prompt.cloneNode(true));
    line.querySelector(".ssh-user")?.replaceWith(document.createTextNode(user));
    line.querySelector(".ssh-cursor")?.remove();
    line.querySelector(".ssh-enter")?.remove();
    const host = line.querySelectorAll(".d-prompt-cmd")[1];
    if (host && !user) host.textContent = site;
    log.append(line);
  }

  /** @param {boolean} busy */
  function setBusy(busy) {
    form.hidden = busy;
    if (actions instanceof HTMLElement) actions.hidden = busy;
    if (!busy) input?.focus();
  }

  /** @param {{ redirect: string; name?: unknown }} result */
  function welcome(result) {
    log.append(outputLine(typeof result.name === "string" && result.name ? `Welcome, ${result.name}.` : "Welcome."));
    location.assign(result.redirect);
  }

  async function passkey() {
    log.append(outputLine("Authenticating with passkey..."));
    try {
      welcome(await ceremony("get", passkeyButton.dataset.options ?? "", passkeyButton.dataset.verify ?? "", formFields(form)));
    } catch (err) {
      log.append(outputLine(sshMessage(err, site)));
      setBusy(false);
    }
  }

  /** @param {string} user */
  async function connect(user) {
    if (form.hidden) return;
    echo(user);
    setBusy(true);
    if (!user) return passkey();
    try {
      const { method } = await post(form.dataset.start ?? "", { user });
      if (method === "password") return passwordStep(user);
      return passkey();
    } catch (err) {
      log.append(outputLine(sshMessage(err, site)));
      setBusy(false);
    }
  }

  const passwordForm = /** @type {HTMLFormElement | null} */ (document.querySelector("form[data-ssh-password]"));
  const passwordInput = /** @type {HTMLInputElement | null} */ (passwordForm?.querySelector(".ssh-pass") ?? null);
  const passwordLabel = passwordForm?.querySelector(".ssh-pass-label");
  /** @type {string} */
  let passwordUser = "";

  /** Shows ssh's "<user>@<site>'s password:" line. Nothing typed is echoed. @param {string} user */
  function passwordStep(user) {
    if (!passwordForm || !passwordInput || !passwordLabel) {
      log.append(outputLine(sshClosed(site)));
      setBusy(false);
      return;
    }
    passwordUser = user;
    passwordLabel.textContent = `${user}@${site}'s password:`;
    passwordInput.value = "";
    passwordForm.hidden = false;
    passwordInput.focus();
  }

  passwordForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!passwordInput || !passwordLabel) return;
    const password = passwordInput.value;
    passwordInput.value = "";
    passwordForm.hidden = true;
    log.append(outputLine(passwordLabel.textContent ?? ""));
    try {
      const fields = formFields(form);
      welcome(await post(passwordForm.dataset.sshPassword ?? "", { user: passwordUser, password, returnTo: fields.returnTo ?? "" }));
    } catch (err) {
      log.append(outputLine(sshMessage(err, site)));
      setBusy(false);
    }
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void connect(input?.value.trim() ?? "");
  });
  passkeyButton.addEventListener("click", () => {
    void connect("");
  });
}

if (typeof document !== "undefined") {
  const form = /** @type {HTMLFormElement | null} */ (document.querySelector("form[data-passkey-form]"));
  const log = document.querySelector("[data-ssh-log]");
  const status = document.querySelector("[data-passkey-status]");
  const button = /** @type {HTMLButtonElement | null} */ (document.querySelector("button[data-passkey]"));
  if (button && log && form) {
    bindSsh(button, log, form);
  } else if (button) {
    bindNotice(button, status, form);
    // Enter in a passkey form starts the ceremony instead of a plain submit.
    form?.addEventListener("submit", (e) => {
      e.preventDefault();
      button.click();
    });
  }
}
