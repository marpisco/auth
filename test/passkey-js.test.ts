import { expect, it } from "vitest";
import { errorMessage, sshMessage } from "../public/js/passkey.js";
import source from "../public/js/passkey.js?raw";

it.each([
  ["NotAllowedError", "the passkey prompt was closed or timed out. try again."],
  ["InvalidStateError", "this device already has a passkey for this account."],
  ["SecurityError", "passkeys don't work on this address."],
  ["NotSupportedError", "this browser can't use passkeys here. update it or use another device."],
])("%s → message", (name, msg) => expect(errorMessage(new DOMException("x", name))).toBe(msg));
it("unknown error → generic retry message", () => expect(errorMessage(new Error("boom"))).toBe("something went wrong. try again."));

it.each([
  ["NotAllowedError", "Permission denied (passkey)."],
  ["AbortError", "Permission denied (passkey)."],
  ["NotSupportedError", "This browser can't use passkeys."],
])("ssh: %s → %s", (name, msg) => expect(sshMessage(new DOMException("x", name), "example.com")).toBe(msg));
it("ssh: anything else → connection closed by the site", () => expect(sshMessage(new Error("boom"), "example.com")).toBe("Connection closed by example.com."));
it("passkey.js has no hard-coded host", () => expect(source as string).not.toMatch(/marcopisco/));
it("passkey.js never writes HTML", () => expect(source as string).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML/));
