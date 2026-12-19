import { expect, it } from "vitest";
import { errorMessage } from "../public/js/passkey.js";

it.each([
  ["NotAllowedError", "the passkey prompt was closed or timed out. try again."],
  ["InvalidStateError", "this device already has a passkey for this account."],
  ["SecurityError", "passkeys don't work on this address."],
  ["NotSupportedError", "this browser can't use passkeys here. update it or use another device."],
])("%s → message", (name, msg) => expect(errorMessage(new DOMException("x", name))).toBe(msg));
it("unknown error → generic retry message", () => expect(errorMessage(new Error("boom"))).toBe("something went wrong. try again."));
