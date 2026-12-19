import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { isoBase64URL, isoCBOR } from "@simplewebauthn/server/helpers";

const enc = new TextEncoder();

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

async function sha256(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

function u32(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}

/** WebCrypto gives ECDSA signatures as raw r‖s; WebAuthn wants DER. */
function rawToDer(raw: Uint8Array): Uint8Array<ArrayBuffer> {
  const int = (b: Uint8Array): Uint8Array<ArrayBuffer> => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v: Uint8Array<ArrayBuffer> = new Uint8Array(b.slice(i));
    if (v[0] & 0x80) v = concat(new Uint8Array([0]), v);
    return concat(new Uint8Array([0x02, v.length]), v);
  };
  const body = concat(int(raw.slice(0, 32)), int(raw.slice(32)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

/** Software passkey (ES256, "none" attestation) for tests. */
export class SoftAuthenticator {
  readonly rpId: string;
  readonly origin: string;
  uv: boolean;
  counter = 0;
  credentialId = "";
  private rawId = new Uint8Array();
  private keys: CryptoKeyPair | null = null;
  private userHandle: string | undefined;

  constructor(opts: { rpId?: string; origin?: string; uv?: boolean } = {}) {
    this.rpId = opts.rpId ?? "auth.example.test";
    this.origin = opts.origin ?? "https://auth.example.test";
    this.uv = opts.uv ?? true;
  }

  private async authData(counter: number, attested?: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    const flags = 0x01 | (this.uv ? 0x04 : 0) | (attested ? 0x40 : 0);
    return concat(await sha256(enc.encode(this.rpId)), new Uint8Array([flags]), u32(counter), attested ?? new Uint8Array());
  }

  private clientData(type: "webauthn.create" | "webauthn.get", challenge: string): Uint8Array<ArrayBuffer> {
    return enc.encode(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
  }

  async register(o: PublicKeyCredentialCreationOptionsJSON): Promise<RegistrationResponseJSON> {
    this.keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    this.rawId = crypto.getRandomValues(new Uint8Array(16));
    this.credentialId = isoBase64URL.fromBuffer(this.rawId);
    this.userHandle = o.user.id;
    const jwk = (await crypto.subtle.exportKey("jwk", this.keys.publicKey)) as JsonWebKey;
    const cose = isoCBOR.encode(
      new Map<number, number | Uint8Array>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, isoBase64URL.toBuffer(jwk.x!)],
        [-3, isoBase64URL.toBuffer(jwk.y!)],
      ]),
    );
    const attested = concat(new Uint8Array(16), new Uint8Array([0, this.rawId.length]), this.rawId, cose);
    const authData = await this.authData(this.counter, attested);
    const attestationObject = isoCBOR.encode(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]) as never);
    return {
      id: this.credentialId,
      rawId: this.credentialId,
      type: "public-key",
      response: {
        clientDataJSON: isoBase64URL.fromBuffer(this.clientData("webauthn.create", o.challenge)),
        attestationObject: isoBase64URL.fromBuffer(attestationObject),
        transports: ["internal"],
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
    };
  }

  async authenticate(o: PublicKeyCredentialRequestOptionsJSON, opts: { counter?: number } = {}): Promise<AuthenticationResponseJSON> {
    if (!this.keys) throw new Error("register first");
    const authData = await this.authData(opts.counter ?? this.counter);
    const clientDataJSON = this.clientData("webauthn.get", o.challenge);
    const raw = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.privateKey, concat(authData, await sha256(clientDataJSON))),
    );
    return {
      id: this.credentialId,
      rawId: this.credentialId,
      type: "public-key",
      response: {
        clientDataJSON: isoBase64URL.fromBuffer(clientDataJSON),
        authenticatorData: isoBase64URL.fromBuffer(authData),
        signature: isoBase64URL.fromBuffer(rawToDer(raw)),
        userHandle: this.userHandle,
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
    };
  }
}
