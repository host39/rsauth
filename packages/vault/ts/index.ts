// Typed entry point to the RsAuth key vault's client side (ADR-007), compiled to WebAssembly from
// `crates/rsauth-vault`. Call `loadVault()` once before any other function; every function after
// that is synchronous. Deriving a key from a passphrase (Argon2id, about a second) blocks the
// thread, so call `passphraseSlot` and `open` with a passphrase off the input handler. Password
// slots (ADR-016) take the OPAQUE export key of the sign-in instead: no stretching here.
//
// Keys travel as `Keys` text (`kid.key`, base64url): keep it in the platform's secret store and
// never log it. Failures throw an `Error` whose `name` is a `VaultErrorName`.

import type { InitInput } from "#pkg/rsauth_vault_wasm.js";
import init, * as wasm from "#pkg/rsauth_vault_wasm.js";

/** What `loadVault` accepts: nothing in the browser, or the module's bytes elsewhere. */
export type VaultSource = InitInput | Promise<InitInput>;

/** The data key and its key id, as `kid.key` in base64url. A secret. */
export type Keys = string;

/** The `name` of a thrown error. */
export type VaultErrorName =
  | "Invalid"
  | "WeakPassphrase"
  | "RecoveryTypo"
  | "WrongSecret"
  | "Seal"
  | "Rollback"
  | "UnknownScheme"
  | "MissingSlot"
  | "Damaged"
  | "NoPrf"
  | "StalePassword";

export type SlotKind = "passphrase" | "recovery_key" | "security_key" | "password";

export type KdfParams = { alg: string; m: number; t: number; p: number; salt: string };

/** A slot as the vault routes carry it. Server answers add timestamps, which are ignored. */
export type Slot = {
  id: string;
  kind: SlotKind;
  scheme: string;
  label: string;
  wrap: string;
  kdf?: KdfParams;
  prfSalt?: string;
  credentialId?: string;
  /** Security key slots: the relying party id of the credential (ADR-012). Sealed. */
  rpId?: string;
  /** Password slots: the HKDF salt of the key derived from the export key (ADR-016). Sealed. */
  salt?: string;
  /**
   * Server answers only: a password slot that no longer opens with the account's password (it was
   * changed or reset since the wrap). Not sealed and never sent back; `open` throwing
   * `StalePassword` is what counts. Unlock with another slot, then replace it.
   */
  stale?: boolean;
};

/** `GET /auth/vault` (`data`). */
export type Header = {
  kid: string;
  epoch: number;
  verifier: string;
  seal: string;
  slots: Slot[];
};

/** The `POST /auth/vault` body. */
export type NewVault = {
  kid: string;
  verifier: string;
  seal: string;
  slots: Slot[];
  /** Left out when 1. */
  epoch?: number;
};

/** The `PATCH /auth/vault` body. Holds the proof of key possession: keep it out of logs. */
export type Change = {
  epoch: number;
  proof: string;
  seal: string;
  add: Slot[];
  replace: Slot[];
  remove: string[];
};

/** The `POST /auth/vault/rotate` body. Holds the proof: keep it out of logs. */
export type Rotation = {
  epoch: number;
  proof: string;
  kid: string;
  verifier: string;
  seal: string;
  slots: Slot[];
};

/** The `POST /auth/vault/disable` body. Holds the proof: keep it out of logs. */
export type Disable = { epoch: number; proof: string };

/** What unlocks a slot. */
export type Secret =
  | { kind: "passphrase"; passphrase: string }
  | { kind: "recovery_key"; recovery: string }
  | { kind: "security_key"; output: Uint8Array }
  /** The 64-byte OPAQUE export key of the sign-in, registration, change, or enrollment. */
  | { kind: "password"; exportKey: Uint8Array };

/** What a change does to the slots. */
export type Edit = { insert?: Slot[]; replace?: Slot[]; remove?: string[] };

/** Ciphertext of `encrypt`. */
export type Sealed = { nonce: Uint8Array; ciphertext: Uint8Array };

/** Which authenticators a new vault credential may live on (ADR-012). */
export type Attachment = "any" | "security_key" | "platform";

/** Who a vault-only credential is for. */
export type KeySetup = {
  /** The relying party id the credential is bound to: the site's domain in a browser. */
  rpId: string;
  /** What the platform shows as the site. */
  rpName: string;
  /** The account id from `GET /auth/me`; only a hash of it reaches the authenticator. */
  account: string;
  /** What the authenticator shows as the account, such as the username. */
  name: string;
  displayName?: string;
  /** `any` (default), `security_key` (roaming, non-discoverable), or `platform`. */
  attachment?: Attachment;
};

/** WebAuthn's requirement levels (`ResidentKeyRequirement`, `UserVerificationRequirement`). */
export type Requirement = "discouraged" | "preferred" | "required";

/** A credential descriptor of WebAuthn options. */
export type CredentialDescriptorJson = { type: "public-key"; id: string; transports?: string[] };

/** `PublicKeyCredentialCreationOptionsJSON` for `PublicKeyCredential.parseCreationOptionsFromJSON`. */
export type CreationOptionsJson = {
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  pubKeyCredParams: { type: "public-key"; alg: number }[];
  timeout: number;
  excludeCredentials: CredentialDescriptorJson[];
  authenticatorSelection: {
    authenticatorAttachment?: "platform" | "cross-platform";
    residentKey: Requirement;
    requireResidentKey: boolean;
    userVerification: Requirement;
  };
  hints?: ("security-key" | "client-device" | "hybrid")[];
  attestation: "none";
  extensions: { credProps: boolean; prf: { eval: { first: string } } };
};

/** `PublicKeyCredentialRequestOptionsJSON` for `PublicKeyCredential.parseRequestOptionsFromJSON`. */
export type RequestOptionsJson = {
  challenge: string;
  timeout: number;
  rpId: string;
  allowCredentials: CredentialDescriptorJson[];
  userVerification: Requirement;
  extensions: { prf: { evalByCredential: Record<string, { first: string }> } };
};

/** Binary data as WebAuthn returns it. */
type Binary = ArrayBuffer | ArrayBufferView;

/** A credential as `credential.toJSON()` returns it, PRF results in base64url. */
export type CredentialJson = {
  id: string;
  rawId: string;
  type: string;
  clientExtensionResults?: {
    prf?: { enabled?: boolean; results?: { first: string; second?: string } };
    credProps?: { rk?: boolean };
  };
  [field: string]: unknown;
};

/** The parts of a `PublicKeyCredential` this package reads. */
export type CredentialObject = {
  id: string;
  rawId: ArrayBuffer;
  type: string;
  getClientExtensionResults(): {
    prf?: { enabled?: boolean; results?: { first: Binary; second?: Binary } };
    credProps?: { rk?: boolean };
  };
};

/** A `PublicKeyCredential` or its JSON. */
export type CredentialInput = CredentialJson | CredentialObject;

/**
 * What `navigator.credentials.create` or `get` resolved to (`Credential | null`, no cast needed),
 * a `PublicKeyCredential`, or its JSON. `null` or a credential of another type throws `NoPrf`.
 */
export type CredentialSource =
  | CredentialInput
  | { readonly id: string; readonly type: string }
  | null;

/** What `splitCredential` gives: the body for the server and what the client keeps. */
export type SplitCredential = {
  /** `credential.toJSON()` without `clientExtensionResults.prf`: post this, and only this. */
  body: Record<string, unknown>;
  /**
   * The credential id, type, and extension results (PRF output included) for `readCreated`,
   * `readAsserted`, and `openWithSecurityKey`. A secret: keep it on the client.
   */
  prf: CredentialJson;
};

/** What a credential gave: its id and, when evaluated, the PRF output (a secret). */
export type PrfResult = { credentialId: Uint8Array; output?: Uint8Array; discoverable?: boolean };

let loading: Promise<unknown> | undefined;

/** Loads the WebAssembly module (once). */
export function loadVault(source?: VaultSource): Promise<unknown> {
  if (loading === undefined) {
    loading = init(source === undefined ? undefined : { module_or_path: source });
  }
  return loading;
}

/** True when `error` is a vault failure with that name. */
export function isVaultError(error: unknown, name: VaultErrorName): boolean {
  return error instanceof Error && error.name === name;
}

/** Passphrases are compared as Unicode NFC, so every device derives the same key. */
function normal(passphrase: string): string {
  return passphrase.normalize("NFC");
}

/** A secret as the module reads it: a normalized passphrase, a PRF output as a plain array. */
function toSecret(secret: Secret): unknown {
  switch (secret.kind) {
    case "passphrase":
      return { ...secret, passphrase: normal(secret.passphrase) };
    case "security_key":
      return { ...secret, output: Array.from(secret.output) };
    case "password":
      return { ...secret, exportKey: Array.from(secret.exportKey) };
    default:
      return secret;
  }
}

/** A new data key and key id. */
export function generateKeys(): Keys {
  return wasm.generateKeys();
}

/** The key id of `keys`. */
export function keyId(keys: Keys): string {
  return wasm.keyId(keys);
}

/** A new slot id (a random UUID). */
export function newSlotId(): string {
  return wasm.newSlotId();
}

/** A new recovery key, formatted for the user to write down. Show it once. */
export function newRecoveryKey(): string {
  return wasm.newRecoveryKey();
}

/** A new PRF salt for a security key slot. */
export function newPrfSalt(): Uint8Array {
  return wasm.newPrfSalt();
}

/** A passphrase slot (at least 12 characters, default Argon2id parameters). */
export function passphraseSlot(keys: Keys, id: string, label: string, passphrase: string): Slot {
  return wasm.passphraseSlot(keys, id, label, normal(passphrase));
}

/** A recovery key slot. */
export function recoverySlot(keys: Keys, id: string, label: string, recovery: string): Slot {
  return wasm.recoverySlot(keys, id, label, recovery);
}

/**
 * A security key slot: `output` is the credential's WebAuthn PRF output on `prfSalt` (32 bytes),
 * bound to `rpId`, the relying party id of the credential (required; sealed with the slot). Slots
 * without one come only from clients before ADR-012 and stay readable.
 */
export function securityKeySlot(
  keys: Keys,
  id: string,
  label: string,
  credentialId: Uint8Array,
  prfSalt: Uint8Array,
  output: Uint8Array,
  rpId: string
): Slot {
  if (typeof rpId !== "string") {
    throw failure("Invalid", "rpId is required: the relying party id of the credential.");
  }
  return wasm.securityKeySlot(keys, id, label, credentialId, prfSalt, output, rpId);
}

/**
 * A password slot (ADR-016): the data key wrapped under a key derived from `exportKey`, the 64-byte
 * OPAQUE export key of the registration, password change, enrollment, or sign-in that just
 * finished (`exportKey` of `@serenity-kit/opaque`'s `finishRegistration` and `finishLogin`). After a
 * password change, make it with the old slot's `id` and `label` and send it as a replacement at
 * once: the old slot opens only with the old password's export key. A vault never holds a
 * password slot alone.
 */
export function passwordSlot(keys: Keys, id: string, label: string, exportKey: Uint8Array): Slot {
  return wasm.passwordSlot(keys, id, label, exportKey);
}

/**
 * The key-encryption key of a password slot: HKDF-SHA256 of the 64-byte `exportKey` with the slot's
 * `salt` and the info `rsauth/vault/kek/password/v1`. A secret. `passwordSlot` and `open` derive it
 * themselves; this is for applications that check the format or wrap their own data with it.
 */
export function passwordKek(exportKey: Uint8Array, salt: Uint8Array): Uint8Array {
  return wasm.passwordKek(exportKey, salt);
}

/** The vault's password slot, if it has one. */
export function findPasswordSlot(header: Header): Slot | undefined {
  return header.slots.find((slot) => slot.kind === "password");
}

/** Bytes as base64url without padding. */
function base64url(data: Binary): string {
  const bytes =
    data instanceof ArrayBuffer
      ? new Uint8Array(data)
      : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  let text = "";
  for (const byte of bytes) {
    text += String.fromCharCode(byte);
  }
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function isObject(credential: object): credential is CredentialObject {
  return typeof (credential as CredentialObject).getClientExtensionResults === "function";
}

/** A thrown error with a `VaultErrorName`, as the module throws them. */
function failure(name: VaultErrorName, message: string): Error {
  const error = new Error(message);
  error.name = name;
  return error;
}

/** The credential behind a `CredentialSource`; throws `NoPrf` for `null` or another type. */
function toCredential(credential: CredentialSource): CredentialInput {
  if (credential === null || credential === undefined) {
    throw failure("NoPrf", "The browser returned no credential.");
  }
  if (isObject(credential) || typeof (credential as CredentialJson).rawId === "string") {
    return credential as CredentialInput;
  }
  throw failure("NoPrf", "The credential is not a public key credential.");
}

/**
 * The parts of a credential this package reads, as JSON: id, type, and extension results, with
 * the PRF results of a `PublicKeyCredential` read through `getClientExtensionResults()`.
 */
function toJson(source: CredentialSource): CredentialJson {
  const credential = toCredential(source);
  if (!isObject(credential)) {
    const results = credential.clientExtensionResults;
    return {
      id: credential.id,
      rawId: credential.rawId,
      type: credential.type,
      clientExtensionResults: {
        ...(results?.prf === undefined ? {} : { prf: results.prf }),
        ...(results?.credProps === undefined ? {} : { credProps: results.credProps }),
      },
    };
  }
  const results = credential.getClientExtensionResults();
  const prf = results.prf;
  return {
    id: credential.id,
    rawId: base64url(credential.rawId),
    type: credential.type,
    clientExtensionResults: {
      ...(prf === undefined
        ? {}
        : {
            prf: {
              ...(prf.enabled === undefined ? {} : { enabled: prf.enabled }),
              ...(prf.results === undefined
                ? {}
                : { results: { first: base64url(prf.results.first) } }),
            },
          }),
      ...(results.credProps === undefined ? {} : { credProps: results.credProps }),
    },
  };
}

/** Byte arrays come back from the module as plain arrays of numbers. */
function toResult(value: { credentialId: number[]; output?: number[]; discoverable?: boolean }) {
  const result: PrfResult = { credentialId: Uint8Array.from(value.credentialId) };
  if (value.output !== undefined) {
    result.output = Uint8Array.from(value.output);
  }
  if (value.discoverable !== undefined) {
    result.discoverable = value.discoverable;
  }
  return result;
}

/**
 * Creation options for a vault-only security key or passkey (ADR-012): user verification
 * required, `prf` evaluated on `prfSalt` (from `newPrfSalt`, kept for the slot), and the
 * credentials of `slots` at the same relying party excluded.
 */
export function securityKeyCreationOptions(
  setup: KeySetup,
  prfSalt: Uint8Array,
  slots: Slot[] | null = null
): CreationOptionsJson {
  return wasm.securityKeyCreationOptions(setup, prfSalt, slots);
}

/**
 * Request options that unlock with any security key slot of `slots` usable at `rpId`: each
 * credential is allowed and evaluated on its own slot's salt. Throws `MissingSlot` when none is.
 */
export function securityKeyRequestOptions(rpId: string, slots: Slot[]): RequestOptionsJson {
  return wasm.securityKeyRequestOptions(rpId, slots);
}

/**
 * Request options that evaluate PRF on `prfSalt` with a credential that has no slot yet: after a
 * creation that returned no PRF result, and for the fresh unlock before a new slot is saved.
 */
export function securityKeyEvaluationOptions(
  rpId: string,
  credentialId: Uint8Array,
  prfSalt: Uint8Array
): RequestOptionsJson {
  return wasm.securityKeyEvaluationOptions(rpId, credentialId, prfSalt);
}

/**
 * The server's second-factor creation options (`/auth/mfa/webauthn/register/begin`) with the PRF
 * input `prfSalt` and user verification required, so one registration also makes a vault slot's
 * credential. The whole `extensions.prf` is replaced, so no PRF input the server set survives.
 * Send the server the `body` of `splitCredential`.
 */
export function extendCreationOptions<T extends object>(options: T, prfSalt: Uint8Array): T {
  return wasm.extendCreationOptions(options, prfSalt);
}

/**
 * The server's second-factor or step-up request options with `prf.evalByCredential` for each
 * allowed credential that holds one of `slots` at the options' `rpId`, and user verification
 * required: one touch signs in and unlocks. `count` is how many credentials got a salt. Any
 * `extensions.prf` the server set is removed whatever the count, so only the vault's own salts
 * are ever evaluated; with 0 the options are otherwise as they were. Send the server the `body`
 * of `splitCredential`.
 */
export function extendRequestOptions<T extends object>(
  options: T,
  slots: Slot[]
): { options: T; count: number } {
  return wasm.extendRequestOptions(options, slots);
}

/** A credential's JSON without its PRF result: the output is a secret the server never needs. */
export function withoutPrf<T extends object>(credential: T): T {
  return wasm.withoutPrf(credential);
}

/**
 * Splits what `navigator.credentials.create` or `get` returned into the `body` for the server
 * (`credential.toJSON()` without the PRF result, stripped by construction) and the `prf` parts the
 * client keeps for `readCreated`, `readAsserted`, and `openWithSecurityKey`. Use it for every
 * credential that goes to the server after `extendRequestOptions` or `extendCreationOptions`.
 */
export function splitCredential(credential: CredentialSource): SplitCredential {
  const input = toCredential(credential);
  const prf = toJson(input);
  let json: unknown = input;
  if (isObject(input)) {
    const serializable = input as CredentialObject & { toJSON?: () => unknown };
    if (typeof serializable.toJSON !== "function") {
      throw failure("Invalid", "The credential has no toJSON(): pass its JSON instead.");
    }
    json = serializable.toJSON();
  }
  return { body: wasm.withoutPrf(json), prf };
}

/**
 * The credential id and, when the platform evaluated it at creation, the PRF output of a new
 * credential. Throws `NoPrf` when the browser or authenticator has no PRF: refuse that key. Without
 * `output`, evaluate it with `securityKeyEvaluationOptions` before making the slot.
 */
export function readCreated(credential: CredentialSource): PrfResult {
  return toResult(wasm.readCreated(toJson(credential)));
}

/** The credential id and PRF output of an assertion. Throws `NoPrf` without a PRF result. */
export function readAsserted(credential: CredentialSource): PrfResult & { output: Uint8Array } {
  const result = toResult(wasm.readAsserted(toJson(credential)));
  if (result.output === undefined) {
    throw failure("NoPrf", "The assertion has no PRF output.");
  }
  return { ...result, output: result.output };
}

/**
 * The keys from the security key slot of an assertion's credential, after the header's seal
 * checked (`seen` as for `open`), and the slot's id for `POST /auth/vault/slots/{id}/used`.
 */
export function openWithSecurityKey(
  header: Header,
  credential: CredentialSource,
  seen: number | null
): { keys: Keys; slot: string } {
  return wasm.openWithSecurityKey(header, toJson(credential), seen ?? undefined);
}

/**
 * Throws `WrongSecret` unless `secret` opens `slot` to `keys`. Check a new security key slot with
 * the output of a fresh assertion before sending it: some authenticators give another output at
 * creation than later.
 */
export function confirmSlot(keys: Keys, slot: Slot, secret: Secret): void {
  wasm.confirmSlot(keys, slot, toSecret(secret));
}

/**
 * The `POST /auth/vault` body that creates a vault with `slots` (at least one), sealed for
 * `epoch`: the higher of `GET /auth/vault/next` and one above the highest epoch stored for the
 * account, so the rollback check never starts over for a new vault.
 */
export function createVault(keys: Keys, slots: Slot[], epoch: number): NewVault {
  return wasm.createVault(keys, slots, epoch);
}

/**
 * The keys from slot `id`, after the header's seal checked and its epoch is not below `seen`,
 * the highest epoch the application stored for the account (`Rollback`). Pass `null` only when
 * the device has never read this account's vault. Store `header.epoch` after. A password slot
 * made with an earlier password throws `StalePassword`.
 */
export function open(header: Header, id: string, secret: Secret, seen: number | null): Keys {
  return wasm.open(header, id, toSecret(secret), seen ?? undefined);
}

/**
 * Throws `Seal` unless the header is sealed with `keys`, and `Rollback` when its epoch is below
 * `seen`, the highest epoch the application stored for the account. Store `header.epoch` after.
 */
export function check(keys: Keys, header: Header, seen: number): void {
  wasm.check(keys, header, seen);
}

/** A sealed change of the slots, and the header the server will store (`seen` as for `open`). */
export function change(
  keys: Keys,
  header: Header,
  edit: Edit,
  seen: number | null
): { change: Change; header: Header } {
  return wasm.change(keys, header, edit, seen ?? undefined);
}

/** Replaces `current`'s vault with `next` and `slots` made with `next` (`seen` as for `open`). */
export function rotate(
  next: Keys,
  current: Keys,
  header: Header,
  slots: Slot[],
  seen: number | null
): Rotation {
  return wasm.rotate(next, current, header, slots, seen ?? undefined);
}

/** The request that removes the vault (`seen` as for `open`). */
export function disable(keys: Keys, header: Header, seen: number | null): Disable {
  return wasm.disable(keys, header, seen ?? undefined);
}

/** Encrypts `message` under the data key, bound to the application's `label` and `fields`. */
export function encrypt(keys: Keys, label: string, fields: string[], message: Uint8Array): Sealed {
  // Byte arrays come back from the module as plain arrays of numbers.
  const sealed: { nonce: number[]; ciphertext: number[] } = wasm.encrypt(
    keys,
    label,
    fields,
    message
  );
  return { nonce: Uint8Array.from(sealed.nonce), ciphertext: Uint8Array.from(sealed.ciphertext) };
}

/** Decrypts what `encrypt` made with the same label and fields. Throws `Damaged`. */
export function decrypt(keys: Keys, label: string, fields: string[], sealed: Sealed): Uint8Array {
  return wasm.decrypt(keys, label, fields, sealed.nonce, sealed.ciphertext);
}
