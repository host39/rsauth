// Typed entry point to the RsAuth key vault's client side (ADR-007), compiled to WebAssembly from
// `crates/rsauth-vault`. Call `loadVault()` once before any other function; every function after
// that is synchronous. Deriving a key from a passphrase (Argon2id, about a second) blocks the
// thread, so call `passphraseSlot` and `open` with a passphrase off the input handler.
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
  | "Damaged";

export type SlotKind = "passphrase" | "recovery_key" | "security_key";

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
  | { kind: "security_key"; output: Uint8Array };

/** What a change does to the slots. */
export type Edit = { insert?: Slot[]; replace?: Slot[]; remove?: string[] };

/** Ciphertext of `encrypt`. */
export type Sealed = { nonce: Uint8Array; ciphertext: Uint8Array };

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

/** A security key slot: `output` is the credential's WebAuthn PRF output on `prfSalt`. */
export function securityKeySlot(
  keys: Keys,
  id: string,
  label: string,
  credentialId: Uint8Array,
  prfSalt: Uint8Array,
  output: Uint8Array
): Slot {
  return wasm.securityKeySlot(keys, id, label, credentialId, prfSalt, output);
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
 * the device has never read this account's vault. Store `header.epoch` after.
 */
export function open(header: Header, id: string, secret: Secret, seen: number | null): Keys {
  const value =
    secret.kind === "passphrase" ? { ...secret, passphrase: normal(secret.passphrase) } : secret;
  return wasm.open(header, id, value, seen ?? undefined);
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
