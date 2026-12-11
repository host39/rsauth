# @rsauth/vault

The client side of the RsAuth end-to-end encryption key vault ([ADR-007](../../docs/adr/007-e2ee-vault.md)) for browsers, web views, and Node: the Rust crate `rsauth-vault` compiled to WebAssembly, with a typed wrapper. It makes the data key, wraps it into slots, seals the header, opens a slot, checks for rollback, builds the change, rotation, and disable bodies, builds the WebAuthn options of security key slots, and encrypts records. It does no network requests: the application calls the `/auth/vault` routes itself, with the types and schemas of `@rsauth/contracts`.

## Build

The package ships its sources, not a build. Build the WebAssembly module once per checkout or release:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version <the wasm-bindgen version pinned in Cargo.toml>
make vault # or: pnpm --filter @rsauth/vault build
```

The module lands in `packages/vault/pkg` (git-ignored).

## Use

```ts
import {
  check,
  createVault,
  generateKeys,
  loadVault,
  newRecoveryKey,
  newSlotId,
  open,
  passphraseSlot,
  recoverySlot,
} from "@rsauth/vault";

await loadVault(); // in Node: loadVault(readFileSync(".../rsauth_vault_wasm_bg.wasm"))

// Create: the body of POST /auth/vault, sealed for the start epoch: the higher of the
// `epoch` of GET /auth/vault/next and one above the highest epoch stored for the account.
const keys = generateKeys(); // `kid.key`: a secret, keep it in the platform's secret store
const recovery = newRecoveryKey(); // show once
const body = createVault(keys, [
  passphraseSlot(keys, newSlotId(), "Passphrase", passphrase),
  recoverySlot(keys, newSlotId(), "Recovery key", recovery),
], startEpoch);

// Unlock: `header` is the `data` of GET /auth/vault.
// `seenEpoch`: the highest epoch stored for the account, `null` only on this device's first read.
// Throws Rollback when the server serves an older copy; store `header.epoch` after.
const unlocked = open(header, slotId, { kind: "passphrase", passphrase }, seenEpoch);
check(unlocked, header, seenEpoch); // for each later read of the header
```

`change`, `rotate`, and `disable` take the same `seen` and return the `PATCH /auth/vault`, `POST /auth/vault/rotate`, and `POST /auth/vault/disable` bodies; `encrypt` and `decrypt` handle records: `encrypt` returns one `Uint8Array` to store whole (an algorithm id byte, the nonce, and the ciphertext), and `decrypt` throws `UnknownAlgorithm` for an id it does not know and `Damaged` for anything else that does not open. Headers carry their `scheme` (`rsauth/v1`); `open` and `check` throw `UnknownVaultScheme` for another. Failures throw an `Error` whose `name` is a `VaultErrorName` (`isVaultError(error, "WrongSecret")`).

A passphrase slot runs Argon2id with the library's defaults (64 MiB, 10 passes), about half a second in Node and longer on phones. It blocks the thread, so run `passphraseSlot` and `open` with a passphrase in a worker or after the input handler returns. Passphrases are NFC-normalized before use, so the same words typed on another platform still unlock.

## Security Keys and Passkeys

A hardware security key or a platform passkey unlocks the vault through the WebAuthn PRF extension ([ADR-012](../../docs/adr/012-vault-security-keys.md)): the authenticator returns a 32-byte secret for the slot's salt, and the slot wraps the data key under a key derived from it. The server verifies none of these ceremonies and never sees the PRF output. The helpers build the WebAuthn JSON, so the application only calls the browser:

```ts
import {
  change,
  confirmSlot,
  newPrfSalt,
  newSlotId,
  openWithSecurityKey,
  readAsserted,
  readCreated,
  securityKeyCreationOptions,
  securityKeyEvaluationOptions,
  securityKeyRequestOptions,
  securityKeySlot,
} from "@rsauth/vault";

const rpId = location.hostname; // or the relying party id the application uses for keys

// Add a key (vault unlocked as `keys`, `header` from GET /auth/vault).
const salt = newPrfSalt();
const creation = securityKeyCreationOptions(
  { rpId, rpName: "Example", account: me.id, name: me.username },
  salt,
  header.slots // excludes keys that already hold a slot
);
const made = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(creation),
});
const created = readCreated(made); // throws NoPrf: refuse this key, offer another
const evaluate = async () => {
  const options = securityKeyEvaluationOptions(rpId, created.credentialId, salt);
  const asserted = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
  });
  return readAsserted(asserted).output;
};
// Some platforms give no PRF result at creation: evaluate it with an assertion.
const output = created.output ?? (await evaluate());
const slot = securityKeySlot(keys, newSlotId(), "Blue key", created.credentialId, salt, output, rpId);
// Unwrap before save, with a fresh touch: some platforms give another output later.
confirmSlot(keys, slot, { kind: "security_key", output: await evaluate() });
const { change: body } = change(keys, header, { insert: [slot] }, seenEpoch); // PATCH /auth/vault

// Unlock: one touch of any key that holds a slot for this relying party.
const request = securityKeyRequestOptions(rpId, header.slots);
const assertion = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(request),
});
const { keys: unlocked, slot: used } = openWithSecurityKey(header, assertion, seenEpoch);
```

`readCreated`, `readAsserted`, `openWithSecurityKey`, and `splitCredential` take what `navigator.credentials.create` or `get` resolved to (`Credential | null`, no cast needed; `null` throws `NoPrf`) and read the PRF output through `getClientExtensionResults()`; they also take the JSON of `credential.toJSON()`. Security keys need user verification (a PIN or a biometric), because CTAP2 `hmac-secret` gives another output without it. Pass `attachment: "security_key"` to create a non-discoverable credential on a roaming key, or `"platform"` for the device's own authenticator. `securityKeySlot` requires the relying party id: every security key slot is bound to it, and `check` and `open` refuse a header holding one without it (`Seal`).

### One Touch for Sign-In and Unlock

With security keys as a second factor (`AUTH_MFA_WEBAUTHN`) and a vault slot on the same credential and relying party id, one touch signs in and unlocks. At the second step there is no session yet, so the slots come from the header this device cached at its last unlock (`cached`). Nothing read from it is trusted: after sign-in, fetch the vault again and open the fresh header, which checks its seal and rollback epoch.

```ts
import { extendRequestOptions, openWithSecurityKey, splitCredential } from "@rsauth/vault";

// `server`: the `data` of POST /auth/mfa/webauthn/begin (or a step-up's begin).
const { options, count } = extendRequestOptions(server, cached.slots);
const answer = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
});
// `body` has no PRF result, by construction; `prf` stays on the device.
const { body, prf } = splitCredential(answer);
await api.post("/auth/mfa/webauthn/finish", { challenge, credential: body }); // signs in
if (count > 0) {
  const fresh = await api.get("/auth/vault"); // with the new session
  // Opens the fresh header, not the cached one: seal and rollback are checked on what the
  // server serves now. Store `fresh.epoch` after.
  const { keys, slot } = openWithSecurityKey(fresh, prf, seenEpoch);
}
```

`extendRequestOptions` removes any `extensions.prf` the server put in its options, whatever `count` is, so a key only ever evaluates the vault's own salts. `extendCreationOptions(options, salt)` does the same for the second factor's registration (it replaces the whole `prf` object), so one ceremony makes both the factor and a slot's credential: `const { body, prf } = splitCredential(made)`, post `body` to `/auth/mfa/webauthn/register/finish`, and make the slot from `readCreated(prf)` as above (confirmed with a fresh assertion before it is saved). Never post `credential.toJSON()` itself: the PRF output is the slot's secret, and the server answers `VALIDATION_ERROR` to a body that carries it, so a leak shows in development.

## The Sign-In Password

With OPAQUE password sign-in, the password a person signs in with can unlock the vault ([ADR-016](../../docs/adr/016-vault-password-slots.md)). `@serenity-kit/opaque` returns a 64-byte `exportKey` from `finishLogin` and `finishRegistration` that the server never sees; a `password` slot wraps the data key under `HKDF-SHA256(exportKey, salt, "rsauth/vault/kek/password/v1")`, with a random salt per slot.

```ts
import { change, findPasswordSlot, isVaultError, newSlotId, open, passwordSlot } from "@rsauth/vault";

// Add, after a sign-in (the vault must keep another slot: a password slot is never the only one).
const { change: body } = change(keys, header, {
  insert: [passwordSlot(keys, newSlotId(), "Password", login.exportKey)],
}, seenEpoch);

// Unlock, after each sign-in.
const slot = findPasswordSlot(header);
if (slot && !slot.stale) {
  const unlocked = open(header, slot.id, { kind: "password", exportKey: login.exportKey }, seenEpoch);
}

// Right after a password change: rewrap under the same id with the new export key.
const { change: rewrap } = change(keys, header, {
  replace: [passwordSlot(keys, slot.id, slot.label, changed.exportKey)],
}, seenEpoch);
```

A password change, a reset by an administrator, or a recovery by email registers the password again and gives another export key. The server then marks the slot `stale: true` (a hint it does not seal), and `open` throws `StalePassword` (`isVaultError(error, "StalePassword")`): unlock with another slot and replace the password slot.

## Secrets in JavaScript

The data key reaches JavaScript as the `kid.key` text of `generateKeys` and `open`, passphrases and recovery keys arrive as strings, and OPAQUE export keys as `Uint8Array`s that the application should `fill(0)` when it is done with them. JavaScript strings cannot be wiped, so they stay in memory until the garbage collector reuses it. The WebAssembly side wipes its own copies (keys, key-encryption keys, Argon2id output) when it is done with them. Keep the key text in one place (the platform's secret store or a worker), drop references to it when the vault locks, and never log or post it.

## Test

```sh
pnpm --filter @rsauth/vault test
```

The tests check the module against the Rust crate's vectors (`crates/rsauth-vault/vectors.json`), round-trip every operation, and run the security key ceremonies against a fake authenticator.
