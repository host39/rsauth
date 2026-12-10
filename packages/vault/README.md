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

`change`, `rotate`, and `disable` take the same `seen` and return the `PATCH /auth/vault`, `POST /auth/vault/rotate`, and `POST /auth/vault/disable` bodies; `encrypt` and `decrypt` handle records. Failures throw an `Error` whose `name` is a `VaultErrorName` (`isVaultError(error, "WrongSecret")`).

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

`readCreated`, `readAsserted`, and `openWithSecurityKey` take the `PublicKeyCredential` itself (they read `getClientExtensionResults()`) or the JSON of `credential.toJSON()`. Security keys need user verification (a PIN or a biometric), because CTAP2 `hmac-secret` gives another output without it. Pass `attachment: "security_key"` to create a non-discoverable credential on a roaming key, or `"platform"` for the device's own authenticator.

With security keys as a second factor (`AUTH_MFA_WEBAUTHN`) and a vault slot on the same credential and relying party id, one touch signs in and unlocks: pass the server's request options through `extendRequestOptions(options, header.slots)` before `navigator.credentials.get`, then `openWithSecurityKey(header, assertion, seenEpoch)` once the session exists. `extendCreationOptions(options, salt)` does the same for the second factor's registration. Send the server `withoutPrf(assertion.toJSON())`: the PRF output is the slot's secret and must never leave the client.

## Secrets in JavaScript

The data key reaches JavaScript as the `kid.key` text of `generateKeys` and `open`, and passphrases and recovery keys arrive as strings. JavaScript strings cannot be wiped, so they stay in memory until the garbage collector reuses it. The WebAssembly side wipes its own copies (keys, key-encryption keys, Argon2id output) when it is done with them. Keep the key text in one place (the platform's secret store or a worker), drop references to it when the vault locks, and never log or post it.

## Test

```sh
pnpm --filter @rsauth/vault test
```

The tests check the module against the Rust crate's vectors (`crates/rsauth-vault/vectors.json`), round-trip every operation, and run the security key ceremonies against a fake authenticator.
