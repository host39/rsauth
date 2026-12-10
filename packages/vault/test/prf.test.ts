// Security key slots through the WebAuthn PRF extension (ADR-012), with a fake authenticator:
// its PRF output is SHA-256 of the credential id and the salt, so a test can answer any ceremony
// the helpers build. Run `pnpm build` first; Node strips the types.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { before, describe, test } from "node:test";
import {
  type CredentialJson,
  change,
  check,
  confirmSlot,
  createVault,
  extendCreationOptions,
  extendRequestOptions,
  generateKeys,
  type Header,
  isVaultError,
  loadVault,
  newPrfSalt,
  newRecoveryKey,
  newSlotId,
  open,
  openWithSecurityKey,
  readAsserted,
  readCreated,
  recoverySlot,
  securityKeyCreationOptions,
  securityKeyEvaluationOptions,
  securityKeyRequestOptions,
  securityKeySlot,
  splitCredential,
  withoutPrf,
} from "@rsauth/vault";

const root = new URL("../../../", import.meta.url);
const RP = "vault.example.com";
const ACCOUNT = "0195a2b4-7c1d-7e3f-8a9b-00000000abcd";

function encode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function decode(text: string): Uint8Array {
  return Uint8Array.from(Buffer.from(text, "base64url"));
}

/** The fake authenticator's PRF output for a credential and salt. */
function prf(credentialId: Uint8Array, salt: Uint8Array): Uint8Array {
  return Uint8Array.from(createHash("sha256").update(credentialId).update(salt).digest());
}

/** What `toJSON()` of a credential returns, with the given PRF results. */
function credential(id: Uint8Array, results: CredentialJson["clientExtensionResults"]) {
  return {
    id: encode(id),
    rawId: encode(id),
    type: "public-key",
    response: { clientDataJSON: "e30", authenticatorData: "AA", signature: "AA" },
    clientExtensionResults: results,
  };
}

/** The fake authenticator answering request options with credential `id`. */
function assertion(
  id: Uint8Array,
  options: { extensions: { prf: { evalByCredential: Record<string, { first: string }> } } }
) {
  const input = options.extensions.prf.evalByCredential[encode(id)];
  assert.ok(input, "the options evaluate this credential");
  return credential(id, { prf: { results: { first: encode(prf(id, decode(input.first))) } } });
}

before(async () => {
  await loadVault(readFileSync(new URL("packages/vault/pkg/rsauth_vault_wasm_bg.wasm", root)));
});

describe("security key slots", () => {
  test("creation options ask for PRF with the slot's salt", () => {
    const salt = newPrfSalt();
    const options = securityKeyCreationOptions(
      { rpId: RP, rpName: "Example", account: ACCOUNT, name: "alice" },
      salt
    );
    assert.equal(options.rp.id, RP);
    assert.equal(options.user.name, "alice");
    assert.notEqual(options.user.id, encode(new TextEncoder().encode(ACCOUNT)));
    assert.deepEqual(
      options.pubKeyCredParams.map((param) => param.alg),
      [-7, -8, -257]
    );
    assert.equal(options.authenticatorSelection.userVerification, "required");
    assert.equal(options.authenticatorSelection.residentKey, "preferred");
    assert.equal(options.attestation, "none");
    assert.deepEqual(options.extensions, {
      credProps: true,
      prf: { eval: { first: encode(salt) } },
    });
    const key = securityKeyCreationOptions(
      { rpId: RP, rpName: "Example", account: ACCOUNT, name: "alice", attachment: "security_key" },
      salt
    );
    assert.equal(key.authenticatorSelection.residentKey, "discouraged");
    assert.deepEqual(key.hints, ["security-key"]);
    assert.throws(
      () =>
        securityKeyCreationOptions(
          { rpId: "https://vault.example.com", rpName: "Example", account: ACCOUNT, name: "a" },
          salt
        ),
      (error) => isVaultError(error, "Invalid")
    );
  });

  test("a key without PRF is refused", () => {
    const id = Uint8Array.from([1, 2, 3, 4]);
    for (const results of [
      undefined,
      {},
      { prf: { enabled: false } },
      { credProps: { rk: true } },
    ]) {
      assert.throws(
        () => readCreated(credential(id, results)),
        (error) => isVaultError(error, "NoPrf")
      );
    }
    assert.throws(
      () => readCreated(credential(id, { prf: { enabled: true, results: { first: "AAAA" } } })),
      (error) => isVaultError(error, "Invalid")
    );
    const later = readCreated(credential(id, { prf: { enabled: true } }));
    assert.deepEqual(later.credentialId, id);
    assert.equal(later.output, undefined);
  });

  test("create a slot, confirm it, and unlock with one touch of either key", () => {
    const keys = generateKeys();
    const recovery = newRecoveryKey();
    const created = createVault(
      keys,
      [recoverySlot(keys, newSlotId(), "Recovery key", recovery)],
      1
    );
    let header: Header = { ...created, epoch: 1 };

    const slots = [];
    for (const byte of [7, 8]) {
      const id = new Uint8Array(32).fill(byte);
      const salt = newPrfSalt();
      // Creation gave no PRF result: evaluate it with an assertion first.
      const made = readCreated(credential(id, { prf: { enabled: true } }));
      const evaluation = securityKeyEvaluationOptions(RP, made.credentialId, salt);
      const evaluated = readAsserted(assertion(id, evaluation));
      const slot = securityKeySlot(
        keys,
        newSlotId(),
        `Key ${byte}`,
        made.credentialId,
        salt,
        evaluated.output,
        RP
      );
      assert.equal(slot.rpId, RP);
      // Unwrap before save, with a fresh assertion.
      confirmSlot(keys, slot, {
        kind: "security_key",
        output: readAsserted(assertion(id, evaluation)).output,
      });
      assert.throws(
        () => confirmSlot(keys, slot, { kind: "security_key", output: new Uint8Array(32) }),
        (error) => isVaultError(error, "WrongSecret")
      );
      slots.push({ id, slot });
    }
    const edited = change(keys, header, { insert: slots.map((entry) => entry.slot) }, 1);
    header = edited.header;
    check(keys, header, 2);

    const options = securityKeyRequestOptions(RP, header.slots);
    assert.equal(options.rpId, RP);
    assert.equal(options.userVerification, "required");
    assert.deepEqual(
      options.allowCredentials.map((descriptor) => descriptor.id).sort(),
      slots.map((entry) => encode(entry.id)).sort()
    );
    for (const entry of slots) {
      assert.equal(
        options.extensions.prf.evalByCredential[encode(entry.id)]?.first,
        entry.slot.prfSalt
      );
      const opened = openWithSecurityKey(header, assertion(entry.id, options), 2);
      assert.equal(opened.keys, keys);
      assert.equal(opened.slot, entry.slot.id);
      const output = readAsserted(assertion(entry.id, options)).output;
      assert.equal(open(header, entry.slot.id, { kind: "security_key", output }, 2), keys);
    }
    const wrong = credential(slots[0]?.id ?? new Uint8Array(1), {
      prf: { results: { first: encode(new Uint8Array(32)) } },
    });
    assert.throws(
      () => openWithSecurityKey(header, wrong, 2),
      (error) => isVaultError(error, "WrongSecret")
    );
    assert.throws(
      () => openWithSecurityKey(header, assertion(new Uint8Array(32).fill(7), options), 3),
      (error) => isVaultError(error, "Rollback")
    );
    assert.throws(
      () => securityKeyRequestOptions("example.org", header.slots),
      (error) => isVaultError(error, "MissingSlot")
    );

    // The seal covers the relying party id.
    const moved = {
      ...header,
      slots: header.slots.map((slot) => (slot.rpId ? { ...slot, rpId: "example.org" } : slot)),
    };
    assert.throws(
      () => check(keys, moved, 2),
      (error) => isVaultError(error, "Seal")
    );
  });

  test("a PublicKeyCredential's own results are read", () => {
    const id = new Uint8Array(16).fill(3);
    const salt = newPrfSalt();
    const output = prf(id, salt);
    const object = {
      id: encode(id),
      rawId: new Uint8Array(id).buffer,
      type: "public-key",
      getClientExtensionResults: () => ({
        prf: { enabled: true, results: { first: output } },
        credProps: { rk: true },
      }),
    };
    const made = readCreated(object);
    assert.deepEqual(made.output, output);
    assert.equal(made.discoverable, true);
    assert.deepEqual(readAsserted(object).output, output);
  });

  test("second factor options gain PRF inputs, and results are stripped for the server", () => {
    const keys = generateKeys();
    const id = new Uint8Array(20).fill(5);
    const salt = newPrfSalt();
    const slot = securityKeySlot(keys, newSlotId(), "Key", id, salt, prf(id, salt), RP);
    const created = createVault(keys, [slot], 1);
    const server = {
      challenge: "c2VydmVy",
      timeout: 300000,
      rpId: RP,
      allowCredentials: [
        { type: "public-key", id: encode(id) },
        { type: "public-key", id: encode(new Uint8Array(8)) },
      ],
      userVerification: "preferred",
    };
    const extended = extendRequestOptions(server, created.slots);
    assert.equal(extended.count, 1);
    assert.equal(extended.options.userVerification, "required");
    assert.equal(extended.options.challenge, server.challenge);
    const answer = assertion(id, extended.options as unknown as Parameters<typeof assertion>[1]);
    const header: Header = { ...created, epoch: 1 };
    assert.equal(openWithSecurityKey(header, answer, 1).keys, keys);
    const sent = withoutPrf(answer);
    assert.equal(JSON.stringify(sent).includes(encode(prf(id, salt))), false);
    assert.equal(sent.response.signature, "AA");

    const registration = extendCreationOptions(
      {
        rp: { id: RP, name: "Example" },
        authenticatorSelection: { userVerification: "preferred" },
      },
      salt
    );
    assert.equal(registration.authenticatorSelection.userVerification, "required");
    assert.equal(
      (registration as unknown as { extensions: { prf: { eval: { first: string } } } }).extensions
        .prf.eval.first,
      encode(salt)
    );
  });

  test("server PRF inputs never survive, and split bodies carry no output", () => {
    const keys = generateKeys();
    const id = new Uint8Array(20).fill(6);
    const salt = newPrfSalt();
    const slot = securityKeySlot(keys, newSlotId(), "Key", id, salt, prf(id, salt), RP);
    const created = createVault(keys, [slot], 1);
    const hostile = {
      eval: { first: encode(salt) },
      evalByCredential: { [encode(id)]: { first: encode(salt) } },
    };
    // No allowed credential holds a slot, yet the server asked for a real slot's salt.
    const none = extendRequestOptions(
      {
        challenge: "c2VydmVy",
        rpId: "example.org",
        allowCredentials: [{ type: "public-key", id: encode(id) }],
        extensions: { prf: hostile, credProps: true },
      },
      created.slots
    );
    assert.equal(none.count, 0);
    assert.deepEqual(none.options.extensions, { credProps: true });
    const some = extendRequestOptions(
      {
        challenge: "c2VydmVy",
        rpId: RP,
        allowCredentials: [{ type: "public-key", id: encode(id) }],
        extensions: { prf: { eval: { first: encode(new Uint8Array(32)) } } },
      },
      created.slots
    );
    assert.equal(some.count, 1);
    assert.deepEqual(some.options.extensions, {
      prf: { evalByCredential: { [encode(id)]: { first: encode(salt) } } },
    });
    const registration = extendCreationOptions(
      { rp: { id: RP, name: "Example" }, extensions: { prf: hostile } },
      salt
    );
    assert.deepEqual(registration.extensions, { prf: { eval: { first: encode(salt) } } });

    // The body for the server is stripped by construction; the client keeps the output.
    const output = prf(id, salt);
    const browser = {
      id: encode(id),
      rawId: new Uint8Array(id).buffer,
      type: "public-key",
      getClientExtensionResults: () => ({ prf: { results: { first: output } } }),
      toJSON: () =>
        credential(id, { prf: { results: { first: encode(output) } }, credProps: { rk: true } }),
    };
    const { body, prf: kept } = splitCredential(browser);
    assert.equal(JSON.stringify(body).includes(encode(output)), false);
    assert.deepEqual(body["clientExtensionResults"], { credProps: { rk: true } });
    assert.equal(kept.clientExtensionResults?.prf?.results?.first, encode(output));
    const header: Header = { ...created, epoch: 1 };
    assert.equal(openWithSecurityKey(header, kept, 1).keys, keys);
    const json = splitCredential(credential(id, { prf: { results: { first: encode(output) } } }));
    assert.equal(JSON.stringify(json.body).includes(encode(output)), false);
    assert.deepEqual(readAsserted(json.prf).output, output);
    assert.throws(
      () => splitCredential({ ...browser, toJSON: undefined }),
      (error) => isVaultError(error, "Invalid")
    );
  });

  test("no credential, or another kind, is NoPrf", () => {
    for (const nothing of [null, { id: "x", type: "password" }]) {
      for (const read of [readCreated, readAsserted, splitCredential]) {
        assert.throws(
          () => read(nothing),
          (error) => isVaultError(error, "NoPrf")
        );
      }
    }
  });

  test("new slots need a relying party id", () => {
    const keys = generateKeys();
    const id = new Uint8Array(20).fill(5);
    const salt = newPrfSalt();
    for (const rpId of ["", "Example.com", "intranet", "192.0.2.1", undefined]) {
      assert.throws(
        () => securityKeySlot(keys, newSlotId(), "Key", id, salt, prf(id, salt), rpId as string),
        (error) => isVaultError(error, "Invalid"),
        String(rpId)
      );
    }
  });
});
