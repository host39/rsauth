// Checks the WebAssembly build against the Rust crate's test vectors
// (`crates/rsauth-vault/vectors.json`) and round-trips every operation. Run `pnpm build` first;
// Node strips the types.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { before, describe, test } from "node:test";
import {
  change,
  check,
  createVault,
  decrypt,
  disable,
  encrypt,
  findPasswordSlot,
  generateKeys,
  type Header,
  isVaultError,
  keyId,
  loadVault,
  newRecoveryKey,
  newSlotId,
  open,
  passphraseSlot,
  passwordSlot,
  recoverySlot,
  rotate,
} from "@rsauth/vault";

type Vectors = {
  dataKey: string;
  kid: string;
  passphrase: string;
  recoveryKey: string;
  verifier: string;
  header: Header;
  envelope: {
    label: string;
    fields: string[];
    sealed: string;
    plaintext: string;
  };
};

const root = new URL("../../../", import.meta.url);
const vectors: Vectors = JSON.parse(
  readFileSync(new URL("crates/rsauth-vault/vectors.json", root), "utf8")
);

function bytes(base64url: string): Uint8Array {
  return Uint8Array.from(Buffer.from(base64url, "base64url"));
}

before(async () => {
  await loadVault(readFileSync(new URL("packages/vault/pkg/rsauth_vault_wasm_bg.wasm", root)));
});

describe("the test vectors", () => {
  const keys = () => `${vectors.kid}.${vectors.dataKey}`;
  const slot = (kind: string) => {
    const found = vectors.header.slots.find((candidate) => candidate.kind === kind);
    assert.ok(found, kind);
    return found.id;
  };

  test("the header unlocks with the passphrase and the recovery key", () => {
    const passphrase = open(
      vectors.header,
      slot("passphrase"),
      { kind: "passphrase", passphrase: vectors.passphrase },
      null
    );
    assert.equal(passphrase, keys());
    const recovery = open(
      vectors.header,
      slot("recovery_key"),
      { kind: "recovery_key", recovery: vectors.recoveryKey },
      vectors.header.epoch
    );
    assert.equal(recovery, keys());
    check(keys(), vectors.header, vectors.header.epoch);
  });

  test("a wrong secret, a typo, a changed header and a rollback fail by name", () => {
    assert.throws(
      () =>
        open(
          vectors.header,
          slot("passphrase"),
          { kind: "passphrase", passphrase: "not the passphrase at all" },
          null
        ),
      (error) => isVaultError(error, "WrongSecret")
    );
    const typo = `${vectors.recoveryKey.slice(0, -1)}${vectors.recoveryKey.endsWith("0") ? "1" : "0"}`;
    assert.throws(
      () =>
        open(vectors.header, slot("recovery_key"), { kind: "recovery_key", recovery: typo }, null),
      (error) => isVaultError(error, "RecoveryTypo")
    );
    const changed = {
      ...vectors.header,
      slots: vectors.header.slots.map((item) => ({ ...item, label: "Changed" })),
    };
    assert.throws(
      () => check(keys(), changed, 0),
      (error) => isVaultError(error, "Seal")
    );
    assert.throws(
      () => check(keys(), vectors.header, vectors.header.epoch + 1),
      (error) => isVaultError(error, "Rollback")
    );
    assert.throws(
      () =>
        open(
          vectors.header,
          slot("recovery_key"),
          { kind: "recovery_key", recovery: vectors.recoveryKey },
          vectors.header.epoch + 1
        ),
      (error) => isVaultError(error, "Rollback")
    );
    for (const seen of [Number.NaN, -1, 1.5]) {
      assert.throws(
        () => check(keys(), vectors.header, seen),
        (error) => isVaultError(error, "Invalid")
      );
    }
  });

  test("the envelope opens", () => {
    const { envelope } = vectors;
    const sealed = bytes(envelope.sealed);
    const plain = decrypt(keys(), envelope.label, envelope.fields, sealed);
    assert.equal(new TextDecoder().decode(plain), envelope.plaintext);
    // The first byte is the algorithm id: another one is refused.
    assert.equal(sealed[0], 1);
    const other = Uint8Array.from(sealed);
    other[0] = 2;
    assert.throws(
      () => decrypt(keys(), envelope.label, envelope.fields, other),
      (error) => isVaultError(error, "UnknownAlgorithm")
    );
  });

  test("a header of an unknown scheme is refused", () => {
    assert.equal(vectors.header.scheme, "rsauth/v1");
    const header = { ...vectors.header, scheme: "rsauth/v2" };
    assert.throws(
      () => check(keys(), header, vectors.header.epoch),
      (error) => isVaultError(error, "UnknownVaultScheme")
    );
  });
});

describe("a vault's life", () => {
  test("a vault created again is sealed for its start epoch", () => {
    const keys = generateKeys();
    const recovery = newRecoveryKey();
    const id = newSlotId();
    const created = createVault(keys, [recoverySlot(keys, id, "Recovery key", recovery)], 5);
    assert.equal(created.epoch, 5);
    const header: Header = { ...created, epoch: 5 };
    assert.equal(open(header, id, { kind: "recovery_key", recovery }, 4), keys);
    // Read as epoch 1 (a server that ignored the start epoch), the seal does not match.
    assert.throws(
      () => open({ ...created, epoch: 1 }, id, { kind: "recovery_key", recovery }, null),
      (error) => isVaultError(error, "Seal")
    );
    for (const bad of [0, -1, 1.5, Number.NaN]) {
      assert.throws(() => createVault(keys, [recoverySlot(keys, id, "R", recovery)], bad));
    }
  });

  test("create, change, rotate, encrypt and disable", () => {
    const keys = generateKeys();
    const recovery = newRecoveryKey();
    const recoveryId = newSlotId();
    const created = createVault(
      keys,
      [recoverySlot(keys, recoveryId, "Recovery key", recovery)],
      1
    );
    assert.equal(created.kid, keyId(keys));
    assert.equal(created.scheme, "rsauth/v1");
    assert.equal(created.epoch, undefined);
    const header: Header = { ...created, epoch: 1 };
    assert.equal(open(header, recoveryId, { kind: "recovery_key", recovery }, null), keys);

    const second = recoverySlot(keys, newSlotId(), "Second", newRecoveryKey());
    const edited = change(keys, header, { insert: [second] }, 1);
    assert.throws(
      () => change(keys, header, { insert: [second] }, 2),
      (error) => isVaultError(error, "Rollback")
    );
    assert.equal(edited.change.epoch, 1);
    assert.equal(edited.header.epoch, 2);
    check(keys, edited.header, 2);

    const next = generateKeys();
    const rotation = rotate(
      next,
      keys,
      edited.header,
      [recoverySlot(next, newSlotId(), "Recovery key", newRecoveryKey())],
      2
    );
    assert.equal(rotation.kid, keyId(next));
    assert.equal(rotation.scheme, "rsauth/v1");

    const message = new TextEncoder().encode("a widget");
    const sealed = encrypt(keys, "my-app/widget/v1", ["w1"], message);
    assert.deepEqual(decrypt(keys, "my-app/widget/v1", ["w1"], sealed), message);
    assert.throws(
      () => decrypt(keys, "my-app/widget/v1", ["w2"], sealed),
      (error) => isVaultError(error, "Damaged")
    );

    assert.equal(disable(keys, edited.header, 2).epoch, 2);
    assert.throws(
      () => disable(keys, edited.header, 3),
      (error) => isVaultError(error, "Rollback")
    );
  });

  test("short passphrases are refused", () => {
    assert.throws(
      () => passphraseSlot(generateKeys(), newSlotId(), "Passphrase", "short"),
      (error) => isVaultError(error, "WeakPassphrase")
    );
  });

  test("a password slot opens with its export key and goes stale with a new password", () => {
    const keys = generateKeys();
    const recovery = newRecoveryKey();
    const oldExport = new Uint8Array(64).fill(0x11);
    const newExport = new Uint8Array(64).fill(0x12);
    const recoveryId = newSlotId();
    const passwordId = newSlotId();
    assert.throws(
      () => createVault(keys, [passwordSlot(keys, passwordId, "Password", oldExport)], 1),
      (error) => isVaultError(error, "Invalid")
    );
    const created = createVault(
      keys,
      [
        recoverySlot(keys, recoveryId, "Recovery key", recovery),
        passwordSlot(keys, passwordId, "Password", oldExport),
      ],
      1
    );
    const header: Header = { ...created, epoch: 1 };
    const slot = findPasswordSlot(header);
    assert.equal(slot?.id, passwordId);
    assert.equal(open(header, passwordId, { kind: "password", exportKey: oldExport }, 1), keys);
    assert.throws(
      () => open(header, passwordId, { kind: "password", exportKey: newExport }, 1),
      (error) => isVaultError(error, "StalePassword")
    );
    // The server's stale hint is read, not sealed.
    const hinted: Header = {
      ...header,
      slots: header.slots.map((item) => (item.id === passwordId ? { ...item, stale: true } : item)),
    };
    check(keys, hinted, 1);

    const rewrapped = passwordSlot(keys, passwordId, "Password", newExport);
    const edited = change(keys, header, { replace: [rewrapped] }, 1);
    assert.equal(
      open(edited.header, passwordId, { kind: "password", exportKey: newExport }, 2),
      keys
    );
  });
});
