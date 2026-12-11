// Parses sample payloads with the Zod schemas. The response samples are copies of what the
// example server answered (`make example`), including timestamps with six and nine fractional
// digits as serde and Postgres write them. Run with `pnpm test` (Node strips the types).

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  AUTH_ERROR_CODES,
  authRoutes,
  changeVaultRequestSchema,
  createVaultRequestSchema,
  emailStartRequestSchema,
  emailVerifyRequestSchema,
  enrollmentBodySchema,
  errorResponseSchema,
  hasRole,
  inviteUserRequestSchema,
  isMfaChallenge,
  MFA_FACTORS,
  mfaChallengeBodySchema,
  mfaCodeRequestSchema,
  mfaVerifyRequestSchema,
  microsoftSetupRequestSchema,
  newPasswordSchema,
  oidcSessionRequestSchema,
  opaqueEnrollFinishRequestSchema,
  opaqueEnrollStartBodySchema,
  opaqueEnrollStartRequestSchema,
  opaqueLoginFinishRequestSchema,
  opaqueLoginStartBodySchema,
  opaqueLoginStartRequestSchema,
  opaquePasswordStartBodySchema,
  opaqueRecordsBodySchema,
  opaqueRegisterFinishRequestSchema,
  opaqueRegisterStartBodySchema,
  opaqueRegisterStartRequestSchema,
  opaqueRekeyFinishRequestSchema,
  opaqueRekeyStartRequestSchema,
  passkeyBeginBodySchema,
  passkeyFinishRequestSchema,
  passkeyListBodySchema,
  passkeyRenameRequestSchema,
  passwordResetRequestSchema,
  recoveryCodesBodySchema,
  retryAfterSecs,
  rotateVaultRequestSchema,
  SIGN_IN_METHODS,
  SIGNUPS,
  sessionListBodySchema,
  setupStatusBodySchema,
  setupStatusResponseSchema,
  signInBodySchema,
  signupDecisionBodySchema,
  signupReviewBodySchema,
  signupSubmitRequestSchema,
  signupTokenRequestSchema,
  totpConfirmRequestSchema,
  totpSetupBodySchema,
  type UserRole,
  updateUserRequestSchema,
  userBodySchema,
  userListBodySchema,
  vaultBodySchema,
  vaultSlotRequestSchema,
  webauthnCreationBodySchema,
  webauthnRegisterBeginRequestSchema,
  webauthnRegisterRequestSchema,
  webauthnRequestBodySchema,
  webauthnVerifyRequestSchema,
} from "@rsauth/contracts";

const admin = {
  id: "01a21911-ec12-7385-902d-97a55e7cf894",
  username: "admin",
  displayName: "Admin",
  role: "administrator",
  disabled: false,
  pending: false,
  createdAt: "2026-11-26T18:15:34.353004Z",
  updatedAt: "2026-11-26T18:15:34.353004Z",
};

/** The first issue's message, or `undefined` when parsing succeeded. */
function issue(result: { success: boolean; error?: { issues: { message: string }[] } }) {
  return result.success ? undefined : result.error?.issues[0]?.message;
}

describe("responses", () => {
  test("setup status lists the known sign-in methods", () => {
    const body = setupStatusBodySchema.parse({
      data: {
        needsSetup: true,
        registration: "off",
        methods: ["microsoft", "saml", "password"],
        passwordRecovery: false,
      },
    });
    assert.deepEqual(body.data, {
      needsSetup: true,
      registration: "off",
      methods: ["microsoft", "password"],
      passwordRecovery: false,
    });
  });

  test("setup status names the OpenID Connect provider", () => {
    const body = setupStatusBodySchema.parse({
      data: {
        needsSetup: false,
        registration: "off",
        methods: ["oidc"],
        passwordRecovery: false,
        oidc: { name: "Example SSO", issuer: "https://auth.example.com", clientId: "my-app" },
      },
    });
    assert.deepEqual(body.data.methods, ["oidc"]);
    assert.equal(body.data.oidc?.clientId, "my-app");
  });

  test("setup status must list the sign-in methods", () => {
    const status = { needsSetup: true, registration: "off", passwordRecovery: false };
    assert.equal(setupStatusBodySchema.safeParse({ data: status }).success, false);
  });

  test("setup status names who may register, and a boolean fails", () => {
    const status = setupStatusBodySchema.parse({
      data: { needsSetup: false, registration: "pending", methods: [], passwordRecovery: true },
    });
    assert.equal(status.data.registration, "pending");
    assert.equal(status.data.passwordRecovery, true);
    assert.deepEqual([...SIGNUPS], ["off", "pending", "open"]);
    const closed = { ...status.data, registrationOpen: true, registration: undefined };
    assert.equal(setupStatusBodySchema.safeParse({ data: closed }).success, false);
  });

  test("users say whether they are pending", () => {
    assert.equal(userBodySchema.parse({ data: { ...admin, pending: true } }).data.pending, true);
    assert.equal(
      userBodySchema.safeParse({ data: { ...admin, pending: undefined } }).success,
      false
    );
  });

  test("sign-in with a nanosecond expiry", () => {
    const body = signInBodySchema.parse({
      data: {
        token: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
        expiresAt: "2026-12-26T18:15:34.680729334Z",
        user: admin,
      },
    });
    assert.equal(body.data.user.role, "administrator");
    assert.equal(body.data.expiresAt, "2026-12-26T18:15:34.680729334Z");
  });

  test("sessions list", () => {
    const body = sessionListBodySchema.parse({
      items: [
        {
          id: "01a21911-ec18-76f6-861e-f709a14da803",
          current: true,
          methods: ["password"],
          assurance: "aal1",
          createdAt: "2026-11-26T18:15:34.680729Z",
          lastUsedAt: "2026-11-26T18:15:34.680729Z",
          expiresAt: "2026-12-26T18:15:34.680729Z",
          userAgent: "example/1.0",
          ip: "127.0.0.1",
        },
      ],
      total: 1,
    });
    assert.equal(body.items[0]?.current, true);
  });

  test("users list with a locked account", () => {
    const body = userListBodySchema.parse({
      items: [
        admin,
        {
          id: "01a21911-eda7-756b-9834-1745314da6ac",
          username: "widget_maker",
          displayName: "Widget Maker",
          role: "manager",
          disabled: false,
          pending: false,
          lockedUntil: "2026-11-26T18:30:35.746530Z",
          createdAt: "2026-11-26T18:15:34.739332Z",
          updatedAt: "2026-11-26T18:15:34.739332Z",
        },
      ],
      total: 2,
    });
    assert.equal(body.items[1]?.lockedUntil, "2026-11-26T18:30:35.746530Z");
    assert.equal(body.items[0]?.lockedUntil, undefined);
  });

  test("a newer server's additions do not break parsing", () => {
    const body = userBodySchema.parse({
      data: { ...admin, role: "auditor", avatarUrl: "https://example.com/a.png" },
    });
    assert.equal(body.data.role, "user");
    assert.equal("avatarUrl" in body.data, false);
  });

  test("a response with a malformed id or timestamp fails", () => {
    assert.equal(userBodySchema.safeParse({ data: { ...admin, id: "7" } }).success, false);
    assert.equal(
      userBodySchema.safeParse({ data: { ...admin, createdAt: "yesterday" } }).success,
      false
    );
  });
});

describe("errors", () => {
  test("lockout carries the wait in seconds", () => {
    const body = errorResponseSchema.parse({
      error: "Too many failed sign-in attempts. Try again in 15 minutes.",
      code: "ACCOUNT_LOCKED",
      details: { retryAfterSecs: 900 },
      requestId: "example-request-1",
    });
    assert.equal(retryAfterSecs(body), 900);
  });

  test("validation names the field", () => {
    const body = errorResponseSchema.parse({
      error: "Username must be 3 to 32 characters long.",
      code: "VALIDATION_ERROR",
      field: "username",
    });
    assert.equal(body.field, "username");
    assert.equal(retryAfterSecs(body), undefined);
  });

  test("not found names the entity", () => {
    const body = errorResponseSchema.parse({
      error: "User not found.",
      code: "ENTITY_NOT_FOUND",
      details: { entityName: "User" },
    });
    assert.equal(retryAfterSecs(body), undefined);
    assert.ok(AUTH_ERROR_CODES.some((code) => code === body.code));
  });

  test("an unknown code still parses", () => {
    const body = errorResponseSchema.parse({ error: "Later.", code: "SOMETHING_NEW" });
    assert.equal(body.code, "SOMETHING_NEW");
  });
});

describe("requests", () => {
  const start = { username: "  Alice_99 ", registrationRequest: "AQID" };
  const finish = {
    registration: "token",
    displayName: " Alice ",
    setupToken: "example-setup-token-0123456789",
    registrationRecord: "AQID",
  };

  test("registration trims like the server", () => {
    assert.equal(opaqueRegisterStartRequestSchema.parse(start).username, "Alice_99");
    assert.equal(opaqueRegisterFinishRequestSchema.parse(finish).displayName, "Alice");
  });

  test("usernames follow the server rules and messages", () => {
    const parse = (username: string) =>
      issue(opaqueRegisterStartRequestSchema.safeParse({ ...start, username }));
    assert.equal(parse("ab"), "Username must be 3 to 32 characters long.");
    assert.equal(parse("a".repeat(33)), "Username must be 3 to 32 characters long.");
    assert.equal(parse("alice-99"), "Username may contain only letters, digits, and underscores.");
    assert.equal(parse("a".repeat(32)), undefined);
  });

  test("display names count characters and refuse control characters", () => {
    const parse = (displayName: string) =>
      issue(opaqueRegisterFinishRequestSchema.safeParse({ ...finish, displayName }));
    assert.equal(parse("   "), "Display name is required.");
    assert.equal(parse("😀".repeat(80)), undefined);
    assert.equal(parse("😀".repeat(81)), "Display name must be at most 80 characters long.");
    assert.equal(parse("Alice\u0007"), "Display name must not contain control characters.");
  });

  test("passwords are measured in UTF-8 bytes", () => {
    const parse = (password: string) => issue(newPasswordSchema.safeParse(password));
    assert.equal(parse("a".repeat(11)), "Password must be at least 12 characters long.");
    assert.equal(parse("😀😀😀"), undefined);
    assert.equal(parse("a".repeat(256)), undefined);
    assert.equal(parse("a".repeat(257)), "Password must be at most 256 bytes long.");
  });

  test("requests accept only known roles", () => {
    const account = {
      username: "widget_maker",
      displayName: "Widget Maker",
      role: "manager",
    };
    assert.equal(inviteUserRequestSchema.safeParse(account).success, true);
    assert.equal(inviteUserRequestSchema.safeParse({ ...account, role: "auditor" }).success, false);
    assert.deepEqual(updateUserRequestSchema.parse({ disabled: true }), { disabled: true });
  });
});

test("roles are ordered from administrator down", () => {
  assert.equal(hasRole("administrator", "manager"), true);
  assert.equal(hasRole("manager", "manager"), true);
  assert.equal(hasRole("user", "manager"), false);
  assert.equal(hasRole("manager", "administrator"), false);
  assert.equal(hasRole("user", "user"), true);
});

test("unknown roles fail closed", () => {
  // A role from a newer server, or a value that never went through the response schemas,
  // reads as `user`.
  const owner = "owner" as UserRole;
  const missing = undefined as unknown as UserRole;
  assert.equal(hasRole(owner, "administrator"), false);
  assert.equal(hasRole(owner, "manager"), false);
  assert.equal(hasRole(owner, "user"), true);
  assert.equal(hasRole(missing, "administrator"), false);
  // An unknown minimum is never met.
  assert.equal(hasRole("administrator", owner), false);
  assert.equal(hasRole("administrator", missing), false);
});

test("routes encode ids", () => {
  assert.equal(authRoutes.user("a/b"), "/admin/users/a%2Fb");
  assert.equal(authRoutes.unlockUser("42"), "/admin/users/42/unlock");
  assert.equal(authRoutes.approveUser("42"), "/admin/users/42/approve");
  assert.equal(authRoutes.microsoftSetup, "/auth/microsoft/setup");
  assert.equal(authRoutes.session("42"), "/auth/sessions/42");
});

test("the Microsoft setup request needs a token", () => {
  assert.equal(microsoftSetupRequestSchema.safeParse({ setupToken: "" }).success, false);
  assert.equal(microsoftSetupRequestSchema.safeParse({ setupToken: "a-token" }).success, true);
});

test("the OpenID Connect session request needs a token and a nonce", () => {
  assert.equal(authRoutes.oidcSession, "/auth/oidc/session");
  assert.equal(authRoutes.oidcSetup, "/auth/oidc/setup");
  assert.equal(oidcSessionRequestSchema.safeParse({ idToken: "a.b.c", nonce: "" }).success, false);
  assert.equal(oidcSessionRequestSchema.safeParse({ idToken: "", nonce: "n" }).success, false);
  assert.equal(oidcSessionRequestSchema.safeParse({ idToken: "a.b.c", nonce: "n" }).success, true);
});

test("email sign-in takes a code with its address or the token of a link", () => {
  assert.equal(authRoutes.emailStart, "/auth/email/start");
  assert.equal(authRoutes.emailVerify, "/auth/email/verify");
  assert.ok(AUTH_ERROR_CODES.includes("INVALID_CODE"));
  assert.ok(AUTH_ERROR_CODES.includes("REAUTH_REQUIRED"));
  assert.equal(emailStartRequestSchema.safeParse({ email: "not an address" }).success, false);
  assert.equal(emailStartRequestSchema.safeParse({ email: "jane@example.com" }).success, true);
  const code = { email: "jane@example.com", code: "ABCD-EFGH" };
  assert.equal(emailVerifyRequestSchema.safeParse(code).success, true);
  assert.equal(emailVerifyRequestSchema.safeParse({ token: "a-token" }).success, true);
  assert.equal(emailVerifyRequestSchema.safeParse({ ...code, token: "a-token" }).success, false);
  assert.equal(emailVerifyRequestSchema.safeParse({}).success, false);
});

test("password recovery takes a code with its address or the token of a link", () => {
  assert.equal(authRoutes.passwordForgot, "/auth/password/forgot");
  assert.equal(authRoutes.passwordReset, "/auth/password/reset");
  const code = { email: "jane@example.com", code: "ABCD-EFGH" };
  assert.equal(passwordResetRequestSchema.safeParse(code).success, true);
  assert.equal(passwordResetRequestSchema.safeParse({ token: "a-token" }).success, true);
  assert.equal(passwordResetRequestSchema.safeParse({ ...code, token: "a-token" }).success, false);
  assert.equal(passwordResetRequestSchema.safeParse({ email: "jane@example.com" }).success, false);
  const status = { needsSetup: false, registration: "off", methods: ["password"] };
  assert.equal(setupStatusResponseSchema.safeParse(status).success, false);
  const recovery = { ...status, passwordRecovery: true };
  assert.equal(setupStatusResponseSchema.parse(recovery).passwordRecovery, true);
});

test("vault requests refuse plaintext secrets and responses parse", () => {
  assert.equal(authRoutes.vault, "/auth/vault");
  assert.equal(authRoutes.vaultSlotUsed("a/b"), "/auth/vault/slots/a%2Fb/used");
  assert.ok(AUTH_ERROR_CODES.includes("PROOF_INVALID"));
  const slot = {
    id: "0195a2b4-7c1d-7e3f-8a9b-000000000002",
    kind: "recovery_key",
    scheme: "rsauth/v1",
    wrap: "AAAA.BBBB",
  };
  assert.equal(vaultSlotRequestSchema.safeParse(slot).success, true);
  assert.equal(vaultSlotRequestSchema.safeParse({ ...slot, recoveryKey: "x" }).success, false);
  assert.equal(vaultSlotRequestSchema.safeParse({ ...slot, kind: "prf" }).success, false);
  // Password slots carry the HKDF salt of the export key, and only they do (ADR-016).
  const password = { ...slot, kind: "password", salt: "AAAAAAAAAAAAAAAAAAAAAA" };
  assert.equal(vaultSlotRequestSchema.safeParse(password).success, true);
  const unsalted = vaultSlotRequestSchema.safeParse({ ...password, salt: undefined });
  assert.deepEqual(unsalted.error?.issues[0]?.path, ["salt"]);
  const salted = vaultSlotRequestSchema.safeParse({ ...slot, salt: "AAAA" });
  assert.deepEqual(salted.error?.issues[0]?.path, ["salt"]);
  const key = {
    ...slot,
    kind: "security_key",
    prfSalt: "AAAA",
    credentialId: "BBBB",
    rpId: "vault.example.com",
  };
  assert.equal(vaultSlotRequestSchema.safeParse(key).success, true);
  const { rpId: _, ...unbound } = key;
  const refused = vaultSlotRequestSchema.safeParse(unbound);
  assert.equal(refused.success, false, "rpId is required on security key slots");
  assert.deepEqual(refused.error?.issues[0]?.path, ["rpId"]);
  for (const rpId of ["localhost", "example.com"]) {
    assert.equal(vaultSlotRequestSchema.safeParse({ ...key, rpId }).success, true, rpId);
  }
  for (const rpId of ["intranet", "Example.com", "192.0.2.1", "https://example.com", ""]) {
    assert.equal(vaultSlotRequestSchema.safeParse({ ...key, rpId }).success, false, rpId);
  }
  // Only security key slots have one, as on the server.
  const bound = vaultSlotRequestSchema.safeParse({ ...slot, rpId: "vault.example.com" });
  assert.equal(bound.success, false);
  assert.deepEqual(bound.error?.issues[0]?.path, ["rpId"]);
  // Security key slots need one.
  const missing = vaultSlotRequestSchema.safeParse({ ...key, rpId: undefined });
  assert.equal(missing.success, false);
  assert.deepEqual(missing.error?.issues[0]?.path, ["rpId"]);
  const change = { epoch: 1, proof: "AAAA", seal: "BBBB", remove: [slot.id] };
  assert.equal(changeVaultRequestSchema.safeParse(change).success, true);
  assert.equal(changeVaultRequestSchema.safeParse({ ...change, passphrase: "x" }).success, false);
  const at = "2026-12-06T00:00:00Z";
  const body = {
    data: {
      scheme: "rsauth/v1",
      kid: "AAAA",
      epoch: 2,
      verifier: "BBBB",
      seal: "CCCC",
      slots: [
        { ...slot, label: "", stale: false, createdAt: at, updatedAt: at },
        { ...password, label: "", stale: true, createdAt: at, updatedAt: at },
      ],
      createdAt: at,
      updatedAt: at,
    },
  };
  assert.equal(vaultBodySchema.parse(body).data.slots[1]?.stale, true);
  // The header names its scheme, and requests carry only the one the server accepts.
  const created = {
    scheme: "rsauth/v1",
    kid: "AAAA",
    verifier: "BBBB",
    seal: "CCCC",
    slots: [slot],
  };
  assert.equal(createVaultRequestSchema.safeParse(created).success, true);
  for (const scheme of ["rsauth/v2", "", undefined]) {
    assert.equal(createVaultRequestSchema.safeParse({ ...created, scheme }).success, false, scheme);
  }
  const rotation = { ...created, epoch: 2, proof: "DDDD" };
  assert.equal(rotateVaultRequestSchema.safeParse(rotation).success, true);
  assert.equal(rotateVaultRequestSchema.safeParse({ ...rotation, scheme: "x" }).success, false);
});

test("two-factor sign-in answers a challenge and skips unknown factor kinds", () => {
  assert.equal(authRoutes.mfaVerify, "/auth/mfa/verify");
  assert.equal(authRoutes.mfaStepUp, "/auth/mfa/step-up");
  assert.equal(authRoutes.totpBegin, "/auth/mfa/totp/begin");
  assert.equal(authRoutes.recoveryCodes, "/auth/mfa/recovery-codes");
  for (const code of ["MFA_LOCKED", "STEP_UP_REQUIRED", "LAST_FACTOR"] as const) {
    assert.ok(AUTH_ERROR_CODES.includes(code));
  }
  assert.deepEqual(MFA_FACTORS, ["totp", "webauthn", "recovery_code"]);
  const body = mfaChallengeBodySchema.parse({
    data: {
      status: "mfa_required",
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      factors: ["push", "totp", "webauthn", "recovery_code"],
      expiresAt: "2026-12-06T18:20:34.680729334Z",
    },
  });
  assert.deepEqual(body.data.factors, ["totp", "webauthn", "recovery_code"]);
  const status = { ...body.data, status: "something_new" };
  assert.equal(mfaChallengeBodySchema.safeParse({ data: status }).success, false);
});

test("isMfaChallenge tells a second step from a session", () => {
  const step = mfaChallengeBodySchema.parse({
    data: {
      status: "mfa_enrollment_required",
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      factors: [],
      expiresAt: "2026-12-06T18:20:34.680729334Z",
    },
  }).data;
  assert.equal(isMfaChallenge(step), true);
  if (isMfaChallenge(step)) assert.equal(step.status, "mfa_enrollment_required");
  const session = signInBodySchema.parse({
    data: {
      token: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      expiresAt: "2026-12-26T18:15:34.680729334Z",
      user: admin,
    },
  }).data;
  assert.equal(isMfaChallenge(session), false);
});

test("two-factor requests need a code, and the challenge only where the step uses it", () => {
  const verify = { challenge: "a-challenge", code: " 123456 " };
  assert.equal(mfaVerifyRequestSchema.parse(verify).code, "123456");
  assert.equal(mfaVerifyRequestSchema.safeParse({ ...verify, challenge: "" }).success, false);
  assert.equal(issue(mfaCodeRequestSchema.safeParse({ code: "  " })), "Enter a code.");
  assert.equal(mfaCodeRequestSchema.safeParse({ code: "ABCDE-FGHJK" }).success, true);
  assert.equal(totpConfirmRequestSchema.safeParse({ code: "123456" }).success, true);
  assert.equal(
    totpConfirmRequestSchema.safeParse({ code: "123456", challenge: "c".repeat(129) }).success,
    false
  );
});

test("two-factor responses parse", () => {
  const setup = totpSetupBodySchema.parse({
    data: {
      secret: "JBSWY3DPEHPK3PXP",
      uri: "otpauth://totp/Example:jane?secret=JBSWY3DPEHPK3PXP",
    },
  });
  assert.equal(setup.data.secret, "JBSWY3DPEHPK3PXP");
  const codes = recoveryCodesBodySchema.parse({ data: { codes: ["ABCDE-FGHJK"] } });
  assert.deepEqual(codes.data.codes, ["ABCDE-FGHJK"]);
  const summary = { factors: ["totp", "push", "webauthn"], recoveryCodes: 9, required: true };
  const user = userBodySchema.parse({ data: { ...admin, mfa: summary } });
  assert.deepEqual(user.data.mfa, {
    factors: ["totp", "webauthn"],
    recoveryCodes: 9,
    required: true,
  });
  assert.equal(userBodySchema.parse({ data: admin }).data.mfa, undefined);
  assert.equal(
    retryAfterSecs({ error: "Locked.", code: "MFA_LOCKED", details: { retryAfterSecs: 900 } }),
    900
  );
});

/** An assertion as Chrome's `credential.toJSON()` writes it. */
const assertion = {
  id: "q2bqIGWkWXPWwpRtt5HtGg",
  rawId: "q2bqIGWkWXPWwpRtt5HtGg",
  type: "public-key",
  authenticatorAttachment: "cross-platform",
  response: {
    clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
    authenticatorData: "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MBAAAABQ",
    signature: "MEUCIQDx",
    userHandle: null,
  },
  clientExtensionResults: { appid: false },
};

test("security key routes and requests follow WebAuthn Level 3 JSON", () => {
  assert.equal(authRoutes.webauthnBegin, "/auth/mfa/webauthn/begin");
  assert.equal(authRoutes.webauthnStepUpFinish, "/auth/mfa/step-up/webauthn/finish");
  assert.equal(authRoutes.webauthnRegisterBegin, "/auth/mfa/webauthn/register/begin");
  assert.equal(authRoutes.passkey("a b"), "/auth/mfa/webauthn/a%20b");
  const verify = webauthnVerifyRequestSchema.parse({
    challenge: "a-challenge",
    credential: assertion,
  });
  assert.equal(verify.credential.response.userHandle, undefined);
  assert.equal(verify.credential.authenticatorAttachment, "cross-platform");
  const unknownAttachment = webauthnVerifyRequestSchema.parse({
    challenge: "c",
    credential: { ...assertion, authenticatorAttachment: "wearable" },
  });
  assert.equal(unknownAttachment.credential.authenticatorAttachment, undefined);
  assert.deepEqual(verify.credential.clientExtensionResults, {});
  const mismatched = { ...assertion, id: "AQID" };
  assert.equal(
    webauthnVerifyRequestSchema.safeParse({ challenge: "c", credential: mismatched }).success,
    false
  );
  const padded = { ...assertion, response: { ...assertion.response, signature: "MEUCIQDx==" } };
  assert.equal(
    webauthnVerifyRequestSchema.safeParse({ challenge: "c", credential: padded }).success,
    false
  );
  assert.equal(mfaCodeRequestSchema.safeParse({ credential: assertion }).success, true);
  assert.equal(
    issue(mfaCodeRequestSchema.safeParse({ code: "123456", credential: assertion })),
    "Enter a code or use a security key."
  );
  assert.equal(issue(mfaCodeRequestSchema.safeParse({})), "Enter a code or use a security key.");
  const registration = webauthnRegisterRequestSchema.parse({
    label: "  Desk key ",
    credential: {
      id: "AQID",
      rawId: "AQID",
      type: "public-key",
      authenticatorAttachment: null,
      response: {
        clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0",
        attestationObject: "o2NmbXRkbm9uZQ",
        transports: ["usb"],
        publicKeyAlgorithm: -7,
      },
      clientExtensionResults: { credProps: { rk: true } },
    },
  });
  assert.equal(registration.label, "Desk key");
  assert.equal(registration.credential.clientExtensionResults?.credProps?.rk, true);
  // PRF results are a vault secret and fail, as on the server; `prf.enabled` alone is fine.
  const enabled = webauthnRegisterRequestSchema.parse({
    credential: {
      ...registration.credential,
      clientExtensionResults: { credProps: { rk: true }, prf: { enabled: true } },
    },
  });
  assert.equal(enabled.credential.clientExtensionResults?.prf?.enabled, true);
  const leak = { prf: { results: { first: "c2VjcmV0" } } };
  assert.equal(
    webauthnRegisterRequestSchema.safeParse({
      credential: { ...registration.credential, clientExtensionResults: leak },
    }).success,
    false
  );
  assert.equal(
    webauthnVerifyRequestSchema.safeParse({
      challenge: "c",
      credential: { ...assertion, clientExtensionResults: leak },
    }).success,
    false
  );
  assert.equal(
    mfaCodeRequestSchema.safeParse({ credential: { ...assertion, clientExtensionResults: leak } })
      .success,
    false
  );
  assert.equal(issue(passkeyRenameRequestSchema.safeParse({ label: " " })), "Enter a name.");
});

test("security key responses parse", () => {
  const creation = webauthnCreationBodySchema.parse({
    data: {
      rp: { id: "example.com", name: "Example" },
      user: { id: "AZLnNf7Bc4WQLZelXn_4lA", name: "admin", displayName: "Admin" },
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -8 },
        { type: "public-key", alg: -257 },
      ],
      timeout: 300000,
      excludeCredentials: [{ type: "public-key", id: "AQID", transports: ["usb"] }],
      authenticatorSelection: {
        residentKey: "preferred",
        requireResidentKey: false,
        userVerification: "preferred",
      },
      attestation: "none",
      extensions: { credProps: true },
      hints: ["security-key"],
    },
  });
  assert.equal(creation.data.rp.id, "example.com");
  assert.equal(creation.data.excludeCredentials.length, 1);
  // What `PublicKeyCredential.parseCreationOptionsFromJSON` takes, checked by `tsc`.
  const creationJson: PublicKeyCredentialCreationOptionsJSON = creation.data;
  assert.equal(creationJson.attestation, "none");
  const unknownLevel = {
    ...creation.data,
    authenticatorSelection: { ...creation.data.authenticatorSelection, userVerification: "always" },
  };
  assert.equal(webauthnCreationBodySchema.safeParse({ data: unknownLevel }).success, false);
  const request = webauthnRequestBodySchema.parse({
    data: {
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      timeout: 300000,
      rpId: "example.com",
      allowCredentials: [{ type: "public-key", id: "AQID" }],
      userVerification: "preferred",
    },
  });
  assert.equal(request.data.allowCredentials[0]?.id, "AQID");
  const requestJson: PublicKeyCredentialRequestOptionsJSON = request.data;
  assert.equal(requestJson.userVerification, "preferred");
  const keys = passkeyListBodySchema.parse({
    items: [
      {
        id: "01a21911-ec12-7385-902d-97a55e7cf894",
        credentialId: "AQID",
        label: "Desk key",
        transports: ["usb", "nfc"],
        backupEligible: false,
        backupState: false,
        discoverable: true,
        signIn: false,
        createdAt: "2026-12-06T18:15:34.353004Z",
      },
    ],
    total: 1,
  });
  assert.equal(keys.items[0]?.lastUsedAt, undefined);
});

test("passkey sign-in parses its ceremony and refuses an empty token", () => {
  assert.equal(authRoutes.passkeyBegin, "/auth/passkey/begin");
  assert.equal(authRoutes.resetUserMfa("a b"), "/admin/users/a%20b/mfa");
  assert.ok(SIGN_IN_METHODS.includes("passkey"));
  const begin = passkeyBeginBodySchema.parse({
    data: {
      token: "c2VjcmV0LXRva2Vu",
      options: {
        challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
        timeout: 300000,
        rpId: "example.com",
        allowCredentials: [],
        userVerification: "required",
      },
      expiresAt: "2026-12-06T18:20:34.353004Z",
    },
  });
  const requestJson: PublicKeyCredentialRequestOptionsJSON = begin.data.options;
  assert.equal(requestJson.userVerification, "required");
  const credential = {
    id: "AQID",
    rawId: "AQID",
    type: "public-key",
    response: {
      clientDataJSON: "e30",
      authenticatorData: "AAAA",
      signature: "MEUC",
      userHandle: "AQ",
    },
    clientExtensionResults: {},
  };
  assert.equal(passkeyFinishRequestSchema.safeParse({ token: "t", credential }).success, true);
  assert.equal(passkeyFinishRequestSchema.safeParse({ token: "", credential }).success, false);
  assert.equal(webauthnRegisterBeginRequestSchema.parse({ passkey: true }).passkey, true);
});

test("OPAQUE routes and requests carry base64url messages", () => {
  assert.equal(authRoutes.opaqueLoginStart, "/auth/opaque/login/start");
  assert.equal("login" in authRoutes, false, "no classic sign-in");
  assert.equal("opaqueUpgradeFinish" in authRoutes, false, "no move from classic passwords");
  const start = opaqueLoginStartRequestSchema.safeParse({
    username: "alice",
    credentialRequest: "AQID",
  });
  assert.equal(start.success, true);
  const padded = opaqueLoginStartRequestSchema.safeParse({
    username: "alice",
    credentialRequest: "AQID==",
  });
  assert.equal(issue(padded), "Must be base64url without padding.");
  assert.equal(
    opaqueLoginFinishRequestSchema.safeParse({ login: "token", credentialFinalization: "" })
      .success,
    false
  );
  const finish = opaqueRegisterFinishRequestSchema.parse({
    registration: "token",
    displayName: "  Alice  ",
    registrationRecord: "AQID",
  });
  assert.equal(finish.setupToken, undefined);
});

test("OPAQUE responses parse", () => {
  const login = opaqueLoginStartBodySchema.parse({
    data: {
      login: "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO",
      credentialResponse: "AQID",
      expiresAt: "2026-12-12T18:16:34.353004Z",
    },
  });
  assert.equal(login.data.credentialResponse, "AQID");
  const registration = opaqueRegisterStartBodySchema.parse({
    data: {
      registration: "token",
      registrationResponse: "AQID",
      expiresAt: "2026-12-12T18:16:34.353004123Z",
      extra: true,
    },
  });
  assert.equal(registration.data.registrationResponse, "AQID");
  const change = opaquePasswordStartBodySchema.parse({
    data: {
      change: "token",
      credentialResponse: "AQID",
      registrationResponse: "BAUG",
      expiresAt: "2026-12-12T18:16:34Z",
    },
  });
  assert.equal(change.data.registrationResponse, "BAUG");
});

test("enrollments carry no password and parse", () => {
  assert.equal(authRoutes.inviteUser, "/admin/users/invite");
  assert.equal(authRoutes.enrollUser("a/b"), "/admin/users/a%2Fb/enroll");
  assert.equal(authRoutes.opaqueEnrollStart, "/auth/opaque/enroll/start");
  assert.equal(authRoutes.opaqueEnrollFinish, "/auth/opaque/enroll/finish");
  const invite = inviteUserRequestSchema.parse({
    username: "bob",
    displayName: " Bob ",
    role: "user",
    temporaryPassword: "dropped, never sent",
  });
  assert.equal("temporaryPassword" in invite, false);
  const enrollment = enrollmentBodySchema.parse({
    data: {
      user: {
        id: "0193a8a4-6f1e-7b7a-9c55-2d1f4e6b8a90",
        username: "bob",
        displayName: "Bob",
        role: "user",
        disabled: false,
        pending: false,
        createdAt: "2026-12-06T18:15:34Z",
        updatedAt: "2026-12-06T18:15:34Z",
      },
      enrollment: "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO",
      expiresAt: "2026-12-09T18:15:34Z",
    },
  });
  assert.equal(enrollment.data.user.pending, false);
  assert.equal(
    opaqueEnrollStartRequestSchema.safeParse({ enrollment: "", registrationRequest: "AQID" })
      .success,
    false
  );
  const start = opaqueEnrollStartBodySchema.parse({
    data: {
      registration: "token",
      registrationResponse: "AQID",
      username: "bob",
      expiresAt: "2026-12-12T18:16:34Z",
    },
  });
  assert.equal(start.data.username, "bob");
  assert.equal(
    opaqueEnrollFinishRequestSchema.safeParse({ registration: "token", registrationRecord: "" })
      .success,
    false
  );
});

test("self-signup requests and answers parse", () => {
  assert.equal(authRoutes.signup, "/auth/signup");
  assert.equal(authRoutes.rejectUser("a b"), "/admin/users/a%20b/reject");
  const body = signupSubmitRequestSchema.parse({ note: "  From accounting  " });
  assert.equal(body.note, "From accounting");
  assert.equal(signupSubmitRequestSchema.safeParse({ note: "x".repeat(1001) }).success, false);
  assert.equal(signupSubmitRequestSchema.safeParse({ email: "nope" }).success, false);
  assert.equal(signupTokenRequestSchema.safeParse({ token: "" }).success, false);
  const user = {
    id: "0193a8a4-6f1e-7b7a-9c55-2d1f4e6b8a90",
    username: "jane",
    displayName: "Jane",
    role: "user",
    disabled: false,
    pending: true,
    createdAt: "2026-12-06T18:15:34Z",
    updatedAt: "2026-12-06T18:15:34Z",
  };
  const review = signupReviewBodySchema.parse({
    data: {
      user,
      verdict: "approve",
      method: "password",
      email: "jane@example.com",
      emailVerified: false,
      requestedAt: "2026-12-06T18:15:34Z",
      expiresAt: "2026-12-13T18:15:34Z",
    },
  });
  assert.equal(review.data.verdict, "approve");
  const decided = signupDecisionBodySchema.parse({ data: { user, verdict: "reject" } });
  assert.equal(decided.data.verdict, "reject");
});

test("a sign-in under the previous OPAQUE setup carries a rekey token", () => {
  assert.equal(authRoutes.opaqueRekeyStart, "/auth/opaque/rekey/start");
  assert.equal(authRoutes.opaqueRekeyFinish, "/auth/opaque/rekey/finish");
  assert.equal(authRoutes.opaqueRecords, "/admin/opaque/records");
  const session = signInBodySchema.parse({
    data: {
      token: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      expiresAt: "2026-12-26T18:15:34.680729334Z",
      user: admin,
      rekey: "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO",
    },
  });
  assert.equal(session.data.rekey, "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO");
  const step = mfaChallengeBodySchema.parse({
    data: {
      status: "mfa_required",
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      factors: ["totp"],
      expiresAt: "2026-12-06T18:20:34.680729334Z",
      rekey: "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO",
    },
  });
  assert.equal(isMfaChallenge(step.data), true);
  assert.equal(step.data.rekey, "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO");
  assert.equal(
    opaqueRekeyStartRequestSchema.safeParse({ rekey: "", registrationRequest: "AQID" }).success,
    false
  );
  assert.equal(
    opaqueRekeyStartRequestSchema.safeParse({ rekey: "token", registrationRequest: "AQID" })
      .success,
    true
  );
  assert.equal(
    opaqueRekeyFinishRequestSchema.safeParse({ registration: "token", registrationRecord: "" })
      .success,
    false
  );
  const during = opaqueRecordsBodySchema.parse({ data: { current: 12, previous: 3 } });
  assert.equal(during.data.previous, 3);
  const after = opaqueRecordsBodySchema.parse({ data: { current: 15 } });
  assert.equal(after.data.previous, undefined);
});
