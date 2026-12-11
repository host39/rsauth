// Zod schemas for the RsAuth HTTP contracts. The Rust structs in `crates/rsauth-contracts/` are
// the source of truth: `make contracts` regenerates the types in `ts/generated/`, and each schema
// below must satisfy its generated type, so drift fails `make type-check`.
//
// The package ships TypeScript sources: applications compile them with their own bundler (see
// `docs/integration.md`). Internal imports use the `#generated/*` subpath import from
// package.json, so they resolve the same way inside this repository and in applications that
// install the package from git. They are type-only, so bundlers never resolve them at run time.
//
// Request schemas repeat the server's input rules and messages for form validation; the server
// stays the authority and answers `400 VALIDATION_ERROR` with the failing `field`. Response
// schemas accept what a newer server may add within the same major version: unknown fields are
// dropped, an unknown role reads as `user`, and an unknown sign-in method is skipped. A field the
// server must send is required: there is no backward compatibility before 1.0.

import { z } from "zod";
import type { ChangeVaultRequest } from "#generated/ChangeVaultRequest";
import type { CreateVaultRequest } from "#generated/CreateVaultRequest";
import type { DisableVaultRequest } from "#generated/DisableVaultRequest";
import type { EmailConfirmRequest } from "#generated/EmailConfirmRequest";
import type { EmailSetupRequest } from "#generated/EmailSetupRequest";
import type { EmailStartRequest } from "#generated/EmailStartRequest";
import type { EmailStartResponse } from "#generated/EmailStartResponse";
import type { EmailVerifyRequest } from "#generated/EmailVerifyRequest";
import type { EnrollmentResponse } from "#generated/EnrollmentResponse";
import type { ErrorResponse } from "#generated/ErrorResponse";
import type { InviteUserRequest } from "#generated/InviteUserRequest";
import type { ListUsersQuery } from "#generated/ListUsersQuery";
import type { MfaChallengeResponse } from "#generated/MfaChallengeResponse";
import type { MfaCodeRequest } from "#generated/MfaCodeRequest";
import type { MfaFactor } from "#generated/MfaFactor";
import type { MfaStatus } from "#generated/MfaStatus";
import type { MfaSummaryResponse } from "#generated/MfaSummaryResponse";
import type { MfaVerifyRequest } from "#generated/MfaVerifyRequest";
import type { MicrosoftSetupRequest } from "#generated/MicrosoftSetupRequest";
import type { OidcProviderResponse } from "#generated/OidcProviderResponse";
import type { OidcSessionRequest } from "#generated/OidcSessionRequest";
import type { OidcSetupRequest } from "#generated/OidcSetupRequest";
import type { OpaqueEnrollFinishRequest } from "#generated/OpaqueEnrollFinishRequest";
import type { OpaqueEnrollStartRequest } from "#generated/OpaqueEnrollStartRequest";
import type { OpaqueEnrollStartResponse } from "#generated/OpaqueEnrollStartResponse";
import type { OpaqueLoginFinishRequest } from "#generated/OpaqueLoginFinishRequest";
import type { OpaqueLoginStartRequest } from "#generated/OpaqueLoginStartRequest";
import type { OpaqueLoginStartResponse } from "#generated/OpaqueLoginStartResponse";
import type { OpaquePasswordFinishRequest } from "#generated/OpaquePasswordFinishRequest";
import type { OpaquePasswordStartRequest } from "#generated/OpaquePasswordStartRequest";
import type { OpaquePasswordStartResponse } from "#generated/OpaquePasswordStartResponse";
import type { OpaqueRecordsResponse } from "#generated/OpaqueRecordsResponse";
import type { OpaqueRegisterFinishRequest } from "#generated/OpaqueRegisterFinishRequest";
import type { OpaqueRegisterStartRequest } from "#generated/OpaqueRegisterStartRequest";
import type { OpaqueRegisterStartResponse } from "#generated/OpaqueRegisterStartResponse";
import type { OpaqueRekeyFinishRequest } from "#generated/OpaqueRekeyFinishRequest";
import type { OpaqueRekeyStartRequest } from "#generated/OpaqueRekeyStartRequest";
import type { PasskeyBeginResponse } from "#generated/PasskeyBeginResponse";
import type { PasskeyFinishRequest } from "#generated/PasskeyFinishRequest";
import type { PasskeyRenameRequest } from "#generated/PasskeyRenameRequest";
import type { PasskeyResponse } from "#generated/PasskeyResponse";
import type { PasswordResetRequest } from "#generated/PasswordResetRequest";
import type { RecoveryCodesResponse } from "#generated/RecoveryCodesResponse";
import type { RotateVaultRequest } from "#generated/RotateVaultRequest";
import type { SessionResponse } from "#generated/SessionResponse";
import type { SetupStatusResponse } from "#generated/SetupStatusResponse";
import type { SignInMethod } from "#generated/SignInMethod";
import type { SignInResponse } from "#generated/SignInResponse";
import type { SignupDecisionResponse } from "#generated/SignupDecisionResponse";
import type { SignupReviewResponse } from "#generated/SignupReviewResponse";
import type { SignupSubmitRequest } from "#generated/SignupSubmitRequest";
import type { Signups } from "#generated/Signups";
import type { SignupTokenRequest } from "#generated/SignupTokenRequest";
import type { SignupVerdict } from "#generated/SignupVerdict";
import type { TotpBeginRequest } from "#generated/TotpBeginRequest";
import type { TotpConfirmRequest } from "#generated/TotpConfirmRequest";
import type { TotpSetupResponse } from "#generated/TotpSetupResponse";
import type { UpdateProfileRequest } from "#generated/UpdateProfileRequest";
import type { UpdateUserRequest } from "#generated/UpdateUserRequest";
import type { UserResponse } from "#generated/UserResponse";
import type { UserRole } from "#generated/UserRole";
import type { VaultKdf } from "#generated/VaultKdf";
import type { VaultNextResponse } from "#generated/VaultNextResponse";
import type { VaultResponse } from "#generated/VaultResponse";
import type { VaultSlotKind } from "#generated/VaultSlotKind";
import type { VaultSlotRequest } from "#generated/VaultSlotRequest";
import type { VaultSlotResponse } from "#generated/VaultSlotResponse";
import type { WebAuthnAuthentication } from "#generated/WebAuthnAuthentication";
import type { WebAuthnBeginRequest } from "#generated/WebAuthnBeginRequest";
import type { WebAuthnCreationOptions } from "#generated/WebAuthnCreationOptions";
import type { WebAuthnRegisterBeginRequest } from "#generated/WebAuthnRegisterBeginRequest";
import type { WebAuthnRegisterRequest } from "#generated/WebAuthnRegisterRequest";
import type { WebAuthnRegistration } from "#generated/WebAuthnRegistration";
import type { WebAuthnRequestOptions } from "#generated/WebAuthnRequestOptions";
import type { WebAuthnStepUpRequest } from "#generated/WebAuthnStepUpRequest";
import type { WebAuthnVerifyRequest } from "#generated/WebAuthnVerifyRequest";

export type { ChangeVaultRequest } from "#generated/ChangeVaultRequest";
export type { CreateVaultRequest } from "#generated/CreateVaultRequest";
export type { DetailsResponse } from "#generated/DetailsResponse";
export type { DisableVaultRequest } from "#generated/DisableVaultRequest";
export type { EmailConfirmRequest } from "#generated/EmailConfirmRequest";
export type { EmailSetupRequest } from "#generated/EmailSetupRequest";
export type { EmailStartRequest } from "#generated/EmailStartRequest";
export type { EmailStartResponse } from "#generated/EmailStartResponse";
export type { EmailVerifyRequest } from "#generated/EmailVerifyRequest";
export type { EnrollmentResponse } from "#generated/EnrollmentResponse";
export type { ErrorResponse } from "#generated/ErrorResponse";
export type { InviteUserRequest } from "#generated/InviteUserRequest";
export type { ListResponse } from "#generated/ListResponse";
export type { ListUsersQuery } from "#generated/ListUsersQuery";
export type { MfaChallengeResponse } from "#generated/MfaChallengeResponse";
export type { MfaCodeRequest } from "#generated/MfaCodeRequest";
export type { MfaFactor } from "#generated/MfaFactor";
export type { MfaStatus } from "#generated/MfaStatus";
export type { MfaSummaryResponse } from "#generated/MfaSummaryResponse";
export type { MfaVerifyRequest } from "#generated/MfaVerifyRequest";
export type { MicrosoftSetupRequest } from "#generated/MicrosoftSetupRequest";
export type { OidcProviderResponse } from "#generated/OidcProviderResponse";
export type { OidcSessionRequest } from "#generated/OidcSessionRequest";
export type { OidcSetupRequest } from "#generated/OidcSetupRequest";
export type { OpaqueEnrollFinishRequest } from "#generated/OpaqueEnrollFinishRequest";
export type { OpaqueEnrollStartRequest } from "#generated/OpaqueEnrollStartRequest";
export type { OpaqueEnrollStartResponse } from "#generated/OpaqueEnrollStartResponse";
export type { OpaqueLoginFinishRequest } from "#generated/OpaqueLoginFinishRequest";
export type { OpaqueLoginStartRequest } from "#generated/OpaqueLoginStartRequest";
export type { OpaqueLoginStartResponse } from "#generated/OpaqueLoginStartResponse";
export type { OpaquePasswordFinishRequest } from "#generated/OpaquePasswordFinishRequest";
export type { OpaquePasswordStartRequest } from "#generated/OpaquePasswordStartRequest";
export type { OpaquePasswordStartResponse } from "#generated/OpaquePasswordStartResponse";
export type { OpaqueRecordsResponse } from "#generated/OpaqueRecordsResponse";
export type { OpaqueRegisterFinishRequest } from "#generated/OpaqueRegisterFinishRequest";
export type { OpaqueRegisterStartRequest } from "#generated/OpaqueRegisterStartRequest";
export type { OpaqueRegisterStartResponse } from "#generated/OpaqueRegisterStartResponse";
export type { OpaqueRekeyFinishRequest } from "#generated/OpaqueRekeyFinishRequest";
export type { OpaqueRekeyStartRequest } from "#generated/OpaqueRekeyStartRequest";
export type { PasskeyBeginResponse } from "#generated/PasskeyBeginResponse";
export type { PasskeyFinishRequest } from "#generated/PasskeyFinishRequest";
export type { PasskeyRenameRequest } from "#generated/PasskeyRenameRequest";
export type { PasskeyResponse } from "#generated/PasskeyResponse";
export type { PasswordResetRequest } from "#generated/PasswordResetRequest";
export type { RecoveryCodesResponse } from "#generated/RecoveryCodesResponse";
export type { RotateVaultRequest } from "#generated/RotateVaultRequest";
export type { SessionResponse } from "#generated/SessionResponse";
export type { SetupStatusResponse } from "#generated/SetupStatusResponse";
export type { SignInMethod } from "#generated/SignInMethod";
export type { SignInResponse } from "#generated/SignInResponse";
export type { SignupDecisionResponse } from "#generated/SignupDecisionResponse";
export type { SignupReviewResponse } from "#generated/SignupReviewResponse";
export type { SignupSubmitRequest } from "#generated/SignupSubmitRequest";
export type { Signups } from "#generated/Signups";
export type { SignupTokenRequest } from "#generated/SignupTokenRequest";
export type { SignupVerdict } from "#generated/SignupVerdict";
export type { TotpBeginRequest } from "#generated/TotpBeginRequest";
export type { TotpConfirmRequest } from "#generated/TotpConfirmRequest";
export type { TotpSetupResponse } from "#generated/TotpSetupResponse";
export type { UpdateProfileRequest } from "#generated/UpdateProfileRequest";
export type { UpdateUserRequest } from "#generated/UpdateUserRequest";
export type { UserResponse } from "#generated/UserResponse";
export type { UserRole } from "#generated/UserRole";
export type { VaultKdf } from "#generated/VaultKdf";
export type { VaultNextResponse } from "#generated/VaultNextResponse";
export type { VaultResponse } from "#generated/VaultResponse";
export type { VaultSlotKind } from "#generated/VaultSlotKind";
export type { VaultSlotRequest } from "#generated/VaultSlotRequest";
export type { VaultSlotResponse } from "#generated/VaultSlotResponse";
export type { WebAuthnAssertionResponse } from "#generated/WebAuthnAssertionResponse";
export type { WebAuthnAttestationResponse } from "#generated/WebAuthnAttestationResponse";
export type { WebAuthnAuthentication } from "#generated/WebAuthnAuthentication";
export type { WebAuthnAuthenticatorSelection } from "#generated/WebAuthnAuthenticatorSelection";
export type { WebAuthnBeginRequest } from "#generated/WebAuthnBeginRequest";
export type { WebAuthnCreationExtensions } from "#generated/WebAuthnCreationExtensions";
export type { WebAuthnCreationOptions } from "#generated/WebAuthnCreationOptions";
export type { WebAuthnCredentialDescriptor } from "#generated/WebAuthnCredentialDescriptor";
export type { WebAuthnCredentialParameters } from "#generated/WebAuthnCredentialParameters";
export type { WebAuthnCredentialProperties } from "#generated/WebAuthnCredentialProperties";
export type { WebAuthnExtensionResults } from "#generated/WebAuthnExtensionResults";
export type { WebAuthnPrfOutputs } from "#generated/WebAuthnPrfOutputs";
export type { WebAuthnRegisterBeginRequest } from "#generated/WebAuthnRegisterBeginRequest";
export type { WebAuthnRegisterRequest } from "#generated/WebAuthnRegisterRequest";
export type { WebAuthnRegistration } from "#generated/WebAuthnRegistration";
export type { WebAuthnRelyingParty } from "#generated/WebAuthnRelyingParty";
export type { WebAuthnRequestOptions } from "#generated/WebAuthnRequestOptions";
export type { WebAuthnStepUpRequest } from "#generated/WebAuthnStepUpRequest";
export type { WebAuthnUser } from "#generated/WebAuthnUser";
export type { WebAuthnVerifyRequest } from "#generated/WebAuthnVerifyRequest";

/** Request header whose value error bodies echo as `requestId`. */
export const REQUEST_ID_HEADER = "X-Request-Id";

/**
 * Routes relative to where the application mounts the auth router (for example `/api`). Only the
 * routes of the server's enabled sign-in methods exist (see `SetupStatusResponse.methods`), the
 * `mfa*`, `totp*`, and `recoveryCodes` routes only while the server turns on two-factor
 * authentication, the `webauthn*` routes only while it also turns on security keys
 * (`MfaSummaryResponse.factors` may then list `webauthn`). Passwords use OPAQUE only: the
 * `opaque*`, `inviteUser`, `enrollUser`, and `opaqueRecords` routes exist while the server enables
 * `password`.
 * `passkeyBegin` and `passkeyFinish` exist while it enables `passkey` (sign-in passkeys register
 * through `webauthnRegisterBegin` with `passkey: true`), and `resetUserMfa` while
 * `AUTH_MFA_ADMIN_RESET` is on.
 */
export const authRoutes = {
  setup: "/auth/setup",
  logout: "/auth/logout",
  me: "/auth/me",
  passwordForgot: "/auth/password/forgot",
  passwordReset: "/auth/password/reset",
  signup: "/auth/signup",
  signupReview: "/auth/signup/review",
  signupDecide: "/auth/signup/decide",
  sessions: "/auth/sessions",
  session: (id: string) => `/auth/sessions/${encodeURIComponent(id)}`,
  revokeOtherSessions: "/auth/sessions/revoke-others",
  users: "/admin/users",
  user: (id: string) => `/admin/users/${encodeURIComponent(id)}`,
  unlockUser: (id: string) => `/admin/users/${encodeURIComponent(id)}/unlock`,
  approveUser: (id: string) => `/admin/users/${encodeURIComponent(id)}/approve`,
  rejectUser: (id: string) => `/admin/users/${encodeURIComponent(id)}/reject`,
  inviteUser: "/admin/users/invite",
  enrollUser: (id: string) => `/admin/users/${encodeURIComponent(id)}/enroll`,
  resetUserMfa: (id: string) => `/admin/users/${encodeURIComponent(id)}/mfa`,
  opaqueRecords: "/admin/opaque/records",
  microsoftSetup: "/auth/microsoft/setup",
  oidcSession: "/auth/oidc/session",
  oidcSetup: "/auth/oidc/setup",
  emailStart: "/auth/email/start",
  emailVerify: "/auth/email/verify",
  emailChange: "/auth/email/change",
  emailConfirm: "/auth/email/confirm",
  emailSetup: "/auth/email/setup",
  vault: "/auth/vault",
  rotateVault: "/auth/vault/rotate",
  vaultNext: "/auth/vault/next",
  disableVault: "/auth/vault/disable",
  vaultSlotUsed: (id: string) => `/auth/vault/slots/${encodeURIComponent(id)}/used`,
  mfaVerify: "/auth/mfa/verify",
  mfaStepUp: "/auth/mfa/step-up",
  totpBegin: "/auth/mfa/totp/begin",
  totpConfirm: "/auth/mfa/totp/confirm",
  totp: "/auth/mfa/totp",
  recoveryCodes: "/auth/mfa/recovery-codes",
  webauthnBegin: "/auth/mfa/webauthn/begin",
  webauthnFinish: "/auth/mfa/webauthn/finish",
  webauthnStepUpBegin: "/auth/mfa/step-up/webauthn/begin",
  webauthnStepUpFinish: "/auth/mfa/step-up/webauthn/finish",
  webauthnRegisterBegin: "/auth/mfa/webauthn/register/begin",
  webauthnRegisterFinish: "/auth/mfa/webauthn/register/finish",
  passkeys: "/auth/mfa/webauthn",
  passkey: (id: string) => `/auth/mfa/webauthn/${encodeURIComponent(id)}`,
  passkeyBegin: "/auth/passkey/begin",
  passkeyFinish: "/auth/passkey/finish",
  opaqueLoginStart: "/auth/opaque/login/start",
  opaqueLoginFinish: "/auth/opaque/login/finish",
  opaqueRegisterStart: "/auth/opaque/register/start",
  opaqueRegisterFinish: "/auth/opaque/register/finish",
  opaquePasswordStart: "/auth/opaque/password/start",
  opaquePasswordFinish: "/auth/opaque/password/finish",
  opaqueEnrollStart: "/auth/opaque/enroll/start",
  opaqueEnrollFinish: "/auth/opaque/enroll/finish",
  opaqueRekeyStart: "/auth/opaque/rekey/start",
  opaqueRekeyFinish: "/auth/opaque/rekey/finish",
} as const;

/** Error codes the auth routes answer with. New codes may appear; handle unknown ones generically. */
export const AUTH_ERROR_CODES = [
  "INVALID_CREDENTIALS",
  "UNAUTHORIZED",
  "FORBIDDEN",
  "VALIDATION_ERROR",
  "ENTITY_NOT_FOUND",
  "USERNAME_TAKEN",
  "SETUP_REQUIRED",
  "REGISTRATION_CLOSED",
  "LAST_ADMINISTRATOR",
  "USER_IN_USE",
  "RATE_LIMITED",
  "ACCOUNT_LOCKED",
  "ACCOUNT_PENDING",
  "METHOD_DISABLED",
  "INVALID_CODE",
  "EMAIL_TAKEN",
  "REAUTH_REQUIRED",
  "VAULT_EXISTS",
  "VAULT_MISSING",
  "VAULT_CONFLICT",
  "PROOF_INVALID",
  "LAST_SLOT",
  "MFA_REQUIRED",
  "MFA_ENROLLMENT_REQUIRED",
  "MFA_LOCKED",
  "STEP_UP_REQUIRED",
  "LAST_FACTOR",
  "FACTOR_EXISTS",
  "PASSKEY_REJECTED",
  "INTERNAL_ERROR",
  "PAYLOAD_TOO_LARGE",
  "UNSUPPORTED_MEDIA_TYPE",
] as const;

/** A code from {@link AUTH_ERROR_CODES}. `ErrorResponse.code` stays a `string`, since codes may grow. */
export type AuthErrorCode = (typeof AUTH_ERROR_CODES)[number];

/** Every role, from highest to lowest. */
export const USER_ROLES = [
  "administrator",
  "manager",
  "user",
] as const satisfies readonly UserRole[];

/** Every sign-in method a server may enable. */
export const SIGN_IN_METHODS = [
  "password",
  "microsoft",
  "oidc",
  "email",
  "passkey",
] as const satisfies readonly SignInMethod[];

/** Who may create an account themselves (`AUTH_REGISTRATION`). */
export const SIGNUPS = ["off", "pending", "open"] as const satisfies readonly Signups[];

/** Every kind of second factor this release knows. */
export const MFA_FACTORS = [
  "totp",
  "webauthn",
  "recovery_code",
] as const satisfies readonly MfaFactor[];

/** Position in {@link USER_ROLES} (0 is the highest), or -1 for a value that is not a known role. */
function rank(role: unknown): number {
  return USER_ROLES.indexOf(role as UserRole);
}

/**
 * Whether `role` is `minimum` or higher (`administrator > manager > user`), like the server's
 * `Principal::has_role`. For showing or hiding UI only: the server checks every request.
 *
 * Fails closed: a role it does not know (from a newer server, or a value that skipped the
 * response schemas) reads as `user`, the lowest, and a `minimum` it does not know is never met.
 */
export function hasRole(role: UserRole, minimum: UserRole): boolean {
  const needed = rank(minimum);
  if (needed === -1) return false;
  const held = rank(role);
  return (held === -1 ? USER_ROLES.length - 1 : held) <= needed;
}

/**
 * Seconds to wait before retrying, from `details.retryAfterSecs` of a `429` body
 * (`RATE_LIMITED`, `ACCOUNT_LOCKED`, or `MFA_LOCKED`). Browsers cannot read `Retry-After` across
 * origins unless the server exposes it, so the body repeats it.
 */
export function retryAfterSecs(error: ErrorResponse): number | undefined {
  const { retryAfterSecs: value } = error.details ?? {};
  return typeof value === "number" && value >= 0 ? value : undefined;
}

const utf8 = new TextEncoder();
const control = /\p{Cc}/u;

/** Length in UTF-8 bytes, as the server measures passwords. */
function bytes(value: string): number {
  return utf8.encode(value).length;
}

/** Length in Unicode code points, as the server counts characters. */
function chars(value: string): number {
  return Array.from(value).length;
}

const timestamp = z.iso.datetime({ offset: true });

/** 3 to 32 letters, digits, or underscores; surrounding whitespace is ignored. */
const username = z
  .string()
  .trim()
  .refine(
    (value) => chars(value) >= 3 && chars(value) <= 32,
    "Username must be 3 to 32 characters long."
  )
  .regex(/^[A-Za-z0-9_]*$/, "Username may contain only letters, digits, and underscores.");

/** 1 to 80 characters after trimming, without control characters. */
const displayName = z
  .string()
  .trim()
  .min(1, "Display name is required.")
  .refine((value) => chars(value) <= 80, "Display name must be at most 80 characters long.")
  .refine((value) => !control.test(value), "Display name must not contain control characters.");

/**
 * A new password: 12 to 256 UTF-8 bytes. The server never sees the password under OPAQUE, so
 * check it with this schema before a registration, enrollment, or password change starts.
 */
export const newPasswordSchema = z
  .string()
  .refine((value) => bytes(value) >= 12, "Password must be at least 12 characters long.")
  .refine((value) => bytes(value) <= 256, "Password must be at most 256 bytes long.");

export const errorResponseSchema = z.object({
  error: z.string(),
  code: z.string().optional(),
  field: z.string().optional(),
  details: z.record(z.string(), z.json()).optional(),
  requestId: z.string().optional(),
}) satisfies z.ZodType<ErrorResponse>;

/** `{ items, total }` list envelope around `item`. */
export function listResponseSchema<T extends z.ZodType>(item: T) {
  return z.object({
    items: z.array(item),
    total: z.number().int().nonnegative(),
  });
}

/** `{ data }` details envelope around `data`. */
export function detailsResponseSchema<T extends z.ZodType>(data: T) {
  return z.object({ data });
}

/** A known role, for requests and forms. */
export const userRoleSchema = z.enum(USER_ROLES) satisfies z.ZodType<UserRole>;

/** A role in a response: a role added by a newer server reads as the lowest role, `user`. */
const responseRole = z
  .string()
  .transform((value): UserRole => userRoleSchema.safeParse(value).data ?? "user");

/** A known kind of second factor. */
export const mfaFactorSchema = z.enum(MFA_FACTORS) satisfies z.ZodType<MfaFactor>;

/** Factor kinds in a response: a kind added by a newer server is skipped. */
const responseFactors = z
  .array(z.string())
  .transform((values): MfaFactor[] =>
    values.flatMap((value) => mfaFactorSchema.safeParse(value).data ?? [])
  );

export const mfaSummaryResponseSchema = z.object({
  factors: responseFactors,
  recoveryCodes: z.number().int().nonnegative(),
  required: z.boolean(),
}) satisfies z.ZodType<MfaSummaryResponse>;

export const userResponseSchema = z.object({
  id: z.uuid(),
  username: z.string(),
  displayName: z.string(),
  role: responseRole,
  disabled: z.boolean(),
  /** Waits for approval. */
  pending: z.boolean(),
  lockedUntil: timestamp.optional(),
  /** The verified email address, which email sign-in accepts. */
  email: z.string().optional(),
  createdAt: timestamp,
  updatedAt: timestamp,
  /** The caller's two-factor state, in `GET /auth/me` while two-factor authentication is on. */
  mfa: mfaSummaryResponseSchema.optional(),
}) satisfies z.ZodType<UserResponse>;

/** A known sign-in method. */
export const signInMethodSchema = z.enum(SIGN_IN_METHODS) satisfies z.ZodType<SignInMethod>;

/** Who may create an account themselves. */
export const signupsSchema = z.enum(SIGNUPS) satisfies z.ZodType<Signups>;

export const oidcProviderResponseSchema = z.object({
  name: z.string(),
  issuer: z.string(),
  clientId: z.string(),
}) satisfies z.ZodType<OidcProviderResponse>;

export const setupStatusResponseSchema = z.object({
  needsSetup: z.boolean(),
  /** Who may sign up with a password: nobody, anyone pending approval, or anyone. */
  registration: signupsSchema,
  /** Unknown methods (from a newer server) are skipped. */
  methods: z
    .array(z.string())
    .transform((values): SignInMethod[] =>
      values.flatMap((value) => signInMethodSchema.safeParse(value).data ?? [])
    ),
  /** The OpenID Connect provider, while the server enables `oidc`. */
  oidc: oidcProviderResponseSchema.optional(),
  /** Password recovery by email is on (`/auth/password/forgot` and `/reset`). */
  passwordRecovery: z.boolean(),
}) satisfies z.ZodType<SetupStatusResponse>;

export const microsoftSetupRequestSchema = z.object({
  setupToken: z.string().min(1),
}) satisfies z.ZodType<MicrosoftSetupRequest>;

/** `POST /auth/oidc/session`: the ID token from the provider and the nonce the client sent. */
export const oidcSessionRequestSchema = z.object({
  idToken: z
    .string()
    .min(1)
    .max(16 * 1024),
  nonce: z.string().min(1).max(512),
}) satisfies z.ZodType<OidcSessionRequest>;

export const oidcSetupRequestSchema = z.object({
  setupToken: z.string().min(1),
}) satisfies z.ZodType<OidcSetupRequest>;

/** An email address as the server accepts it: ASCII, at most 254 characters. */
const emailAddress = z
  .string()
  .trim()
  .max(254)
  .regex(/^[\x21-\x7e]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/, "Enter a valid email address.");

/** `POST /auth/email/start` and `POST /auth/email/change`: the address to mail a code to. */
export const emailStartRequestSchema = z.object({
  email: emailAddress,
}) satisfies z.ZodType<EmailStartRequest>;

/** The `202` answer of a start: the same for every address. */
export const emailStartResponseSchema = z.object({
  expiresInSecs: z.number().int().nonnegative(),
}) satisfies z.ZodType<EmailStartResponse>;

/**
 * `POST /auth/email/verify`: the address and the mailed code, or the token of the link (never
 * both). The link's page reads `token` from its query and POSTs it when the person presses a
 * button, never on load.
 */
export const emailVerifyRequestSchema = z.union([
  z.object({
    email: emailAddress,
    code: z.string().min(1).max(32),
    token: z.undefined().optional(),
  }),
  z.object({
    email: z.undefined().optional(),
    code: z.undefined().optional(),
    token: z.string().min(1).max(128),
  }),
]) satisfies z.ZodType<EmailVerifyRequest>;

/**
 * `POST /auth/password/reset`: the address and code from the recovery mail, or the token from its
 * link. The answer is an enrollment: register the new password with `/auth/opaque/enroll/*`.
 */
export const passwordResetRequestSchema = z.union([
  z.object({
    email: emailAddress,
    code: z.string().min(1).max(32),
    token: z.undefined().optional(),
  }),
  z.object({
    email: z.undefined().optional(),
    code: z.undefined().optional(),
    token: z.string().min(1).max(128),
  }),
]) satisfies z.ZodType<PasswordResetRequest>;

/** `POST /auth/signup`: what a pending account tells the administrators. */
export const signupSubmitRequestSchema = z.object({
  email: emailAddress.optional(),
  note: z.string().trim().max(1000).optional(),
}) satisfies z.ZodType<SignupSubmitRequest>;

/** `POST /auth/signup/review` and `/decide`: the token from an approval link. */
export const signupTokenRequestSchema = z.object({
  token: z.string().min(1).max(256),
}) satisfies z.ZodType<SignupTokenRequest>;

/** What an approval link decides. */
export const signupVerdictSchema = z.enum(["approve", "reject"]) satisfies z.ZodType<SignupVerdict>;

/** `POST /auth/email/confirm`: the code mailed to the caller's new address. */
export const emailConfirmRequestSchema = z.object({
  code: z.string().min(1).max(32),
}) satisfies z.ZodType<EmailConfirmRequest>;

export const emailSetupRequestSchema = z.object({
  setupToken: z.string().min(1),
}) satisfies z.ZodType<EmailSetupRequest>;

/**
 * A new session. `rekey` comes only from `POST /auth/opaque/login/finish` while the account's
 * password record was made under the server's previous OPAQUE setup: register the same password
 * again with `authRoutes.opaqueRekeyStart` and `opaqueRekeyFinish`, then wrap a vault password
 * slot again with the new export key.
 */
export const signInResponseSchema = z.object({
  token: z.string(),
  expiresAt: timestamp,
  user: userResponseSchema,
  rekey: z.string().optional(),
}) satisfies z.ZodType<SignInResponse>;

/** Which second step a sign-in needs. */
export const mfaStatusSchema = z.enum([
  "mfa_required",
  "mfa_enrollment_required",
]) satisfies z.ZodType<MfaStatus>;

/**
 * The `202` answer of `POST /auth/opaque/login/finish` and `POST /auth/email/verify` while the
 * account needs a second step: no session yet. `mfa_required` continues with `POST /auth/mfa/verify`;
 * `mfa_enrollment_required` with `POST /auth/mfa/totp/begin` and `POST /auth/mfa/totp/confirm`.
 */
export const mfaChallengeResponseSchema = z.object({
  status: mfaStatusSchema,
  challenge: z.string(),
  factors: responseFactors,
  expiresAt: timestamp,
  rekey: z.string().optional(),
}) satisfies z.ZodType<MfaChallengeResponse>;

/**
 * Whether the `data` of a `POST /auth/opaque/login/finish` or `POST /auth/email/verify` answer is a
 * second step (`202`, no session yet) rather than a session (`200`). The HTTP status tells the same;
 * this narrows the type where only the body is at hand.
 */
export function isMfaChallenge(
  data: SignInResponse | MfaChallengeResponse
): data is MfaChallengeResponse {
  return "challenge" in data && "status" in data && !("token" in data);
}

/** The challenge of a second step, as the server accepts it. */
const challenge = z.string().min(1).max(128);

/** A six-digit authenticator code or a recovery code, as typed. */
const factorCode = z.string().trim().min(1, "Enter a code.").max(32);

/** base64url without padding. */
const base64url = z.string().regex(/^[A-Za-z0-9_-]*$/, "Must be base64url without padding.");

/** A non-empty base64url value, such as a credential id or a signature. */
const binary = base64url.min(1);

/**
 * An OPAQUE message (base64url without padding), as `@serenity-kit/opaque` writes it. The server
 * checks the bytes; this only checks the encoding.
 */
const opaqueMessage = binary.max(4096);

/** The token of an OPAQUE start, sent back with its finish. */
const opaqueToken = z.string().min(1).max(128);

/** `POST /auth/opaque/login/start`: `startLoginRequest` of `client.startLogin`. */
export const opaqueLoginStartRequestSchema = z.object({
  username: z.string().min(1),
  credentialRequest: opaqueMessage,
}) satisfies z.ZodType<OpaqueLoginStartRequest>;

/** The answer to a sign-in start: pass `credentialResponse` to `client.finishLogin`. */
export const opaqueLoginStartResponseSchema = z.object({
  login: z.string(),
  credentialResponse: z.string(),
  expiresAt: timestamp,
}) satisfies z.ZodType<OpaqueLoginStartResponse>;

/** `POST /auth/opaque/login/finish`: `finishLoginRequest` of `client.finishLogin`. */
export const opaqueLoginFinishRequestSchema = z.object({
  login: opaqueToken,
  credentialFinalization: opaqueMessage,
}) satisfies z.ZodType<OpaqueLoginFinishRequest>;

/** `POST /auth/opaque/register/start`: `registrationRequest` of `client.startRegistration`. */
export const opaqueRegisterStartRequestSchema = z.object({
  username,
  registrationRequest: opaqueMessage,
}) satisfies z.ZodType<OpaqueRegisterStartRequest>;

/**
 * The answer to a registration start: pass `registrationResponse` to
 * `client.finishRegistration`.
 */
export const opaqueRegisterStartResponseSchema = z.object({
  registration: z.string(),
  registrationResponse: z.string(),
  expiresAt: timestamp,
}) satisfies z.ZodType<OpaqueRegisterStartResponse>;

/**
 * `POST /auth/opaque/register/finish`: `registrationRecord` of `client.finishRegistration`. The
 * server never sees the password, so check it with `newPasswordSchema` before starting.
 */
export const opaqueRegisterFinishRequestSchema = z.object({
  registration: opaqueToken,
  displayName,
  setupToken: z.string().min(1).optional(),
  registrationRecord: opaqueMessage,
}) satisfies z.ZodType<OpaqueRegisterFinishRequest>;

/** `POST /auth/opaque/password/start`: a login with the current password and a registration of the new one. */
export const opaquePasswordStartRequestSchema = z.object({
  credentialRequest: opaqueMessage,
  registrationRequest: opaqueMessage,
}) satisfies z.ZodType<OpaquePasswordStartRequest>;

/** The answer to a password change start. */
export const opaquePasswordStartResponseSchema = z.object({
  change: z.string(),
  credentialResponse: z.string(),
  registrationResponse: z.string(),
  expiresAt: timestamp,
}) satisfies z.ZodType<OpaquePasswordStartResponse>;

/** `POST /auth/opaque/password/finish` */
export const opaquePasswordFinishRequestSchema = z.object({
  change: opaqueToken,
  credentialFinalization: opaqueMessage,
  registrationRecord: opaqueMessage,
}) satisfies z.ZodType<OpaquePasswordFinishRequest>;

/**
 * `POST /auth/opaque/enroll/start`: the enrollment an administrator handed out (for example from
 * the fragment of the link) and `registrationRequest` of `client.startRegistration`.
 */
export const opaqueEnrollStartRequestSchema = z.object({
  enrollment: opaqueToken,
  registrationRequest: opaqueMessage,
}) satisfies z.ZodType<OpaqueEnrollStartRequest>;

/**
 * The answer to an enrollment start: pass `registrationResponse` to `client.finishRegistration`;
 * `username` is the account's, to show and to sign in with afterwards.
 */
export const opaqueEnrollStartResponseSchema = z.object({
  registration: z.string(),
  registrationResponse: z.string(),
  username: z.string(),
  expiresAt: timestamp,
}) satisfies z.ZodType<OpaqueEnrollStartResponse>;

/**
 * `POST /auth/opaque/enroll/finish`: `registrationRecord` of `client.finishRegistration`. No
 * session follows: sign in with the new password. Check the password with `newPasswordSchema`
 * before starting, since the server never sees it.
 */
export const opaqueEnrollFinishRequestSchema = z.object({
  registration: opaqueToken,
  registrationRecord: opaqueMessage,
}) satisfies z.ZodType<OpaqueEnrollFinishRequest>;

/**
 * `POST /auth/opaque/rekey/start` (signed in with the session of the sign-in that answered
 * `rekey`): `registrationRequest` of `client.startRegistration` with the same password. The
 * answer parses with `opaqueRegisterStartBodySchema`.
 */
export const opaqueRekeyStartRequestSchema = z.object({
  rekey: opaqueToken,
  registrationRequest: opaqueMessage,
}) satisfies z.ZodType<OpaqueRekeyStartRequest>;

/**
 * `POST /auth/opaque/rekey/finish`: `registrationRecord` of `client.finishRegistration`. Its
 * `exportKey` replaces the one of the sign-in: wrap a vault password slot again with it.
 */
export const opaqueRekeyFinishRequestSchema = z.object({
  registration: opaqueToken,
  registrationRecord: opaqueMessage,
}) satisfies z.ZodType<OpaqueRekeyFinishRequest>;

/** The only WebAuthn credential type. */
const publicKey = z.literal("public-key");

/**
 * WebAuthn's requirement levels (`ResidentKeyRequirement`, `UserVerificationRequirement`), so
 * the options type-check against `PublicKeyCredential.parseCreationOptionsFromJSON`.
 */
const requirement = z.enum(["discouraged", "preferred", "required"]);

/** `AttestationConveyancePreference`; RsAuth always asks for `none`. */
const attestationPreference = z.enum(["none", "indirect", "direct", "enterprise"]);

/**
 * `AuthenticatorAttachment` of a browser's credential. An unknown value is dropped instead of
 * refusing the credential, since the server does not read it.
 */
const authenticatorAttachment = z.enum(["platform", "cross-platform"]).optional().catch(undefined);

/**
 * Extension outputs the server reads; a browser's other outputs are dropped. PRF `results` are a
 * vault slot's secret (ADR-012) and fail, as on the server: send `splitCredential(credential).body`
 * from `@rsauth/vault`, never a credential that still carries them. `prf.enabled` alone is fine.
 */
const webauthnExtensionResults = z.object({
  credProps: z.object({ rk: z.boolean().optional() }).optional(),
  prf: z
    .object({
      enabled: z.boolean().optional(),
      results: z.never({ error: "Must not carry PRF results: they are a vault secret." }).nullish(),
    })
    .optional(),
});

/** Whether a credential's `id` repeats its `rawId`, as browsers write them. */
function sameId(credential: { id: string; rawId: string }): boolean {
  return credential.id === credential.rawId;
}

/**
 * A security key's assertion, as `credential.toJSON()` returns it after
 * `navigator.credentials.get` (WebAuthn Level 3 `AuthenticationResponseJSON`).
 */
export const webauthnAuthenticationSchema = z
  .object({
    id: binary,
    rawId: binary,
    type: publicKey,
    response: z.object({
      clientDataJSON: binary,
      authenticatorData: binary,
      signature: binary,
      userHandle: base64url.nullish().transform((value) => value ?? undefined),
    }),
    authenticatorAttachment,
    clientExtensionResults: webauthnExtensionResults.optional(),
  })
  .refine(sameId, {
    message: "Must equal rawId.",
    path: ["id"],
  }) satisfies z.ZodType<WebAuthnAuthentication>;

/**
 * A new credential, as `credential.toJSON()` returns it after `navigator.credentials.create`
 * (WebAuthn Level 3 `RegistrationResponseJSON`).
 */
export const webauthnRegistrationSchema = z
  .object({
    id: binary,
    rawId: binary,
    type: publicKey,
    response: z.object({
      clientDataJSON: binary,
      attestationObject: binary,
      transports: z.array(z.string()).optional(),
      authenticatorData: base64url.optional(),
      publicKey: base64url.optional(),
      publicKeyAlgorithm: z.number().int().optional(),
    }),
    authenticatorAttachment,
    clientExtensionResults: webauthnExtensionResults.optional(),
  })
  .refine(sameId, {
    message: "Must equal rawId.",
    path: ["id"],
  }) satisfies z.ZodType<WebAuthnRegistration>;

/** `POST /auth/mfa/verify` */
export const mfaVerifyRequestSchema = z.object({
  challenge,
  code: factorCode,
}) satisfies z.ZodType<MfaVerifyRequest>;

/**
 * `POST /auth/mfa/step-up`, `DELETE /auth/mfa/totp`, `POST` and `DELETE /auth/mfa/recovery-codes`,
 * and `DELETE /auth/mfa/webauthn/{id}`: exactly one of a code and a security key's assertion.
 */
export const mfaCodeRequestSchema = z
  .object({
    code: factorCode.optional(),
    credential: webauthnAuthenticationSchema.optional(),
  })
  .refine((body) => (body.code === undefined) !== (body.credential === undefined), {
    message: "Enter a code or use a security key.",
    path: ["code"],
  }) satisfies z.ZodType<MfaCodeRequest>;

/** `POST /auth/mfa/totp/begin`: signed in, or with the challenge of an enrollment step. */
export const totpBeginRequestSchema = z.object({
  challenge: challenge.optional(),
}) satisfies z.ZodType<TotpBeginRequest>;

/** `POST /auth/mfa/totp/confirm`: signed in, or with the challenge of an enrollment step. */
export const totpConfirmRequestSchema = z.object({
  code: factorCode,
  challenge: challenge.optional(),
}) satisfies z.ZodType<TotpConfirmRequest>;

/** `POST /auth/mfa/webauthn/begin`: the challenge of a sign-in that answered `mfa_required`. */
export const webauthnBeginRequestSchema = z.object({
  challenge,
}) satisfies z.ZodType<WebAuthnBeginRequest>;

/** `POST /auth/mfa/webauthn/finish` */
export const webauthnVerifyRequestSchema = z.object({
  challenge,
  credential: webauthnAuthenticationSchema,
}) satisfies z.ZodType<WebAuthnVerifyRequest>;

/** `POST /auth/mfa/step-up/webauthn/finish` */
export const webauthnStepUpRequestSchema = z.object({
  credential: webauthnAuthenticationSchema,
}) satisfies z.ZodType<WebAuthnStepUpRequest>;

/** `POST /auth/mfa/webauthn/register/begin`: signed in, or with an enrollment challenge. */
export const webauthnRegisterBeginRequestSchema = z.object({
  challenge: challenge.optional(),
  /** `true` registers a sign-in passkey (signed in only, while `passkey` is enabled). */
  passkey: z.boolean().optional(),
}) satisfies z.ZodType<WebAuthnRegisterBeginRequest>;

/** A security key's label, as the server accepts it. */
const passkeyLabel = z
  .string()
  .trim()
  .min(1, "Enter a name.")
  .max(64, "Use at most 64 characters.");

/** `POST /auth/mfa/webauthn/register/finish`: signed in, or with an enrollment challenge. */
export const webauthnRegisterRequestSchema = z.object({
  credential: webauthnRegistrationSchema,
  label: passkeyLabel.optional(),
  challenge: challenge.optional(),
  passkey: z.boolean().optional(),
}) satisfies z.ZodType<WebAuthnRegisterRequest>;

/** `PATCH /auth/mfa/webauthn/{id}` */
export const passkeyRenameRequestSchema = z.object({
  label: passkeyLabel,
}) satisfies z.ZodType<PasskeyRenameRequest>;

/** A credential to allow or exclude. */
const webauthnDescriptor = z.object({
  type: publicKey,
  id: z.string(),
  transports: z.array(z.string()).optional(),
});

/**
 * Options for `navigator.credentials.create` (WebAuthn Level 3
 * `PublicKeyCredentialCreationOptionsJSON`): pass them to
 * `PublicKeyCredential.parseCreationOptionsFromJSON`.
 */
export const webauthnCreationOptionsSchema = z.object({
  rp: z.object({ id: z.string(), name: z.string() }),
  user: z.object({ id: z.string(), name: z.string(), displayName: z.string() }),
  challenge: z.string(),
  pubKeyCredParams: z.array(z.object({ type: publicKey, alg: z.number().int() })),
  timeout: z.number().int().nonnegative(),
  excludeCredentials: z.array(webauthnDescriptor),
  authenticatorSelection: z.object({
    residentKey: requirement,
    requireResidentKey: z.boolean(),
    userVerification: requirement,
  }),
  attestation: attestationPreference,
  extensions: z.object({ credProps: z.boolean() }),
}) satisfies z.ZodType<WebAuthnCreationOptions>;

/**
 * Options for `navigator.credentials.get` (WebAuthn Level 3
 * `PublicKeyCredentialRequestOptionsJSON`): pass them to
 * `PublicKeyCredential.parseRequestOptionsFromJSON`.
 */
export const webauthnRequestOptionsSchema = z.object({
  challenge: z.string(),
  timeout: z.number().int().nonnegative(),
  rpId: z.string(),
  allowCredentials: z.array(webauthnDescriptor),
  userVerification: requirement,
}) satisfies z.ZodType<WebAuthnRequestOptions>;

/** One of the caller's security keys. */
export const passkeyResponseSchema = z.object({
  id: z.uuid(),
  credentialId: z.string(),
  label: z.string(),
  transports: z.array(z.string()),
  backupEligible: z.boolean(),
  backupState: z.boolean(),
  discoverable: z.boolean().optional(),
  signIn: z.boolean(),
  createdAt: timestamp,
  lastUsedAt: timestamp.optional(),
}) satisfies z.ZodType<PasskeyResponse>;

/**
 * `POST /auth/passkey/begin`: the ceremony's token and the options for
 * `navigator.credentials.get` (no `allowCredentials`; `mediation: "conditional"` works).
 */
export const passkeyBeginResponseSchema = z.object({
  token: z.string(),
  options: webauthnRequestOptionsSchema,
  expiresAt: timestamp,
}) satisfies z.ZodType<PasskeyBeginResponse>;

/** `POST /auth/passkey/finish`: the token and the passkey's assertion, without PRF results. */
export const passkeyFinishRequestSchema = z.object({
  token: z.string().min(1),
  credential: webauthnAuthenticationSchema,
}) satisfies z.ZodType<PasskeyFinishRequest>;

/** A new authenticator secret, shown once. */
export const totpSetupResponseSchema = z.object({
  secret: z.string(),
  uri: z.string(),
}) satisfies z.ZodType<TotpSetupResponse>;

/** New recovery codes, shown once. */
export const recoveryCodesResponseSchema = z.object({
  codes: z.array(z.string()),
}) satisfies z.ZodType<RecoveryCodesResponse>;

export const updateProfileRequestSchema = z.object({
  displayName,
}) satisfies z.ZodType<UpdateProfileRequest>;

export const sessionResponseSchema = z.object({
  id: z.uuid(),
  current: z.boolean(),
  methods: z.array(z.string()),
  assurance: z.string(),
  createdAt: timestamp,
  lastUsedAt: timestamp,
  expiresAt: timestamp,
  userAgent: z.string(),
  ip: z.string().optional(),
}) satisfies z.ZodType<SessionResponse>;

export const listUsersQuerySchema = z.object({
  offset: z.number().int().nonnegative().optional(),
  limit: z.number().int().min(1).max(100).optional(),
}) satisfies z.ZodType<ListUsersQuery>;

/** `POST /admin/users/invite`: an account without a password, which the person enrolls. */
export const inviteUserRequestSchema = z.object({
  username,
  displayName,
  role: userRoleSchema,
}) satisfies z.ZodType<InviteUserRequest>;

/**
 * The answer to `POST /admin/users/invite` and `POST /admin/users/{id}/enroll`. Give
 * `enrollment` to the person only, for example as the fragment of a link to the application's
 * enrollment page; it is single use and expires at `expiresAt`.
 */
export const enrollmentResponseSchema = z.object({
  user: userResponseSchema,
  enrollment: z.string(),
  expiresAt: timestamp,
}) satisfies z.ZodType<EnrollmentResponse>;

/**
 * `GET /admin/opaque/records`: the password records under the current OPAQUE setup and, during a
 * rotation, under the previous one (absent otherwise).
 */
export const opaqueRecordsResponseSchema = z.object({
  current: z.number().int().nonnegative(),
  previous: z.number().int().nonnegative().optional(),
}) satisfies z.ZodType<OpaqueRecordsResponse>;

export const updateUserRequestSchema = z.object({
  displayName: displayName.optional(),
  role: userRoleSchema.optional(),
  disabled: z.boolean().optional(),
}) satisfies z.ZodType<UpdateUserRequest>;

/** Every kind of vault slot. */
export const VAULT_SLOT_KINDS = [
  "passphrase",
  "recovery_key",
  "security_key",
  "password",
] as const satisfies readonly VaultSlotKind[];

export const vaultSlotKindSchema = z.enum(VAULT_SLOT_KINDS) satisfies z.ZodType<VaultSlotKind>;

export const vaultKdfSchema = z.object({
  alg: z.literal("argon2id"),
  m: z.number().int().min(19456).max(131072),
  t: z.number().int().min(1).max(16),
  p: z.number().int().min(1).max(4),
  salt: base64url,
}) satisfies z.ZodType<VaultKdf>;

/**
 * A WebAuthn relying party id as the server accepts it: a lowercase domain name with at least one
 * dot, or `localhost`; never an IP address.
 */
const relyingPartyId = z
  .string()
  .max(253)
  .regex(
    /^(localhost|(?!.*\.[0-9]+$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)$/,
    "Must be a lowercase domain name with at least one dot, or localhost."
  );

/** A slot as the client sends it. Unknown fields fail, as on the server. */
export const vaultSlotRequestSchema = z
  .strictObject({
    id: z.uuid(),
    kind: vaultSlotKindSchema,
    scheme: z.string().regex(/^[a-z0-9._/-]{1,64}$/),
    label: z
      .string()
      .max(64)
      .refine((value) => value.trim() === value, "Must not start or end with whitespace.")
      .optional(),
    wrap: z.string().regex(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/),
    kdf: vaultKdfSchema.optional(),
    prfSalt: base64url.optional(),
    credentialId: base64url.optional(),
    /** Security key slots only, and required there: the relying party id of the credential (ADR-012). */
    rpId: relyingPartyId.optional(),
    /** Password slots only: the HKDF salt of the key from the OPAQUE export key (ADR-016). */
    salt: base64url.optional(),
  })
  .superRefine((slot, context) => {
    if (slot.salt !== undefined && slot.kind !== "password") {
      context.addIssue({
        code: "custom",
        path: ["salt"],
        message: "Only password slots have a salt.",
      });
    }
    if (slot.salt === undefined && slot.kind === "password") {
      context.addIssue({
        code: "custom",
        path: ["salt"],
        message: "Password slots need a salt.",
      });
    }
    if (slot.rpId === undefined && slot.kind === "security_key") {
      context.addIssue({
        code: "custom",
        path: ["rpId"],
        message: "Security key slots need a relying party id.",
      });
    }
    if (slot.rpId !== undefined && slot.kind !== "security_key") {
      context.addIssue({
        code: "custom",
        path: ["rpId"],
        message: "Only security key slots have a relying party id.",
      });
    }
    if (slot.rpId === undefined && slot.kind === "security_key") {
      context.addIssue({
        code: "custom",
        path: ["rpId"],
        message: "A security key slot needs a relying party id.",
      });
    }
  }) satisfies z.ZodType<VaultSlotRequest>;

export const vaultSlotResponseSchema = z.object({
  id: z.uuid(),
  kind: vaultSlotKindSchema,
  scheme: z.string(),
  label: z.string(),
  wrap: z.string(),
  kdf: z
    .object({ alg: z.string(), m: z.number(), t: z.number(), p: z.number(), salt: z.string() })
    .optional(),
  prfSalt: z.string().optional(),
  credentialId: z.string().optional(),
  rpId: z.string().optional(),
  salt: z.string().optional(),
  stale: z.boolean(),
  lastUsedAt: timestamp.optional(),
  createdAt: timestamp,
  updatedAt: timestamp,
}) satisfies z.ZodType<VaultSlotResponse>;

/** The vault header schemes the server accepts (ADR-018). */
const vaultScheme = z.literal("rsauth/v1");

export const vaultResponseSchema = z.object({
  scheme: z.string(),
  kid: z.string(),
  epoch: z.number().int(),
  verifier: z.string(),
  seal: z.string(),
  slots: z.array(vaultSlotResponseSchema),
  createdAt: timestamp,
  updatedAt: timestamp,
}) satisfies z.ZodType<VaultResponse>;

/** `POST /auth/vault` */
export const createVaultRequestSchema = z.strictObject({
  scheme: vaultScheme,
  kid: base64url,
  verifier: base64url,
  seal: base64url,
  slots: z.array(vaultSlotRequestSchema).min(1).max(24),
  epoch: z.number().int().min(1).optional(),
}) satisfies z.ZodType<CreateVaultRequest>;

/** `PATCH /auth/vault` */
export const changeVaultRequestSchema = z.strictObject({
  epoch: z.number().int().min(1),
  proof: base64url,
  seal: base64url,
  add: z.array(vaultSlotRequestSchema).optional(),
  replace: z.array(vaultSlotRequestSchema).optional(),
  remove: z.array(z.uuid()).optional(),
}) satisfies z.ZodType<ChangeVaultRequest>;

/** `POST /auth/vault/rotate` */
export const rotateVaultRequestSchema = z.strictObject({
  epoch: z.number().int().min(1),
  proof: base64url,
  scheme: vaultScheme,
  kid: base64url,
  verifier: base64url,
  seal: base64url,
  slots: z.array(vaultSlotRequestSchema).min(1).max(24),
}) satisfies z.ZodType<RotateVaultRequest>;

/** `POST /auth/vault/disable` */
export const disableVaultRequestSchema = z.strictObject({
  epoch: z.number().int().min(1),
  proof: base64url,
}) satisfies z.ZodType<DisableVaultRequest>;

/** `GET /auth/setup` */
export const setupStatusBodySchema = detailsResponseSchema(setupStatusResponseSchema);
/**
 * `POST /auth/opaque/login/finish`, `POST /auth/opaque/register/finish`,
 * `POST /auth/oidc/session`, `POST /auth/email/verify`,
 * `POST /auth/mfa/verify`, `POST /auth/mfa/webauthn/finish`, and `POST /auth/mfa/totp/confirm` and
 * `POST /auth/mfa/webauthn/register/finish` with a challenge
 */
export const signInBodySchema = detailsResponseSchema(signInResponseSchema);
/**
 * `GET` and `PATCH /auth/me`, `GET` and `PATCH /admin/users[/{id}]`,
 * `POST /admin/users/{id}/approve`, `POST /auth/microsoft/setup`, `POST /auth/oidc/setup`,
 * `POST /auth/email/setup`, and `POST /auth/email/confirm`
 */
export const userBodySchema = detailsResponseSchema(userResponseSchema);

export const signupReviewResponseSchema = z.object({
  user: userResponseSchema,
  verdict: signupVerdictSchema,
  method: signInMethodSchema,
  email: z.string().optional(),
  emailVerified: z.boolean(),
  note: z.string().optional(),
  requestedAt: timestamp,
  expiresAt: timestamp,
}) satisfies z.ZodType<SignupReviewResponse>;

export const signupDecisionResponseSchema = z.object({
  user: userResponseSchema,
  verdict: signupVerdictSchema,
}) satisfies z.ZodType<SignupDecisionResponse>;

/** `POST /auth/signup/review` */
export const signupReviewBodySchema = detailsResponseSchema(signupReviewResponseSchema);
/** `POST /auth/signup/decide` */
export const signupDecisionBodySchema = detailsResponseSchema(signupDecisionResponseSchema);
/**
 * `POST /auth/email/start`, `POST /auth/email/change`, and `POST /auth/password/forgot` (`202`)
 */
export const emailStartBodySchema = detailsResponseSchema(emailStartResponseSchema);
/** `GET /auth/sessions` */
export const sessionListBodySchema = listResponseSchema(sessionResponseSchema);
/** `GET /admin/users` */
export const userListBodySchema = listResponseSchema(userResponseSchema);
/** `GET`, `POST`, and `PATCH /auth/vault`, and `POST /auth/vault/rotate` */
export const vaultBodySchema = detailsResponseSchema(vaultResponseSchema);
/** `GET /auth/vault/next` */
export const vaultNextBodySchema = detailsResponseSchema(
  z.object({ epoch: z.number().int().min(1) }) satisfies z.ZodType<VaultNextResponse>
);
/**
 * `POST /auth/opaque/login/finish` and `POST /auth/email/verify` (`202`, while a second step is
 * needed)
 */
export const mfaChallengeBodySchema = detailsResponseSchema(mfaChallengeResponseSchema);
/** `POST /auth/mfa/totp/begin` */
export const totpSetupBodySchema = detailsResponseSchema(totpSetupResponseSchema);
/** `POST /auth/mfa/recovery-codes` */
export const recoveryCodesBodySchema = detailsResponseSchema(recoveryCodesResponseSchema);
/** `POST /auth/mfa/webauthn/register/begin` */
export const webauthnCreationBodySchema = detailsResponseSchema(webauthnCreationOptionsSchema);
/** `POST /auth/mfa/webauthn/begin` and `POST /auth/mfa/step-up/webauthn/begin` */
export const webauthnRequestBodySchema = detailsResponseSchema(webauthnRequestOptionsSchema);
/** `POST /auth/mfa/webauthn/register/finish` while signed in (`201`) */
export const passkeyBodySchema = detailsResponseSchema(passkeyResponseSchema);
/** `GET /auth/mfa/webauthn` */
export const passkeyListBodySchema = listResponseSchema(passkeyResponseSchema);
/** `POST /auth/passkey/begin` */
export const passkeyBeginBodySchema = detailsResponseSchema(passkeyBeginResponseSchema);
/** `POST /auth/opaque/login/start` */
export const opaqueLoginStartBodySchema = detailsResponseSchema(opaqueLoginStartResponseSchema);
/** `POST /auth/opaque/register/start` and `POST /auth/opaque/rekey/start` */
export const opaqueRegisterStartBodySchema = detailsResponseSchema(
  opaqueRegisterStartResponseSchema
);
/** `POST /auth/opaque/password/start` */
export const opaquePasswordStartBodySchema = detailsResponseSchema(
  opaquePasswordStartResponseSchema
);
/** `POST /auth/opaque/enroll/start` */
export const opaqueEnrollStartBodySchema = detailsResponseSchema(opaqueEnrollStartResponseSchema);
/** `GET /admin/opaque/records` */
export const opaqueRecordsBodySchema = detailsResponseSchema(opaqueRecordsResponseSchema);
/**
 * `POST /admin/users/invite` (`201`), `POST /admin/users/{id}/enroll`, and
 * `POST /auth/password/reset`
 */
export const enrollmentBodySchema = detailsResponseSchema(enrollmentResponseSchema);
