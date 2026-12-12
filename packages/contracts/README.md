# @rsauth/contracts

TypeScript types and Zod schemas for the RSAuth HTTP API, as the routes of its axum adapter serve it (an application with its own endpoints can reuse the types and schemas). The types are generated from the Rust DTOs in `crates/rsauth-contracts` (`make contracts`), and every schema `satisfies` its generated type.

## Install

The package is not published to a registry. Install it from the rsauth repository, pinned to the same tag or commit as the `rsauth` crate:

```sh
pnpm add "@rsauth/contracts@github:host39/rsauth#<tag-or-commit>&path:packages/contracts"
```

`zod` 4 is a peer dependency, so the schemas share the application's copy.

## Compile From Source

The package ships TypeScript sources (`ts/index.ts`), not JavaScript. The application's bundler compiles them, and its `tsconfig.json` needs `"moduleResolution": "bundler"` (the package uses `exports` and `#generated/*` subpath imports). Rsbuild compiles TypeScript in `node_modules` by default; with another bundler, or an Rsbuild `source.exclude` that covers it, add the package to the compiled files (Rsbuild `source.include`). Node cannot run it from `node_modules` directly.

## Usage

Password sign-in is OPAQUE only, in two round trips; the OPAQUE client (`@serenity-kit/opaque`) makes the messages, and the server never sees the password:

```ts
import * as opaque from "@serenity-kit/opaque";
import {
  authRoutes,
  errorResponseSchema,
  opaqueLoginStartBodySchema,
  signInBodySchema,
} from "@rsauth/contracts";

const post = (route: string, body: unknown) =>
  fetch(`/api${route}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password });
const start = await post(authRoutes.opaqueLoginStart, { username, credentialRequest: startLoginRequest });
if (!start.ok) throw errorResponseSchema.parse(await start.json());
const step = opaqueLoginStartBodySchema.parse(await start.json()).data;
const finished = opaque.client.finishLogin({
  clientLoginState,
  loginResponse: step.credentialResponse,
  password,
});
if (!finished) throw new Error("Invalid username or password.");
const response = await post(authRoutes.opaqueLoginFinish, {
  login: step.login,
  credentialFinalization: finished.finishLoginRequest,
});
if (!response.ok) throw errorResponseSchema.parse(await response.json());
const { data } = signInBodySchema.parse(await response.json());
```

While the server turns on two-factor authentication, a sign-in may answer `202` instead: parse it with `mfaChallengeBodySchema` and continue at `authRoutes.mfaVerify` (or `authRoutes.totpBegin` for `mfa_enrollment_required`) with its `challenge`.

See [docs/integration.md](../../docs/integration.md) for the whole integration, server and web.
