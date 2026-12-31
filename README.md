# Skopka.Identity

**0.19.3** is distributed under the [MIT License](https://github.com/skopka/identity/blob/v0.19.3/LICENSE). Include the copyright and permission notice when redistributing the code. Earlier releases retain their original licenses.

Use Skopka.Abstraction.OperationResult 0.3.2. Infrastructure requires System.Formats.Cbor and Microsoft.Bcl.Cryptography 10.0.16. Existing credentials, tokens and WebAuthn records remain compatible. Use .NET SDK 10.0.116 or a compatible .NET 10 SDK and runtime 10.0.16 or later in the 10.0 line.

[![CI](https://github.com/skopka/identity/actions/workflows/ci.yml/badge.svg)](https://github.com/skopka/identity/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/skopka/identity/blob/v0.19.3/LICENSE)

Skopka.Identity is a transport-neutral identity library for ASP.NET Core. It owns user
lifecycle, password credentials, verification, sessions, roles and persistence while
leaving HTTP endpoints, UI, delivery channels and application authorization to the host.

The project is an alternative set of identity building blocks. It is not API-compatible
with `Microsoft.AspNetCore.Identity`.

> The API is pre-1.0 and currently targets .NET 10. Validate the library against your
> threat model and deployment requirements before using it in production.

Phone OTP validates input through `IIdentityPhoneNumberPolicy`, using the configured `IIdentityNormalizer` and `PhoneOtpOptions.AllowedCountryCodes`. The default allowlist is empty. Hosts can configure, for example, `identity.ConfigurePhoneOtp(options => options.AllowedCountryCodes = ["+7"])`. The policy reports invalid format and disallowed country with distinct structured error codes. Only a confirmed phone can sign in an existing account; an unconfirmed number is not linked by OTP. Trusted applications can use `VerifyForBindingAsync` and `BindVerifiedPhoneAsync` to bind a verified number to an existing user; the binding consumes the proof atomically and requires the expected user version.

Phone scopes let one number belong to two accounts that sign in at different places, for example a personal account on the main site and a staff account on a staff site. A trusted host sets `PhoneScope` when it creates the user, changes the phone or binds a verified phone, and passes the same scope to `VerifyPhoneOtpCommand`, `FindActiveByPhoneAsync` and phone-handle password login. A number is unique within its scope; user names and emails stay globally unique. Without a scope every operation uses the default scope `""`, so hosts that never name one keep global phone uniqueness and pre-0.19 behavior. Lookups without a scope never choose an account from a named scope. Automatic password login limits an entered number to the scope passed in `AuthenticatePasswordCommand.PhoneScope`; without a scope it searches every scope, so a shared number is ambiguous there and fails as invalid credentials. See [phone scopes](docs/building-web-hosts.md#phone-scopes).

## Documentation

Documentation for version 0.19.3. [product overview](https://products.skopka.ru/en/identity/index.html) · [English guide](https://products.skopka.ru/guides/en/identity.html) · [Руководство на русском](https://products.skopka.ru/guides/ru/identity.html) · [API reference](https://products.skopka.ru/api/identity/index.html).

## Features

- Generic application profile stored as PostgreSQL `jsonb` or SQLite JSON text.
- Nullable user name, email and phone for external-login-only users.
- Atomic password, verified-phone and external-login registration workflows.
- External login resolve, list, link and unlink lifecycle.
- Sign-in-method snapshots for stricter host-owned unlink policy.
- Optimistic concurrency through a numeric user version.
- Soft delete, restore and permanent or temporary blocking.
- PBKDF2-HMAC-SHA256 and peppered Argon2id password verifiers.
- Configurable password bounds and application-defined asynchronous validators.
- Password authentication with account/client rate-limiting extension points.
- Exact normalized active-user lookup for trusted account-message workflows.
- Email, phone and password-reset action tokens based on ASP.NET Core Data Protection.
- OTP challenge/proof orchestration with HMAC-protected generated codes.
- Passwordless phone OTP sign-in with E.164 normalization, one-time proofs,
  persistent rate limits and optional country-prefix allowlist.
- Phone scopes: one number may belong to one account per host-defined sign-in scope.
- Short-lived JWT access tokens with signing-key overlap and rotating opaque refresh
  sessions.
- Active-session listing, device labels and user-scoped session revocation.
- Persistent, single-consumption device-authorization requests for
  host-owned cross-device sign-in flows.
- Optional online access-token/session validation.
- Role CRUD, direct memberships, bounded role queries and role projection into
  session claims.
- Bounded cursor-based user and role queries for administrative interfaces, including
  role members (any of several roles) with search and a matching count.
- Structured security-event observer hooks for host-side audit pipelines.
- Step-up verification decisions separated from normal application authorization.
- EF Core stores with PostgreSQL and SQLite mappings and packaged migrations.

OAuth/OIDC protocol clients, WebAuthn/passkeys and UI/endpoints are not implemented
here. A host validates the provider response and passes only the trusted
provider/subject pair to the identity services.

## Packages

| Package | Purpose |
| --- | --- |
| `Skopka.Identity.Abstractions` | Public contracts, commands, models and error codes |
| `Skopka.Identity.Core` | Validation and identity orchestration |
| `Skopka.Identity` | Consumer-facing dependency injection and composition |
| `Skopka.Identity.Ef` | Provider-neutral EF Core entities and stores |
| `Skopka.Identity.Ef.PostgreSql` | PostgreSQL mappings, stores and migrations |
| `Skopka.Identity.Ef.Sqlite` | SQLite mappings, stores and migrations |
| `Skopka.Identity.Infrastructure` | Password hashers, tokens, OTP, rate limiting and JWT |

A typical ASP.NET Core application references:

```shell
dotnet add package Skopka.Identity
dotnet add package Skopka.Identity.Ef.PostgreSql
dotnet add package Skopka.Identity.Infrastructure
```

## Quick Start

Define one profile type for the application:

```csharp
public sealed record AppProfile(
    string DisplayName,
    string? Locale);
```

Register the identity services, PostgreSQL store and one password hasher:

```csharp
using Microsoft.Extensions.DependencyInjection;

var identity = builder.Services
    .AddSkopkaIdentity<AppProfile>()
    .ConfigurePasswordPolicy(options =>
    {
        options.MinimumLength = 15;
        options.MaximumLength = 128;
    })
    .UsePostgreSql(
        builder.Configuration.GetConnectionString("Identity")
        ?? throw new InvalidOperationException(
            "The Identity connection string is missing."))
    .UsePbkdf2PasswordHasher();
```

The default password policy is already `15..128` Unicode code points. The minimum can
be lowered to 8 for applications that enforce multi-factor authentication. Passwords
are never trimmed or normalized, and there are no character-class composition rules.

Apply packaged migrations during deployment. For local development, a host can apply
them explicitly:

```csharp
using Microsoft.EntityFrameworkCore;
using Skopka.Identity.Ef.PostgreSql;

await using var scope = app.Services.CreateAsyncScope();
var identityDb = scope.ServiceProvider.GetRequiredService<
    PostgreSqlIdentityDbContext<AppProfile>>();
await identityDb.Database.MigrateAsync();
```

Do not let every application replica race to run migrations in production. Prefer a
dedicated deployment or migrator step.

For SQLite, reference `Skopka.Identity.Ef.Sqlite`, register `.UseSqlite(connectionString)`
and resolve `SqliteIdentityDbContext<AppProfile>` when applying migrations. Enable
foreign-key enforcement in externally managed connections; for example,
`Data Source=identity.db;Foreign Keys=True`. SQLite timestamps are stored as UTC ticks
so session expiry, rate-limit windows and cursor ordering retain chronological query
semantics.

Register a password user atomically through the public registration service:

```csharp
using Skopka.Identity.Registration;
using Skopka.Identity.Users.Commands;

var registration = scope.ServiceProvider.GetRequiredService<
    IIdentityRegistrationService<AppProfile>>();

var created = await registration.RegisterPasswordAsync(
    new RegisterPasswordUserCommand<AppProfile>(
        new CreateUserCommand<AppProfile>(
            "alice",
            "alice@example.com",
            null,
            new AppProfile("Alice", "en")),
        submittedPassword),
    cancellationToken);

if (!created.IsSuccess)
{
    return Results.BadRequest(created.Errors);
}
```

`RegisterPasswordAsync` persists the user and password verifier in one EF
`SaveChangesAsync`. Use `IIdentityUserService<TProfile>.CreateAsync` only when creating
a user without a credential is intentional.

Commands return `OperationResult` instead of throwing for expected domain failures.
Persist and submit the latest `IdentityUser.Version` for mutations that require
optimistic concurrency.

Authenticate with an explicit user name, email or phone, or let Identity resolve a
bounded automatic candidate set:

```csharp
using Skopka.Identity.Authentication;

var passwords = scope.ServiceProvider.GetRequiredService<
    IPasswordAuthenticationService<AppProfile>>();

var authentication = await passwords.AuthenticateAsync(
    new AuthenticatePasswordCommand(
        PasswordLoginHandle.Automatic,
        "alice@example.com",
        submittedPassword,
        clientKey),
    cancellationToken);
```

`clientKey` is trusted transport context created by the host, such as a protected IP
partition key. Do not accept it directly from an untrusted request body.

Automatic lookup normalizes the input as a user name and email, and as a phone only when
the input contains 8-15 digits plus common phone separators. It succeeds only when the
matching registry rows identify one active user. No match and cross-handle ambiguity
follow the same invalid-credentials and dummy-password-verification path.

The same default phone shape is required when a phone handle is created, changed,
confirmed, looked up exactly or used with `PasswordLoginHandle.Phone`. Applications
with another numbering plan can override
`IIdentityNormalizer.NormalizePhoneLoginIdentifier`; hosts should call that contract
instead of duplicating phone rules in transport validation.

For source/binary compatibility, the new phone and automatic members on
`IIdentityUserLookupStore<TProfile>` have safe no-match defaults. Custom persistence
adapters must implement both members before enabling these modes, query automatic
candidates in one bounded operation, and enforce one active owner for every normalized
alias across handle types.

After successful authentication, create a session from the returned user and its current
security stamp:

```csharp
using Skopka.Identity.Sessions;

var sessions = scope.ServiceProvider.GetRequiredService<
    IIdentitySessionService<AppProfile>>();

var issued = await sessions.CreateAsync(
    new CreateIdentitySessionCommand(
        authentication.Value.Id,
        authentication.Value.SecurityStamp,
        new IdentitySessionMetadata("web", "Alice's laptop")),
    cancellationToken);
```


Logical sessions carry an immutable `IdentitySessionAssurance` value. It defaults to
`None`, including existing rows after the PostgreSQL or SQLite migration and custom
stores that have not adopted the property. Only trusted server code may set
`TotpVerified`, after verifying a TOTP factor or its recovery code; never bind it from
an HTTP request. Refresh rotation preserves the logical session's assurance.
`IIdentitySessionRegistry<TProfile>.ValidateWithAssuranceAsync` returns it alongside the
online-validated user; older registry implementations safely report `None`.

A host may register `IIdentitySessionAdmissionPolicy<TProfile>` implementations to
evaluate the current user, assurance and operation before session creation, registry
registration, refresh rotation or online validation. Every policy must succeed; no
registered policies preserves the existing behavior. Custom refresh stores must return
the parent session's assurance in `StoredRefreshSession` for policy checks, and custom
registry implementations must implement assurance-aware validation themselves.
Stateless access-token validation does not invoke these online checks.

Trusted server code can set `IdentitySessionContext` on session creation or registry
registration to record a bounded site scope and primary authentication method.
Admission policies receive the persisted context on refresh and online validation;
legacy sessions have no context. Host policies must decide how to handle those
sessions and must never take the context from a request body. Custom stores must
preserve it through rotation. `IIdentitySessionLifetimePolicy<TProfile>` can choose
a positive lifetime per validated user and context, up to 100 years; absent a
policy, `IdentitySessionOptions.RefreshSessionLifetime` remains the default. The
chosen absolute expiry is fixed at creation and is not extended by refresh.

### Host-issued access links

After calling `AddAccessLinks()` on the Identity builder and configuring password
hashing, TOTP and relational Identity persistence, a trusted
host can resolve `IIdentityAccessLinkService<TProfile>` to issue an access link for
a user and an allowlisted server-derived scope. `IssueAsync` requires the current
user version; it supersedes every earlier unconsumed link for that user. The
independent `IdentityAccessLinkOptions.Lifetime` defaults to seven days and is
bounded to thirty days; it does not change password-reset token expiry. When
`InvalidateExisting` is true, issuance atomically removes the password and TOTP
factor and revokes logical sessions. Otherwise those credentials remain usable
until successful completion.

For example, after the Quick Start's `identity` builder is configured, enable TOTP
and choose an independent lifetime:

```csharp
identity.UseDataProtectionTotp();
identity.AddAccessLinks(options => options.Lifetime = TimeSpan.FromDays(7));
```

An authorized server-side operator can then issue a link for a trusted site scope:

```csharp
using Skopka.Identity.AccessLinks;

var links = scope.ServiceProvider.GetRequiredService<
    IIdentityAccessLinkService<AppProfile>>();
var issued = await links.IssueAsync(
    new IssueIdentityAccessLinkCommand(userId, expectedVersion, "staff", true),
    cancellationToken);
// On success, deliver issued.Value.Token only through the host's protected workflow.
```

The host delivers the returned opaque token securely. It may call `InspectAsync`
without mutation, then use a protected POST to begin enrollment and display the
returned secret and a provisioning URI constructed by the host. A later protected POST calls `CompleteAsync`
with the same trusted scope, enrollment id, authenticator code and new password.
Completion consumes the link and replaces the password and TOTP factor atomically;
recovery codes are returned once. Concurrent and incorrect attempts are bounded per
link, with additional configured Identity rate limiting. Reuse, expiry and wrong
scope return a structured invalid-link result. Treat tokens, authenticator secrets,
passwords and recovery codes as sensitive: do not log them, and protect pages from
caching, cross-site submission and referrer leakage. Use a shared TOTP protection
key ring across instances. `identity.access_link.used` is a post-commit observer
event, not a durable transactional audit record.
Schedule `PruneAsync` periodically to remove expired access links in bounded batches.

The host decides how to return the access token and protect the refresh token. For a
browser, prefer a `Secure`, `HttpOnly`, `SameSite` cookie and add CSRF protection to
state-changing endpoints.

For an RFC 8628-inspired approval flow that creates a separate session on a
new browser, see [device authorization requests](docs/device-authorization.md).

OAuth/OIDC and other protocol adapters that own their token storage can create a common
logical session without issuing an Identity refresh token:

```csharp
var registry = scope.ServiceProvider.GetRequiredService<
    IIdentitySessionRegistry<AppProfile>>();

var registered = await registry.RegisterAsync(
    new RegisterIdentitySessionCommand(
        authentication.Value.Id,
        authentication.Value.SecurityStamp,
        new IdentitySessionMetadata("native", "Alice's phone")),
    cancellationToken);
```

Store the returned `SessionId` only in protected protocol state. Use
`ValidateIdentitySessionCommand` for online validation and the existing user-scoped
revoke/list commands for account management.

## Argon2id With Pepper

Load pepper keys from a secret manager, not configuration committed to source:

```csharp
using Skopka.Identity.Credentials;

var pepperKey = Convert.FromBase64String(
    builder.Configuration["Identity:PasswordPepper"]
    ?? throw new InvalidOperationException("Password pepper is missing."));

var pepperProvider = new StaticPasswordPepperProvider(
    currentKeyId: "2026-01",
    currentKey: pepperKey);

builder.Services
    .AddSkopkaIdentity<AppProfile>()
    .UsePostgreSql(connectionString)
    .UseArgon2idPepperedPasswordHasher(pepperProvider);
```

Keep old pepper keys available during rotation until every verifier has been upgraded.
The stored verifier contains only the key id and KDF parameters, never the pepper.

## JWT Sessions

JWT sessions are optional. Each signing key must contain at least 32 random bytes. All
issuing and validating instances must share the current key id and the overlapping key
set during rotation:

```csharp
var signingKeys = LoadVersionedSigningKeys(builder.Configuration);

builder.Services
    .AddSkopkaIdentity<AppProfile>()
    .UsePostgreSql(connectionString)
    .UseJwtSessions(
        signingKeys.CurrentKeyId,
        signingKeys.Keys,
        jwt =>
        {
            jwt.Issuer = "https://identity.example.com";
            jwt.Audience = "example-api";
        })
    .UseJwtBearerAuthentication(options =>
    {
        options.ValidateSessionOnEveryRequest = false;
    });
```

Stateless validation accepts a correctly signed access token until its short expiry.
Set `ValidateSessionOnEveryRequest` to `true` when immediate refresh-session revocation
is worth a database lookup on every request. Role changes appear in newly created or
refreshed access tokens; existing stateless JWTs retain their embedded claims.

New access tokens carry the current key id in the protected `kid` header. Validators
accept configured historical ids, and also try the bounded overlapping set for legacy
tokens issued before `kid` support. Retain an old key for at least the access-token
lifetime plus clock skew and the maximum rolling-deployment interval. The single-key
`UseJwtSessions(byte[], ...)` overload remains available for deployments that do not
need overlap.

Account UIs can call `ListAsync` and `RevokeByIdAsync`. Revocation is scoped by both
user id and session id, so knowing another user's session id is not sufficient.

## External Login Boundary

The host owns OAuth/OIDC redirects, state, nonce, PKCE and provider token validation.
After validation, pass the provider name and stable provider subject:

```csharp
using Skopka.Identity.ExternalLogins;

var externalLogins = scope.ServiceProvider.GetRequiredService<
    IExternalLoginService<AppProfile>>();

var resolved = await externalLogins.ResolveAsync(
    new ExternalLoginKey("github", validatedProviderSubject),
    cancellationToken);
```

Provider names are canonicalized; subjects are case-sensitive and preserved exactly.
Never use an unverified client-supplied subject, email or access token as the login key.
Use `IIdentityRegistrationService<TProfile>.RegisterExternalAsync` for a new account and
`LinkAsync` only for an authenticated user after the host's required step-up check.

Before a self-service unlink, read
`IIdentitySignInMethodQueryService<TProfile>.GetAsync`. Reject removal when
the host would leave no enabled password flow or enabled external provider, then pass
the snapshot's `Version` unchanged to `UnlinkAsync`. Identity reports persisted links;
the host must intersect them with its current provider catalog. Do not expose the
returned provider subject in HTTP or UI. A concurrency conflict starts a fresh policy
and step-up flow; do not automatically retry an already authorized mutation.

## Optional Modules

All optional modules compose through `IdentityBuilder<TProfile>`:

```csharp
identity
    .UseDataProtectionActionTokens()
    .UseDataProtectionTotp()
    .UseWebAuthn(options => options.RelyingPartyId = "example.test")
    .UseHmacOneTimeCodes("otp-2026-01", otpHmacKey)
    .UseHmacRateLimiting(
        currentVersion: "rate-limit-2026-07",
        new Dictionary<string, byte[]>
        {
            ["rate-limit-2026-07"] = currentRateLimitKey,
            ["rate-limit-2026-01"] = previousRateLimitKey,
        })
    .AddRoles()
    .AddStepUpAuthorization<ApplicationStepUpPolicyProvider>();
```

Use separate random keys for password peppering, JWT signing, OTP verification and
rate-limit partition hashing. Persist and share the ASP.NET Core Data Protection key
ring in multi-instance deployments. A custom non-HMAC partition strategy can be
registered with `UseRateLimiting(customPartitionHasher)`.

`UseDataProtectionTotp()` adds RFC 6238 authenticator enrollment and the
`totp` verification method. It deliberately uses the broadly compatible
HMAC-SHA1, six-digit, 30-second profile with one adjacent time step of clock
drift. The generated Base32 secret is Data Protection-encrypted in the factor
store. Enrollment becomes active only after a correct code; that code is
immediately burned for replay protection. Confirmation also returns one-use
recovery codes whose stored values are hashes. Persist the Data Protection key ring
before enabling this module, and apply the packaged TOTP-factor migrations.

Trusted administration can reset an enabled authenticator with
`IIdentityTotpService<TProfile>.ResetAsync`, supplying the user version and the
`EnrollmentId` from the enabled factor status. Authorize the action and require
appropriate step-up before calling it. Reset atomically removes the exact factor
and its recovery codes, increments the user version, and rotates the security
stamp, invalidating existing online sessions and verification proofs. A new
factor requires enrollment. Pending enrollment creation and confirmation also
increment the user version and use it as a concurrency guard. Custom
`ITotpFactorStore<TProfile>` implementations must implement the guarded
creation, enablement and reset overloads; their defaults fail closed.

`UseWebAuthn()` adds the WebAuthn credential lifecycle and ceremony verifier,
and the EF provider adds the credential store. The relying party id and allowed
origins are configuration, never request fields. The library keeps public-key
credentials and checks what a browser sends against them; it does not issue
challenges or decide what a verified assertion may do, which belong to the host. Attestation statements are
read but not verified, because judging authenticator models needs a trusted
metadata set and a policy that belong to an application. `ES256` and `RS256` are
verified. See [WebAuthn credentials](docs/webauthn.md).

During rate-limit key rotation, every replica must temporarily expose the same old and
new versions while selecting the new version as current. The limiter checks and writes
all configured versions so old and new replicas share active counters. Remove the old
key only after no old-only replica remains and the longest active rate-limit window has
elapsed.

## Design and Operations

- [Architecture](https://github.com/skopka/identity/blob/main/docs/architecture.md)
- [Building API and UI hosts on Skopka.Identity](https://github.com/skopka/identity/blob/main/docs/building-web-hosts.md)
- [Migrating from ASP.NET Core Identity](https://github.com/skopka/identity/blob/main/docs/migration-from-aspnet-core-identity.md)
- [Security model and deployment checklist](https://github.com/skopka/identity/blob/main/docs/security.md)
- [Build, tests and PostgreSQL integration tests](https://github.com/skopka/identity/blob/main/docs/testing.md)
- [Release process](https://github.com/skopka/identity/blob/main/docs/releasing.md)

## License

Skopka.Identity is licensed under the
[MIT License](https://github.com/skopka/identity/blob/v0.19.3/LICENSE).
