# GrooAuth

[![CI](https://github.com/groo-dev/auth-swift/actions/workflows/release.yml/badge.svg)](https://github.com/groo-dev/auth-swift/actions/workflows/release.yml)
![Platforms](https://img.shields.io/badge/platforms-iOS%2018%20%7C%20macOS%2014-blue)
![Swift](https://img.shields.io/badge/Swift-6.0-orange)
![License](https://img.shields.io/badge/license-MIT-green)

A small, dependency-free **OpenID Connect (OIDC) client for Apple platforms** — authorization code flow with PKCE, built for native iOS and macOS apps. It handles the whole sign-in lifecycle (login, token storage, refresh, revoking sign-out) behind a tiny `actor` API.

Built for [Groo](https://groo.dev) Accounts, and usable against any provider that implements standard OIDC — discovery, public (PKCE) clients, and ES256-signed ID tokens. **MIT licensed** (see [License](#license)).

```swift
let session = GrooAuthSession(
    config: config,
    tokenStore: KeychainTokenStore(service: "com.example.app.auth", accessGroup: nil)
)

let user  = try await session.signIn(presentationAnchor: window)   // opens the login sheet
let token = try await session.accessToken()                        // fresh bearer token, auto-refreshed
await session.signOut()                                            // revokes server-side + clears the keychain
```

## Features

- **Authorization code + PKCE** (S256), with `state` and `nonce` for CSRF/replay protection.
- **`ASWebAuthenticationSession` login** — the callback custom scheme is owned by the session, so **no `CFBundleURLTypes` entry in `Info.plist` is required**.
- **ID token verification** — ES256 (P-256) signatures checked against the provider's JWKS, with automatic re-fetch on key rotation (unknown `kid`).
- **Automatic, single-flight token refresh** — concurrent callers awaiting `accessToken()` share one refresh; near-expiry tokens are refreshed transparently.
- **Revoking sign-out** — [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) revocation tells the server to invalidate the whole refresh-token family, not just clear the device.
- **Keychain-backed storage** — `kSecAttrAccessibleAfterFirstUnlock`, with optional access-group sharing for app extensions.
- **Observable auth state** — subscribe to sign-in/sign-out transitions via an `AsyncStream`.
- **Concurrency-safe** — an `actor` with `Sendable` types throughout; builds clean under the Swift 6 language mode.
- **Zero third-party dependencies** — only `Foundation`, `CryptoKit`, `AuthenticationServices`, and `Security`.

## Requirements

| | |
|---|---|
| Platforms | iOS 18.0+ · macOS 14.0+ |
| Toolchain | Swift 6.0+ / Xcode 16+ |
| Provider  | OIDC with discovery (`/.well-known/openid-configuration`), public PKCE clients, and **ES256**-signed ID tokens |

## Installation

### Swift Package Manager

Add the package to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/groo-dev/auth-swift.git", from: "0.0.2")
],
targets: [
    .target(name: "YourApp", dependencies: [
        .product(name: "GrooAuth", package: "auth-swift")
    ])
]
```

### Xcode

**File → Add Package Dependencies…**, enter `https://github.com/groo-dev/auth-swift.git`, and add the **GrooAuth** library to your app target.

## Quick start

### 1. Configure

```swift
import GrooAuth

let config = GrooAuthConfig(
    issuer: URL(string: "https://accounts.groo.dev")!,   // your OIDC issuer
    clientId: "app_your_public_client_id",
    redirectURI: "com.example.app://oauth-callback",     // a custom scheme your app owns
    scopes: ["openid", "profile", "email", "offline_access"],
    keychainService: "com.example.app.auth"              // keychain service name for stored tokens
)
```

> **Redirect URI.** Use a private-use scheme (e.g. `com.example.app://oauth-callback`) registered with your provider for this client. You do **not** need to add it to `Info.plist` — `ASWebAuthenticationSession` intercepts the callback. Request the `offline_access` scope to receive a refresh token.

### 1b. Naming the API (resource)

If your app calls its own API — not just sign-in and the account screen — name
that API's surface URL as `resource` ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)):

```swift
let config = GrooAuthConfig(
    issuer: URL(string: "https://accounts.groo.dev")!,
    clientId: "app_your_public_client_id",
    redirectURI: "com.example.app://oauth-callback",
    scopes: ["openid", "profile", "email", "offline_access"],   // plus your API's scopes
    keychainService: "com.example.app.auth",
    resource: URL(string: "https://azan.groo.dev")!   // the API's surface URL
)
```

- **When to set it:** whenever the access token is presented to an API other than
  the Accounts surface. The Groo issuer issues `aud` as the surface you name; with
  none named it issues the Accounts surface, and introspection then treats the
  token as an Accounts token and drops your API's scopes.
- **Which value:** the surface URL your API knows itself by — the origin it
  validates `aud` against (e.g. `https://azan.groo.dev`), not the issuer.
- **What it binds:** the SDK sends it on both authorize requests (browser and
  passkey), the code exchange and every refresh. The identity server binds it to
  the token family at sign-in; refreshes repeat the same value, which is harmless.
  It is never sent to `/userinfo`, revocation or logout.
- **Leave it `nil`** (the default) for an identity-only app. Nothing is sent and
  every request is exactly what it was before this option existed.

### 2. Create a session

```swift
let store   = KeychainTokenStore(service: config.keychainService,
                                 accessGroup: config.keychainAccessGroup)
let session = GrooAuthSession(config: config, tokenStore: store)
```

Keep a single `GrooAuthSession` for the app's lifetime.

### 3. Sign in

`signIn` presents the provider's login page in an `ASWebAuthenticationSession` anchored to a window you supply — a `UIWindow` on iOS, an `NSWindow` on macOS.

```swift
do {
    let user = try await session.signIn(presentationAnchor: window)
    print("Signed in as \(user.email ?? user.sub)")
} catch GrooAuthError.userCancelled {
    // user dismissed the sheet
} catch {
    // show error.localizedDescription
}
```

### 3b. Sign in with a passkey, natively

`signInWithPasskey` runs the platform's own ceremony — Face ID, no browser at any
point — and ends holding the same tokens `signIn` produces.

```swift
do {
    let user = try await session.signInWithPasskey(presentationAnchor: window)
} catch GrooAuthError.passkeyUnavailable {
    // No passkey on this device. Not an error: offer signIn instead.
} catch GrooAuthError.interactionRequired {
    // The issuer needs a screen this app has none of — consent, most often, and
    // only ever once. Fall back to signIn, which is where those screens live.
} catch GrooAuthError.userCancelled {
    // Sheet dismissed.
}
```

Under the hood the assertion buys a one-time ticket and the ticket buys one trip
through `/authorize`, so the issuer decides entitlement, consent and scope in the
same place it does for a browser. Nothing about that is visible to you; what is
visible is that two of the errors above mean "use `signIn`", not "something broke".

**Two prerequisites, and both fail silently.** Neither produces an error message
that names the cause — the passkey sheet simply reports that there are no
credentials.

1. **Associated domains.** The adopting app needs
   `webcredentials:<your issuer host>` in its Associated Domains entitlement — for
   example `webcredentials:me.groo.dev`. Without it the platform will not look for
   a passkey scoped to that relying party, and finds none.
2. **An `ios` client row carrying `bundle_id` and `apple_team_id`.** The issuer
   serves `/.well-known/apple-app-site-association` from those two columns, and
   Apple refuses an app's claim to a domain that does not name it. A row missing
   either column leaves the app out of the file, with the same symptom.

The relying party is always derived from `GrooAuthConfig.issuer`, never written
down as a literal — a hardcoded host would work for exactly one workspace.

### 3c. The account screen

`GrooUserButton` opens `GrooAccountView`: who you are signed in as, an editable
name and phone, a link to the hosted console, and sign-out.

An app that must check something before signing out (unsent offline changes)
passes `onSignOut:` to `GrooUserButton` or `GrooAccountView`. Sign Out then closes
the screen and calls the hook instead of signing out; the app runs its own
confirmation and calls `controller.signOut()` itself. Through `GrooUserButton` the
hook runs after the sheet has gone, so a confirmation can present; a
`GrooAccountView` presented on its own calls it straight away. Omit it and
sign-out stays direct.

```swift
GrooUserButton(
    controller: controller,
    consoleURL: URL(string: "https://me.groo.dev/account"),
    showsLabel: true   // avatar + name + email, for a settings row
)
```

**Requires the `accounts:profile` scope.** Add it to `GrooAuthConfig.scopes`; it
is a global scope, so it is granted per request rather than per application. Note
that adding ANY scope a client did not previously request means every existing
user is asked to approve again at their next sign-in — there is no way to widen a
grant silently, and that is the point.

Without it, `/v1/account/profile` answers 403 and the screen says which scope is
missing rather than showing an empty form.

### 3d. Security sections

The account screen also shows passkeys, devices, connected apps and API tokens —
whichever the app asks for:

```swift
GrooUserButton(
    controller: controller,
    consoleURL: URL(string: "https://me.groo.dev/account"),
    sections: [.passkeys, .devices],
    showsLabel: true
)
```

**Each section costs a scope**, and your app should request exactly the ones it
shows. `GrooAccountSections.requiredScopes` gives them to you, so the two cannot
drift:

```swift
let sections: GrooAccountSections = [.passkeys, .devices]
GrooAuthConfig(
    // ...
    scopes: ["openid", "profile", "email", "offline_access", "accounts:profile"]
        + sections.requiredScopes
)
```

A section whose scope is missing shows the refusal, naming the scope, and the
other sections still render — the store keeps errors per section for exactly that
reason. Passing `[]` (the default) shows none of them and requests nothing.

**Adding a passkey is the one account action a web console cannot do for
someone**: a passkey is bound to the authenticator that created it, so a browser
elsewhere cannot enrol this device. `session.registerPasskey(name:presentationAnchor:)`
does it, and the passkeys section offers it. Both of its endpoints are step-up
gated — adding a credential that can authenticate the account outright is as
sensitive as changing a password — so a sign-in older than five minutes is
refused, and the caller should offer a fresh one rather than retry.

Creating an API token is deliberately NOT offered. A token is shown once and has
to be copied somewhere safe, which is a desk job.

`consoleURL` remains the way to everything else; pass `nil` to hide the link.

### 4. Call your APIs

`accessToken()` returns a valid bearer token, refreshing transparently if it is near expiry:

```swift
var request = URLRequest(url: apiURL)
request.setValue("Bearer \(try await session.accessToken())",
                 forHTTPHeaderField: "Authorization")
```

If the server still rejects a token that looked valid, force one refresh and retry exactly once:

```swift
var (data, response) = try await URLSession.shared.data(for: request)
if (response as? HTTPURLResponse)?.statusCode == 401 {
    let fresh = try await session.forceRefreshAccessToken()
    request.setValue("Bearer \(fresh)", forHTTPHeaderField: "Authorization")
    (data, response) = try await URLSession.shared.data(for: request)
}
```

### 5. Observe auth state

```swift
Task {
    for await state in await session.stateStream {
        switch state {
        case .signedOut:            break   // update UI to the logged-out state
        case .signedIn(let user):   break   // update UI with the user
        case .reauthRequired(let user): break   // session ended, but we know who it was
        }
    }
}
```

`currentState()` returns the current value on demand at any point.

### 6. Sign out

```swift
switch await session.signOut() {
case .revokedAndCleared:
    break   // tokens revoked server-side and removed locally
case .clearedButRevokeFailed(let reason):
    break   // signed out locally, but server revocation failed (e.g. offline) — log `reason`
}
```

`signOut` never throws: the device is always signed out locally regardless of whether server-side revocation succeeded.

## API overview

| Type | Role |
|---|---|
| `GrooAuthSession` (`actor`) | The entry point — `signIn`, `signInWithPasskey`, `signOut`, `accessToken`, `forceRefreshAccessToken`, `accountRequest`, `currentState`, `stateStream`. |
| `GrooAuthConfig` | Issuer, client ID, redirect URI, scopes, keychain service/access group, optional `resource` (RFC 8707). |
| `GrooUser` | `sub`, `email`, `name` from the verified ID token. |
| `GrooAuthState` | `.signedOut` / `.signedIn(GrooUser)` / `.reauthRequired(GrooUser)`. |
| `SignOutResult` | `.revokedAndCleared` / `.clearedButRevokeFailed(reason:)`. |
| `GrooAuthError` | Typed errors, all `LocalizedError`. |
| `TokenStoring` | Protocol for token persistence. |
| `KeychainTokenStore` | Production store (Keychain, after-first-unlock). |
| `InMemoryTokenStore` | Non-persistent store — handy for tests and previews. |
| `WebAuthenticating` | Protocol over `ASWebAuthenticationSession` (inject a fake in tests). |
| `PasskeyAuthenticating` | Protocol over `ASAuthorizationController` (inject a fake in tests). |
| `PasskeyAssertion` | One passkey assertion, base64url, as the server's verifier expects. |
| `GrooAccountSections` | Which security lists to show, and the scopes they need. In `GrooAuth`, not `GrooAuthUI`: it builds a config, and that construction is often shared with an app extension. |
| `GrooUserButton` | Avatar button that opens the account screen. |
| `GrooAccountView` | The account screen itself, if you want to present it yourself. |
| `GrooAccountStore` | `@Observable` profile load/save over `/v1/account/profile`. |
| `GrooAccountListsStore` | `@Observable` passkeys / devices / connected apps / tokens. |
| `GrooAvatar` | The initials circle, on its own. |

## Session states and errors

`GrooAuthState` has three cases, and an app should do something different in each:

| State | Meaning | What the app does |
|---|---|---|
| `.signedOut` | No tokens and no kept identity (never signed in, or explicitly signed out). | Show sign-in. Forget any per-user data. |
| `.signedIn(user)` | Tokens are held; `accessToken()` works. | Show the app. |
| `.reauthRequired(user)` | The issuer refused the refresh token (expired, revoked, or the client may no longer refresh). The tokens are gone; **who the person was is kept**. | Keep the person's local data, show a sign-in prompt, and name `user`. |

`GrooAuthController` mirrors this: in reauth `user` stays set, `isSignedIn` is
`false` and `requiresReauth` is `true`. An app that only looks at `isSignedIn`
shows its sign-in screen, exactly as before.

> **Warning: `user != nil` no longer means signed in.** `user` is also set while
> `requiresReauth`. Gate access to the app on `isSignedIn`, never on `user != nil`.

### `.reauthRequired`

- Entering it clears the tokens and keeps the identity (a `TokenStoring` that
  supports identity stores it separately from the tokens).
- `accessToken()` and `forceRefreshAccessToken()` throw `GrooAuthError.reauthRequired`
  whenever an identity is kept and no tokens exist. On the refresh that was
  refused, the thrown error matches the state the store ends up reporting:
  `.reauthRequired` if the identity was kept, `.signedOut` if it was not (a store
  without identity support, or tokens with no stored user), and the issuer's
  original `.protocolError` if the store could not clear at all (a no-op `clear()`,
  so the state is still `.signedIn`). `registerPasskey` with no tokens throws like
  `accessToken()`. The issuer's OAuth error code goes to the log.
- `signOut()` is explicit and **forgets the identity**: the state becomes `.signedOut`.
- A new successful sign-in **replaces** the kept identity. The SDK accepts any
  account; **checking that it is the same account (`sub`) is the app's job**.
- A refresh whose session changed while it was in flight (an explicit sign-out, or
  a different sign-in) discards its result, success or refusal: no store write and
  no state published, so a late answer can't undo a sign-out or clobber a new user.
  The caller then re-loads and gets the current token, or the no-session error.
  `signOut()` waits up to 5 seconds for an in-flight refresh before revoking, so it
  revokes the live (possibly rotated) refresh token; past that it revokes what it
  has and the late result is discarded.
- After clearing on a refused refresh the session publishes the state the store
  reports. A store without identity support therefore reports `.signedOut`.

### Token-endpoint error classification

| Token endpoint response | Error | State on refresh |
|---|---|---|
| 4xx with an OAuth error body (`invalid_grant`, `invalid_client`, ...) | `.protocolError` | Refresh refused: `.reauthRequired` when the identity is kept, `.signedOut` when the store keeps none, the original `.protocolError` when the store's `clear()` is a no-op (state stays `.signedIn`) |
| 5xx, 408, 429 | `.transport` | Unchanged. Retry later. |
| Anything else (e.g. a 4xx HTML error page, an unparseable body) | `.invalidResponse` | Unchanged |

Only a 4xx OAuth error is the issuer's verdict on the grant. A 408 or 429 is a
timeout or rate limit, and a 5xx is a server failure; none of them should sign
anyone out.

### Custom `TokenStoring` implementations

Two requirements carry the kept identity:

| Requirement | Default |
|---|---|
| `clearTokens(keeping: GrooUser) throws` | Calls `clear()` |
| `loadIdentity() throws -> GrooUser?` | Returns `nil` |

`KeychainTokenStore` and `InMemoryTokenStore` implement both. A custom store that
implements neither keeps today's behaviour: a refused refresh clears it and the
session reports `.signedOut`. The defaults also preserve a store's own clearing
rules, for example an extension's wrapper whose `clear()` is deliberately a no-op.

### Changes in 0.4.4

- A refused refresh now yields `.reauthRequired` (identity kept) instead of `.signedOut`.
- `GrooAuthController.user` is non-nil during reauth; use `isSignedIn` to gate.
- Token-endpoint 5xx, 408 and 429 are `.transport`, not `.protocolError`.
- `TokenStoring` gains `clearTokens(keeping:)` and `loadIdentity()`, with defaults.
- `signOut()` waits up to 5 seconds for an in-flight refresh.

**Rollback:** an app that returns to 0.4.3 or earlier after entering reauth leaves
the `groo_oauth_identity` Keychain item behind. It survives reinstall, like the
tokens, and older versions never read or delete it.

## Error handling

`signIn`, `accessToken`, and `forceRefreshAccessToken` throw `GrooAuthError`. Every case conforms to `LocalizedError`, and messages intentionally surface the underlying detail (server error codes, validation messages) so you can show `error.localizedDescription` directly:

| Case | Meaning |
|---|---|
| `.userCancelled` | The user dismissed the login sheet. |
| `.transport(String)` | Network/URL error. |
| `.protocolError(OAuthProtocolError)` | The provider returned an OAuth `error` response. |
| `.invalidResponse(String)` | A malformed or unexpected response. |
| `.stateMismatch` | The `state` returned didn't match — request rejected. |
| `.idTokenInvalid(String)` | The ID token failed signature/claim verification. |
| `.signedOut` | No session at all, and no kept identity. |
| `.reauthRequired` | The issuer ended the session but the identity is kept. Ask the same person to sign in again. |
| `.passkeyUnavailable` | No passkey on this device for the issuer. Offer `signIn`. |
| `.interactionRequired(OAuthProtocolError)` | The issuer needs a screen the app has none of. Fall back to `signIn`. |
| `.insufficientScope(String)` | The token lacks a scope the request needs, and names it. |

## Sharing tokens with an app extension

To let an extension (e.g. AutoFill, a widget, a share extension) read the same tokens, put both targets in a shared Keychain access group and pass it through:

```swift
let config = GrooAuthConfig(
    // …
    keychainService: "com.example.app.auth",
    keychainAccessGroup: "TEAMID.com.example.app.shared"
)
```

## Testing

Everything the session touches is a protocol, so it's straightforward to drive in tests without a network or browser: inject an `InMemoryTokenStore`, a fake `WebAuthenticating`, and a stub transport. The package's own suite (`swift test`) exercises the full sign-in / refresh / sign-out / state-stream flows this way.

## How it works

1. `signIn` generates a PKCE `verifier`/`challenge`, a random `state`, and a `nonce`, then opens the provider's `/authorize` page via `ASWebAuthenticationSession`.
2. On the redirect back to your custom scheme, it validates `state`, exchanges the code (+ `verifier`) at the token endpoint, and **verifies the ID token** (ES256 signature via JWKS, plus `iss` / `aud` / `exp` / `nonce`).
3. Tokens are stored in the Keychain. `accessToken()` serves the cached token and refreshes it near expiry through a single shared task.
4. `signOut` calls the revocation endpoint (RFC 7009) and clears local storage.

## License

**MIT.** Copyright © 2026 Groo. See [LICENSE](LICENSE).

Relicensed from proprietary on 2026-08-23. It was previously public only so
Swift Package Manager could resolve it in CI, which granted no rights to
anyone; it is now genuinely usable.
