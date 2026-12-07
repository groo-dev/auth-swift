import Foundation
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

/// Decoded shape of a successful token-endpoint response (refresh or authorization_code grant).
struct TokenResponse: Decodable, Sendable {
    let access_token: String
    let refresh_token: String
    let token_type: String
    let expires_in: Int
    let id_token: String?
    let scope: String?
}

/// Test-only seam: fixes the PKCE verifier/challenge and the `state`/`nonce`
/// `signIn` would otherwise generate randomly, so tests can pre-sign a matching
/// `id_token` (which must carry the exact `nonce`) and assert on the exact
/// `state` echoed back in the callback URL. Only reachable via the internal
/// init below — the public init always generates fresh random values.
struct PKCEOverride: Sendable {
    let state: String
    let nonce: String
    let verifier: String
}

/// Owns the OAuth token lifecycle: discovery caching, token exchange, and refresh.
///
/// Refresh is single-flight: concurrent callers that all observe an expired access
/// token share one in-flight `performRefresh()` rather than each firing their own
/// request at the token endpoint. See `refresh()`.
public actor GrooAuthSession {
    private let config: GrooAuthConfig
    private let tokenStore: TokenStoring
    private let transport: HTTPTransporting
    private let webAuthenticator: WebAuthenticating
    private let passkeyAuthenticator: PasskeyAuthenticating
    private let now: @Sendable () -> Date

    /// Cached discovery document — fetched at most once per session instance.
    private var discovery: DiscoveryDocument?

    /// Cached JWKS — fetched at most once per session instance, reused by every
    /// `id_token` verification (`signIn`, and future refresh-time re-verification).
    private var jwks: JWKS?

    /// The in-flight refresh, if any. Concurrent `refresh()` callers await this
    /// shared task instead of starting a second one.
    private var refreshTask: Task<Void, Error>?

    /// Fixed PKCE verifier/state/nonce for tests (`nil` in production — see `PKCEOverride`).
    private let pkceOverride: PKCEOverride?

    /// How long `signOut` waits for an in-flight refresh (test seam, not API).
    private var signOutRefreshWait: Duration = .seconds(5)

    func setSignOutRefreshWaitForTesting(_ wait: Duration) { signOutRefreshWait = wait }

    /// Keeps the process alive around a cross-process refresh (test seam, not API).
    private var activityRunner: ActivityRunning = ProcessInfoActivityRunner()

    func setActivityRunnerForTesting(_ runner: ActivityRunning) { activityRunner = runner }

    /// Subscribers to `stateStream`, keyed so a dropped subscriber's continuation
    /// can be pruned individually (see `stateStream`'s `onTermination`).
    /// `publish` fans a state change out to all of them.
    private var stateContinuations: [UUID: AsyncStream<GrooAuthState>.Continuation] = [:]

    public init(
        config: GrooAuthConfig,
        tokenStore: TokenStoring,
        transport: HTTPTransporting,
        webAuthenticator: WebAuthenticating,
        passkeyAuthenticator: PasskeyAuthenticating = ASPasskeyAuthenticator(),
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.config = config
        self.tokenStore = tokenStore
        self.transport = transport
        self.webAuthenticator = webAuthenticator
        self.passkeyAuthenticator = passkeyAuthenticator
        self.now = now
        self.pkceOverride = nil
    }

    /// Convenience init for app call sites: wires up the production
    /// `URLSessionTransport` and `ASWebAuthenticator` so callers don't need to
    /// construct them by hand. Equivalent to calling the full init with those
    /// two defaults and `now: Date.init`.
    public init(config: GrooAuthConfig, tokenStore: TokenStoring) {
        self.init(
            config: config,
            tokenStore: tokenStore,
            transport: URLSessionTransport(),
            webAuthenticator: ASWebAuthenticator(),
            passkeyAuthenticator: ASPasskeyAuthenticator(),
            now: Date.init
        )
    }

    /// Test-only seam (see `PKCEOverride`). Requires the override explicitly (no
    /// default) so this can never be selected by a production call site that omits it.
    init(
        config: GrooAuthConfig,
        tokenStore: TokenStoring,
        transport: HTTPTransporting,
        webAuthenticator: WebAuthenticating,
        passkeyAuthenticator: PasskeyAuthenticating = ASPasskeyAuthenticator(),
        now: @escaping @Sendable () -> Date = Date.init,
        pkceOverride: PKCEOverride
    ) {
        self.config = config
        self.tokenStore = tokenStore
        self.transport = transport
        self.webAuthenticator = webAuthenticator
        self.passkeyAuthenticator = passkeyAuthenticator
        self.now = now
        self.pkceOverride = pkceOverride
    }

    // MARK: - Public state

    public func currentState() async -> GrooAuthState {
        computeCurrentState()
    }

    private func computeCurrentState() -> GrooAuthState {
        if let tokens = (try? tokenStore.load()) ?? nil, let user = tokens.user {
            return .signedIn(user)
        }
        if let kept = keptIdentity() {
            return .reauthRequired(kept)
        }
        return .signedOut
    }

    /// The identity kept across a refused refresh. A store that fails to read it
    /// is treated as holding none (as `load()` failures are), but loudly.
    private func keptIdentity() -> GrooUser? {
        do {
            return try tokenStore.loadIdentity()
        } catch {
            GrooAuthLog.token.error("loadIdentity failed: \(String(describing: error), privacy: .public)")
            return nil
        }
    }

    /// True when the stored refresh token is no longer the one this refresh was
    /// started with: a sign-out or a new sign-in completed while the token
    /// request was in flight, so its outcome describes a session that is gone and
    /// must not be written back (it would resurrect a signed-out person).
    private func sessionChanged(since tokens: StoredTokens) -> Bool {
        let current: StoredTokens?
        do {
            current = try tokenStore.load()
        } catch {
            // Fail closed: if the store cannot be read, nothing is written back.
            GrooAuthLog.token.error("could not re-read tokens after refresh: \(String(describing: error), privacy: .public)")
            GrooAuthLog.signin.notice("performRefresh: session changed during refresh, result discarded")
            return true
        }
        if current?.refreshToken != tokens.refreshToken {
            GrooAuthLog.signin.notice("performRefresh: session changed during refresh, result discarded")
            return true
        }
        return false
    }

    /// The error for "no tokens": reauth when an identity is kept, else signed out.
    private func noSessionError() -> GrooAuthError {
        keptIdentity() != nil ? .reauthRequired : .signedOut
    }

    /// Emits on every state change: `signIn` success and refresh success emit
    /// `.signedIn`; a refused refresh emits `.reauthRequired` (identity kept) and
    /// sign-out emits `.signedOut`. A new
    /// subscriber immediately receives the current state, then subsequent changes.
    public var stateStream: AsyncStream<GrooAuthState> {
        let id = UUID()
        var continuation: AsyncStream<GrooAuthState>.Continuation!
        let stream = AsyncStream<GrooAuthState> { continuation = $0 }
        continuation.yield(computeCurrentState())
        stateContinuations[id] = continuation
        // Without this, every subscriber that stops iterating (view disappears,
        // task cancelled, stream simply dropped) leaves its continuation in
        // `stateContinuations` forever — an unbounded leak for the actor's
        // lifetime. Pruning here keeps the dictionary sized to actual live
        // subscribers.
        continuation.onTermination = { [weak self] _ in
            Task { await self?.removeContinuation(id) }
        }
        return stream
    }

    private func removeContinuation(_ id: UUID) {
        stateContinuations.removeValue(forKey: id)
    }

    private func publish(_ state: GrooAuthState) {
        for continuation in stateContinuations.values {
            continuation.yield(state)
        }
    }

    /// Test-only introspection into subscriber count — not part of the public
    /// API. Lets tests assert that a dropped `stateStream` subscriber is
    /// actually pruned rather than leaking (see `removeContinuation`).
    func stateContinuationCountForTesting() -> Int {
        stateContinuations.count
    }

    /// Returns a valid access token, refreshing first if the cached one is expired
    /// (or within 60s of expiry). Throws `.reauthRequired` if there are no
    /// tokens but the identity is kept, `.signedOut` if there is nothing at all.
    public func accessToken() async throws -> String {
        guard let tokens = try tokenStore.load() else {
            let outcome = noSessionError()
            GrooAuthLog.signin.notice("accessToken: no stored tokens, outcome=\(String(describing: outcome), privacy: .public)")
            throw outcome
        }
        if tokens.expiresAt.timeIntervalSince(now()) > 60 {
            GrooAuthLog.signin.notice("accessToken: cache hit")
            return tokens.accessToken
        }
        GrooAuthLog.signin.notice("accessToken: cache expired, refreshing")
        try await refresh()
        guard let refreshed = try tokenStore.load() else {
            throw noSessionError()
        }
        return refreshed.accessToken
    }

    /// Forces a token refresh regardless of the cached token's expiry, then
    /// returns the refreshed access token. Callers use this after a request
    /// comes back `401` despite `accessToken()` having handed out what looked
    /// like a still-valid token (e.g. the token was revoked server-side).
    /// Single-flight, same as `accessToken()`'s own refresh path. Throws
    /// If the refresh token itself is rejected, the error matches the resulting
    /// state, which is also published on `stateStream`: `.reauthRequired` when
    /// the identity is kept, `.signedOut` when the store keeps none, and the
    /// issuer's original `.protocolError` when the store's `clear()` is a no-op
    /// (the state is then still `.signedIn`). With no tokens left it throws
    /// `.reauthRequired` if an identity is kept, else `.signedOut`.
    ///
    /// `rejectedAccessToken` is the token the server answered `401` to. It
    /// matters only with `GrooAuthConfig.refreshLockURL` set: there, a forced
    /// refresh that finds a DIFFERENT access token stored once it holds the lock
    /// returns that one instead — another process already refreshed.
    ///
    /// **Callers sharing a sign-in across processes should pass it.** `nil`
    /// means "the token stored now", read when this call starts. If another
    /// process refreshed between the 401 and this call, the token stored now is
    /// already the new one, `nil` names it as rejected, and this refreshes again
    /// — safe (it presents the current refresh token, under the lock) but an
    /// unnecessary rotation.
    public func forceRefreshAccessToken(rejectedAccessToken: String? = nil) async throws -> String {
        if config.refreshLockURL != nil {
            let rejected = try rejectedAccessToken ?? tokenStore.load()?.accessToken
            try await refresh(.rejected(rejected))
        } else {
            try await refresh()
        }
        guard let refreshed = try tokenStore.load() else {
            throw noSessionError()
        }
        return refreshed.accessToken
    }

    // MARK: - Single-flight refresh

    /// Refreshes the access token using the stored refresh token.
    ///
    /// Single-flight: if a refresh is already in progress, this awaits that same
    /// task rather than starting a new one. Because `GrooAuthSession` is an actor,
    /// concurrent callers serialize on entry — the first to arrive installs
    /// `refreshTask` and suspends on `task.value`; every other caller observes the
    /// already-installed task and awaits it too. Net effect: exactly one
    /// `performRefresh()` (and therefore exactly one token-endpoint request) no
    /// matter how many callers raced in. Never auto-retries on failure.
    func refresh(_ reason: RefreshReason = .expired) async throws {
        if let existing = refreshTask {
            try await existing.value
            return
        }
        let task = Task { try await self.performRefresh(reason) }
        refreshTask = task
        defer { refreshTask = nil }
        try await task.value
    }

    /// Why a refresh was asked for, which decides when another process's
    /// refresh makes this one unnecessary (see `refreshAcrossProcesses`).
    enum RefreshReason: Sendable {
        /// The stored access token is expired or within 60 s of it.
        case expired
        /// The server answered 401 to this access token (`nil`: none was stored).
        case rejected(String?)
    }

    private func performRefresh(_ reason: RefreshReason) async throws {
        guard let lockURL = config.refreshLockURL else {
            return try await refreshWithIssuer(timeout: nil)
        }
        try await refreshAcrossProcesses(lockURL: lockURL, reason: reason)
    }

    /// Refresh when other processes (an app's extensions) share this sign-in.
    ///
    /// The issuer rotates the refresh token on every use and treats a replay as
    /// theft, revoking the whole sign-in. So the refresh happens under a lock
    /// every process takes, and the stored tokens are READ AGAIN under it: if
    /// another process refreshed while this one waited, its result is used and
    /// the issuer is not called. A forced refresh (after a 401) still refreshes
    /// a token that looks valid, but only if it is the token that was refused.
    ///
    /// The whole of it runs inside a background activity, and the token request
    /// times out in 30 s, so iOS does not suspend this process while it holds
    /// the lock; if the system ends the activity anyway, the refresh is
    /// cancelled and the lock released.
    private func refreshAcrossProcesses(lockURL: URL, reason: RefreshReason) async throws {
        GrooAuthLog.signin.notice("performRefresh: start (cross-process)")
        guard let startedWith = try tokenStore.load() else {
            let outcome = noSessionError()
            GrooAuthLog.signin.notice("performRefresh: no stored tokens, outcome=\(String(describing: outcome), privacy: .public)")
            throw outcome
        }
        // Fetched before the lock so a first-run discovery fetch is not part of
        // the time the lock is held.
        _ = try await loadDiscovery()

        // The activity begins BEFORE the work exists, so the process is kept
        // alive from before the lock is requested; an expiry that arrives first
        // is remembered by the box and cancels the work as soon as it is set.
        //
        // An expiry that lands after the issuer rotated the refresh token but
        // before the successor is saved loses the successor: the store keeps
        // the consumed token. That recovers by itself if the next refresh comes
        // within the issuer's 120 s grace window (REFRESH_REPLAY_TTL in
        // runtime's oauth.service.ts), which answers a replay with the same
        // successor; after it, the replay reads as theft and the sign-in is
        // revoked. Holding the lock past expiry instead would risk 0xdead10cc
        // for every process sharing the sign-in, so the narrow window is the
        // cheaper failure.
        let box = CancelBox()
        let activity = BackgroundActivity.begin(reason: "Groo sign-in token refresh",
                                                runner: activityRunner) { box.cancel() }
        defer { activity.end() }
        let work = Task {
            try await self.refreshUnderLock(lockURL: lockURL, startedWith: startedWith,
                                            reason: reason, activity: activity)
        }
        box.set(work)
        try await withTaskCancellationHandler {
            try await work.value
        } onCancel: {
            work.cancel()
        }
    }

    private func refreshUnderLock(lockURL: URL, startedWith: StoredTokens, reason: RefreshReason,
                                  activity: BackgroundActivity) async throws {
        try await CrossProcessLock(url: lockURL).withLock(onRelease: { activity.lockReleased() }) {
            guard let current = try tokenStore.load() else {
                let outcome = noSessionError()
                GrooAuthLog.signin.notice("performRefresh: tokens gone once the lock was held, outcome=\(String(describing: outcome), privacy: .public)")
                throw outcome
            }
            if current.refreshToken != startedWith.refreshToken {
                GrooAuthLog.signin.notice("performRefresh: another process refreshed, using its tokens")
                return
            }
            switch reason {
            case .expired:
                if current.expiresAt.timeIntervalSince(now()) > 60 {
                    GrooAuthLog.signin.notice("performRefresh: stored token now valid, not refreshing")
                    return
                }
            case .rejected(let rejected):
                if current.accessToken != rejected {
                    GrooAuthLog.signin.notice("performRefresh: stored token is not the rejected one, not refreshing")
                    return
                }
            }
            try await refreshWithIssuer(timeout: 30)
        }
    }

    /// Presents the stored refresh token to the issuer and stores the result.
    /// `timeout` bounds the token request; `nil` keeps the request's default.
    /// Runs a token-store write under the cross-process refresh lock when one is
    /// configured, so a refresh in another process — which re-reads, calls the
    /// issuer and saves, all under that lock — cannot save its family back
    /// over a sign-out or a new sign-in that landed in between. If the lock
    /// cannot be had (open failed, cancelled while waiting, or another process
    /// held it past its timeout) the write happens anyway: a sign-out that does not clear is
    /// worse than the race. Not for writes already under the lock (the refresh
    /// path itself): a second `flock` on a new descriptor would wait on this
    /// process's own lock.
    private func withStoreLock(_ write: () throws -> Void) async throws {
        guard let lockURL = config.refreshLockURL else { return try write() }
        var wrote = false
        do {
            try await CrossProcessLock(url: lockURL).withLock {
                wrote = true
                try write()
            }
        } catch {
            if wrote { throw error }
            GrooAuthLog.token.error("store write without the refresh lock: \(String(describing: error), privacy: .public)")
            try write()
        }
    }

    private func refreshWithIssuer(timeout: TimeInterval?) async throws {
        GrooAuthLog.signin.notice("performRefresh: start")
        guard let tokens = try tokenStore.load() else {
            let outcome = noSessionError()
            GrooAuthLog.signin.notice("performRefresh: no stored tokens, outcome=\(String(describing: outcome), privacy: .public)")
            throw outcome
        }
        do {
            let response = try await requestToken(parameters: withResource([
                "grant_type": "refresh_token",
                "refresh_token": tokens.refreshToken,
                "client_id": config.clientId,
            ]), timeout: timeout)
            if sessionChanged(since: tokens) { return }
            let stored = StoredTokens(
                accessToken: response.access_token,
                refreshToken: response.refresh_token,
                tokenType: response.token_type,
                expiresAt: now().addingTimeInterval(TimeInterval(response.expires_in)),
                idToken: response.id_token,
                scope: response.scope,
                user: tokens.user
            )
            try tokenStore.save(stored)
            if let user = stored.user {
                publish(.signedIn(user))
            }
            GrooAuthLog.signin.notice("performRefresh: done, outcome=success")
        } catch let error as GrooAuthError {
            if case .protocolError(let oauth) = error {
                // The session was replaced while this was in flight (sign-out, or
                // another sign-in): the verdict is about a token that is gone.
                // Return like the success path so callers re-load and get
                // whatever is current, or noSessionError() if nothing is.
                if sessionChanged(since: tokens) { return }
                // The issuer refused the refresh token. Nothing can renew it, but
                // who signed in is still known: keep that, drop the tokens, and ask
                // for a sign-in rather than forgetting the person and their data.
                guard let user = tokens.user else {
                    GrooAuthLog.signin.error("performRefresh: refused (\(oauth.error, privacy: .public)) and no stored user, signing out")
                    do { try tokenStore.clear() } catch {
                        GrooAuthLog.token.error("performRefresh: clear failed: \(String(describing: error), privacy: .public)")
                    }
                    throw publishAndErrorForRefusal(error)
                }
                do {
                    try tokenStore.clearTokens(keeping: user)
                } catch {
                    GrooAuthLog.token.error("performRefresh: clearTokens(keeping:) failed: \(String(describing: error), privacy: .public)")
                }
                GrooAuthLog.signin.notice("performRefresh: refused (\(oauth.error, privacy: .public)), reauth required, identity kept")
                // Publish what the store will actually report: a store that cannot
                // keep the identity (or cannot clear) must not be contradicted.
                throw publishAndErrorForRefusal(error)
            }
            GrooAuthLog.signin.error("performRefresh: done, outcome=failed error=\(String(describing: error), privacy: .public)")
            throw error
        }
    }

    /// Publishes the state the store now reports after a refused refresh and
    /// returns the error that agrees with it: `.reauthRequired` / `.signedOut`
    /// match the resulting state; if the store could not clear (a no-op `clear()`,
    /// e.g. an extension's non-destructive store) the state is still `.signedIn`,
    /// so the issuer's original `.protocolError` is surfaced as before.
    private func publishAndErrorForRefusal(_ refusal: GrooAuthError) -> GrooAuthError {
        let resulting = computeCurrentState()
        publish(resulting)
        switch resulting {
        case .reauthRequired: return .reauthRequired
        case .signedOut: return .signedOut
        case .signedIn: return refusal
        }
    }

    // MARK: - Sign-in

    /// Drives the authorization-code + PKCE flow via `webAuthenticator`, verifies
    /// the returned `id_token`, stores the resulting tokens, and returns the user.
    ///
    /// Nothing is persisted unless every step succeeds: a cancelled/failed
    /// presentation, a `state` mismatch, an `error=` callback, a failed token
    /// exchange, or a failed `id_token` verification all leave the token store
    /// untouched.
    public func signIn(
        presentationAnchor: ASPresentationAnchor,
        prompt: GrooAuthPrompt? = nil
    ) async throws -> GrooUser {
        // `step` always names the last step *entered* (updated before each
        // stage), so the catch block below can log exactly where signIn
        // failed even though the throw sites are scattered — this makes the
        // final `signin.error` line answer "which step was last to log
        // before failure/crash" without needing a log line at every throw.
        var step = "start"
        GrooAuthLog.signin.notice("signIn: start")
        do {
            let verifier: String
            let state: String
            let nonce: String
            if let pkceOverride {
                verifier = pkceOverride.verifier
                state = pkceOverride.state
                nonce = pkceOverride.nonce
            } else {
                verifier = PKCE.generateVerifier()
                state = PKCE.randomURLSafe(byteCount: 16)
                nonce = PKCE.randomURLSafe(byteCount: 16)
            }
            let challenge = PKCE.challenge(for: verifier)
            step = "pkce+state+nonce generated"
            // Never log verifier/nonce (nonce round-trips inside the signed id_token,
            // so logging it would let a log reader forge a matching assertion). state
            // is safe: it's a one-shot anti-CSRF value, not a long-term secret.
            GrooAuthLog.signin.notice("signIn: pkce+state+nonce generated state=\(state, privacy: .public)")

            step = "loadDiscovery"
            GrooAuthLog.signin.notice("signIn: loadDiscovery start")
            let doc = try await loadDiscovery()
            GrooAuthLog.signin.notice("signIn: loadDiscovery done authorizationEndpointHost=\(doc.authorizationEndpoint.host ?? "nil", privacy: .public)")

            step = "build authorize URL"
            guard var components = URLComponents(url: doc.authorizationEndpoint, resolvingAgainstBaseURL: false) else {
                throw GrooAuthError.invalidResponse("authorization_endpoint is not a valid URL: \(doc.authorizationEndpoint)")
            }
            components.queryItems = [
                URLQueryItem(name: "response_type", value: "code"),
                URLQueryItem(name: "client_id", value: config.clientId),
                URLQueryItem(name: "redirect_uri", value: config.redirectURI),
                URLQueryItem(name: "scope", value: config.scopeString),
                URLQueryItem(name: "state", value: state),
                URLQueryItem(name: "nonce", value: nonce),
                URLQueryItem(name: "code_challenge", value: challenge),
                URLQueryItem(name: "code_challenge_method", value: "S256"),
            ] + resourceQueryItems
            // OIDC `prompt`. Omitted by default so a workspace's apps keep single
            // sign-on: with a live browser session and existing consent the issuer
            // returns a code with no screen, which is the behaviour every other
            // Groo app relies on.
            //
            // `.login` is what a sign-in SCREEN sends. That screen is only reachable
            // when this device holds no tokens, which is exactly the moment silently
            // reusing whoever the browser still remembers is wrong — it is how
            // "Sign Out" then "Sign In" returned the same account with no prompt,
            // and on a shared device returned it to the next person.
            if let prompt {
                components.queryItems?.append(URLQueryItem(name: "prompt", value: prompt.rawValue))
            }
            guard let authorizeURL = components.url else {
                throw GrooAuthError.invalidResponse("failed to construct authorization URL")
            }
            step = "authorize URL built"
            // No secret in this URL: code_challenge is a one-way hash of the verifier.
            GrooAuthLog.signin.notice("signIn: authorize URL built url=\(authorizeURL.absoluteString, privacy: .public)")

            step = "calling webAuthenticator.authenticate"
            GrooAuthLog.signin.notice("signIn: calling webAuthenticator.authenticate")
            let callbackURL = try await webAuthenticator.authenticate(
                url: authorizeURL,
                callbackScheme: config.callbackScheme,
                anchor: presentationAnchor
            )

            let callbackItems = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)?.queryItems ?? []
            func value(_ name: String) -> String? { callbackItems.first(where: { $0.name == name })?.value }
            let hasCodeInCallback = value("code") != nil
            step = "callback returned"
            GrooAuthLog.signin.notice("signIn: callback returned scheme=\(callbackURL.scheme ?? "nil", privacy: .public) host=\(callbackURL.host ?? "nil", privacy: .public) hasCode=\(hasCodeInCallback, privacy: .public)")

            step = "check callback error param"
            if let callbackError = value("error") {
                throw GrooAuthError.protocolError(OAuthProtocolError(error: callbackError, errorDescription: value("error_description")))
            }
            step = "verify state"
            guard let returnedState = value("state"), returnedState == state else {
                GrooAuthLog.signin.error("signIn: state mismatch expected=\(state, privacy: .public) got=\(value("state") ?? "nil", privacy: .public)")
                throw GrooAuthError.stateMismatch
            }
            GrooAuthLog.signin.notice("signIn: state verified")
            step = "extract code"
            guard let code = value("code") else {
                throw GrooAuthError.invalidResponse("callback URL is missing code")
            }

            step = "redeem code"
            return try await redeemCode(code, verifier: verifier, nonce: nonce, doc: doc)
        } catch {
            GrooAuthLog.signin.error("signIn FAILED at step=\(step, privacy: .public): \(String(describing: error), privacy: .public)")
            throw error
        }
    }

    /// Calls the issuer's `/v1/account/*` surface with a valid access token.
    ///
    /// The account API lives at the issuer, not at any product's API, and it is
    /// Bearer-only by design — cookies and PATs are refused there, which is what
    /// keeps it CSRF-immune. This method exists so `GrooAuthUI` can reach it
    /// without being handed the transport or being told how a token is obtained;
    /// the token is refreshed if near expiry, exactly as `accessToken()` does.
    ///
    /// Returns the raw body. Decoding belongs to the caller, which knows what it
    /// asked for.
    ///
    /// - Parameter path: relative to the issuer, e.g. `v1/account/profile`.
    public func accountRequest(path: String, method: String = "GET", body: Data? = nil) async throws -> Data {
        let token = try await accessToken()
        var request = URLRequest(url: config.issuer.appendingPathComponent(path))
        request.httpMethod = method
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }

        let (data, http) = try await transport.send(request)
        if (200..<300).contains(http.statusCode) { return data }

        let message = (try? OAuthProtocolError.decode(data))?.error
        // The 403 this surface returns when a scope is missing names the scope,
        // and that specific failure has a specific fix — approve it at the next
        // sign-in. Pulling the name out here means the app does not have to parse
        // an error string to say something true.
        if http.statusCode == 403, let message, let scope = Self.missingScope(in: message) {
            throw GrooAuthError.insufficientScope(scope)
        }
        throw GrooAuthError.protocolError(OAuthProtocolError(
            error: message ?? "account request failed with HTTP \(http.statusCode)",
            errorDescription: nil
        ))
    }

    /// Pulls `accounts:profile` out of `missing required scope "accounts:profile"`.
    static func missingScope(in message: String) -> String? {
        guard message.contains("scope") else { return nil }
        let parts = message.split(separator: "\"")
        guard parts.count >= 2 else { return nil }
        return String(parts[1])
    }

    /// Signs in with a passkey, natively — no browser at any point.
    ///
    /// The ceremony is the platform's; everything after it is the same OAuth flow
    /// `signIn` runs. The assertion buys a one-time ticket, the ticket buys one
    /// trip through `/authorize`, and `/authorize` answers with a code exactly as
    /// it does for a browser. That indirection is deliberate: the issuer decides
    /// entitlement, consent and scope in ONE place, and a native sign-in that
    /// minted its own code would be a second copy of those rules.
    ///
    /// Throws `.passkeyUnavailable` when this device holds no passkey for the
    /// issuer, and `.interactionRequired` when the issuer needs to show something
    /// this app cannot render — consent, a step-up challenge, or a refusal. Both
    /// mean "use `signIn` instead", and neither is a failure worth alarming
    /// anyone about.
    public func signInWithPasskey(presentationAnchor: ASPresentationAnchor) async throws -> GrooUser {
        var step = "start"
        GrooAuthLog.signin.notice("passkey: start")
        do {
            guard let relyingParty = config.issuer.host else {
                throw GrooAuthError.invalidResponse("issuer has no host to use as a relying party: \(config.issuer)")
            }

            step = "loadDiscovery"
            let doc = try await loadDiscovery()

            step = "authentication options"
            GrooAuthLog.signin.notice("passkey: requesting options rp=\(relyingParty, privacy: .public)")
            let options = try await passkeyAuthenticationOptions()

            step = "platform assertion"
            GrooAuthLog.signin.notice("passkey: presenting platform sheet")
            let assertion = try await passkeyAuthenticator.assert(
                relyingPartyIdentifier: relyingParty,
                challenge: options.challengeData,
                allowedCredentialIDs: options.allowedCredentialIDs,
                anchor: presentationAnchor
            )

            step = "verify assertion"
            GrooAuthLog.signin.notice("passkey: assertion obtained, verifying")
            let ticket = try await redeemAssertionForTicket(assertion, challenge: options.challenge)

            let verifier: String
            let state: String
            let nonce: String
            if let pkceOverride {
                verifier = pkceOverride.verifier
                state = pkceOverride.state
                nonce = pkceOverride.nonce
            } else {
                verifier = PKCE.generateVerifier()
                state = PKCE.randomURLSafe(byteCount: 16)
                nonce = PKCE.randomURLSafe(byteCount: 16)
            }

            step = "authorize with ticket"
            let code = try await authorizationCode(
                ticket: ticket,
                challenge: PKCE.challenge(for: verifier),
                state: state,
                nonce: nonce,
                doc: doc
            )

            step = "redeem code"
            return try await redeemCode(code, verifier: verifier, nonce: nonce, doc: doc)
        } catch {
            GrooAuthLog.signin.error("passkey FAILED at step=\(step, privacy: .public): \(String(describing: error), privacy: .public)")
            throw error
        }
    }

    /// Creates a passkey on this device and registers it with the issuer.
    ///
    /// The one account action a web console cannot do for someone: a passkey is
    /// bound to the authenticator that made it, so a browser elsewhere cannot
    /// enrol this phone.
    ///
    /// Both endpoints are step-up gated — adding a credential that can
    /// authenticate the account outright is as sensitive as changing a password —
    /// so this throws `.insufficientScope` when the scope is missing and
    /// `.protocolError` carrying the issuer's own refusal when the sign-in is too
    /// old. Callers should offer a fresh sign-in rather than retrying.
    ///
    /// - Parameter name: what the passkey is called in the account's list. The
    ///   issuer picks a device label when this is nil.
    @discardableResult
    public func registerPasskey(name: String? = nil, presentationAnchor: ASPresentationAnchor) async throws -> Bool {
        guard let relyingParty = config.issuer.host else {
            throw GrooAuthError.invalidResponse("issuer has no host to use as a relying party: \(config.issuer)")
        }
        guard let tokens = try tokenStore.load() else { throw noSessionError() }
        guard let user = tokens.user else { throw GrooAuthError.signedOut }

        struct OptionsWire: Decodable {
            struct Options: Decodable {
                struct User: Decodable { let id: String; let name: String? }
                let challenge: String
                let user: User
            }
            let options: Options
        }

        let optionsData = try await accountRequest(path: "v1/account/passkeys/register/options", method: "POST")
        guard let wire = try? JSONDecoder().decode(OptionsWire.self, from: optionsData) else {
            throw GrooAuthError.invalidResponse("passkey registration options were not the expected shape")
        }
        guard let challenge = Data(base64URLEncoded: wire.options.challenge) else {
            throw GrooAuthError.invalidResponse("passkey challenge is not valid base64url")
        }
        // The server's own user handle, not the `sub` reformatted here. WebAuthn
        // stores these bytes verbatim and a later assertion is matched against
        // them, so inventing an encoding produces a credential the server cannot
        // recognise — and it fails at sign-in, not here.
        guard let userID = Data(base64URLEncoded: wire.options.user.id) else {
            throw GrooAuthError.invalidResponse("passkey user handle is not valid base64url")
        }

        let created = try await passkeyAuthenticator.register(
            relyingPartyIdentifier: relyingParty,
            challenge: challenge,
            userID: userID,
            userName: wire.options.user.name ?? user.email ?? user.sub,
            anchor: presentationAnchor
        )

        var body: [String: Any] = [
            "challenge": wire.options.challenge,
            "response": [
                "id": created.credentialID,
                "rawId": created.credentialID,
                "type": "public-key",
                "clientExtensionResults": [:] as [String: Any],
                "response": [
                    "clientDataJSON": created.clientDataJSON,
                    "attestationObject": created.attestationObject,
                ] as [String: Any],
            ] as [String: Any],
        ]
        if let name { body["name"] = name }

        _ = try await accountRequest(
            path: "v1/account/passkeys/register/verify",
            method: "POST",
            body: try JSONSerialization.data(withJSONObject: body)
        )
        GrooAuthLog.signin.notice("registerPasskey: registered")
        return true
    }

    /// The server's `PublicKeyCredentialRequestOptionsJSON`, decoded far enough to
    /// drive the platform sheet.
    private struct PasskeyOptions {
        let challenge: String
        let challengeData: Data
        let allowedCredentialIDs: [Data]
    }

    private struct OptionsEnvelope: Decodable {
        struct Options: Decodable {
            struct Credential: Decodable { let id: String }
            let challenge: String
            let allowCredentials: [Credential]?
        }
        let options: Options
    }

    private func passkeyAuthenticationOptions() async throws -> PasskeyOptions {
        var request = URLRequest(url: config.issuer.appendingPathComponent("v1/auth/passkey/authenticate/options"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let (data, http) = try await transport.send(request)
        guard (200..<300).contains(http.statusCode) else {
            throw GrooAuthError.transport("passkey options failed with HTTP \(http.statusCode)")
        }
        let envelope: OptionsEnvelope
        do {
            envelope = try JSONDecoder().decode(OptionsEnvelope.self, from: data)
        } catch {
            throw GrooAuthError.invalidResponse("passkey options were not the expected shape: \(error)")
        }
        guard let challengeData = Data(base64URLEncoded: envelope.options.challenge) else {
            throw GrooAuthError.invalidResponse("passkey challenge is not valid base64url")
        }
        return PasskeyOptions(
            challenge: envelope.options.challenge,
            challengeData: challengeData,
            // A sign-in names no credentials — the person has not said who they
            // are, so any passkey for this relying party may answer.
            allowedCredentialIDs: (envelope.options.allowCredentials ?? []).compactMap {
                Data(base64URLEncoded: $0.id)
            }
        )
    }

    private struct TicketEnvelope: Decodable { let authTicket: String }

    private func redeemAssertionForTicket(_ assertion: PasskeyAssertion, challenge: String) async throws -> String {
        var response: [String: Any] = [
            "id": assertion.credentialID,
            "rawId": assertion.credentialID,
            "type": "public-key",
            "clientExtensionResults": [:] as [String: Any],
            "response": [
                "clientDataJSON": assertion.clientDataJSON,
                "authenticatorData": assertion.authenticatorData,
                "signature": assertion.signature,
            ] as [String: Any],
        ]
        if let userHandle = assertion.userHandle, var inner = response["response"] as? [String: Any] {
            inner["userHandle"] = userHandle
            response["response"] = inner
        }

        var request = URLRequest(url: config.issuer.appendingPathComponent("v1/auth/passkey/authenticate/verify"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "response": response,
            "challenge": challenge,
            "client_id": config.clientId,
            "redirect_uri": config.redirectURI,
            "native_auth_ticket": true,
        ])

        let (data, http) = try await transport.send(request)
        guard (200..<300).contains(http.statusCode) else {
            // The issuer's own words: "Your account is pending approval" and
            // "Authentication failed" both matter to the person and neither is
            // something this SDK can say better.
            if let oauth = try? OAuthProtocolError.decode(data) {
                throw GrooAuthError.protocolError(oauth)
            }
            throw GrooAuthError.transport("passkey verification failed with HTTP \(http.statusCode)")
        }
        guard let envelope = try? JSONDecoder().decode(TicketEnvelope.self, from: data) else {
            // A step-up answer lands here: it is a 200 carrying stepUpToken rather
            // than a ticket, and it needs a screen this app does not have.
            throw GrooAuthError.interactionRequired(OAuthProtocolError(
                error: "interaction_required",
                errorDescription: "this sign-in needs to be completed in a browser"
            ))
        }
        return envelope.authTicket
    }

    /// Spends the ticket at `/authorize` and reads the code out of the redirect.
    private func authorizationCode(
        ticket: String,
        challenge: String,
        state: String,
        nonce: String,
        doc: DiscoveryDocument
    ) async throws -> String {
        guard var components = URLComponents(url: doc.authorizationEndpoint, resolvingAgainstBaseURL: false) else {
            throw GrooAuthError.invalidResponse("authorization_endpoint is not a valid URL: \(doc.authorizationEndpoint)")
        }
        components.queryItems = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: config.clientId),
            URLQueryItem(name: "redirect_uri", value: config.redirectURI),
            URLQueryItem(name: "scope", value: config.scopeString),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "nonce", value: nonce),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "auth_ticket", value: ticket),
        ] + resourceQueryItems
        guard let url = components.url else {
            throw GrooAuthError.invalidResponse("failed to construct authorization URL")
        }

        let (_, http) = try await transport.sendWithoutFollowingRedirects(URLRequest(url: url))
        guard let location = http.value(forHTTPHeaderField: "Location") else {
            // Anything but a redirect means the request was refused before it
            // reached the point of having somewhere to send us.
            throw GrooAuthError.invalidResponse("authorize answered HTTP \(http.statusCode) with no Location")
        }
        guard let redirect = URLComponents(string: location) else {
            throw GrooAuthError.invalidResponse("authorize returned an unreadable Location")
        }
        let items = redirect.queryItems ?? []
        func value(_ name: String) -> String? { items.first(where: { $0.name == name })?.value }

        if let error = value("error") {
            let oauth = OAuthProtocolError(error: error, errorDescription: value("error_description"))
            // The issuer needs to show a screen — consent, step-up, no access.
            // Distinct from a protocol error so the caller knows the hosted flow
            // will succeed where this one could not.
            if error == "interaction_required" || error == "access_denied" {
                throw GrooAuthError.interactionRequired(oauth)
            }
            throw GrooAuthError.protocolError(oauth)
        }
        guard let returnedState = value("state"), returnedState == state else {
            throw GrooAuthError.stateMismatch
        }
        guard let code = value("code") else {
            // A redirect somewhere that is not the callback — a login or consent
            // page — is the issuer asking for a browser.
            throw GrooAuthError.interactionRequired(OAuthProtocolError(
                error: "interaction_required",
                errorDescription: "the issuer needs this sign-in completed in a browser"
            ))
        }
        return code
    }

    /// Everything after an authorization code is in hand: exchange it, verify the
    /// `id_token`, store the tokens, publish.
    ///
    /// Shared by `signIn` and `signInWithPasskey`, which differ ONLY in how the
    /// code was obtained — one through a browser, one through a platform
    /// assertion. Duplicating the tail would mean two places to get token storage
    /// and `id_token` verification right.
    private func redeemCode(_ code: String, verifier: String, nonce: String, doc: DiscoveryDocument) async throws -> GrooUser {
        GrooAuthLog.signin.notice("redeemCode: token exchange start")
        let response = try await requestToken(parameters: withResource([
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": config.redirectURI,
            "client_id": config.clientId,
            "code_verifier": verifier,
        ]))
        GrooAuthLog.signin.notice("redeemCode: token exchange done")

        guard let idToken = response.id_token else {
            throw GrooAuthError.invalidResponse("token response missing id_token")
        }

        GrooAuthLog.signin.notice("redeemCode: id_token verify start")
        let claims = try await verifyIDTokenSelfHealing(idToken, doc: doc, nonce: nonce)
        // Claims are fine to log (post-verification, non-secret); the raw JWT never is.
        GrooAuthLog.signin.notice("redeemCode: id_token verified sub=\(claims.sub, privacy: .public) iss=\(claims.iss, privacy: .public) aud=\(claims.aud, privacy: .public) exp=\(claims.exp, privacy: .public)")
        var user = GrooUser(sub: claims.sub, email: claims.email, name: claims.name)
        if user.email == nil || user.name == nil {
            user = await userInfoMerged(into: user, doc: doc, accessToken: response.access_token)
        }

        let stored = StoredTokens(
            accessToken: response.access_token,
            refreshToken: response.refresh_token,
            tokenType: response.token_type,
            expiresAt: now().addingTimeInterval(TimeInterval(response.expires_in)),
            idToken: idToken,
            scope: response.scope,
            user: user
        )
        GrooAuthLog.signin.notice("redeemCode: tokenStore.save start")
        try await withStoreLock { try tokenStore.save(stored) }
        GrooAuthLog.signin.notice("redeemCode: tokenStore.save done")

        publish(.signedIn(user))
        GrooAuthLog.signin.notice("redeemCode: published signedIn, returning user")
        return user
    }

    /// Fills in `email` and `name` from the UserInfo endpoint.
    ///
    /// OIDC Core 5.4 puts the `profile` and `email` claims at UserInfo for an
    /// authorization-code flow, and this issuer follows that — its `id_token`
    /// carries `sub`, `auth_time`, `nonce` and `amr`, and nothing else. Without
    /// this call `GrooUser.email` and `.name` are nil for every client, and every
    /// app that shows "who am I signed in as" shows nothing.
    ///
    /// Best-effort by design. The sign-in has already SUCCEEDED by this point —
    /// tokens are in hand and valid — and failing it because a display name could
    /// not be fetched would trade a working session for a cosmetic detail. The
    /// failure is logged rather than swallowed, so it is diagnosable rather than
    /// invisible.
    private func userInfoMerged(into user: GrooUser, doc: DiscoveryDocument, accessToken: String) async -> GrooUser {
        guard let endpoint = doc.userinfoEndpoint else {
            GrooAuthLog.signin.notice("userinfo: issuer advertises no endpoint, leaving profile claims empty")
            return user
        }
        struct Claims: Decodable {
            let sub: String
            let name: String?
            let email: String?
        }
        do {
            var request = URLRequest(url: endpoint)
            request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
            let (data, http) = try await transport.send(request)
            guard (200..<300).contains(http.statusCode) else {
                GrooAuthLog.signin.error("userinfo: HTTP \(http.statusCode, privacy: .public)")
                return user
            }
            let claims = try JSONDecoder().decode(Claims.self, from: data)
            // A UserInfo response for a DIFFERENT subject is not a partial answer,
            // it is a mixed-up one — OIDC Core 5.3.2 requires this check.
            guard claims.sub == user.sub else {
                GrooAuthLog.signin.error("userinfo: sub does not match the id_token, discarding")
                return user
            }
            return GrooUser(sub: user.sub, email: user.email ?? claims.email, name: user.name ?? claims.name)
        } catch {
            GrooAuthLog.signin.error("userinfo: \(String(describing: error), privacy: .public)")
            return user
        }
    }

    /// Verifies `idToken` against the cached JWKS, self-healing exactly once if
    /// verification fails specifically because the token's `kid` isn't in the
    /// cached JWKS (`IDTokenFailure.unknownKid`) — the IdP may have rotated its
    /// signing keys since this session's JWKS was cached, and a NEW sign-in's
    /// `id_token` will carry the new `kid`. On that specific failure, forces one
    /// cache-bypassing JWKS re-fetch and retries verification exactly once with
    /// the fresh JWKS; if it still fails (kid still absent, or now some other
    /// check fails) the failure propagates — never loops beyond one re-fetch.
    ///
    /// Any other verification failure (bad signature, wrong `aud`/`iss`, expired,
    /// bad nonce) is not a JWKS-cache problem and propagates immediately without
    /// re-fetching — re-fetching couldn't fix those regardless of which keys are
    /// cached, so retrying would just mask the real rejection behind an extra
    /// network round-trip.
    private func verifyIDTokenSelfHealing(
        _ idToken: String,
        doc: DiscoveryDocument,
        nonce: String
    ) async throws -> IDTokenClaims {
        let jwksDoc = try await loadJWKS(doc)
        do {
            return try verifyIDTokenCore(
                idToken,
                jwks: jwksDoc,
                issuer: config.issuer.absoluteString,
                clientId: config.clientId,
                nonce: nonce,
                now: now()
            )
        } catch IDTokenFailure.unknownKid(let kid) {
            GrooAuthLog.signin.notice("signIn: id_token kid=\(kid, privacy: .public) not in cached JWKS, forcing re-fetch (self-heal retry)")
            let freshJWKS = try await loadJWKS(doc, forceRefresh: true)
            do {
                return try verifyIDTokenCore(
                    idToken,
                    jwks: freshJWKS,
                    issuer: config.issuer.absoluteString,
                    clientId: config.clientId,
                    nonce: nonce,
                    now: now()
                )
            } catch let failure as IDTokenFailure {
                throw failure.asGrooAuthError
            }
        } catch let failure as IDTokenFailure {
            throw failure.asGrooAuthError
        }
    }

    // MARK: - Sign-out

    /// Signs out locally and, if possible, revokes the refresh-token family
    /// server-side (RFC 7009) so a leaked/cached token can't be replayed later.
    ///
    /// Never throws — whatever happens with the revoke attempt, local tokens are
    /// always cleared and `.signedOut` is always published to `stateStream`. The
    /// only way a caller learns the revoke attempt failed is via the returned
    /// `.clearedButRevokeFailed(reason:)`, whose `reason` names the real failure
    /// (HTTP status or underlying error) rather than swallowing it.
    ///
    /// A `tokenStore.load()` throw is distinguished from a genuine "no tokens
    /// stored": the former means we cannot know whether there's a refresh token
    /// to revoke, so it is reported as `.clearedButRevokeFailed` (never silently
    /// upgraded to `.revokedAndCleared`, which would misreport a revoke that
    /// never happened). Only a real nil (no error, no tokens) keeps the
    /// "nothing to revoke" `.revokedAndCleared` outcome.
    ///
    /// ═══ IT ALSO ENDS THE ISSUER'S BROWSER SESSION, AND THAT IS THE POINT ═══
    ///
    /// Revoking the refresh token and clearing the keychain signs this APP out.
    /// It does not touch the cookie the system browser holds for the issuer, and
    /// `ASWebAuthenticationSession` runs non-ephemeral precisely so that cookie
    /// is shared. Measured live against `me.groo.dev` on 2026-08-31, with the
    /// session cookie present and consent already granted:
    ///
    ///     GET /v1/oauth/authorize?...
    ///       -> 302 dev.groo.ios://oauth-callback?code=...
    ///
    /// No login screen, no consent screen, no account picker. So "Sign Out"
    /// followed by "Sign In" silently returned the SAME person — and on a shared
    /// device, returned the previous person's account to whoever tapped next.
    /// After `GET /v1/auth/logout` the identical request answers:
    ///
    ///     -> 302 https://me.groo.dev/login?continue=...
    ///
    /// So this method drives the issuer's `end_session_endpoint` through the same
    /// web authenticator `signIn` uses — the only API that reaches that shared
    /// cookie jar. A plain `URLSession` request cannot: it has its own cookie
    /// store, would return 200, and would clear nothing.
    ///
    /// **`presentationAnchor` is required to do it.** Passing nil skips the
    /// browser step and returns `.clearedButBrowserSessionLive`, so the skip is
    /// reported rather than silent — an extension (which must never present a
    /// browser) and a unit test both take that path deliberately.
    ///
    /// ═══ THIS DOES NOT TOUCH THE BROWSER, AND THAT IS DELIBERATE ═══
    ///
    /// Ending the issuer's browser session needs `ASWebAuthenticationSession`,
    /// which shows a system consent sheet ("… Wants to Use … to Sign In") every
    /// time it opens. On a sign-out that sheet is both confusing and dismissable,
    /// and it is not how the ecosystem behaves: `accounts.google.com`'s discovery
    /// document advertises NO `end_session_endpoint` at all (checked 2026-08-31),
    /// so an app signing in with Google never logs you out of the browser either.
    ///
    /// Account switching belongs at sign-in instead — `signIn(prompt: .login)`,
    /// which costs no sheet on sign-out and puts the browser where a browser is
    /// expected. `signOutEverywhere` is here for the rarer case that genuinely
    /// wants the cookie gone.
    public func signOut() async -> SignOutResult {
        GrooAuthLog.signin.notice("signOut: start")
        // Let an in-flight refresh finish first. Otherwise it can rotate the
        // refresh token while this awaits the revoke, and the token revoked here
        // would be the stale one while the rotated one lives on server-side.
        // Bounded: a hung token request must not hang sign-out.
        if let inFlight = refreshTask {
            let (outcomes, outcome) = AsyncStream<Bool>.makeStream()
            let waiter = Task { _ = try? await inFlight.value; outcome.yield(true) }
            let wait = signOutRefreshWait
            let timer = Task { try? await Task.sleep(for: wait); outcome.yield(false) }
            var finished: Bool?   // nil: the stream ended without an outcome (this task was cancelled)
            for await done in outcomes { finished = done; break }
            waiter.cancel(); timer.cancel()
            if finished == nil {
                GrooAuthLog.signin.notice("signOut: wait for in-flight refresh interrupted (task cancelled) — revoking the token we have")
            } else if finished == false {
                GrooAuthLog.signin.notice("signOut: in-flight refresh still running after \(String(describing: wait), privacy: .public) — revoking the token we have; the late refresh result will be discarded")
            }
        }
        let loaded: StoredTokens?
        var revokeFailureReason: String?
        do {
            loaded = try tokenStore.load()
        } catch {
            loaded = nil
            revokeFailureReason = "could not read stored tokens to revoke: \(error)"
        }

        if let tokens = loaded, !tokens.refreshToken.isEmpty {
            GrooAuthLog.signin.notice("signOut: revoke attempted")
            do {
                let doc = try await loadDiscovery()
                if let revocationEndpoint = doc.revocationEndpoint {
                    do {
                        let (_, response) = try await postForm(
                            url: revocationEndpoint,
                            parameters: ["token": tokens.refreshToken, "client_id": config.clientId]
                        )
                        if response.statusCode != 200 {
                            revokeFailureReason = "revocation endpoint returned HTTP \(response.statusCode)"
                        }
                    } catch {
                        revokeFailureReason = "revocation request failed: \(error)"
                    }
                }
                // else: server advertises no revocation_endpoint — nothing to revoke.
            } catch {
                revokeFailureReason = "failed to load discovery for revocation: \(error)"
            }
        }
        GrooAuthLog.signin.notice("signOut: revoke result=\(revokeFailureReason == nil ? "ok" : "failed", privacy: .public)")

        do {
            try await withStoreLock { try tokenStore.clear() }
        } catch {
            // Clearing failed too — the most serious outcome. Still publish
            // .signedOut (the app-visible state is "signed out" either way) and
            // surface both failures in the reason rather than losing one.
            publish(.signedOut)
            let clearFailure = "failed to clear local tokens: \(error)"
            // Every failure that occurred, in one reason. Losing one because
            // another is being reported is how a partial sign-out reads as clean.
            let reason = revokeFailureReason.map { "\($0); \(clearFailure)" } ?? clearFailure
            GrooAuthLog.signin.error("signOut: done, outcome=clearedButRevokeFailed reason=\(reason, privacy: .public)")
            return .clearedButRevokeFailed(reason: reason)
        }

        publish(.signedOut)
        if let revokeFailureReason {
            GrooAuthLog.signin.notice("signOut: done, outcome=clearedButRevokeFailed reason=\(revokeFailureReason, privacy: .public)")
            return .clearedButRevokeFailed(reason: revokeFailureReason)
        }
        GrooAuthLog.signin.notice("signOut: done, outcome=revokedAndCleared")
        return .revokedAndCleared
    }

    /// `signOut`, plus ending the issuer's session in the SYSTEM BROWSER.
    ///
    /// Separate from `signOut` because it costs a system consent sheet the person
    /// must dismiss, so it is never the default — see `signOut`'s own note for
    /// why the ecosystem puts account switching at sign-in instead.
    ///
    /// Reach for this when the cookie itself is the problem: a shared or handed-on
    /// device, or an explicit "sign out of Groo in this browser too". Ordinary
    /// sign-out does not need it, and `signIn(prompt: .login)` covers "let me be
    /// somebody else" without any of this.
    ///
    /// Local sign-out always happens first and is never held hostage to the
    /// browser step: a dismissed sheet returns `.clearedButBrowserSessionLive`,
    /// never a throw and never a silent success.
    @discardableResult
    public func signOutEverywhere(presentationAnchor: ASPresentationAnchor) async -> SignOutResult {
        let local = await signOut()
        let browserFailureReason = await endBrowserSession(presentationAnchor: presentationAnchor)
        GrooAuthLog.signin.notice(
            "signOutEverywhere: browser session result=\(browserFailureReason == nil ? "ended" : "still live", privacy: .public)"
        )
        // A failed revoke outranks a live browser session, but must not erase it.
        if case .clearedButRevokeFailed(let revokeReason) = local {
            let reason = [revokeReason, browserFailureReason].compactMap { $0 }.joined(separator: "; ")
            return .clearedButRevokeFailed(reason: reason)
        }
        if let browserFailureReason {
            return .clearedButBrowserSessionLive(reason: browserFailureReason)
        }
        return .revokedAndCleared
    }

    /// Drives the issuer's `end_session_endpoint` through the web authenticator,
    /// which is the only path to the cookie jar `ASWebAuthenticationSession`
    /// shares with the system browser.
    ///
    /// Returns nil on success, or a reason the browser session is still live.
    /// It never throws: by the time this runs the local sign-out is already
    /// decided, and no browser outcome may prevent it.
    private func endBrowserSession(presentationAnchor: ASPresentationAnchor) async -> String? {
        let doc: DiscoveryDocument
        do {
            doc = try await loadDiscovery()
        } catch {
            return "failed to load discovery for end-session: \(error)"
        }
        guard let endSession = doc.endSessionEndpoint else {
            return "the issuer advertises no end_session_endpoint"
        }
        guard var components = URLComponents(url: endSession, resolvingAgainstBaseURL: false) else {
            return "end_session_endpoint is not a valid URL: \(endSession)"
        }
        // `post_logout_redirect_uri` is what closes the sheet. Without a redirect
        // back to a registered scheme the endpoint answers 200 with a body, and
        // ASWebAuthenticationSession has no completion to fire — the person is
        // left staring at a blank page until they cancel.
        components.queryItems = (components.queryItems ?? []) + [
            URLQueryItem(name: "post_logout_redirect_uri", value: config.redirectURI)
        ]
        guard let url = components.url else {
            return "could not build the end-session URL from \(endSession)"
        }
        do {
            _ = try await webAuthenticator.authenticate(
                url: url,
                callbackScheme: config.callbackScheme,
                anchor: presentationAnchor
            )
            return nil
        } catch GrooAuthError.userCancelled {
            // A closed sheet, not a fault — but the cookie survives it, and the
            // caller is told so rather than being handed a clean result.
            return "the sign-out browser sheet was dismissed before the issuer could clear its session"
        } catch {
            return "end-session request failed: \(error)"
        }
    }

    // MARK: - Resource indicator (RFC 8707)

    /// `resource` for an authorize URL, or nothing when the config names no API.
    /// Only the two authorize URLs use this; /userinfo, /revoke and logout never do.
    private var resourceQueryItems: [URLQueryItem] {
        guard let resource = config.resource else { return [] }
        return [URLQueryItem(name: "resource", value: resource.absoluteString)]
    }

    /// Adds `resource` to a token-endpoint grant (authorization_code and
    /// refresh_token) when the config names an API; otherwise returns `parameters`
    /// untouched, so the request is byte-for-byte what it was without the field.
    private func withResource(_ parameters: [String: String]) -> [String: String] {
        guard let resource = config.resource else { return parameters }
        var parameters = parameters
        parameters["resource"] = resource.absoluteString
        return parameters
    }

    // MARK: - Token exchange (shared by refresh + signIn)

    /// POSTs a form-encoded grant request to the discovery-provided token endpoint
    /// and decodes the result. Used for both `grant_type=refresh_token` (`refresh`)
    /// and `grant_type=authorization_code` (`signIn`).
    func requestToken(parameters: [String: String], timeout: TimeInterval? = nil) async throws -> TokenResponse {
        let doc = try await loadDiscovery()
        let (data, response) = try await postForm(url: doc.tokenEndpoint, parameters: parameters, timeout: timeout)
        GrooAuthLog.signin.notice("signIn/refresh: token exchange HTTP done status=\(response.statusCode, privacy: .public)")
        guard response.statusCode == 200 else {
            throw Self.tokenEndpointError(status: response.statusCode, body: data)
        }
        do {
            return try JSONDecoder().decode(TokenResponse.self, from: data)
        } catch {
            throw GrooAuthError.invalidResponse("token response missing/invalid field: \(error)")
        }
    }

    /// What a non-200 token-endpoint response means.
    ///
    /// Only a 4xx carrying an OAuth error body is the issuer's verdict on the
    /// grant (`protocolError`) — and a refresh that earns one is unrecoverable.
    /// A 5xx, 408 or 429 says nothing about the grant: the server failed, timed
    /// out or is shedding load, and the same request may succeed later
    /// (`transport`). Treating those as verdicts is how a server outage used to
    /// sign everyone out. Anything else is a response we cannot interpret.
    static func tokenEndpointError(status: Int, body: Data) -> GrooAuthError {
        if status >= 500 || status == 408 || status == 429 {
            return .transport("token endpoint HTTP \(status)")
        }
        if (400...499).contains(status), let oauth = try? OAuthProtocolError.decode(body) {
            return .protocolError(oauth)
        }
        let snippet = String(decoding: body.prefix(200), as: UTF8.self)
        return .invalidResponse("token endpoint HTTP \(status): \(snippet)")
    }

    /// POSTs a form-encoded body to `url` via the shared transport and returns the
    /// raw response. Shared plumbing for the token endpoint (`requestToken`) and
    /// the revocation endpoint (`signOut`).
    private func postForm(url: URL, parameters: [String: String], timeout: TimeInterval? = nil) async throws -> (Data, HTTPURLResponse) {
        var request = URLRequest(url: url)
        if let timeout { request.timeoutInterval = timeout }
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Self.formEncode(parameters)
        return try await transport.send(request)
    }

    private func loadDiscovery() async throws -> DiscoveryDocument {
        if let discovery { return discovery }
        let doc = try await fetchDiscovery(issuer: config.issuer, transport: transport)
        discovery = doc
        return doc
    }

    /// Fetches and caches the JWKS from the discovery document's `jwks_uri`.
    /// `forceRefresh` bypasses the cache and re-fetches even if a value is
    /// already cached — used by `verifyIDTokenSelfHealing` to get fresh keys
    /// after an unknown-`kid` failure (e.g. the IdP rotated signing keys).
    private func loadJWKS(_ doc: DiscoveryDocument, forceRefresh: Bool = false) async throws -> JWKS {
        if !forceRefresh, let jwks {
            GrooAuthLog.signin.notice("signIn: JWKS cache hit keyCount=\(jwks.keys.count, privacy: .public)")
            return jwks
        }
        GrooAuthLog.signin.notice("signIn: JWKS fetch start forceRefresh=\(forceRefresh, privacy: .public)")
        let (data, response) = try await transport.send(URLRequest(url: doc.jwksURI))
        guard response.statusCode == 200 else {
            throw GrooAuthError.invalidResponse("jwks HTTP \(response.statusCode)")
        }
        let decoded: JWKS
        do {
            decoded = try JSONDecoder().decode(JWKS.self, from: data)
        } catch {
            throw GrooAuthError.invalidResponse("jwks response missing/invalid field: \(error)")
        }
        jwks = decoded
        GrooAuthLog.signin.notice("signIn: JWKS fetch done keyCount=\(decoded.keys.count, privacy: .public)")
        return decoded
    }

    private static let unreservedCharacters = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    )

    private static func formEncode(_ parameters: [String: String]) -> Data {
        let pairs = parameters.sorted { $0.key < $1.key }.map { key, value -> String in
            let encodedKey = key.addingPercentEncoding(withAllowedCharacters: unreservedCharacters) ?? key
            let encodedValue = value.addingPercentEncoding(withAllowedCharacters: unreservedCharacters) ?? value
            return "\(encodedKey)=\(encodedValue)"
        }
        return Data(pairs.joined(separator: "&").utf8)
    }
}
