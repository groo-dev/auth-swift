import XCTest
@testable import GrooAuth

/// A `TokenStoring` backed by one JSON file, so two `GrooAuthSession`s built on
/// two instances of it share state the way an app and its extension share one
/// keychain item: every `load()` reads what the other last wrote.
private final class FileTokenStore: TokenStoring, @unchecked Sendable {
    private let url: URL
    init(url: URL) { self.url = url }

    func load() throws -> StoredTokens? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try JSONDecoder().decode(StoredTokens.self, from: data)
    }
    func save(_ tokens: StoredTokens) throws {
        try JSONEncoder().encode(tokens).write(to: url, options: .atomic)
    }
    func clear() throws { try? FileManager.default.removeItem(at: url) }
}

/// A token endpoint that ROTATES like the Groo issuer: each accepted refresh
/// token is consumed and a new one issued; presenting a consumed one is a
/// replay and earns `invalid_grant`. Every token request is counted and kept,
/// and each one is held briefly so two concurrent refreshes really overlap.
private final class RotatingIssuer: HTTPTransporting, @unchecked Sendable {
    static let discoveryURL = "https://accounts.groo.dev/.well-known/openid-configuration"
    static let tokenURL = "https://accounts.groo.dev/v1/oauth/token"
    private static let discoveryBody = #"""
    {"issuer":"https://accounts.groo.dev","authorization_endpoint":"https://accounts.groo.dev/v1/oauth/authorize","token_endpoint":"https://accounts.groo.dev/v1/oauth/token","jwks_uri":"https://accounts.groo.dev/.well-known/jwks.json"}
    """#

    private let lock = NSLock()
    private var currentRefresh: String
    private var issued = 0
    private(set) var tokenRequests: [URLRequest] = []
    private(set) var presentedRefreshTokens: [String] = []
    private let delay: Duration

    init(currentRefresh: String, delay: Duration = .milliseconds(200)) {
        self.currentRefresh = currentRefresh
        self.delay = delay
    }

    var tokenRequestCount: Int { lock.withLock { tokenRequests.count } }
    var discoveryCount: Int { lock.withLock { discoveryCalls } }
    private var discoveryCalls = 0

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let url = request.url!.absoluteString
        if url == Self.discoveryURL {
            lock.withLock { discoveryCalls += 1 }
            return (Data(Self.discoveryBody.utf8), Self.response(url, 200))
        }
        guard url == Self.tokenURL else { return (Data(), Self.response(url, 404)) }
        let form = String(decoding: request.httpBody ?? Data(), as: UTF8.self)
        let presented = form.split(separator: "&")
            .first { $0.hasPrefix("refresh_token=") }
            .map { String($0.dropFirst("refresh_token=".count)) } ?? ""
        lock.withLock {
            tokenRequests.append(request)
            presentedRefreshTokens.append(presented)
        }
        try await Task.sleep(for: delay)
        let body: String = lock.withLock {
            guard presented == currentRefresh else {
                return #"{"error":"invalid_grant","error_description":"replayed"}"#
            }
            issued += 1
            currentRefresh = "r\(issued + 1)"
            return #"{"access_token":"access-\#(issued)","refresh_token":"\#(currentRefresh)","token_type":"Bearer","expires_in":900}"#
        }
        let status = body.contains("invalid_grant") ? 400 : 200
        return (Data(body.utf8), Self.response(url, status))
    }

    func sendWithoutFollowingRedirects(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        try await send(request)
    }

    private static func response(_ url: String, _ status: Int) -> HTTPURLResponse {
        HTTPURLResponse(url: URL(string: url)!, statusCode: status, httpVersion: nil, headerFields: nil)!
    }
}

final class CrossProcessRefreshTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("groo-xproc-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    private var lockURL: URL { dir.appendingPathComponent("auth.lock") }
    private var storeURL: URL { dir.appendingPathComponent("tokens.json") }
    private let user = GrooUser(sub: "u", email: nil, name: nil)

    private func config(lock: URL?) -> GrooAuthConfig {
        GrooAuthConfig(
            issuer: URL(string: "https://accounts.groo.dev")!,
            clientId: "test-client",
            redirectURI: "groo://callback",
            scopes: ["openid"],
            keychainService: "dev.groo.test",
            refreshLockURL: lock
        )
    }

    private func tokens(access: String, refresh: String, expiresIn: TimeInterval) -> StoredTokens {
        StoredTokens(accessToken: access, refreshToken: refresh, tokenType: "Bearer",
                     expiresAt: Date().addingTimeInterval(expiresIn), idToken: nil, scope: nil, user: user)
    }

    /// One "process": its own session and its own store instance over the shared file.
    private func process(_ issuer: RotatingIssuer, lock: URL?) -> GrooAuthSession {
        GrooAuthSession(config: config(lock: lock), tokenStore: FileTokenStore(url: storeURL),
                        transport: issuer, webAuthenticator: StubWebAuthenticator(), now: { Date() })
    }

    // MARK: - Two processes, one sign-in

    func testTwoProcessesRefreshingAtOnceSendOneTokenRequest() async throws {
        try FileTokenStore(url: storeURL).save(tokens(access: "old", refresh: "r1", expiresIn: -10))
        let issuer = RotatingIssuer(currentRefresh: "r1")
        let app = process(issuer, lock: lockURL)
        let fileProvider = process(issuer, lock: lockURL)

        async let a = app.accessToken()
        async let b = fileProvider.accessToken()
        let (tokenA, tokenB) = try await (a, b)

        XCTAssertEqual(issuer.tokenRequestCount, 1,
                       "the second process must see the first one's refresh and not present r1 again; presented: \(issuer.presentedRefreshTokens)")
        XCTAssertEqual(tokenA, "access-1")
        XCTAssertEqual(tokenB, "access-1")
        XCTAssertEqual(try FileTokenStore(url: storeURL).load()?.refreshToken, "r2")
    }

    /// The premise of the test above: without the lock the same two processes
    /// DO race, and the loser replays a consumed refresh token. If this ever
    /// stops sending two requests, the test above proves nothing.
    func testWithoutALockTheTwoProcessesRace() async throws {
        try FileTokenStore(url: storeURL).save(tokens(access: "old", refresh: "r1", expiresIn: -10))
        let issuer = RotatingIssuer(currentRefresh: "r1")
        let app = process(issuer, lock: nil)
        let fileProvider = process(issuer, lock: nil)

        async let a: String? = try? app.accessToken()
        async let b: String? = try? fileProvider.accessToken()
        _ = await (a, b)

        XCTAssertEqual(issuer.tokenRequestCount, 2)
        XCTAssertEqual(issuer.presentedRefreshTokens, ["r1", "r1"], "the replay this lock exists to prevent")
    }

    func testTheLockedTokenRequestTimesOutIn30Seconds() async throws {
        try FileTokenStore(url: storeURL).save(tokens(access: "old", refresh: "r1", expiresIn: -10))
        let issuer = RotatingIssuer(currentRefresh: "r1", delay: .zero)
        _ = try await process(issuer, lock: lockURL).accessToken()
        let request = try XCTUnwrap(issuer.tokenRequests.first)
        XCTAssertEqual(request.timeoutInterval, 30)
    }

    // MARK: - Forced refresh after a 401

    func testForcedRefreshOfTheRejectedTokenRefreshesEvenThoughItLooksValid() async throws {
        try FileTokenStore(url: storeURL).save(tokens(access: "A", refresh: "r1", expiresIn: 900))
        let issuer = RotatingIssuer(currentRefresh: "r1", delay: .zero)
        let session = process(issuer, lock: lockURL)

        let token = try await session.forceRefreshAccessToken()

        XCTAssertEqual(issuer.tokenRequestCount, 1)
        XCTAssertEqual(token, "access-1")
    }

    func testForcedRefreshNamingTheRejectedTokenRefreshes() async throws {
        try FileTokenStore(url: storeURL).save(tokens(access: "A", refresh: "r1", expiresIn: 900))
        let issuer = RotatingIssuer(currentRefresh: "r1", delay: .zero)
        let token = try await process(issuer, lock: lockURL).forceRefreshAccessToken(rejectedAccessToken: "A")
        XCTAssertEqual(issuer.tokenRequestCount, 1)
        XCTAssertEqual(token, "access-1")
    }

    func testForcedRefreshSkipsWhenTheStoredTokenIsNoLongerTheRejectedOne() async throws {
        // Another process already replaced "A" with "B" (same refresh token is
        // the hardest case: only the access-token comparison can tell).
        try FileTokenStore(url: storeURL).save(tokens(access: "B", refresh: "r1", expiresIn: 900))
        let issuer = RotatingIssuer(currentRefresh: "r1", delay: .zero)

        let token = try await process(issuer, lock: lockURL).forceRefreshAccessToken(rejectedAccessToken: "A")

        XCTAssertEqual(issuer.tokenRequestCount, 0)
        XCTAssertEqual(token, "B")
    }

    /// The realistic shape: this process got a 401 for "A" and asks for a forced
    /// refresh while another process holds the lock and is refreshing. When the
    /// lock comes free the store holds the other process's tokens, so this one
    /// must not present the refresh token it started with.
    func testForcedRefreshWaitingOnAnotherProcessUsesItsResult() async throws {
        try FileTokenStore(url: storeURL).save(tokens(access: "A", refresh: "r1", expiresIn: 900))
        let issuer = RotatingIssuer(currentRefresh: "r2", delay: .zero)
        let session = process(issuer, lock: lockURL)
        let other = CrossProcessLock(url: lockURL)
        let held = expectation(description: "other process holds the lock")
        let release = AsyncStream<Void>.makeStream()
        let sharedStore = FileTokenStore(url: storeURL)
        let refreshedElsewhere = tokens(access: "B", refresh: "r2", expiresIn: 900)

        let otherProcess = Task {
            try await other.withLock {
                held.fulfill()
                for await _ in release.stream { break }
                try sharedStore.save(refreshedElsewhere)
            }
        }
        await fulfillment(of: [held], timeout: 2)
        let forced = Task { try await session.forceRefreshAccessToken() }
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertEqual(issuer.tokenRequestCount, 0, "must wait for the lock")
        release.continuation.yield()
        try await otherProcess.value
        let token = try await forced.value

        XCTAssertEqual(issuer.tokenRequestCount, 0)
        XCTAssertEqual(token, "B")
    }

    // MARK: - The lock itself

    func testTheLockExcludesASecondHolderUntilReleased() async throws {
        let first = CrossProcessLock(url: lockURL)
        let second = CrossProcessLock(url: lockURL)
        let log = Log()
        let held = expectation(description: "first holds")
        let release = AsyncStream<Void>.makeStream()

        let a = Task {
            try await first.withLock {
                log.append("a-in"); held.fulfill()
                for await _ in release.stream { break }
                log.append("a-out")
            }
        }
        await fulfillment(of: [held], timeout: 2)
        let b = Task { try await second.withLock { log.append("b-in") } }
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertEqual(log.entries, ["a-in"], "second holder got in while the first held the lock")
        release.continuation.yield()
        try await a.value
        try await b.value
        XCTAssertEqual(log.entries, ["a-in", "a-out", "b-in"])
    }

    func testAHolderThatThrowsReleasesTheLock() async throws {
        struct Boom: Error {}
        let lock = CrossProcessLock(url: lockURL)
        do {
            try await lock.withLock { throw Boom() }
            XCTFail("expected the body's error")
        } catch is Boom {}

        let start = ContinuousClock.now
        try await CrossProcessLock(url: lockURL).withLock {}
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(1))
    }

    func testACancelledHolderReleasesTheLock() async throws {
        let lock = CrossProcessLock(url: lockURL)
        let entered = expectation(description: "holder entered")
        let holder = Task {
            try await lock.withLock {
                entered.fulfill()
                try await Task.sleep(for: .seconds(30))
            }
        }
        await fulfillment(of: [entered], timeout: 2)
        holder.cancel()
        _ = await holder.result

        let start = ContinuousClock.now
        try await CrossProcessLock(url: lockURL).withLock {}
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(1))
    }

    func testAWaiterCancelledBeforeAcquiringNeverRunsItsBody() async throws {
        let first = CrossProcessLock(url: lockURL)
        let held = expectation(description: "first holds")
        let release = AsyncStream<Void>.makeStream()
        let a = Task {
            try await first.withLock {
                held.fulfill()
                for await _ in release.stream { break }
            }
        }
        await fulfillment(of: [held], timeout: 2)
        let ran = Log()
        let second = CrossProcessLock(url: lockURL)
        let waiter = Task { try await second.withLock { ran.append("ran") } }
        try await Task.sleep(for: .milliseconds(100))
        waiter.cancel()
        let result = await waiter.result
        XCTAssertThrowsError(try result.get())
        release.continuation.yield()
        try await a.value
        XCTAssertEqual(ran.entries, [])
    }

    func testTheLockFileIsOwnerOnly() async throws {
        try await CrossProcessLock(url: lockURL).withLock {}
        let attributes = try FileManager.default.attributesOfItem(atPath: lockURL.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.int16Value, 0o600)
    }
}

private final class Log: @unchecked Sendable {
    private let lock = NSLock()
    private var _entries: [String] = []
    func append(_ s: String) { lock.withLock { _entries.append(s) } }
    var entries: [String] { lock.withLock { _entries } }
}
