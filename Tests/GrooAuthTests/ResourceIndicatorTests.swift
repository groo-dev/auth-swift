import XCTest
import CryptoKit
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif
#if canImport(AppKit)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif
@testable import GrooAuth

@MainActor
private func makeTestAnchor() -> ASPresentationAnchor {
    #if canImport(AppKit)
    return NSWindow()
    #elseif canImport(UIKit)
    return UIWindow()
    #endif
}

/// A passkey stand-in that always produces the same assertion.
private final class FixedPasskeyAuthenticator: PasskeyAuthenticating, @unchecked Sendable {
    func assert(
        relyingPartyIdentifier: String,
        challenge: Data,
        allowedCredentialIDs: [Data],
        anchor: ASPresentationAnchor
    ) async throws -> PasskeyAssertion {
        PasskeyAssertion(
            credentialID: "Y3JlZC1pZA",
            clientDataJSON: "Y2xpZW50LWRhdGE",
            authenticatorData: "YXV0aC1kYXRh",
            signature: "c2ln",
            userHandle: "dXNlcg"
        )
    }

    func register(
        relyingPartyIdentifier: String,
        challenge: Data,
        userID: Data,
        userName: String,
        anchor: ASPresentationAnchor
    ) async throws -> PasskeyRegistration {
        XCTFail("sign-in must never create a passkey")
        throw GrooAuthError.userCancelled
    }
}

/// RFC 8707 resource indicators. The Groo issuer issues `aud` as the surface the
/// client names with `resource`; with none named it issues the Accounts surface,
/// whose introspection strips every other application's scopes. So an app with
/// its own API must name it — and an app that does not (Pass) must send exactly
/// what it sent before this existed.
final class ResourceIndicatorTests: XCTestCase {
    private let resource = URL(string: "https://azan.groo.dev")!

    private func config(resource: URL?) -> GrooAuthConfig {
        GrooAuthConfig(
            issuer: URL(string: "https://accounts.groo.dev")!,
            clientId: "test-client",
            redirectURI: "dev.groo.test://oauth-callback",
            scopes: ["openid", "profile", "email"],
            keychainService: "dev.groo.test",
            resource: resource
        )
    }

    private let discoveryURL = "https://accounts.groo.dev/.well-known/openid-configuration"
    private let tokenURL = "https://accounts.groo.dev/v1/oauth/token"
    private let jwksURL = "https://accounts.groo.dev/.well-known/jwks.json"
    private let revokeURL = "https://accounts.groo.dev/v1/oauth/revoke"
    private let optionsURL = "https://accounts.groo.dev/v1/auth/passkey/authenticate/options"
    private let verifyURL = "https://accounts.groo.dev/v1/auth/passkey/authenticate/verify"
    private let authorizePrefix = "https://accounts.groo.dev/v1/oauth/authorize"
    private let discoveryBody = #"""
    {"issuer":"https://accounts.groo.dev","authorization_endpoint":"https://accounts.groo.dev/v1/oauth/authorize","token_endpoint":"https://accounts.groo.dev/v1/oauth/token","jwks_uri":"https://accounts.groo.dev/.well-known/jwks.json","revocation_endpoint":"https://accounts.groo.dev/v1/oauth/revoke"}
    """#

    private let expectedState = "expected-state-123"
    private let expectedNonce = "expected-nonce-456"
    private let expectedVerifier = "expected-verifier-789"

    /// The query names the authorize URL carried before `resource` existed.
    private let baselineAuthorizeNames: Set<String> = [
        "response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
        "code_challenge", "code_challenge_method",
    ]

    // MARK: - Helpers

    private func makeJWTAndJWKS() throws -> (jwt: String, jwksBody: String) {
        let key = P256.Signing.PrivateKey()
        func b64(_ d: Data) -> String { PKCE.base64URL(d) }
        let claims: [String: Any] = [
            "sub": "user-1", "aud": "test-client", "iss": "https://accounts.groo.dev",
            "exp": Int(Date().addingTimeInterval(600).timeIntervalSince1970),
            "nonce": expectedNonce, "email": "a@b.c", "name": "Ada",
        ]
        let header = try JSONSerialization.data(withJSONObject: ["alg": "ES256", "kid": "k1", "typ": "JWT"])
        let payload = try JSONSerialization.data(withJSONObject: claims)
        let signingInput = b64(header) + "." + b64(payload)
        let sig = try key.signature(for: Data(signingInput.utf8))
        let jwt = signingInput + "." + b64(sig.rawRepresentation)
        let pub = key.publicKey.x963Representation
        let x = pub.subdata(in: 1..<33), y = pub.subdata(in: 33..<65)
        let jwksBody = #"{"keys":[{"kty":"EC","crv":"P-256","x":"\#(b64(x))","y":"\#(b64(y))","kid":"k1","alg":"ES256"}]}"#
        return (jwt, jwksBody)
    }

    private func browserSession(resource: URL?, transport: MockTransport, web: StubWebAuthenticator,
                                store: TokenStoring = InMemoryTokenStore()) -> GrooAuthSession {
        GrooAuthSession(
            config: config(resource: resource), tokenStore: store, transport: transport,
            webAuthenticator: web, now: { Date() },
            pkceOverride: PKCEOverride(state: expectedState, nonce: expectedNonce, verifier: expectedVerifier)
        )
    }

    /// Runs a full browser sign-in and returns (authorize URL, token request body).
    private func browserSignIn(resource: URL?) async throws -> (URL, String) {
        let (jwt, jwksBody) = try makeJWTAndJWKS()
        let transport = MockTransport(routes: [
            discoveryURL: (200, discoveryBody),
            tokenURL: (200, #"{"access_token":"at1","refresh_token":"rt1","token_type":"Bearer","expires_in":900,"id_token":"\#(jwt)","scope":"openid"}"#),
            jwksURL: (200, jwksBody),
        ])
        let callback = URL(string: "dev.groo.test://oauth-callback?code=abc&state=\(expectedState)")!
        let web = StubWebAuthenticator(result: .success(callback))
        let session = browserSession(resource: resource, transport: transport, web: web)
        _ = try await session.signIn(presentationAnchor: await makeTestAnchor())
        let url = try XCTUnwrap(web.lastURL)
        let body = try XCTUnwrap(transport.lastRequestBody(for: tokenURL))
        return (url, String(decoding: body, as: UTF8.self))
    }

    /// Runs a full passkey sign-in and returns (authorize URL, token request body).
    private func passkeySignIn(resource: URL?) async throws -> (URL, String) {
        let (jwt, jwksBody) = try makeJWTAndJWKS()
        let challengeB64 = PKCE.base64URL(Data("challenge-bytes".utf8))
        let transport = MockTransport(routes: [
            discoveryURL: (200, discoveryBody),
            optionsURL: (200, #"{"options":{"challenge":"\#(challengeB64)"}}"#),
            verifyURL: (200, #"{"authTicket":"ticket-abc","expiresIn":60}"#),
            jwksURL: (200, jwksBody),
            tokenURL: (200, #"{"access_token":"at","refresh_token":"rt","token_type":"Bearer","expires_in":3600,"id_token":"\#(jwt)","scope":"openid"}"#),
        ])
        transport.setPrefixRoute(
            authorizePrefix, status: 302,
            headers: ["Location": "dev.groo.test://oauth-callback?code=code-xyz&state=\(expectedState)&iss=https://accounts.groo.dev"]
        )
        let session = GrooAuthSession(
            config: config(resource: resource), tokenStore: InMemoryTokenStore(), transport: transport,
            webAuthenticator: StubWebAuthenticator(result: .failure(GrooAuthError.userCancelled)),
            passkeyAuthenticator: FixedPasskeyAuthenticator(), now: { Date() },
            pkceOverride: PKCEOverride(state: expectedState, nonce: expectedNonce, verifier: expectedVerifier)
        )
        _ = try await session.signInWithPasskey(presentationAnchor: await makeTestAnchor())
        let authorize = try XCTUnwrap(transport.calls.first(where: { $0.hasPrefix(authorizePrefix) }))
        let body = try XCTUnwrap(transport.lastRequestBody(for: tokenURL))
        return (URL(string: authorize)!, String(decoding: body, as: UTF8.self))
    }

    /// Refreshes an expired token and returns the refresh request body.
    private func refreshBody(resource: URL?) async throws -> String {
        let store = InMemoryTokenStore()
        try store.save(StoredTokens(
            accessToken: "old", refreshToken: "r1", tokenType: "Bearer",
            expiresAt: Date().addingTimeInterval(-10), idToken: nil, scope: nil,
            user: GrooUser(sub: "u", email: nil, name: nil)
        ))
        let transport = MockTransport(routes: [
            discoveryURL: (200, discoveryBody),
            tokenURL: (200, #"{"access_token":"new","refresh_token":"r2","token_type":"Bearer","expires_in":900}"#),
        ])
        let session = GrooAuthSession(
            config: config(resource: resource), tokenStore: store, transport: transport,
            webAuthenticator: StubWebAuthenticator(), now: { Date() }
        )
        _ = try await session.accessToken()
        return String(decoding: try XCTUnwrap(transport.lastRequestBody(for: tokenURL)), as: UTF8.self)
    }

    private func queryItems(_ url: URL) -> [URLQueryItem] {
        URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
    }

    /// Decoded form fields, as a list so a duplicated name would be visible.
    private func formFields(_ body: String) -> [(String, String)] {
        body.split(separator: "&").map { pair in
            let parts = pair.split(separator: "=", maxSplits: 1).map(String.init)
            let value = parts.count > 1 ? parts[1] : ""
            return (parts[0].removingPercentEncoding ?? parts[0], value.removingPercentEncoding ?? value)
        }
    }

    // MARK: - Browser sign-in

    func testBrowserAuthorizeURLNamesTheResourceWhenConfigured() async throws {
        let (url, _) = try await browserSignIn(resource: resource)
        let items = queryItems(url).filter { $0.name == "resource" }
        XCTAssertEqual(items.map(\.value), ["https://azan.groo.dev"])
    }

    func testBrowserAuthorizeURLIsUnchangedWithoutResource() async throws {
        let (url, _) = try await browserSignIn(resource: nil)
        let names = queryItems(url).map(\.name)
        XCTAssertEqual(Set(names), baselineAuthorizeNames)
        XCTAssertEqual(names.count, baselineAuthorizeNames.count)
        XCTAssertFalse(url.absoluteString.contains("resource"))
    }

    func testAuthorizationCodeRequestNamesTheResourceWhenConfigured() async throws {
        let (_, body) = try await browserSignIn(resource: resource)
        let fields = formFields(body).filter { $0.0 == "resource" }
        XCTAssertEqual(fields.map(\.1), ["https://azan.groo.dev"])
    }

    func testAuthorizationCodeRequestIsByteForByteUnchangedWithoutResource() async throws {
        let (_, body) = try await browserSignIn(resource: nil)
        XCTAssertEqual(
            body,
            "client_id=test-client&code=abc&code_verifier=expected-verifier-789&grant_type=authorization_code&redirect_uri=dev.groo.test%3A%2F%2Foauth-callback"
        )
    }

    // MARK: - Passkey sign-in (the auth_ticket authorize URL)

    func testPasskeyAuthorizeURLNamesTheResourceWhenConfigured() async throws {
        let (url, body) = try await passkeySignIn(resource: resource)
        XCTAssertEqual(queryItems(url).filter { $0.name == "resource" }.map(\.value), ["https://azan.groo.dev"])
        XCTAssertEqual(formFields(body).filter { $0.0 == "resource" }.map(\.1), ["https://azan.groo.dev"])
    }

    func testPasskeyAuthorizeURLIsUnchangedWithoutResource() async throws {
        let (url, body) = try await passkeySignIn(resource: nil)
        let names = queryItems(url).map(\.name)
        XCTAssertEqual(Set(names), baselineAuthorizeNames.union(["auth_ticket"]))
        XCTAssertEqual(names.count, baselineAuthorizeNames.count + 1)
        XCTAssertFalse(body.contains("resource"))
    }

    // MARK: - Refresh

    func testRefreshRequestNamesTheResourceWhenConfigured() async throws {
        let body = try await refreshBody(resource: resource)
        XCTAssertEqual(formFields(body).filter { $0.0 == "resource" }.map(\.1), ["https://azan.groo.dev"])
    }

    func testRefreshRequestIsByteForByteUnchangedWithoutResource() async throws {
        let body = try await refreshBody(resource: nil)
        XCTAssertEqual(body, "client_id=test-client&grant_type=refresh_token&refresh_token=r1")
    }

    // MARK: - Where it must NOT go

    func testRevocationNeverNamesTheResource() async throws {
        let store = InMemoryTokenStore()
        try store.save(StoredTokens(
            accessToken: "a", refreshToken: "refresh-123", tokenType: "Bearer",
            expiresAt: Date().addingTimeInterval(3600), idToken: nil, scope: nil,
            user: GrooUser(sub: "u", email: nil, name: nil)
        ))
        let transport = MockTransport(routes: [
            discoveryURL: (200, discoveryBody),
            revokeURL: (200, ""),
        ])
        let session = GrooAuthSession(
            config: config(resource: resource), tokenStore: store, transport: transport,
            webAuthenticator: StubWebAuthenticator(), now: { Date() }
        )
        _ = await session.signOut()
        let body = String(decoding: try XCTUnwrap(transport.lastRequestBody(for: revokeURL)), as: UTF8.self)
        XCTAssertEqual(body, "client_id=test-client&token=refresh-123")
    }
}
