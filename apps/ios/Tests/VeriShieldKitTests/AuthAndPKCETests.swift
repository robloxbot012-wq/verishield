import XCTest
@testable import VeriShieldKit

final class AuthAndPKCETests: XCTestCase {

    func testRFC7636PKCES256Vector() {
        // Official RFC 7636 Appendix B test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        XCTAssertEqual(PKCEHelper.codeChallenge(for: verifier), expectedChallenge)
    }

    func testGoogleOAuthAuthorizationURLAndStateValidation() throws {
        let config = GoogleOAuthConfiguration(
            clientID: "123456-abc.apps.googleusercontent.com",
            reversedClientID: "com.googleusercontent.apps.123456-abc"
        )
        XCTAssertTrue(config.isConfigured)

        let pkce = PKCEHelper.generateParameters()
        let authURL = try XCTUnwrap(config.buildAuthorizationURL(pkce: pkce))
        let components = try XCTUnwrap(URLComponents(url: authURL, resolvingAgainstBaseURL: false))
        let query = Dictionary(uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })

        XCTAssertEqual(query["client_id"], config.clientID)
        XCTAssertEqual(query["redirect_uri"], "com.googleusercontent.apps.123456-abc:/oauth2redirect/google")
        XCTAssertEqual(query["code_challenge"], pkce.codeChallenge)
        XCTAssertEqual(query["code_challenge_method"], "S256")
        XCTAssertEqual(query["state"], pkce.state)

        let callback = try XCTUnwrap(URL(string: "com.googleusercontent.apps.123456-abc:/oauth2redirect/google?code=authcode_xyz&state=\(pkce.state)"))
        let extractedCode = try config.extractAuthorizationCode(from: callback, expectedState: pkce.state)
        XCTAssertEqual(extractedCode, "authcode_xyz")

        let mismatched = try XCTUnwrap(URL(string: "com.googleusercontent.apps.123456-abc:/oauth2redirect/google?code=authcode_xyz&state=wrong_state"))
        XCTAssertThrowsError(try config.extractAuthorizationCode(from: mismatched, expectedState: pkce.state)) { error in
            XCTAssertEqual(error as? AuthError, .stateMismatch)
        }
    }

    func testGoogleIDTokenValidationSuccessAndExpiryRejection() throws {
        let config = GoogleOAuthConfiguration(
            clientID: "123456-abc.apps.googleusercontent.com",
            reversedClientID: "com.googleusercontent.apps.123456-abc"
        )
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let header = PKCEHelper.base64URLEncode(Data("{\"alg\":\"RS256\",\"typ\":\"JWT\"}".utf8))
        let validPayload = PKCEHelper.base64URLEncode(Data("""
        {
          "iss": "https://accounts.google.com",
          "aud": "123456-abc.apps.googleusercontent.com",
          "sub": "google-sub-999",
          "exp": 1760003600,
          "email": "mei.chan@example.com",
          "name": "Mei Chan"
        }
        """.utf8))
        let validJWT = "\(header).\(validPayload).signature_stub"

        let session = try config.parseAndValidateIDToken(validJWT, now: now)
        XCTAssertEqual(session.provider, .google)
        XCTAssertEqual(session.subjectID, "google-sub-999")
        XCTAssertEqual(session.displayName, "Mei Chan")
        XCTAssertEqual(session.initials, "MC")

        // Expired token must fail.
        let expiredTime = Date(timeIntervalSince1970: 1_760_009_000)
        XCTAssertThrowsError(try config.parseAndValidateIDToken(validJWT, now: expiredTime))

        // Audience mismatch must fail.
        let wrongAudConfig = GoogleOAuthConfiguration(
            clientID: "other-client.apps.googleusercontent.com",
            reversedClientID: "com.googleusercontent.apps.other-client"
        )
        XCTAssertThrowsError(try wrongAudConfig.parseAndValidateIDToken(validJWT, now: now))
    }

    func testPhase1AuthFeatureFlagsAndOfflineSessionStore() throws {
        let flags = AuthFeatureFlags.phase1Default
        XCTAssertTrue(flags.isEnabled(.google))
        XCTAssertFalse(flags.isEnabled(.apple))
        XCTAssertFalse(flags.isEnabled(.facebook))
        XCTAssertFalse(flags.isEnabled(.x))

        let store = InMemorySessionStore()
        XCTAssertNil(try store.loadSession())

        let session = AuthSession(
            provider: .google,
            subjectID: "sub-1",
            email: "elder@example.com",
            displayName: "Grandpa Wong"
        )
        try store.save(session: session)

        let restored = try XCTUnwrap(store.loadSession())
        XCTAssertEqual(restored.subjectID, "sub-1")
        XCTAssertTrue(restored.isOfflineCached)

        try store.clearSession()
        XCTAssertNil(try store.loadSession())
    }
}
