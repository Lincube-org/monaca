//! wasm bindings over the I/O-free core — R8-08.
//!
//! The same verification that `monaca-napi` exposes to a Bun process, compiled for
//! `wasm32-unknown-unknown` so it can run at the edge and in a browser. The requirement's acceptance
//! is **differential consistency with the napi build**, and that shapes the whole file: there is no
//! verification logic here at all. Arguments are parsed, [`monaca_core`] decides, results are
//! serialised. Anything decided in this crate would be a second implementation of a security
//! decision, and the two would drift.
//!
//! **Why a wasm build is possible.** Verification is pure: no database, no network, no tokio, no
//! filesystem, no clock beyond what the caller supplies. The crypto comes from `jsonwebtoken`'s
//! `rust_crypto` backend (RustCrypto `p256`/`sha2`), not `ring` — and `ring` is the usual reason a
//! WebAssembly build of a JWT verifier fails, because it needs a platform entropy source that wasm
//! does not provide. Nothing on the verification path draws randomness.
//!
//! **Two layers, on purpose.** Everything above [`bindings`] is ordinary Rust with no `js-sys` in
//! it, so it compiles and is tested on the host target — `js-sys` and `web-sys` only exist for
//! wasm32, which means a crate that mixes them into its logic cannot be unit-tested at all without a
//! wasm host. The host tests below are the logic half of the differential; the Node script in CI is
//! the marshalling half.
//!
//! **Deliberate limitation.** Arguments and results cross as JSON strings rather than JS objects.
//! That keeps this crate free of a `serde-wasm-bindgen` dependency and makes the marshalling trivial
//! to audit, at the cost of a `JSON.parse` on each side. Object-shape interop belongs to the
//! `@monaca/core` loader, not to the verification itself.

use monaca_core::{TokenError, VerifiedToken};

/// A failure from this layer: either the core rejected the token, or an argument did not parse.
///
/// Kept as its own enum rather than collapsed into `TokenError` because the two are different
/// things: a token error has a `MONACA_TOKEN_*` code the caller may branch on, while a malformed
/// argument is a programming error on the JS side and must not masquerade as a rejected token.
#[derive(Debug)]
pub enum WasmError {
    /// The core rejected the token; carries the contract code.
    Token(TokenError),
    /// `optionsJson` or `expectJson` was not the expected shape.
    Argument {
        /// A `MONACA_*` code so the JS side handles it uniformly.
        code: &'static str,
        /// The parse error.
        detail: String,
    },
}

impl WasmError {
    /// The `MONACA_*` string for this failure — §4.3 requires it on the JS `Error`.
    pub fn code(&self) -> &'static str {
        match self {
            WasmError::Token(error) => error.code(),
            WasmError::Argument { code, .. } => code,
        }
    }

    /// The message, prefixed with the code so a log line is self-describing.
    pub fn message(&self) -> String {
        match self {
            // `TokenError`'s Display already leads with the code, so adding it again produces
            // "MONACA_X: MONACA_X: …" in every log line.
            WasmError::Token(error) => error.to_string(),
            WasmError::Argument { code, detail } => format!("{code}: {detail}"),
        }
    }
}

/// Parse the constructor's options JSON. An empty string means "defaults".
pub fn parse_options(options_json: &str) -> Result<monaca_core::VerifierOptions, WasmError> {
    if options_json.trim().is_empty() {
        return Ok(monaca_core::VerifierOptions::default());
    }
    serde_json::from_str(options_json).map_err(|error| WasmError::Argument {
        code: "MONACA_OPTIONS_INVALID",
        detail: error.to_string(),
    })
}

/// Verify a token and serialise the claims as JSON.
///
/// This is the whole surface the JS side needs, expressed without touching a `JsValue`, which is
/// what makes it testable on the host.
pub fn verify_to_json(
    verifier: &monaca_core::Verifier,
    token: &str,
    expect_json: &str,
) -> Result<String, WasmError> {
    let expect: Expect =
        serde_json::from_str(expect_json).map_err(|error| WasmError::Argument {
            code: "MONACA_EXPECT_INVALID",
            detail: error.to_string(),
        })?;
    let verified: VerifiedToken = verifier
        .verify_access_token(token, &expect.issuer, &expect.audience)
        .map_err(WasmError::Token)?;
    // Serialised from the same struct the napi path fills, so a field added to one path cannot be
    // silently missing from the other — but the **names must match §4.2**, and they do not come out
    // that way on their own: napi camelCases `grant_id` to `grantId` for JS, while serde keeps the
    // Rust name. A caller swapping implementations would then see the grant vanish, so the rename is
    // applied here, at the one boundary where the Rust struct becomes a JS-visible object.
    to_wire_json(&verified)
}

/// Serialise a verified token into the JS shape §4.2 declares.
pub fn to_wire_json(verified: &VerifiedToken) -> Result<String, WasmError> {
    let mut value = serde_json::to_value(verified).map_err(|error| WasmError::Argument {
        code: "MONACA_SERIALIZE_FAILED",
        detail: error.to_string(),
    })?;
    if let Some(object) = value.as_object_mut() {
        if let Some(grant) = object.remove("grant_id") {
            object.insert("grantId".to_owned(), grant);
        }
    }
    serde_json::to_string(&value).map_err(|error| WasmError::Argument {
        code: "MONACA_SERIALIZE_FAILED",
        detail: error.to_string(),
    })
}

/// `expect` as §4.2's `VerifyExpectations`.
#[derive(serde::Deserialize)]
struct Expect {
    issuer: String,
    audience: String,
}

/// The M0 scope decision — §4.2 `scopeSatisfies`.
///
/// Re-exported rather than reimplemented: `monaca_policy::scope_satisfies` is the one implementation
/// the Rust server, the napi layer and this crate all call, which makes "identical answer" a
/// structural property instead of a promise.
pub fn scope_satisfies(granted: &[String], required: &[String]) -> bool {
    monaca_core::scope_satisfies(granted, required)
}

/// The crate version, surfaced as `version()` — §4.2.
pub fn version() -> &'static str {
    monaca_core::VERSION
}

/// The wasm-only bindings. Compiled out on every other target so `cargo test` can run the layer
/// above without a wasm host.
#[cfg(target_arch = "wasm32")]
mod bindings {
    use wasm_bindgen::prelude::*;

    use crate::{WasmError, parse_options, verify_to_json};

    /// The clock, read from JavaScript.
    ///
    /// `Verifier::new` installs `SystemClock`, which calls the platform clock — and on
    /// `wasm32-unknown-unknown` there is no platform clock, so `SystemTime::now()` panics with
    /// `unreachable`. Every time check in the verifier reads the injected clock, so supplying one is
    /// the whole fix.
    struct JsClock;

    impl monaca_types::Clock for JsClock {
        fn now(&self) -> time::OffsetDateTime {
            // `Date.now()` is milliseconds since the epoch; the seconds truncation is what the
            // claims use. A clock before 1970 cannot happen here, but `UNIX_EPOCH` keeps this
            // total rather than panicking on a conversion that should never fail.
            let millis = js_sys::Date::now();
            time::OffsetDateTime::from_unix_timestamp((millis / 1000.0) as i64)
                .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        }
    }

    /// Turn a [`WasmError`] into a JS `Error` carrying the `MONACA_*` code.
    ///
    /// §4.3 requires the code on the `code` property *and* in the message. `wasm_bindgen::JsError`
    /// carries a message only, so the property is set through `Reflect::set` on a real `Error` —
    /// which is what the napi layer produces too, so a caller in the browser handles both alike.
    fn js_error(error: &WasmError) -> JsValue {
        let code = error.code();
        let err = js_sys::Error::new(&error.message());
        let _ = js_sys::Reflect::set(
            err.as_ref(),
            &JsValue::from_str("code"),
            &JsValue::from_str(code),
        );
        err.into()
    }

    /// The verifier — §4.2, the same surface `@monaca/core` exposes on the native path.
    #[wasm_bindgen]
    pub struct Verifier {
        inner: monaca_core::Verifier,
    }

    #[wasm_bindgen]
    impl Verifier {
        /// Create a verifier. `optionsJson` accepts `{"clockSkewSecs":N}` or an empty string.
        #[wasm_bindgen(constructor)]
        pub fn new(options_json: String) -> Result<Verifier, JsValue> {
            let options = parse_options(&options_json).map_err(|error| js_error(&error))?;
            Ok(Verifier {
                // `with_clock`, not `new`: see `JsClock`.
                inner: monaca_core::Verifier::with_clock(options, Box::new(JsClock)),
            })
        }

        /// Install the key set for one issuer. `jwksJson` is a JWKS document.
        #[wasm_bindgen(js_name = setKeys)]
        pub fn set_keys(&mut self, issuer: String, jwks_json: String) -> Result<(), JsValue> {
            self.inner
                .set_keys(&issuer, &jwks_json)
                .map_err(|error| js_error(&WasmError::Token(error)))
        }

        /// Remove the key set for an issuer that is no longer active.
        #[wasm_bindgen(js_name = removeKeys)]
        pub fn remove_keys(&mut self, issuer: String) {
            self.inner.remove_keys(&issuer);
        }

        /// Verify an access token. Returns the `VerifiedToken` as JSON on success.
        #[wasm_bindgen(js_name = verifyAccessToken)]
        pub fn verify_access_token(
            &self,
            token: String,
            expect_json: String,
        ) -> Result<String, JsValue> {
            verify_to_json(&self.inner, &token, &expect_json).map_err(|error| js_error(&error))
        }

        /// How many issuers currently hold keys.
        #[wasm_bindgen(js_name = issuerCount)]
        pub fn issuer_count(&self) -> u32 {
            u32::try_from(self.inner.issuer_count()).unwrap_or(u32::MAX)
        }

        /// The configured clock skew, in seconds.
        #[wasm_bindgen(js_name = clockSkewSecs)]
        pub fn clock_skew_secs(&self) -> f64 {
            self.inner.clock_skew_secs() as f64
        }
    }

    /// The M0 scope decision — §4.2 `scopeSatisfies`.
    #[wasm_bindgen(js_name = scopeSatisfies)]
    pub fn scope_satisfies(granted: Vec<String>, required: Vec<String>) -> bool {
        crate::scope_satisfies(&granted, &required)
    }

    /// The crate version — §4.2.
    #[wasm_bindgen(js_name = version)]
    pub fn version() -> String {
        crate::version().to_owned()
    }

    /// Whether this is the WebAssembly build. `@monaca/core` reports it on both paths so a caller
    /// can log which implementation answered.
    #[wasm_bindgen(js_name = isWasm)]
    pub fn is_wasm() -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    //! Host-target tests: every assertion compares this crate's layer against `monaca_core`
    //! directly, or against the contract's documented behaviour. These are the logic half of the
    //! differential — the Node run in CI covers the marshalling that only exists after a wasm build.

    use super::*;

    /// §4.2 names the JS property `grantId`, and napi produces it that way from `grant_id`. The
    /// wasm path serialises the Rust struct, so without the rename a caller swapping implementations
    /// would lose the grant silently. The parity harness caught this as a real discrepancy.
    #[test]
    fn the_wire_shape_uses_the_contracted_grant_name() {
        let verified = VerifiedToken {
            iss: "https://issuer.example/t/demo".into(),
            sub: "acc_a".into(),
            aud: "aud".into(),
            tid: "ten_t".into(),
            org: "org_o".into(),
            scope: vec!["tools:read".into()],
            act: None,
            grant_id: Some("grt_r".into()),
            jti: "j".into(),
            iat: 1,
            exp: 2,
        };
        let json = to_wire_json(&verified).expect("must serialise");
        assert!(json.contains("\"grantId\":\"grt_r\""), "{json}");
        assert!(
            !json.contains("grant_id"),
            "the Rust name must not leak: {json}"
        );
    }

    #[test]
    fn scope_satisfies_is_the_core_answer() {
        let cases: &[(&[&str], &[&str])] = &[
            (&["tools:read"], &["tools:read"]),
            (&["tools:read", "tools:write"], &["tools:write"]),
            (&["tools:read"], &["tools:write"]),
            (&[], &[]),
            (&[], &["tools:read"]),
        ];
        for (granted, required) in cases {
            let g: Vec<String> = granted.iter().map(|s| (*s).to_owned()).collect();
            let r: Vec<String> = required.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(
                scope_satisfies(&g, &r),
                monaca_core::scope_satisfies(&g, &r),
                "scopeSatisfies disagreed for {granted:?} / {required:?}",
            );
        }
    }

    #[test]
    fn the_reported_version_is_the_core_version() {
        assert_eq!(version(), monaca_core::VERSION);
    }

    #[test]
    fn empty_options_mean_defaults() {
        let parsed = parse_options("").expect("empty options must parse");
        assert_eq!(parsed.clock_skew_secs, monaca_core::DEFAULT_CLOCK_SKEW_SECS);
        let parsed = parse_options("   ").expect("whitespace must parse");
        assert_eq!(parsed.clock_skew_secs, monaca_core::DEFAULT_CLOCK_SKEW_SECS);
    }

    #[test]
    fn camel_case_options_are_accepted() {
        let parsed = parse_options(r#"{"clockSkewSecs":5}"#).expect("camelCase must parse");
        assert_eq!(parsed.clock_skew_secs, 5);
    }

    // A malformed argument must not be reported as a rejected token: the two need different fixes,
    // and a caller branching on `MONACA_TOKEN_*` would take the wrong path.
    #[test]
    fn bad_options_are_an_argument_error_not_a_token_error() {
        let error = parse_options("{not json").expect_err("must fail");
        assert_eq!(error.code(), "MONACA_OPTIONS_INVALID");
        assert!(!error.code().starts_with("MONACA_TOKEN_"));
    }

    #[test]
    fn bad_expectations_are_an_argument_error() {
        let verifier = monaca_core::Verifier::new(monaca_core::VerifierOptions::default());
        let error = verify_to_json(&verifier, "a.b.c", r#"{"issuer":"x"}"#).expect_err("must fail");
        assert_eq!(error.code(), "MONACA_EXPECT_INVALID");
    }

    /// A non-JWS never reaches a key, so this exercises the real malformed path without a JWKS.
    #[test]
    fn a_malformed_token_carries_the_contract_code() {
        let mut verifier = monaca_core::Verifier::new(monaca_core::VerifierOptions::default());
        // An empty key set is a *rejected configuration*, not an empty one: `set_keys` refuses a
        // JWKS with no usable ES256 key. Asserting that here keeps the test honest about which
        // failure it is looking at.
        let refused = verifier.set_keys("https://issuer.example/t/demo", r#"{"keys":[]}"#);
        assert_eq!(
            refused.expect_err("an empty JWKS must be refused").code(),
            "MONACA_JWKS_INVALID",
        );

        let error = verify_to_json(
            &verifier,
            "not-a-jws",
            r#"{"issuer":"https://issuer.example/t/demo","audience":"aud"}"#,
        )
        .expect_err("a non-JWS must not verify");
        assert_eq!(error.code(), "MONACA_TOKEN_MALFORMED");
        // The message repeats the code, so one log line identifies the failure.
        assert!(error.message().starts_with("MONACA_TOKEN_MALFORMED"));
    }

    /// Every `MONACA_TOKEN_*` code the core can raise must survive this layer unchanged. The wasm
    /// build is the only place a caller sees these as JS properties, so the mapping is asserted for
    /// the whole enumeration rather than for the two codes a test can reach without a signing key.
    #[test]
    fn every_core_code_survives_the_wrapper() {
        use monaca_core::ErrorCode;
        for code in [
            ErrorCode::Malformed,
            ErrorCode::UnknownKid,
            ErrorCode::InvalidSignature,
            ErrorCode::Expired,
            ErrorCode::NotYetValid,
            ErrorCode::IssuerMismatch,
            ErrorCode::AudienceMismatch,
        ] {
            let error = WasmError::Token(TokenError::new(code, "detail"));
            assert_eq!(error.code(), code.as_str(), "code changed in the wrapper");
            assert!(
                error.message().starts_with(code.as_str()),
                "message must lead with the code: {}",
                error.message(),
            );
        }
    }

    /// A token whose `kid` names no installed key. Reaching this needs a *populated* key set (an
    /// empty one is refused outright), so a real ES256 public JWK is used — it never signs anything.
    #[test]
    fn an_unknown_kid_is_reported_as_such() {
        let mut verifier = monaca_core::Verifier::new(monaca_core::VerifierOptions::default());
        verifier
            .set_keys("https://issuer.example/t/demo", TEST_JWKS)
            .expect("the fixture JWKS must load");
        // Header decodes (ES256, kid "nope"), but no installed key matches.
        let header = r#"{"alg":"ES256","kid":"nope","typ":"at+jwt"}"#;
        let token = format!(
            "{}.{}.{}",
            b64url(header.as_bytes()),
            b64url(br#"{"iss":"https://issuer.example/t/demo","sub":"acc_x"}"#),
            b64url(b"sig"),
        );
        let error = verify_to_json(
            &verifier,
            &token,
            r#"{"issuer":"https://issuer.example/t/demo","audience":"aud"}"#,
        )
        .expect_err("an unknown kid must not verify");
        assert_eq!(error.code(), "MONACA_TOKEN_UNKNOWN_KID");
    }

    /// A structurally valid P-256 public key (`kid = k1`). Public half only, generated for this
    /// file; it is never used to sign, so its private half does not exist anywhere.
    const TEST_JWKS: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","alg":"ES256","use":"sig",
        "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}"#;
    /// Minimal base64url without padding, so this test needs no dependency for it.
    fn b64url(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(ALPHABET[(n >> 18) as usize & 0x3f] as char);
            out.push(ALPHABET[(n >> 12) as usize & 0x3f] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[(n >> 6) as usize & 0x3f] as char);
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[n as usize & 0x3f] as char);
            }
        }
        out
    }
}
