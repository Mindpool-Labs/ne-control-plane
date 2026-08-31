//! Authentication for the key-release endpoints.
//!
//! The runtime client sends `Authorization: Bearer <api key>`
//! (`ne_seal::key_release_cp`), and distinguishes 401 from every other
//! failure, so a credential problem has to be its own outcome rather than a
//! generic denial.
//!
//! Production traffic is authenticated by the TLS server's client certificate
//! principal. A bearer token exists only for explicit development mode.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::ApiError;

/// Authenticated client identity.
///
/// A certificate fingerprint is a persistent identifier, so diagnostics may
/// expose only its short prefix. Development has one fixed, non-secret
/// identity; it is never derived from the configured bearer token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClientPrincipal {
    origin: PrincipalOrigin,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrincipalOrigin {
    Certificate { certificate_sha256: [u8; 32] },
    Development,
}

impl ClientPrincipal {
    /// Construct the principal injected by the TLS server after client
    /// certificate validation.
    #[must_use]
    pub const fn from_fingerprint(certificate_sha256: [u8; 32]) -> Self {
        Self {
            origin: PrincipalOrigin::Certificate { certificate_sha256 },
        }
    }

    /// Return the certificate fingerprint supplied by validated mutual TLS.
    #[must_use]
    pub const fn certificate_sha256(&self) -> Option<[u8; 32]> {
        match self.origin {
            PrincipalOrigin::Certificate { certificate_sha256 } => Some(certificate_sha256),
            PrincipalOrigin::Development => None,
        }
    }

    /// Return whether this is the fixed development bearer principal.
    #[must_use]
    pub const fn is_development(&self) -> bool {
        matches!(self.origin, PrincipalOrigin::Development)
    }

    const fn development() -> Self {
        Self {
            origin: PrincipalOrigin::Development,
        }
    }
}

impl std::fmt::Debug for ClientPrincipal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.origin {
            PrincipalOrigin::Certificate { certificate_sha256 } => write!(
                f,
                "ClientPrincipal({:02x}{:02x}{:02x}{:02x})",
                certificate_sha256[0],
                certificate_sha256[1],
                certificate_sha256[2],
                certificate_sha256[3],
            ),
            PrincipalOrigin::Development => f.write_str("ClientPrincipal(development)"),
        }
    }
}

/// The expected bearer token.
///
/// `Zeroizing` so the token is wiped on drop, and `Debug` is hand-written so
/// it cannot reach a log through an `AppState` that derives `Debug`.
#[derive(Clone)]
pub struct BearerToken(Zeroizing<String>);

impl std::fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("BearerToken").field(&"<redacted>").finish()
    }
}

/// Shortest expected token this type will accept.
///
/// A fleet-wide shared secret with fewer bytes than this is guessable, and
/// there is no rate limit in front of it.
pub const MIN_TOKEN_LEN: usize = 16;

/// The configured token is unusable.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    /// The token is shorter than [`MIN_TOKEN_LEN`], possibly empty.
    #[error("bearer token must be at least {MIN_TOKEN_LEN} bytes")]
    TooShort,
}

impl BearerToken {
    /// Wrap an expected token value.
    ///
    /// # Why this is fallible
    ///
    /// An empty expected token authenticates **everyone**. `subtle`'s slice
    /// `ct_eq` starts its accumulator at 1 and iterates a zip, so on two empty
    /// slices the loop body never runs and it returns true — the bare header
    /// `Authorization: Bearer ` would then be accepted. The idiomatic config
    /// one-liner `std::env::var("...").unwrap_or_default()` produces exactly
    /// that when the variable is unset, which turns a missing environment
    /// variable into an open key-release endpoint.
    ///
    /// Rejecting it at construction is the only place the invariant can be
    /// enforced once for every caller.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::TooShort`] if `token` is shorter than
    /// [`MIN_TOKEN_LEN`].
    pub fn new(token: String) -> Result<Self, TokenError> {
        if token.len() < MIN_TOKEN_LEN {
            return Err(TokenError::TooShort);
        }
        Ok(Self(Zeroizing::new(token)))
    }

    /// Check a presented `Authorization` header value.
    ///
    /// The comparison is constant-time in the token bytes. A plain `==`
    /// short-circuits on the first differing byte, which leaks the length of
    /// the matching prefix and makes the token recoverable one byte at a time.
    ///
    /// Length is compared separately and is not secret — `ct_eq` requires
    /// equal-length inputs, and a token's length is not the part worth hiding.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Unauthorized`] if the header is absent, is not a
    /// `Bearer` credential, or does not match.
    pub fn check(&self, header: Option<&str>) -> Result<(), ApiError> {
        let presented = header
            .and_then(|h| h.strip_prefix("Bearer "))
            .ok_or(ApiError::Unauthorized)?;

        let expected = self.0.as_bytes();
        let presented = presented.as_bytes();

        if presented.len() != expected.len() {
            return Err(ApiError::Unauthorized);
        }
        if presented.ct_eq(expected).into() {
            Ok(())
        } else {
            Err(ApiError::Unauthorized)
        }
    }
}

/// Authentication configured for the key-release API.
#[derive(Clone, Debug)]
pub enum AuthMode {
    /// Production traffic must carry the TLS server's validated certificate
    /// identity. Bearer credentials do not authenticate this mode.
    MutualTls,
    /// Development traffic accepts only this configured bearer credential.
    DevelopmentBearer(BearerToken),
}

impl AuthMode {
    /// Whether this state was explicitly configured for local development.
    #[must_use]
    pub const fn is_development(&self) -> bool {
        matches!(self, Self::DevelopmentBearer(_))
    }
}

/// Authenticate one API request.
///
/// Production accepts only the client principal injected by the TLS server.
/// Development accepts only its configured bearer and returns one fixed,
/// non-secret development identity. A certificate principal alone never
/// authenticates development traffic.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] when the configured mode's credential
/// is absent, malformed, or invalid.
pub fn authenticate_request(
    mode: &AuthMode,
    principal: Option<&ClientPrincipal>,
    authorization: Option<&str>,
) -> Result<ClientPrincipal, ApiError> {
    match mode {
        AuthMode::MutualTls => principal.copied().ok_or(ApiError::Unauthorized),
        AuthMode::DevelopmentBearer(token) => {
            token.check(authorization)?;
            Ok(ClientPrincipal::development())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{BearerToken, ClientPrincipal};
    use crate::error::ApiError;

    const TOKEN: &str = "s3cret-token-long-enough";

    fn token() -> BearerToken {
        BearerToken::new(TOKEN.to_owned()).unwrap()
    }

    /// An empty expected token would authenticate every caller, because
    /// `ct_eq` on two empty slices is true. It must be unconstructible.
    #[test]
    fn an_empty_or_short_expected_token_is_rejected_at_construction() {
        for bad in ["", " ", "short", &"x".repeat(super::MIN_TOKEN_LEN - 1)] {
            assert!(
                BearerToken::new(bad.to_owned()).is_err(),
                "accepted a {}-byte token",
                bad.len()
            );
        }
        assert!(BearerToken::new("x".repeat(super::MIN_TOKEN_LEN)).is_ok());
    }

    #[test]
    fn the_matching_token_is_accepted() {
        assert!(token().check(Some(&format!("Bearer {TOKEN}"))).is_ok());
    }

    #[test]
    fn every_other_shape_is_rejected() {
        let t = token();
        let prefix = format!("Bearer {}", &TOKEN[..TOKEN.len() - 1]);
        let extended = format!("Bearer {TOKEN}x");
        let upper = format!("Bearer {}", TOKEN.to_uppercase());
        let lower_scheme = format!("bearer {TOKEN}");
        let wrong_scheme = format!("Basic {TOKEN}");
        for header in [
            None,
            Some(""),
            Some(TOKEN),                 // no scheme
            Some("Bearer "),             // empty credential
            Some(prefix.as_str()),       // prefix
            Some(extended.as_str()),     // extension
            Some(upper.as_str()),        // case
            Some(lower_scheme.as_str()), // wrong scheme case
            Some(wrong_scheme.as_str()), // wrong scheme
        ] {
            assert!(
                matches!(t.check(header), Err(ApiError::Unauthorized)),
                "accepted {header:?}"
            );
        }
    }

    /// The token must not be reachable through `Debug`, since `AppState`
    /// derives it and axum state is routinely logged.
    #[test]
    fn debug_does_not_print_the_token() {
        let rendered = format!("{:?}", token());

        assert!(!rendered.contains("s3cret"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }

    /// Certificate identities may reach diagnostics, so only a short stable
    /// prefix is safe to expose. The full digest is a persistent identifier.
    #[test]
    fn certificate_principal_debug_exposes_only_eight_lowercase_hex_characters() {
        let fingerprint = [0xabu8; 32];
        let rendered = format!("{:?}", ClientPrincipal::from_fingerprint(fingerprint));

        assert!(rendered.contains("abababab"), "{rendered}");
        assert!(!rendered.contains(&"ab".repeat(32)), "{rendered}");
    }

    #[test]
    fn principal_accessors_expose_only_the_principal_kind_and_copy_of_fingerprint() {
        let certificate = ClientPrincipal::from_fingerprint([0xabu8; 32]);
        let development = ClientPrincipal::development();

        assert_eq!(certificate.certificate_sha256(), Some([0xabu8; 32]));
        assert!(!certificate.is_development());
        assert_eq!(development.certificate_sha256(), None);
        assert!(development.is_development());
    }
}
