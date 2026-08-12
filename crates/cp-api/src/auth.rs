//! Bearer-token authentication for the key-release endpoints.
//!
//! The runtime client sends `Authorization: Bearer <api key>`
//! (`ne_seal::key_release_cp`), and distinguishes 401 from every other
//! failure, so a credential problem has to be its own outcome rather than a
//! generic denial.
//!
//! This is deliberately the weakest of the three transports PRD §9 lists.
//! mTLS is the production target; a bearer token is what the current client
//! speaks.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::ApiError;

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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::BearerToken;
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
}
