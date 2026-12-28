//! Stackure SDK error type.

use std::fmt;

pub(crate) const INVALID_SESSION: &str = "invalid session";

/// The single error type returned by every fallible SDK function.
///
/// Match on the variant to branch on category, or call
/// [`StackureError::code`] for the stable string the other Stackure SDKs
/// expose as `.code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackureError {
    /// Input validation failed before a request was made, or
    /// `STACKURE_APP_ID`, `STACKURE_APP_SECRET` or `STACKURE_BASE_URL` is
    /// unset or invalid.
    Validation(String),
    /// The API returned 401 Unauthorized.
    Auth(String),
    /// The API returned 403 Forbidden.
    Forbidden(String),
    /// The call exceeded its 2-second deadline, any retry included.
    Timeout(String),
    /// Any other transport or API failure.
    Network(String),
}

impl StackureError {
    /// The stable, lowercase category: `"validation"`, `"auth"`,
    /// `"forbidden"`, `"timeout"` or `"network"`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "validation",
            Self::Auth(_) => "auth",
            Self::Forbidden(_) => "forbidden",
            Self::Timeout(_) => "timeout",
            Self::Network(_) => "network",
        }
    }

    /// The HTTP status of the error Stackure answered with, or `None` when no
    /// error answer came.
    #[must_use]
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::Auth(m) => (m != INVALID_SESSION).then_some(401),
            Self::Forbidden(_) => Some(403),
            Self::Network(m) => {
                let (status, _) = m.strip_prefix("api error (")?.split_once(')')?;
                status.parse().ok()
            }
            Self::Validation(_) | Self::Timeout(_) => None,
        }
    }

    /// The human-readable description, without the `stackure:` prefix.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Validation(m)
            | Self::Auth(m)
            | Self::Forbidden(m)
            | Self::Timeout(m)
            | Self::Network(m) => m,
        }
    }
}

impl fmt::Display for StackureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "stackure: {}: {}", self.code(), self.message())
    }
}

impl std::error::Error for StackureError {}
