//! Input validation for the Stackure SDK.

use crate::errors::StackureError;

/// Validate that `email` is a well-formed address.
///
/// # Errors
///
/// Returns [`StackureError::Validation`] if empty or malformed.
pub fn validate_email(email: &str) -> Result<(), StackureError> {
    if email.is_empty() {
        return Err(StackureError::Validation("email is required".into()));
    }

    let bad = |s: &str| s.is_empty() || s.chars().any(|c| c.is_whitespace() || c == '@');
    let Some((local, domain)) = email.split_once('@') else {
        return Err(StackureError::Validation("invalid email format".into()));
    };
    let dotted = domain
        .match_indices('.')
        .any(|(i, _)| i > 0 && i + 1 < domain.len());

    if bad(local) || bad(domain) || !dotted {
        return Err(StackureError::Validation("invalid email format".into()));
    }
    Ok(())
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let name = host
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host.as_str(), |(name, _)| name);
    name == "localhost" || name == "127.0.0.1"
}

pub(crate) fn is_uuid(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && b[14] == b'4'
        && matches!(b[19] | 0x20, b'8' | b'9' | b'a' | b'b')
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

/// Validate that `value` is a UUID v4.
///
/// # Errors
///
/// Returns [`StackureError::Validation`] if empty or not a valid UUID v4.
pub fn validate_uuid(value: &str, field_name: &str) -> Result<(), StackureError> {
    if value.is_empty() {
        return Err(StackureError::Validation(format!(
            "{field_name} is required"
        )));
    }

    if !is_uuid(value) {
        return Err(StackureError::Validation(format!(
            "invalid {field_name} format (must be a valid UUID)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{validate_email, validate_uuid};

    #[test]
    fn email_needs_one_at_and_a_dotted_domain() {
        assert!(validate_email("user@example.com").is_ok());
        for email in [
            "",
            "user",
            "@example.com",
            "user@",
            "user@example",
            "user@.com",
            "user@example.",
            "user @example.com",
            "user@@example.com",
            "user@example.com\n",
        ] {
            assert!(validate_email(email).is_err(), "{email:?}");
        }
    }

    #[test]
    fn uuid_is_version_4_in_full_form() {
        assert!(validate_uuid("11111111-1111-4111-8111-111111111111", "id").is_ok());
        assert!(validate_uuid("ABCDEFAB-CDEF-4ABC-BDEF-ABCDEFABCDEF", "id").is_ok());
        for id in [
            "",
            "11111111111141118111111111111111",
            "11111111-1111-1111-8111-111111111111",
            "11111111-1111-4111-7111-111111111111",
            "11111111-1111-4111-8111-11111111111g",
            "11111111-1111-4111-8111-111111111111\r",
            "11111111-1111-4111-8111-11111111111;",
        ] {
            assert!(validate_uuid(id, "id").is_err(), "{id:?}");
        }
    }
}
