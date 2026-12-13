//! Trailer validation shared by HTTP proxy and transport adapters.

use http::HeaderMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TrailerError {
    #[error("trailer field section exceeds the configured limit")]
    TooLarge,
    #[error("trailer contains a routing, framing, authentication, or representation field")]
    ForbiddenField,
    #[error("trailer contains an invalid field value")]
    InvalidValue,
}

pub fn validate_trailers(headers: &HeaderMap, max_bytes: usize) -> Result<(), TrailerError> {
    let mut bytes = 0usize;
    for (name, value) in headers {
        let field = name.as_str();
        if matches!(
            field,
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "upgrade"
                | "keep-alive"
                | "trailer"
                | "te"
                | "proxy-connection"
                | "authorization"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "www-authenticate"
                | "cookie"
                | "set-cookie"
                | "cache-control"
                | "cdn-cache-control"
                | "cloudflare-cdn-cache-control"
                | "expires"
                | "vary"
                | "content-type"
                | "content-encoding"
                | "content-range"
                | "forwarded"
                | "x-real-ip"
                | "cf-connecting-ip"
                | "cf-connecting-ipv6"
                | "cf-visitor"
                | "true-client-ip"
                | "x-client-ip"
                | "client-ip"
        ) || field.starts_with("x-forwarded-")
            || field.starts_with(':')
        {
            return Err(TrailerError::ForbiddenField);
        }
        if matches!(value.as_bytes().first(), Some(b' ' | b'\t'))
            || matches!(value.as_bytes().last(), Some(b' ' | b'\t'))
        {
            return Err(TrailerError::InvalidValue);
        }
        bytes = bytes
            .saturating_add(field.len())
            .saturating_add(value.as_bytes().len())
            .saturating_add(32);
        if bytes > max_bytes {
            return Err(TrailerError::TooLarge);
        }
    }
    Ok(())
}

/// The upstream protocol can carry trailing fields, including ones not listed in Trailer.
#[derive(Clone, Copy)]
pub struct ForwardTrailers;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_status_and_metadata_are_allowed_but_framing_and_auth_are_rejected() {
        let mut headers = HeaderMap::new();
        headers.insert("grpc-status", "0".parse().unwrap());
        headers.append("x-result", "one".parse().unwrap());
        headers.append("x-result", "two".parse().unwrap());
        assert!(validate_trailers(&headers, 1024).is_ok());
        assert_eq!(validate_trailers(&headers, 1), Err(TrailerError::TooLarge));
        for field in [
            "content-length",
            "host",
            "set-cookie",
            "authorization",
            "x-forwarded-for",
            // #1412: client-address fields an upstream that merges trailers into
            // headers would trust as the client's address.
            "true-client-ip",
            "x-client-ip",
            "client-ip",
            "cf-connecting-ipv6",
            "cf-visitor",
        ] {
            let mut invalid = headers.clone();
            invalid.insert(
                http::HeaderName::from_bytes(field.as_bytes()).unwrap(),
                "value".parse().unwrap(),
            );
            assert_eq!(
                validate_trailers(&invalid, 1024),
                Err(TrailerError::ForbiddenField)
            );
        }
    }
}
