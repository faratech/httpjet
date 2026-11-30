//! gRPC media type and timeout parsing without transport-specific dependencies.

use std::time::Duration;

#[derive(Clone, Copy)]
pub struct Deadline(pub std::time::Instant);

#[derive(Clone, Copy)]
pub struct GrpcResponse;

/// Round up when reducing precision so an intermediary never shortens a deadline.
pub fn format_timeout(duration: Duration) -> String {
    for (suffix, scale) in [
        ("n", 1u128),
        ("u", 1000),
        ("m", 1_000_000),
        ("S", 1_000_000_000),
        ("M", 60_000_000_000),
        ("H", 3_600_000_000_000),
    ] {
        let value = duration.as_nanos().saturating_add(scale - 1) / scale;
        if value <= 99_999_999 {
            return format!("{value}{suffix}");
        }
    }
    "99999999H".into()
}

pub fn is_grpc(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .is_some_and(|value| {
            let value = value.as_bytes();
            value
                .get(..16)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"application/grpc"))
                && value.get(16).is_none_or(|byte| matches!(byte, b'+' | b';'))
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid grpc-timeout header")]
pub struct InvalidTimeout;

pub fn timeout(headers: &http::HeaderMap) -> Result<Option<Duration>, InvalidTimeout> {
    let mut values = headers.get_all("grpc-timeout").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(InvalidTimeout);
    }
    let bytes = value.as_bytes();
    if !(2..=9).contains(&bytes.len()) {
        return Err(InvalidTimeout);
    }
    let (digits, unit) = bytes.split_at(bytes.len() - 1);
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(InvalidTimeout);
    }
    let number = digits
        .iter()
        .fold(0u64, |value, byte| value * 10 + u64::from(byte - b'0'));
    let duration = match unit {
        b"H" => Duration::from_secs(number * 3600),
        b"M" => Duration::from_secs(number * 60),
        b"S" => Duration::from_secs(number),
        b"m" => Duration::from_millis(number),
        b"u" => Duration::from_micros(number),
        b"n" => Duration::from_nanos(number),
        _ => return Err(InvalidTimeout),
    };
    Ok(Some(duration))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_grammar_and_units_are_exact() {
        for (text, expected) in [
            ("2H", Duration::from_secs(7200)),
            ("5m", Duration::from_millis(5)),
            ("0n", Duration::ZERO),
            ("99999999S", Duration::from_secs(99999999)),
        ] {
            let mut headers = http::HeaderMap::new();
            headers.insert("grpc-timeout", text.parse().unwrap());
            assert_eq!(timeout(&headers), Ok(Some(expected)));
        }
        for text in ["+1S", "1s", "123456789S", "S", "1.5S"] {
            let mut headers = http::HeaderMap::new();
            headers.insert("grpc-timeout", text.parse().unwrap());
            assert!(timeout(&headers).is_err());
        }
    }
}
