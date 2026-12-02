//! Bounded mod_headers value formatting and the ap_expr string entry point.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use http::{HeaderMap, HeaderName, HeaderValue};
use sha1::Digest as _;

use crate::HeaderMutationError;
use crate::header_edit::HEADER_MUTATION_MAX_BYTES;

const MAX_TEMPLATE_BYTES: usize = 8192;
const MAX_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderValueTemplate(Vec<Part>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Environment(String),
    Tls(String),
    RequestTime,
    Duration,
    Load,
    RequestPath,
    Status,
    Https,
    RequestHeader(HeaderName),
    ResponseHeader(HeaderName),
    Note(String),
    Function(Function, HeaderValueTemplate),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Function {
    Lower,
    Upper,
    Md5,
    Sha1,
    Base64,
    Unbase64,
}

#[derive(Debug, Clone, Copy)]
pub struct HeaderValueContext<'a> {
    pub env: &'a [(String, String)],
    pub request_path: &'a str,
    pub request_headers: Option<&'a HeaderMap>,
    pub response_headers: Option<&'a HeaderMap>,
    pub notes: Option<&'a BTreeMap<String, HeaderValue>>,
    pub request_time: Option<SystemTime>,
    pub status: Option<u16>,
    pub https: bool,
    pub tls_protocol: Option<&'a str>,
    pub tls_cipher: Option<&'a str>,
    pub tls_client_dn: Option<&'a str>,
    pub tls_client_issuer: Option<&'a str>,
    pub tls_client_serial: Option<&'a str>,
    pub tls_client_verify: Option<&'a str>,
    pub load_averages: Option<fn() -> Option<[f64; 3]>>,
}

impl<'a> HeaderValueContext<'a> {
    pub fn new(env: &'a [(String, String)], request_path: &'a str) -> Self {
        Self {
            env,
            request_path,
            request_headers: None,
            response_headers: None,
            notes: None,
            request_time: None,
            status: None,
            https: false,
            tls_protocol: None,
            tls_cipher: None,
            tls_client_dn: None,
            tls_client_issuer: None,
            tls_client_serial: None,
            tls_client_verify: None,
            load_averages: None,
        }
    }
}

impl HeaderValueTemplate {
    pub(crate) fn uses_extra_format(text: &str) -> bool {
        text.as_bytes()
            .windows(2)
            .any(|pair| matches!(pair, [b'%', b'%' | b't' | b'D' | b'l']))
            || text.split("%{").skip(1).any(|rest| {
                rest.split_once('}').is_some_and(|(name, suffix)| {
                    name.starts_with("SSL_") && suffix.starts_with('s')
                })
            })
    }

    pub(crate) fn compile(text: &str, expression: bool) -> Result<Self, &'static str> {
        if text.len() > MAX_TEMPLATE_BYTES {
            return Err("header value template exceeds 8192 bytes");
        }
        Self::parse(text, expression, 0)
    }

    fn parse(mut text: &str, expression: bool, depth: usize) -> Result<Self, &'static str> {
        if depth > MAX_DEPTH {
            return Err("header value expression is nested too deeply");
        }
        let mut parts = Vec::new();
        while let Some(at) = text.find('%') {
            let (literal, tail) = text.split_at(at);
            if !literal.is_empty() {
                parts.push(Part::Literal(literal.into()));
            }
            if let Some(braced) = tail.strip_prefix("%{") {
                let close = closing_brace(braced).ok_or("unbalanced header value template")?;
                let name = &braced[..close];
                let mut remainder = &braced[close + 1..];
                let part = if expression {
                    Self::expression_part(name, depth)?
                } else if name.starts_with("SSL_") && remainder.starts_with('s') {
                    remainder = &remainder[1..];
                    Part::Tls(name.into())
                } else {
                    // Keep legacy bare environment references and the historical
                    // treatment of "extra" immediately after a closing brace.
                    if remainder.starts_with('e')
                        && !remainder
                            .as_bytes()
                            .get(1)
                            .is_some_and(u8::is_ascii_alphanumeric)
                    {
                        remainder = &remainder[1..];
                    }
                    Part::Environment(name.into())
                };
                parts.push(part);
                text = remainder;
            } else {
                let part = match tail.as_bytes().get(1) {
                    Some(b'%') => Part::Literal("%".into()),
                    Some(b't') if !expression => Part::RequestTime,
                    Some(b'D') if !expression => Part::Duration,
                    Some(b'l') if !expression => Part::Load,
                    _ => {
                        parts.push(Part::Literal("%".into()));
                        text = &tail[1..];
                        continue;
                    }
                };
                parts.push(part);
                text = &tail[2..];
            }
        }
        if !text.is_empty() {
            parts.push(Part::Literal(text.into()));
        }
        Ok(Self(parts))
    }

    fn expression_part(name: &str, depth: usize) -> Result<Part, &'static str> {
        Ok(match name {
            "REQUEST_URI" => Part::RequestPath,
            "REQUEST_STATUS" => Part::Status,
            "HTTPS" => Part::Https,
            name if supported_tls_variable(name) => Part::Tls(name.into()),
            _ => {
                let (function, argument) = name
                    .split_once(':')
                    .ok_or("unsupported header expression variable")?;
                match function {
                    "req" | "http" | "resp" => {
                        let field = HeaderName::from_bytes(argument.as_bytes())
                            .map_err(|_| "invalid header expression field")?;
                        if function == "resp" {
                            Part::ResponseHeader(field)
                        } else {
                            Part::RequestHeader(field)
                        }
                    }
                    "reqenv" => Part::Environment(argument.into()),
                    "note" => Part::Note(argument.to_ascii_lowercase()),
                    _ => {
                        let function = match function {
                            "tolower" => Function::Lower,
                            "toupper" => Function::Upper,
                            "md5" => Function::Md5,
                            "sha1" => Function::Sha1,
                            "base64" => Function::Base64,
                            "unbase64" => Function::Unbase64,
                            _ => return Err("unsupported header expression function"),
                        };
                        Part::Function(function, Self::parse(argument, true, depth + 1)?)
                    }
                }
            }
        })
    }

    pub(crate) fn needs_request_headers(&self) -> bool {
        self.0.iter().any(|part| match part {
            Part::RequestHeader(_) => true,
            Part::Function(_, argument) => argument.needs_request_headers(),
            _ => false,
        })
    }

    pub fn is_literal(&self) -> bool {
        self.0.iter().all(|part| matches!(part, Part::Literal(_)))
    }

    pub fn render(&self, input: &HeaderValueContext<'_>) -> Result<String, HeaderMutationError> {
        let mut out = String::new();
        for part in &self.0 {
            let owned;
            let value = match part {
                Part::Literal(value) => value.as_str(),
                Part::Environment(name) => {
                    crate::directives::header_env_value(input.env, name).unwrap_or("")
                }
                Part::Tls(name) => match name.as_str() {
                    "SSL_PROTOCOL" => input.tls_protocol,
                    "SSL_CIPHER" => input.tls_cipher,
                    "SSL_CLIENT_S_DN" => input.tls_client_dn,
                    "SSL_CLIENT_I_DN" => input.tls_client_issuer,
                    "SSL_CLIENT_M_SERIAL" => input.tls_client_serial,
                    "SSL_CLIENT_VERIFY" => input.tls_client_verify,
                    _ => None,
                }
                .unwrap_or(""),
                Part::RequestPath => input.request_path,
                Part::Https => {
                    if input.https {
                        "on"
                    } else {
                        "off"
                    }
                }
                Part::Status => {
                    owned = input
                        .status
                        .map(|status| status.to_string())
                        .unwrap_or_default();
                    &owned
                }
                Part::Note(name) => field_value(input.notes.and_then(|notes| notes.get(name))),
                Part::RequestHeader(name) => {
                    // Credentials stay private when a response value reads a request field.
                    if input.response_headers.is_some()
                        && matches!(
                            name.as_str(),
                            "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
                        )
                    {
                        ""
                    } else {
                        field_value(input.request_headers.and_then(|headers| headers.get(name)))
                    }
                }
                Part::ResponseHeader(name) => {
                    field_value(input.response_headers.and_then(|headers| headers.get(name)))
                }
                Part::RequestTime => {
                    owned = input
                        .request_time
                        .map(|time| {
                            format!(
                                "t={}",
                                time.duration_since(UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_micros()
                            )
                        })
                        .unwrap_or_default();
                    &owned
                }
                Part::Duration => {
                    owned = input
                        .request_time
                        .map(|time| format!("D={}", time.elapsed().unwrap_or_default().as_micros()))
                        .unwrap_or_default();
                    &owned
                }
                Part::Load => {
                    if let Some(load) = input.load_averages.and_then(|read| read()) {
                        owned = format!("l={:.2}/{:.2}/{:.2}", load[0], load[1], load[2]);
                        &owned
                    } else {
                        ""
                    }
                }
                Part::Function(function, argument) => {
                    let argument = argument.render(input)?;
                    owned = match function {
                        Function::Lower => argument.to_ascii_lowercase(),
                        Function::Upper => argument.to_ascii_uppercase(),
                        Function::Md5 => hex(&md5::Md5::digest(argument.as_bytes())),
                        Function::Sha1 => hex(&sha1::Sha1::digest(argument.as_bytes())),
                        Function::Base64 => {
                            base64::engine::general_purpose::STANDARD.encode(argument)
                        }
                        Function::Unbase64 => String::from_utf8(
                            base64::engine::general_purpose::STANDARD
                                .decode(argument)
                                .map_err(|_| HeaderMutationError::InvalidValue)?,
                        )
                        .map_err(|_| HeaderMutationError::InvalidValue)?,
                    };
                    &owned
                }
            };
            if out.len().saturating_add(value.len()) > HEADER_MUTATION_MAX_BYTES {
                return Err(HeaderMutationError::Limit);
            }
            out.push_str(value);
        }
        Ok(out)
    }
}

fn closing_brace(text: &str) -> Option<usize> {
    let mut depth = 0;
    for (at, &byte) in text.as_bytes().iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' if depth == 0 => return Some(at),
            b'}' => depth -= 1,
            _ => {}
        }
    }
    None
}

fn field_value(value: Option<&HeaderValue>) -> &str {
    value
        .and_then(|value| (!value.is_sensitive()).then_some(value))
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn supported_tls_variable(name: &str) -> bool {
    matches!(
        name,
        "SSL_PROTOCOL"
            | "SSL_CIPHER"
            | "SSL_CLIENT_S_DN"
            | "SSL_CLIENT_I_DN"
            | "SSL_CLIENT_M_SERIAL"
            | "SSL_CLIENT_VERIFY"
    )
}
