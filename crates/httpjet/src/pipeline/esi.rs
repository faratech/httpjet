//! ESI is assembled after the normal cache and application pipeline has selected
//! the template. The assembled bytes never go back into the shared page cache.

use bytes::Bytes;
use hj_core::{Body, Request, Response, budget::BodyBufferLease};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use std::{future::Future, ops::Range};

use crate::state::ServerState;

pub(crate) const STORED_MARKER: &str = "x-httpjet-esi-template";
const MAX_TEMPLATE_BYTES: usize = 1024 * 1024;
const MAX_FRAGMENT_BYTES: usize = 256 * 1024;
const MAX_ASSEMBLED_BYTES: usize = 2 * 1024 * 1024;
const MAX_INCLUDES: usize = 32;
const MAX_DEPTH: usize = 4;
const MAX_TAG_BYTES: usize = 4096;
const MAX_TAGS: usize = 1024;
const ASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(crate) struct Template;

#[derive(Clone)]
pub(super) struct Fragment {
    public: bool,
    pub(super) cacheable: bool,
    depth: usize,
    remaining: Arc<AtomicUsize>,
}

pub(crate) fn enabled(state: &ServerState, vhost: &str) -> bool {
    !state.esi_vhosts.is_empty() && state.esi_vhosts.contains(vhost)
}

pub(crate) fn mark_if_requested(state: &ServerState, vhost: &str, response: &mut Response) {
    if enabled(state, vhost)
        && (response.status().is_success() || response.status() == StatusCode::NOT_MODIFIED)
        && response
            .headers()
            .get_all("x-litespeed-cache-control")
            .iter()
            .any(|value| value.to_str().is_ok_and(hj_pagecache::esi_requested))
    {
        response.extensions_mut().insert(Template);
    }
}

pub(super) struct Input {
    method: Method,
    headers: HeaderMap,
    fragment: Option<Fragment>,
}

impl Input {
    #[cold]
    pub(super) fn capture(req: &Request) -> Self {
        let mut headers = HeaderMap::new();
        for name in [
            "host",
            "authorization",
            "cookie",
            "accept",
            "accept-language",
            "user-agent",
            "referer",
            "cf-connecting-ip",
            "cf-connecting-ipv6",
            "cf-visitor",
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-real-ip",
            "true-client-ip",
        ] {
            for value in req.headers().get_all(name) {
                headers.append(name, value.clone());
            }
        }
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        Self {
            method: req.method().clone(),
            headers,
            fragment: req.extensions().get::<Fragment>().cloned(),
        }
    }

    fn child(&self, uri: Uri, public: bool, next: Fragment) -> Request {
        let mut request = Request::new(hj_core::empty_incoming());
        *request.uri_mut() = uri;
        *request.headers_mut() = self.headers.clone();
        if public {
            request.headers_mut().remove(header::COOKIE);
            request.headers_mut().remove(header::AUTHORIZATION);
        }
        request.extensions_mut().insert(next);
        request
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("malformed or unsupported ESI markup")]
    Markup,
    #[error("ESI include target is outside the local origin")]
    Target,
    #[error("ESI resource limit exceeded")]
    Limit,
    #[error("ESI fragment returned an unsuitable response")]
    Fragment,
}

struct Include {
    src: Uri,
    alt: Option<Uri>,
    continue_on_error: bool,
    public: bool,
    cacheable: bool,
}

#[allow(clippy::large_enum_variant)]
enum Element<'a> {
    Literal(&'a [u8]),
    Include(Include),
    Inline(Range<usize>),
}

/// Validate the template and remove request-local inline fragments before
/// it enters the page cache. A following include still fetches the fragment.
pub(crate) fn prepare_cached_template(
    bytes: &[u8],
    budget: &Arc<hj_core::budget::BodyBufferBudget>,
) -> Result<Option<Bytes>, Error> {
    if bytes.len() > MAX_TEMPLATE_BYTES {
        return Err(Error::Limit);
    }
    let parsed = parse(bytes)?;
    let mut inline = parsed
        .into_iter()
        .filter_map(|element| match element {
            Element::Inline(range) => Some(range),
            _ => None,
        })
        .peekable();
    if inline.peek().is_none() {
        return Ok(None);
    }
    let mut lease = BodyBufferLease::new(budget.clone());
    if !lease.reserve(bytes.len() as u64) {
        return Err(Error::Limit);
    }
    let mut sanitized = Vec::with_capacity(bytes.len());
    let mut offset = 0;
    for block in inline {
        sanitized.extend_from_slice(&bytes[offset..block.start]);
        // Keep a parser boundary so the two adjacent literal spans cannot
        // form a new ESI tag when the stored template is parsed again.
        sanitized.extend_from_slice(br#"<esi:comment text=""/>"#);
        offset = block.end;
    }
    sanitized.extend_from_slice(&bytes[offset..]);
    Ok(Some(lease.into_bytes(sanitized)))
}

fn parse(bytes: &[u8]) -> Result<Vec<Element<'_>>, Error> {
    let mut rest = bytes;
    let mut elements = Vec::new();
    let mut includes = 0;
    let mut tags = 0;
    while let Some(at) = next_tag(rest) {
        tags += 1;
        if tags > MAX_TAGS {
            return Err(Error::Limit);
        }
        if at != 0 {
            elements.push(Element::Literal(&rest[..at]));
        }
        let tag = &rest[at..];
        let removed = tag
            .strip_prefix(b"<esi:remove>")
            .map(|body| (body, b"</esi:remove>".as_slice()))
            .or_else(|| {
                tag.strip_prefix(b"<esi_remove>")
                    .map(|body| (body, b"</esi_remove>".as_slice()))
            });
        if let Some((body, closing)) = removed {
            let end = find(body, closing).ok_or(Error::Markup)?;
            if next_tag(&body[..end]).is_some() {
                return Err(Error::Markup);
            }
            rest = &body[end + closing.len()..];
        } else {
            let end = tag_end(tag)?;
            let text = std::str::from_utf8(&tag[..end]).map_err(|_| Error::Markup)?;
            let (text, inline_close) = if let Some(body) = text.strip_prefix("<esi:") {
                (body, b"</esi:inline>".as_slice())
            } else {
                (
                    text.strip_prefix("<esi_").ok_or(Error::Markup)?,
                    b"</esi_inline>".as_slice(),
                )
            };
            let (name, attributes) = text.split_once(char::is_whitespace).ok_or(Error::Markup)?;
            if name == "inline" {
                validate_inline(attributes)?;
                let body = &tag[end + 1..];
                let closing_start = find(body, inline_close).ok_or(Error::Markup)?;
                let start = bytes.len() - tag.len();
                let length = end + 1 + closing_start + inline_close.len();
                if next_tag(&body[..closing_start]).is_some() {
                    return Err(Error::Markup);
                }
                elements.push(Element::Inline(start..start + length));
                rest = &tag[length..];
                continue;
            }
            let attributes = attributes.strip_suffix('/').ok_or(Error::Markup)?;
            match name {
                "comment" => {
                    parse_attributes(attributes)?;
                }
                "include" => {
                    includes += 1;
                    if includes > MAX_INCLUDES {
                        return Err(Error::Limit);
                    }
                    elements.push(Element::Include(parse_include(attributes)?));
                }
                _ => return Err(Error::Markup),
            }
            rest = &tag[end + 1..];
        }
    }
    if !rest.is_empty() {
        elements.push(Element::Literal(rest));
    }
    Ok(elements)
}

fn next_tag(data: &[u8]) -> Option<usize> {
    data.iter().enumerate().find_map(|(i, byte)| {
        (*byte == b'<'
            && (data[i..].starts_with(b"<esi:")
                || data[i..].starts_with(b"</esi:")
                || data[i..].starts_with(b"<esi_")
                || data[i..].starts_with(b"</esi_")))
        .then_some(i)
    })
}

fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len())
        .position(|window| window == needle)
}

fn tag_end(tag: &[u8]) -> Result<usize, Error> {
    let mut quote = None;
    for (i, &byte) in tag.iter().take(MAX_TAG_BYTES).enumerate() {
        if let Some(open) = quote {
            if open == byte {
                quote = None;
            }
        } else if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
        } else if byte == b'>' {
            return Ok(i);
        }
    }
    Err(Error::Markup)
}

fn parse_attributes(mut text: &str) -> Result<Vec<(&str, &str)>, Error> {
    let mut attrs = Vec::new();
    while !text.trim_start().is_empty() {
        text = text.trim_start();
        let separator = text.find('=').ok_or(Error::Markup)?;
        let key = text[..separator].trim_end();
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            || attrs.iter().any(|&(existing, _)| existing == key)
            || attrs.len() == 16
        {
            return Err(Error::Markup);
        }
        text = text[separator + 1..].trim_start();
        let quote = text
            .as_bytes()
            .first()
            .copied()
            .filter(|b| matches!(b, b'\'' | b'"'))
            .ok_or(Error::Markup)?;
        let end = text[1..]
            .find(quote as char)
            .map(|end| end + 1)
            .ok_or(Error::Markup)?;
        attrs.push((key, &text[1..end]));
        text = &text[end + 1..];
        if !text.is_empty() && !text.starts_with(char::is_whitespace) {
            return Err(Error::Markup);
        }
    }
    Ok(attrs)
}

fn validate_inline(text: &str) -> Result<(), Error> {
    let mut resource = None;
    for (name, value) in parse_attributes(text)? {
        match name {
            "name" | "src" if resource.is_none() => resource = Some(local_uri(value)?),
            "cache-tag" | "cache-control" => {}
            _ => return Err(Error::Markup),
        }
    }
    resource.map(|_| ()).ok_or(Error::Markup)
}

fn parse_include(text: &str) -> Result<Include, Error> {
    let mut src = None;
    let mut alt = None;
    let mut continue_on_error = false;
    let mut public = false;
    let mut private = false;
    let mut bypass_cache = false;
    for (name, value) in parse_attributes(text)? {
        match name {
            "src" => src = Some(local_uri(value)?),
            "alt" => alt = Some(local_uri(value)?),
            "onerror" if value == "continue" => continue_on_error = true,
            "cache-control" => {
                for token in value.split(',').map(str::trim) {
                    match token {
                        "public" => public = true,
                        "private" => private = true,
                        "no-store" | "no-cache" => bypass_cache = true,
                        // Preserve HTTPJet's ordinary vary and storage checks.
                        "no-vary" => {}
                        _ => return Err(Error::Markup),
                    }
                }
            }
            // A tagged lookup or shared-memory private value has no matching
            // store contract here. Fetch directly and preserve its credentials policy.
            "cache-tag" => bypass_cache = true,
            "as-var" if value == "1" => bypass_cache = true,
            _ => return Err(Error::Markup),
        }
    }
    public &= !private;
    Ok(Include {
        src: src.ok_or(Error::Markup)?,
        alt,
        continue_on_error,
        public,
        cacheable: public && !bypass_cache,
    })
}

fn local_uri(value: &str) -> Result<Uri, Error> {
    let value = value.replace("&amp;", "&");
    if !value.starts_with('/') || value.starts_with("//") || value.contains(['#', '\\']) {
        return Err(Error::Target);
    }
    let uri: Uri = value.parse().map_err(|_| Error::Target)?;
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err(Error::Target);
    }
    Ok(uri)
}

fn private_egress(response: &mut Response) {
    let headers = response.headers_mut();
    for name in [
        "etag",
        "last-modified",
        "accept-ranges",
        "content-range",
        "content-length",
        "content-encoding",
        "age",
        "expires",
        "cdn-cache-control",
        "cloudflare-cdn-cache-control",
        "surrogate-control",
    ] {
        headers.remove(name);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
        .extensions_mut()
        .remove::<hj_compress::PreEncoded>();
    response.extensions_mut().remove::<hj_core::FreshBody>();
}

#[inline(never)]
pub(super) fn assemble<'a, F, Fut>(
    state: &'a ServerState,
    input: Input,
    mut response: Response,
    fetch: F,
) -> std::pin::Pin<Box<dyn Future<Output = Response> + Send + 'a>>
where
    F: Fn(Request) -> Fut + Send + Sync + 'a,
    Fut: Future<Output = Response> + Send + 'a,
{
    Box::pin(async move {
        if input.method == Method::HEAD {
            private_egress(&mut response);
            *response.body_mut() = Body::Empty;
            return response;
        }
        let bytes = tokio::time::timeout(
            ASSEMBLY_TIMEOUT,
            assemble_bytes(state, &input, &mut response, fetch),
        )
        .await;
        match bytes {
            Ok(Ok(bytes)) => {
                private_egress(&mut response);
                response
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
                *response.body_mut() = Body::Full(bytes);
                response
            }
            failed => {
                if let Ok(Err(error)) = failed {
                    tracing::debug!(%error, "ESI response could not be assembled");
                }
                let mut error = super::error_page(StatusCode::BAD_GATEWAY);
                private_egress(&mut error);
                error
            }
        }
    })
}

async fn assemble_bytes<F, Fut>(
    state: &ServerState,
    input: &Input,
    response: &mut Response,
    fetch: F,
) -> Result<Bytes, Error>
where
    F: Fn(Request) -> Fut,
    Fut: Future<Output = Response>,
{
    if input.method != Method::GET
        || response.status() != StatusCode::OK
        || response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(Error::Fragment);
    }
    let parent = input.fragment.clone().unwrap_or_else(|| Fragment {
        public: false,
        cacheable: false,
        depth: 0,
        remaining: Arc::new(AtomicUsize::new(MAX_INCLUDES)),
    });
    let body = std::mem::replace(response.body_mut(), Body::Empty);
    let template = crate::lscache::esi_body_bytes(body, MAX_TEMPLATE_BYTES, &state.body_budget)
        .await
        .ok_or(Error::Limit)?;
    let elements = parse(&template)?;
    let mut output = Vec::new();
    let mut lease = BodyBufferLease::new(state.body_budget.clone());
    for element in elements {
        match element {
            Element::Literal(text) => append(&mut output, &mut lease, text)?,
            Element::Inline(_) => {}
            Element::Include(include) => {
                if parent.depth >= MAX_DEPTH {
                    return Err(Error::Limit);
                }
                let child = Fragment {
                    public: include.public,
                    cacheable: include.cacheable,
                    depth: parent.depth + 1,
                    remaining: parent.remaining.clone(),
                };
                let mut result = fetch_include(state, input, &child, include.src, &fetch).await;
                if result.is_err()
                    && let Some(alt) = include.alt
                {
                    result = fetch_include(state, input, &child, alt, &fetch).await;
                }
                match result {
                    Ok(bytes) => append(&mut output, &mut lease, &bytes)?,
                    Err(Error::Limit) => return Err(Error::Limit),
                    Err(_) if include.continue_on_error => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(lease.into_bytes(output))
}

async fn fetch_include<F, Fut>(
    state: &ServerState,
    input: &Input,
    child: &Fragment,
    uri: Uri,
    fetch: &F,
) -> Result<Bytes, Error>
where
    F: Fn(Request) -> Fut,
    Fut: Future<Output = Response>,
{
    child
        .remaining
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
        .map_err(|_| Error::Limit)?;
    let response = fetch(input.child(uri, child.public, child.clone())).await;
    if response.status() != StatusCode::OK
        || response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(Error::Fragment);
    }
    crate::lscache::esi_body_bytes(response.into_body(), MAX_FRAGMENT_BYTES, &state.body_budget)
        .await
        .ok_or(Error::Limit)
}

fn append(output: &mut Vec<u8>, lease: &mut BodyBufferLease, bytes: &[u8]) -> Result<(), Error> {
    if output.len().saturating_add(bytes.len()) > MAX_ASSEMBLED_BYTES
        || !lease.reserve(bytes.len() as u64)
    {
        return Err(Error::Limit);
    }
    output.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_litespeed_tag_aliases_and_quoted_query_arguments() {
        let elements = parse(br#"<esi_remove>fallback</esi_remove><esi_include src="/path?a=1&amp;b=2" cache-tag="fragment" cache-control="public"/>"#).unwrap();
        let [Element::Include(include)] = elements.as_slice() else {
            panic!("expected one include with no fallback text");
        };
        assert_eq!(include.src.to_string(), "/path?a=1&b=2");
        assert!(include.public);
        assert!(!include.cacheable);
    }
    #[test]
    fn cached_templates_remove_inline_seed_values_without_removing_their_includes() {
        let template = br#"A<esi:inline name="/nonce" cache-control="private,max-age=60" cache-tag="E.nonce">secret</esi:inline><esi:include src="/nonce" cache-control="private" as-var="1"/>Z"#;
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(4096));
        let sanitized = prepare_cached_template(template, &budget).unwrap().unwrap();
        assert_eq!(
            sanitized,
            br#"A<esi:comment text=""/><esi:include src="/nonce" cache-control="private" as-var="1"/>Z"#.as_slice()
        );
        assert!(
            prepare_cached_template(&sanitized, &budget)
                .unwrap()
                .is_none()
        );
        let split_tag =
            br#"<e<esi:inline name="/nonce">secret</esi:inline>si:include src="/other"/>"#;
        let sanitized = prepare_cached_template(split_tag, &budget)
            .unwrap()
            .unwrap();
        assert!(
            parse(&sanitized)
                .unwrap()
                .into_iter()
                .all(|element| matches!(element, Element::Literal(_)))
        );
        assert!(
            parse(br#"<esi:inline name="/nonce"><esi:include src="/other"/></esi:inline>"#)
                .is_err()
        );
    }
}
