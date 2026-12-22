//! The `Handler` and `ResponseTransform` contracts — the integration seam the
//! static/lsapi/proxy/rewrite crates implement.

use async_trait::async_trait;

use crate::body::{Body, IncomingBody};
use crate::context::ReqCtx;

/// A request as seen by handlers: standard `http::Request` with a type-erased
/// incoming body.
pub type Request = http::Request<IncomingBody>;

/// A response a handler produces.
pub type Response = http::Response<Body>;

/// Internal provenance of a server error accepted from an upstream response
/// head. The pipeline can replace the response or change its status, so a
/// consumer must still compare the final status. This never goes on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamServerError {
    Lsapi(http::StatusCode),
    Proxy(http::StatusCode),
}

impl UpstreamServerError {
    #[inline]
    pub fn attach(self, extensions: &mut http::Extensions) {
        let (Self::Lsapi(status) | Self::Proxy(status)) = self;
        if status.is_server_error() {
            extensions.insert(self);
        }
    }
}

/// The opened directory selected for an optional directory listing.
#[derive(Debug)]
pub struct DirectoryListingTarget {
    pub directory: std::fs::File,
    pub resolved_path: std::path::PathBuf,
    pub lexical_path: Option<std::path::PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum HandlerError {
    #[error("bad request")]
    BadRequest,
    #[error("not found")]
    NotFound,
    #[error("directory has no index file")]
    DirWithoutIndex,
    #[error("directory has no index file")]
    DirectoryListing(Box<DirectoryListingTarget>),
    #[error("forbidden")]
    Forbidden,
    #[error("bad gateway: {0}")]
    BadGateway(String),
    #[error("service unavailable")]
    ServiceUnavailable,
    #[error("upstream timeout")]
    GatewayTimeout,
    #[error("payload too large")]
    PayloadTooLarge,
    #[error("request header fields too large")]
    RequestHeaderFieldsTooLarge,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

impl HandlerError {
    /// HTTP status code this error maps to.
    pub fn status(&self) -> http::StatusCode {
        use http::StatusCode as S;
        match self {
            HandlerError::BadRequest => S::BAD_REQUEST,
            HandlerError::NotFound
            | HandlerError::DirWithoutIndex
            | HandlerError::DirectoryListing(_) => S::NOT_FOUND,
            HandlerError::Forbidden => S::FORBIDDEN,
            HandlerError::BadGateway(_) => S::BAD_GATEWAY,
            HandlerError::ServiceUnavailable => S::SERVICE_UNAVAILABLE,
            HandlerError::GatewayTimeout => S::GATEWAY_TIMEOUT,
            HandlerError::PayloadTooLarge => S::PAYLOAD_TOO_LARGE,
            HandlerError::RequestHeaderFieldsTooLarge => S::REQUEST_HEADER_FIELDS_TOO_LARGE,
            HandlerError::Io(_) | HandlerError::Other(_) => S::INTERNAL_SERVER_ERROR,
        }
    }
}

/// A terminal request handler (static files, LSAPI/PHP, reverse proxy, ...).
#[async_trait]
pub trait Handler: Send + Sync {
    async fn handle(&self, ctx: &mut ReqCtx, req: Request) -> Result<Response, HandlerError>;
}

/// A response post-processor (expires headers, ETag/conditional, compression,
/// access logging, ...). Applied in order after the terminal handler.
#[async_trait]
pub trait ResponseTransform: Send + Sync {
    async fn transform(&self, ctx: &ReqCtx, resp: &mut Response);
}

/// Build a simple buffered response with a status and text/plain body.
pub fn text_response(status: http::StatusCode, body: impl Into<Body>) -> Response {
    let mut resp = http::Response::new(body.into());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}
