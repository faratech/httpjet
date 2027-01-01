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
    /// The error for a file or directory that could not be opened or looked at.
    ///
    /// `NotFound` and `Forbidden` are only for what the path itself says: a client or a
    /// CDN may keep those answers, and the server's own memos do. A missing descriptor,
    /// missing memory or a failing disk says nothing about the path and stays
    /// [`HandlerError::Io`].
    pub fn from_open(error: std::io::Error) -> Self {
        use std::io::ErrorKind as K;
        // No stable `ErrorKind`. ENXIO and ENODEV: a special file, which is not served.
        const ENXIO: i32 = 6;
        const ENODEV: i32 = 19;
        const ELOOP: i32 = 40;
        match (error.kind(), error.raw_os_error()) {
            (K::NotFound | K::NotADirectory | K::InvalidFilename | K::InvalidInput, _)
            | (_, Some(ENXIO | ENODEV)) => HandlerError::NotFound,
            (K::PermissionDenied | K::CrossesDevices, _) | (_, Some(ELOOP)) => {
                HandlerError::Forbidden
            }
            _ => HandlerError::Io(error),
        }
    }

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
            HandlerError::Io(error) if is_temporary(error) => S::SERVICE_UNAVAILABLE,
            HandlerError::Io(_) | HandlerError::Other(_) => S::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Out of descriptors or memory, or told to try again: the same call may work next time.
pub fn is_temporary(error: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    const ENFILE: i32 = 23;
    const EMFILE: i32 = 24;
    matches!(error.kind(), K::WouldBlock | K::OutOfMemory)
        || matches!(error.raw_os_error(), Some(ENFILE | EMFILE))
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

#[cfg(test)]
mod tests {
    use super::HandlerError;

    /// Only what the path itself says may be a 404 or a 403, which caches keep.
    #[test]
    fn an_open_that_says_nothing_about_the_path_is_a_server_error() {
        for (errno, name, status) in [
            (2, "ENOENT", 404),
            (20, "ENOTDIR", 404),
            (36, "ENAMETOOLONG", 404),
            (22, "EINVAL", 404),
            (6, "ENXIO", 404),
            (19, "ENODEV", 404),
            (1, "EPERM", 403),
            (13, "EACCES", 403),
            (18, "EXDEV", 403),
            (40, "ELOOP", 403),
            (11, "EAGAIN", 503),
            (12, "ENOMEM", 503),
            (23, "ENFILE", 503),
            (24, "EMFILE", 503),
            (5, "EIO", 500),
            (116, "ESTALE", 500),
        ] {
            let error = HandlerError::from_open(std::io::Error::from_raw_os_error(errno));
            assert_eq!(error.status().as_u16(), status, "{name}");
        }
    }
}
