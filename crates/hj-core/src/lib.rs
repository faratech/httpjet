//! httpjet core contracts: the protocol-agnostic request/response types, the
//! [`Handler`]/[`ResponseTransform`] traits, per-request [`ReqCtx`], and the
//! vhost [`Router`]. Other crates implement handlers/transforms against these.

pub mod body;
pub mod body_deadline;
pub mod budget;
pub mod channel;
pub mod completion;
pub mod context;
pub mod file_read;
pub mod handler;
pub mod http_util;
pub mod net;
pub mod recycle;
pub mod reqid;
pub mod router;

pub use body::{Body, BoxError, CountingBody, FileBody, IncomingBody, StreamBody, empty_incoming};
pub use completion::{ResponseCompletion, ResponseEnd};
pub mod timing;
pub mod upload;

/// Response policy that suppresses synthesized HTTP/2 103 headers.
#[derive(Clone, Copy)]
pub struct SuppressH2EarlyHints;

/// Pinned directory selected by the static resolver for an optional listing.
#[derive(Clone)]
pub struct AutoindexCandidate(pub std::sync::Arc<std::fs::File>);
pub use context::{
    ClientCert, CloseDelimitedBody, Http10Request, Proto, ProxiedBody, RedirectGuard, ReqCtx,
    TlsParams,
};
pub use file_read::read_resident;
pub use handler::{
    DirectoryListingTarget, Handler, HandlerError, Request, Response, ResponseTransform,
    is_temporary, text_response,
};
pub use http_util::{
    CACHE_CONTROL_HEADER_NAMES, CONTROL_HEADER_NAMES, SharedHeaders, body_forbidden_status,
    coalesce_cookie_crumbs, entity_tags, header_value_lossy, http_date_now, http_date_now_with_sec,
    http_date_sec_if_changed, if_none_match_matches, is_connection_specific_request_header,
    is_control_header, matched_etag_variant, percent_decode, percent_decode_cow,
    response_body_forbidden, sanitize_h2_h3_body_headers, stamp_date, stamp_date_at,
    strip_hop_by_hop_response,
};
pub use net::{
    FORWARDING_AUTHORITY_HEADERS, drop_connection_nominated, header_names_equivalent,
    host_without_port, host_without_port_cow, is_forwarding_authority_header,
    is_trusted_internal_peer, valid_http_authority, valid_uri_authority, valid_uri_scheme,
};
pub use recycle::{BODY_BUF_CAP, BODY_BUFS, FreshBody, Recycled, TieredPool};
pub use reqid::ReqId;
pub use router::{ResolvedVhost, RouteMatch, Router};

// Re-export the config model so downstream crates can `use hj_core::config::*`.
pub mod config {
    pub use hj_config::model::*;
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn body_content_length() {
        assert_eq!(Body::Empty.content_length(), Some(0));
        assert_eq!(
            Body::Full(Bytes::from_static(b"hello")).content_length(),
            Some(5)
        );
    }

    #[test]
    fn text_response_builds() {
        let r = text_response(http::StatusCode::NOT_FOUND, "nope");
        assert_eq!(r.status(), http::StatusCode::NOT_FOUND);
        assert!(r.headers().contains_key(http::header::CONTENT_TYPE));
    }
}

pub mod grpc;

pub mod websocket {
    /// RFC 8441 extended CONNECT validated by the HTTP/2 transport.
    #[derive(Clone, Copy, Debug)]
    pub struct ExtendedConnect;

    /// A live WebSocket response body carries wire frames rather than an entity.
    #[derive(Clone, Copy, Debug)]
    pub struct TunnelResponse;
}
pub mod trailers;
