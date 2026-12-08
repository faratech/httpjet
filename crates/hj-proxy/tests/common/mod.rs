use std::sync::Arc;

use bytes::Bytes;
use hj_core::config::{ServerConfig, VHostConfig};
use hj_core::{BoxError, IncomingBody, Proto, ReqCtx};
use http_body_util::{BodyExt, Empty};

#[allow(dead_code)]
pub fn ctx() -> ReqCtx {
    ReqCtx {
        server: Arc::new(ServerConfig::default()),
        vhost_name: "t".into(),
        vhost: Arc::new(VHostConfig::default()),
        peer_ip: "127.0.0.1".parse().unwrap(),
        client_ip: "203.0.113.42".parse().unwrap(),
        is_tls: false,
        protocol: Proto::Http1,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: vec![],
        local_addr: "127.0.0.1:8080".parse().unwrap(),
        peer_port: 0,
        peer_unix: false,
        request_time: std::time::SystemTime::now(),
        request_id: Default::default(),
        tls: None,
        redirect_guard: None,
    }
}

#[allow(dead_code)]
pub fn empty_body() -> IncomingBody {
    Empty::<Bytes>::new()
        .map_err(|e| -> BoxError { match e {} })
        .boxed()
}
