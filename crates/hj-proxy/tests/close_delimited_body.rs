//! An upstream body with neither Content-Length nor chunked framing ends when the
//! upstream closes, which a cut connection also produces: the proxy marks it so the
//! page cache never stores it. A framed body is not marked.

use std::sync::Arc;

use http_body_util::{BodyExt, Empty};
use tokio::net::TcpListener;

use hj_core::config::{ServerConfig, VHostConfig};
use hj_core::{BoxError, IncomingBody, Proto, ReqCtx};
use hj_proxy::{Proxy, ProxyTarget};

fn ctx() -> ReqCtx {
    let server = ServerConfig {
        server_root: Default::default(),
        server_name: String::new(),
        user: String::new(),
        group: String::new(),
        index_files: vec![],
        tuning: Default::default(),
        quic_enable: false,
        use_ip_in_proxy_header: 0,
        expires: Default::default(),
        cache: Default::default(),
        security: Default::default(),
        suexec: Default::default(),
        ext_processors: vec![],
        php_config: None,
        listeners: vec![],
        vhosts: Default::default(),
        vhost_order: vec![],
        mime: Default::default(),
        ..ServerConfig::default()
    };
    ReqCtx {
        server: Arc::new(server),
        vhost_name: "test".into(),
        vhost: Arc::new(VHostConfig::default()),
        peer_ip: "127.0.0.1".parse().unwrap(),
        client_ip: "127.0.0.1".parse().unwrap(),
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

fn empty_body() -> IncomingBody {
    Empty::<bytes::Bytes>::new()
        .map_err(|e| -> BoxError { match e {} })
        .boxed()
}

use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn fetch(raw_response: &'static [u8]) -> hj_core::Response {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf).await;
        let _ = stream.write_all(raw_response).await;
        let _ = stream.shutdown().await;
    });
    let target = ProxyTarget::parse_url(&format!("http://{addr}/")).unwrap();
    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri("/")
        .header(http::header::HOST, "public.example")
        .body(empty_body())
        .unwrap();
    Proxy::new()
        .forward(&ctx(), req, &target, None)
        .await
        .expect("upstream answered")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_ended_by_close_is_marked_and_a_framed_one_is_not() {
    let closed = fetch(b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nConnection: close\r\n\r\npart of a pa").await;
    assert!(
        closed
            .extensions()
            .get::<hj_core::CloseDelimitedBody>()
            .is_some()
    );

    let coded =
        fetch(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\npart").await;
    assert!(
        coded
            .extensions()
            .get::<hj_core::CloseDelimitedBody>()
            .is_some()
    );

    let sized = fetch(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody").await;
    assert!(
        sized
            .extensions()
            .get::<hj_core::CloseDelimitedBody>()
            .is_none()
    );

    let chunked =
        fetch(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n").await;
    assert!(
        chunked
            .extensions()
            .get::<hj_core::CloseDelimitedBody>()
            .is_none()
    );
}
