//! An upstream body with neither Content-Length nor chunked framing ends when the
//! upstream closes, which a cut connection also produces: the proxy marks it so the
//! page cache never stores it. A framed body is not marked.

use tokio::net::TcpListener;

use hj_proxy::{Proxy, ProxyTarget};

mod common;
use common::{ctx, empty_body};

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
