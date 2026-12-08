//! A per-context response timeout must govern bodyless forwards too. Before the
//! regression fix only body-bearing requests consumed the override; a GET kept the
//! pool's 60-second default.

use std::time::{Duration, Instant};

use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use hj_proxy::{Proxy, ProxyTarget};

mod common;
use common::{ctx, empty_body};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bodyless_get_uses_response_timeout_override() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let service = service_fn(|_req| async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
                bytes::Bytes::from_static(b"late"),
            )))
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });

    let target = ProxyTarget::parse_url(&format!("http://{addr}/")).unwrap();
    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri("/")
        .header(http::header::HOST, "public.example")
        .body(empty_body())
        .unwrap();
    let started = Instant::now();
    let err = match Proxy::new().forward(&ctx(), req, &target, Some(1)).await {
        Ok(_) => panic!("one-second override must expire before the upstream head"),
        Err(err) => err,
    };
    assert_eq!(err.status(), http::StatusCode::GATEWAY_TIMEOUT);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "bodyless request ignored its one-second timeout override"
    );

    server.abort();
    let _ = server.await;
}
