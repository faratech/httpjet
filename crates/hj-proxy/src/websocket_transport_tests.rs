//! Real TLS and Unix-socket upgrade fixtures using the normal proxy entry point.

use super::*;
use crate::tests::{WS_101_FOR_SAMPLE_KEY, ctx, sample_ws_request};
use crate::{Proxy, ProxyTarget};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn upgrade_peer<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(stream: &mut S) {
    let mut request = Vec::new();
    let mut buffer = [0; 1024];
    while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).await.unwrap();
        assert_ne!(read, 0);
        request.extend_from_slice(&buffer[..read]);
        assert!(request.len() < 8192);
    }
    let mut response = WS_101_FOR_SAMPLE_KEY.to_vec();
    response.extend_from_slice(b"welcome");
    stream.write_all(&response).await.unwrap();
    let mut ping = [0; 4];
    stream.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");
    stream.write_all(b"pong").await.unwrap();
}

async fn exchange(upgrade: crate::WebSocketUpgrade) {
    assert!(upgrade.is_switching());
    let mut stream = hyper_util::rt::TokioIo::new(upgrade.upstream.into_io().unwrap());
    let mut welcome = [0; 7];
    stream.read_exact(&mut welcome).await.unwrap();
    assert_eq!(&welcome, b"welcome");
    stream.write_all(b"ping").await.unwrap();
    let mut pong = [0; 4];
    stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
}

#[tokio::test]
async fn wss_upgrade_verifies_issuer_and_name_and_preserves_buffered_bytes() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    struct Bundle(std::path::PathBuf);
    impl Drop for Bundle {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let bundle =
        Bundle(std::env::temp_dir().join(format!("hj-wss-ca-{}-{unique}", std::process::id())));
    std::fs::create_dir(&bundle.0).unwrap();
    let trust = bundle.0.join("ca.pem");
    for (trusted, hostname, succeeds) in [
        (true, "localhost", true),
        (false, "localhost", false),
        (true, "127.0.0.1", false),
    ] {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let leaf = certificate.cert.der().clone();
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.clone()], key.into())
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            if let Ok(mut tls) = acceptor.accept(stream).await {
                upgrade_peer(&mut tls).await;
                true
            } else {
                false
            }
        });
        std::fs::write(&trust, certificate.cert.pem()).unwrap();
        let target = ProxyTarget::from_websocket_map(&hj_core::config::WebSocketMap {
            uri: "/socket".into(),
            address: format!("wss://{hostname}:{port}/socket"),
            upstream_ca_file: trusted.then(|| trust.clone()),
        });
        let proxy = Proxy::new();
        let attempt = tokio::time::timeout(
            Duration::from_secs(5),
            proxy.proxy_websocket(&ctx("192.0.2.1", false), sample_ws_request(), &target),
        )
        .await
        .unwrap();
        if succeeds {
            exchange(attempt.unwrap()).await;
        } else {
            assert!(matches!(attempt, Err(hj_core::HandlerError::BadGateway(_))));
        }
        assert_eq!(server.await.unwrap(), succeeds);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_websocket_mapping_reaches_its_socket_and_preserves_buffered_bytes() {
    struct SocketPath(std::path::PathBuf);
    impl Drop for SocketPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = SocketPath(
        std::env::temp_dir().join(format!("hj-ws-{}-{unique}.sock", std::process::id())),
    );
    let listener = tokio::net::UnixListener::bind(&path.0).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        upgrade_peer(&mut stream).await;
    });
    let target = ProxyTarget::from_websocket_map(&hj_core::config::WebSocketMap {
        uri: "/socket".into(),
        address: format!("unix:{}|/socket", path.0.display()),
        upstream_ca_file: None,
    });
    let upgrade = Proxy::new()
        .proxy_websocket(&ctx("192.0.2.1", false), sample_ws_request(), &target)
        .await
        .unwrap();
    exchange(upgrade).await;
    server.await.unwrap();
}
