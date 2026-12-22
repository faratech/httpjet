//! A real TLS 1.3 connection through the vendored rustls, sending records the gather-seal
//! path takes (several slices, 2 KiB or more) from the first application record on,
//! interleaved with records the sealing key takes. Every byte must arrive intact: a record
//! sealed under the wrong nonce fails the client's tag check, and a refused nonce panics
//! the server (the regression this guards: the sealing key's first record was not 0).

use std::io::{IoSlice, Read, Write};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

fn pair() -> (ClientConnection, ServerConnection) {
    hj_tls::install_crypto_provider().ok();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let mut server = ServerConfig::builder_with_provider(
        rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key)
    .unwrap();
    // No tickets: the server's first application-key record is then our data.
    server.send_tls13_tickets = 0;
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = ClientConfig::builder_with_provider(
        rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    (
        ClientConnection::new(Arc::new(client), ServerName::try_from("localhost").unwrap())
            .unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn shuttle(c: &mut ClientConnection, s: &mut ServerConnection, got: &mut Vec<u8>) {
    let mut buf = Vec::new();
    loop {
        let mut moved = false;
        buf.clear();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            moved = true;
            let mut rd = &buf[..];
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
                s.process_new_packets().unwrap();
            }
        }
        buf.clear();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            moved = true;
            let mut rd = &buf[..];
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
                c.process_new_packets().unwrap();
                drain(c, got);
            }
        }
        if !moved {
            return;
        }
    }
}

fn drain(c: &mut ClientConnection, got: &mut Vec<u8>) {
    let mut chunk = [0u8; 65_536];
    loop {
        match c.reader().read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => got.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
            Err(e) => panic!("read: {e}"),
        }
    }
}

#[test]
fn multi_slice_records_from_the_first_record_arrive_intact() {
    let (mut c, mut s) = pair();
    let mut got = Vec::new();
    shuttle(&mut c, &mut s, &mut got);
    assert!(!c.is_handshaking() && !s.is_handshaking());

    let mut sent = Vec::new();
    let mut seed = 7u32;
    // Large vectored writes first (record 0 included), then small single-slice ones in
    // between, so both encrypters alternate.
    for round in 0..40usize {
        let head: Vec<u8> = (0..9).map(|i| (round * 31 + i) as u8).collect();
        let len = [2048usize, 16_375, 40_000, 3_000, 100][round % 5];
        let body: Vec<u8> = (0..len)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (seed >> 16) as u8
            })
            .collect();
        let n = s
            .writer()
            .write_vectored(&[IoSlice::new(&head), IoSlice::new(&body)])
            .unwrap();
        let mut whole = head.clone();
        whole.extend_from_slice(&body);
        sent.extend_from_slice(&whole[..n]);
        if n < whole.len() {
            s.writer().write_all(&whole[n..]).unwrap();
            sent.extend_from_slice(&whole[n..]);
        }
        s.writer().write_all(b"small").unwrap();
        sent.extend_from_slice(b"small");
        shuttle(&mut c, &mut s, &mut got);
    }

    drain(&mut c, &mut got);
    assert_eq!(got.len(), sent.len());
    assert!(got == sent, "plaintext differs after decryption");
}
