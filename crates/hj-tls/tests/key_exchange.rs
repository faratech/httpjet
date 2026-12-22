//! Which key exchange group a TLS 1.3 server picks. A group the client only lists, without
//! sending a key share for it, costs the handshake a round trip.

use std::sync::Arc;

use rustls::client::{KeyShareSelection, KeyShareSelector};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection,
};

#[derive(Debug)]
struct Shares(&'static [NamedGroup]);

impl KeyShareSelector for Shares {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        let mut selection = KeyShareSelection::new();
        for (index, group) in supported.iter().enumerate() {
            if self.0.contains(&group.name()) {
                selection.insert(index);
            }
        }
        selection
    }
}

fn negotiate(groups: &[NamedGroup], shares: &'static [NamedGroup]) -> (NamedGroup, HandshakeKind) {
    hj_tls::install_crypto_provider().unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let installed = rustls::crypto::CryptoProvider::get_default().unwrap();
    let server = ServerConfig::builder_with_provider(installed.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups
        .iter()
        .map(|name| {
            *rustls::crypto::aws_lc_rs::ALL_KX_GROUPS
                .iter()
                .find(|group| group.name() == *name)
                .unwrap()
        })
        .collect();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.kx_selector = Box::leak(Box::new(Shares(shares)));

    let mut client =
        ClientConnection::new(Arc::new(client), ServerName::try_from("localhost").unwrap())
            .unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    let mut wire = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&mut &wire[..]).unwrap();
        server.process_new_packets().unwrap();
        wire.clear();
        server.write_tls(&mut wire).unwrap();
        client.read_tls(&mut &wire[..]).unwrap();
        client.process_new_packets().unwrap();
        wire.clear();
    }
    (
        server.negotiated_key_exchange_group().unwrap().name(),
        server.handshake_kind().unwrap(),
    )
}

/// Cloudflare's connections to an origin: an X25519 share, and stronger groups by name only.
#[test]
fn a_group_without_a_share_does_not_cost_a_round_trip() {
    use NamedGroup::*;
    let offer = [X25519, secp256r1, secp384r1, X25519MLKEM768];
    assert_eq!(negotiate(&offer, &[X25519]), (X25519, HandshakeKind::Full));
}

#[test]
fn the_strongest_shared_group_wins() {
    use NamedGroup::*;
    let offer = [X25519, secp384r1, X25519MLKEM768];
    assert_eq!(
        negotiate(&offer, &[X25519, X25519MLKEM768]),
        (X25519MLKEM768, HandshakeKind::Full)
    );
    assert_eq!(
        negotiate(&offer, &[X25519, secp384r1]),
        (secp384r1, HandshakeKind::Full)
    );
}

#[test]
fn a_client_without_a_usable_share_is_asked_for_the_strongest_group() {
    use NamedGroup::*;
    let offer = [X25519, secp384r1, X25519MLKEM768];
    assert_eq!(
        negotiate(&offer, &[]),
        (X25519MLKEM768, HandshakeKind::FullWithHelloRetryRequest)
    );
}
