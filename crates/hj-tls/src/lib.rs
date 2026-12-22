//! hj-tls: the unified [`rustls`] server-config builder for httpjet.
//!
//! This crate produces a **single** [`rustls::ServerConfig`] that is shared by
//! both the TCP path (via `monoio-rustls`) and the QUIC/HTTP3 path (via
//! `quinn-proto`).
//! Sharing one config guarantees there is exactly one SNI certificate resolver
//! and exactly one client-certificate verifier across every transport — so an
//! HTTP/3 request and an HTTP/2 request to the same listener are authenticated
//! and certified identically.
//!
//! # What it maps from the config model
//!
//! For a [`Listener`] with TLS ([`ListenerTls`]):
//!
//! * **SNI resolver.** Every vhost that has a [`VhSsl`] block contributes a
//!   [`rustls::sign::CertifiedKey`] keyed by each domain the listener maps to
//!   that vhost. The leaf is `vhssl.cert_file`; if `vhssl.cert_chain` is set,
//!   the **server chain material** in `vhssl.ca_cert_file` is appended (a
//!   fullchain that repeats the leaf is de-duplicated). The listener's own
//!   `cert_file` / `key_file` becomes the default certificate used when SNI
//!   does not match (or is absent, e.g. raw-IP TLS). The SNI→cert map is keyed
//!   purely by the **configured domain name** with no certificate name-match
//!   check, mirroring OLS `VHostMapFindSslContext`: a domain mapped to a vhost
//!   whose cert does not cover it is *still* served that vhost's cert (it does
//!   not silently fall through to the default).
//!
//! * **mTLS / client verification.** Driven by `listener.tls.client_verify`:
//!   `2` = *require* a client cert — enforced at the APPLICATION layer (the handshake
//!   completes cert-less and a non-loopback/LAN peer that presented none is refused; see
//!   [`build_server_config_inner`]), NOT fail-closed at the handshake. `1` = *optional*,
//!   `0`/other = no client auth. When client auth is enabled, the **only** trust root is
//!   the listener's `ca_cert_file` — the Cloudflare authenticated-origin-pull
//!   CA. This is distinct from `VhSsl::ca_cert_file`, which is server chain
//!   material and must never be used to verify clients.
//!
//! * **ALPN.** `h2` then `http/1.1`. (HTTP/3's ALPN token `h3` is negotiated by
//!   the quinn-proto endpoint from its own config; this config governs the TCP
//!   path's ALPN and is rebuilt with `h3` for the shared certificate/verifier
//!   state on the QUIC side.)
//!
//! * **0-RTT.** `max_early_data_size` is pinned to `0`.
//!
//! # Crypto provider
//!
//! [`install_crypto_provider`] installs the process-wide default
//! [`rustls::crypto::CryptoProvider`]. We prefer `aws-lc-rs` (the rustls
//! default in this build); the rest of the crate loads private keys through
//! the installed provider's `key_provider`, so whatever backend is active is
//! used consistently. Call [`install_crypto_provider`] once at startup before
//! building any config.
//!
//! # Public API
//!
//! * [`install_crypto_provider`] — install the default crypto provider once.
//! * [`build_server_config`] — the unified builder for the TCP path (ALPN
//!   `[h2, http/1.1]`); the main entry point.
//! * [`build_server_config_alpn`] — the same builder parameterised by ALPN; the
//!   HTTP/3 path calls it with `[h3]`, reusing the identical SNI resolver and
//!   client-cert verifier.
//! * [`load_cert_chain`] — load a PEM cert chain (leaf + optional appended chain).
//! * [`load_private_key`] — load a PEM private key into a [`SigningKey`].
//! * [`build_certified_key`] — assemble a [`CertifiedKey`] from cert + key files.
//! * [`build_sni_resolver`] — build the per-listener SNI resolver.

#[cfg(feature = "ocsp")]
pub mod ocsp;

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow};
use arc_swap::ArcSwap;
use hj_config::model::{Listener, ListenerTls, ServerConfig, VhSsl};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{
    ClientHello, ResolvesServerCert, ServerSessionMemoryCache, WebPkiClientVerifier,
};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{RootCertStore, ServerConfig as RustlsServerConfig};

use hj_core::{ClientCert, TlsParams};

/// ALPN protocols advertised on the TCP path: HTTP/2 preferred, HTTP/1.1 fallback.
pub(crate) const ALPN_PROTOCOLS: &[&[u8]] = &[b"h2", b"http/1.1"];

/// An SNI servername → certificate map keyed *purely by the configured vhost
/// domain name*, with **no certificate name-match validation**.
///
/// # Why not [`rustls::server::ResolvesServerCertUsingSni`]
///
/// rustls's built-in SNI resolver calls `verify_server_name()` inside `add()`,
/// rejecting any certificate that does not "quote" (cover via CN/SAN) the SNI
/// name being registered. That is *not* how LiteSpeed/OpenLiteSpeed behaves.
///
/// OLS ground truth (`sslpp/sslcontext.cpp::servername_cb` →
/// `http/vhostmap.cpp::VHostMapFindSslContext` → `VHostMap::matchVHost`): the
/// SNI servername is looked up against the **listener's configured domain →
/// vhost map only**. Whatever `SslContext` the matched vhost was configured
/// with is applied to the connection (`pCtx->applyToSsl(ssl)`) — OLS never
/// checks that the vhost's leaf certificate actually covers the SNI name. So a
/// domain mapped to a vhost whose cert does not include it in its SAN (e.g.
/// `news.forum.example` served under the `publisher.example` vhost+cert) is
/// still presented that vhost's cert, *not* the listener default.
///
/// This map reproduces that: each configured domain maps to its vhost's
/// [`CertifiedKey`] regardless of the cert's SAN/CN. Lookup and insertion keys
/// are ASCII-lowercased, mirroring OLS `getLcaseServerName`/`strnlower`
/// (rustls also hands us an already-lowercased servername).
#[derive(Debug, Default, Clone)]
pub(crate) struct SniCertMap {
    by_name: HashMap<String, Vec<Arc<CertifiedKey>>>,
    /// Names mapped to a vhost that has no usable certificate: OLS serves the
    /// listener's own context for them (`pVHost->getSslContext()` is null).
    default_names: HashSet<String>,
    wildcard_domains: Vec<String>,
    #[cfg(feature = "managed-certificates")]
    catalog: Option<ManagedCatalogBinding>,
    /// The catch-all (`*`) vhost's certificate chains.
    catch_all: Vec<Arc<CertifiedKey>>,
    #[cfg(feature = "ocsp")]
    stapling: Option<Arc<ocsp::Slots>>,
}

enum ManagedResolve {
    /// SNI did not match any managed certificate (caller may fall through to file certs).
    Miss,
    /// SNI matched a managed certificate; `None` means OCSP rejected the cert and
    /// the handshake MUST abort without falling through to the file/default cert.
    Resolved(Option<Arc<CertifiedKey>>),
}

#[cfg(test)]
impl ManagedResolve {
    fn is_some(&self) -> bool {
        matches!(self, ManagedResolve::Resolved(Some(_)))
    }

    fn is_none(&self) -> bool {
        !self.is_some()
    }
}

impl SniCertMap {
    /// Managed wildcard certificates match exactly one leftmost DNS label.
    /// Keep legacy file-based SNI behavior separate and unchanged.
    fn resolve_managed_name(
        &self,
        name: Option<&str>,
        schemes: &[rustls::SignatureScheme],
    ) -> ManagedResolve {
        #[cfg(feature = "managed-certificates")]
        if let Some(binding) = &self.catalog {
            let generation = binding.catalog.0.load();
            let Some(entry) = generation.listeners.get(&binding.listener) else {
                return ManagedResolve::Miss;
            };
            let map = &entry.0;
            let ManagedResolve::Resolved(Some(key)) = map.resolve_managed_name(name, schemes)
            else {
                return ManagedResolve::Miss;
            };
            #[cfg(feature = "ocsp")]
            if let Some(slots) = &map.stapling {
                return ManagedResolve::Resolved(slots.resolve(key));
            }
            return ManagedResolve::Resolved(Some(key));
        }
        if self.by_name.is_empty() {
            return ManagedResolve::Miss;
        }
        let matched = self.resolve_name(name, schemes).or_else(|| {
            let (_, suffix) = name?.split_once('.')?;
            self.resolve_name(Some(&format!("*.{suffix}")), schemes)
        });
        match matched {
            Some(key) => ManagedResolve::Resolved(Some(key)),
            None => ManagedResolve::Miss,
        }
    }
    /// Create an empty map.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Register `name` → `ck`. Unlike rustls's resolver this performs **no**
    /// certificate name-match check: the configured mapping is authoritative,
    /// exactly as OLS treats its vhost domain map.
    pub(crate) fn add(&mut self, name: &str, ck: Arc<CertifiedKey>) {
        self.remember_wildcard(name);
        self.by_name
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(ck);
    }

    /// Register the catch-all (`*`) vhost's certificate.
    pub(crate) fn add_catch_all(&mut self, ck: Arc<CertifiedKey>) {
        self.catch_all.push(ck);
    }

    /// Record that `name` is mapped to a vhost without a usable certificate.
    pub(crate) fn add_listener_default(&mut self, name: &str) {
        self.remember_wildcard(name);
        self.default_names.insert(name.to_ascii_lowercase());
    }

    fn remember_wildcard(&mut self, name: &str) {
        if !hj_config::domain_map::is_suffix_wildcard(name) {
            return;
        }
        let name = name.to_ascii_lowercase();
        if !self.wildcard_domains.contains(&name) {
            self.wildcard_domains.push(name);
            self.wildcard_domains
                .sort_by_key(|name| std::cmp::Reverse(name.len()));
        }
    }

    /// Every registered chain (OCSP slot registration).
    #[cfg(feature = "ocsp")]
    pub(crate) fn keys(&self) -> impl Iterator<Item = Arc<CertifiedKey>> + '_ {
        self.by_name
            .values()
            .flatten()
            .chain(self.catch_all.iter())
            .cloned()
    }

    /// OLS `VHostMapFindSslContext`: the mapped vhost for the name, retried
    /// without a leading `www.` when the name is unmapped (or only reaches the
    /// catch-all), then the catch-all vhost. `None` means the listener's own
    /// certificate: SNI is absent, nothing (not even a catch-all) maps the name,
    /// or the selected vhost has no certificate.
    pub(crate) fn select(
        &self,
        server_name: Option<&str>,
        signature_schemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let raw = server_name?;
        let name: std::borrow::Cow<'_, str> = if raw.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(raw.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(raw)
        };
        let mapped = |name: &str| -> Option<Option<Arc<CertifiedKey>>> {
            if let Some(certs) = self.by_name.get(name) {
                return Some(pick_key(certs, signature_schemes));
            }
            self.default_names.contains(name).then_some(None)
        };
        if name != "*" {
            if let Some(hit) = mapped(&name) {
                return hit;
            }
            // Patterns are validated and ordered at configuration time. With no wildcard
            // mappings this loop performs no name allocation or suffix scan.
            for pattern in &self.wildcard_domains {
                if hj_config::domain_map::wildcard_domain_matches(pattern, &name)
                    && let Some(hit) = mapped(pattern)
                {
                    return hit;
                }
            }
            if let Some(bare) = name.strip_prefix("www.")
                && let Some(hit) = mapped(bare)
            {
                return hit;
            }
        }
        pick_key(&self.catch_all, signature_schemes)
    }

    /// Resolve by exact (lowercased) servername. Returns `None` when SNI is
    /// absent or maps to no configured domain.
    pub(crate) fn resolve_name(
        &self,
        server_name: Option<&str>,
        signature_schemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let raw = server_name?;
        let name: std::borrow::Cow<'_, str> = if raw.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(raw.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(raw)
        };
        let certs = self.by_name.get(name.as_ref())?;
        pick_key(certs, signature_schemes)
    }
}

fn pick_key(
    certs: &[Arc<CertifiedKey>],
    signature_schemes: &[rustls::SignatureScheme],
) -> Option<Arc<CertifiedKey>> {
    let compatible = |ck: &&Arc<CertifiedKey>| ck.key.choose_scheme(signature_schemes).is_some();
    // Multiple chains: prefer a compatible ECDSA key when the client offers
    // one of its exact schemes, otherwise prefer a compatible non-ECDSA key.
    // Never select a key solely by its broad algorithm: rustls cannot sign
    // the handshake when, for example, a P-256 key is paired with a client
    // that offered only ECDSA P-384 plus a compatible RSA scheme.
    let prefers_ecdsa = signature_schemes.iter().any(|scheme| {
        matches!(
            scheme,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256
                | rustls::SignatureScheme::ECDSA_NISTP384_SHA384
        )
    });
    if prefers_ecdsa {
        certs
            .iter()
            .filter(compatible)
            .find(|ck| ck.key.algorithm() == rustls::SignatureAlgorithm::ECDSA)
    } else {
        certs
            .iter()
            .filter(compatible)
            .find(|ck| ck.key.algorithm() != rustls::SignatureAlgorithm::ECDSA)
    }
    .or_else(|| certs.iter().find(compatible))
    // Preserve the configured-name boundary when none of its keys can sign
    // for this client: return that mapping's original first key so rustls
    // rejects the handshake, rather than falling through to the listener's
    // unrelated default certificate.
    .or_else(|| certs.first())
    .cloned()
}

/// A certificate resolver that tries the SNI map first and falls back to a
/// default certificate when SNI is absent or unmatched.
///
/// [`SniCertMap::select`] returns `None` for missing SNI, a name no mapping
/// (not even a catch-all vhost) supplies a certificate for; that alone would
/// abort the handshake. Wrapping it with a default mirrors LiteSpeed's
/// behaviour where the listener's own certificate serves those (including
/// raw-IP TLS with no SNI). This matches OLS `VHostMapFindSslContext`, which
/// falls back to the listener-level `pMap->getSslContext()` when no mapped
/// vhost supplies a context.
#[derive(Debug, Clone)]
struct SniWithDefault {
    sni: SniCertMap,
    default: Option<Arc<CertifiedKey>>,
    #[cfg(feature = "ocsp")]
    stapling: Option<Arc<ocsp::Slots>>,
}

impl ResolvesServerCert for SniWithDefault {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // Configured domain (no SAN validation), `www.` retry, catch-all
        // vhost; otherwise the listener default cert.
        self.sni
            .select(client_hello.server_name(), client_hello.signature_schemes())
            .or_else(|| self.default.clone())
    }
}

/// (OPS9) A cert resolver whose live [`SniWithDefault`] sits behind an `ArcSwap`,
/// so renewed certificate files can be swapped in WITHOUT rebuilding the
/// `rustls::ServerConfig` / `TlsAcceptor` (which the accept loops capture once).
/// Per handshake it is one atomic load + the existing exact-SNI lookup;
/// in-flight connections keep the cert they negotiated, new handshakes pick up
/// the swapped certs. The swap handle is [`CertReloadHandle`].
struct ReloadableResolver(Arc<ArcSwap<SniWithDefault>>, Arc<ArcSwap<SniCertMap>>);

impl std::fmt::Debug for ReloadableResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReloadableResolver")
    }
}

impl ResolvesServerCert for ReloadableResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let managed = self.1.load();
        match managed
            .resolve_managed_name(client_hello.server_name(), client_hello.signature_schemes())
        {
            ManagedResolve::Resolved(None) => return None,
            ManagedResolve::Resolved(Some(key)) => {
                #[cfg(feature = "ocsp")]
                {
                    let is_catalog = {
                        #[cfg(feature = "managed-certificates")]
                        {
                            managed.catalog.is_some()
                        }
                        #[cfg(not(feature = "managed-certificates"))]
                        {
                            false
                        }
                    };
                    if !is_catalog && let Some(slots) = &managed.stapling {
                        return slots.resolve(key);
                    }
                }
                return Some(key);
            }
            ManagedResolve::Miss => {}
        }
        let generation = self.0.load();
        let key = generation.resolve(client_hello)?;
        #[cfg(feature = "ocsp")]
        if let Some(slots) = &generation.stapling {
            return slots.resolve(key);
        }
        Some(key)
    }
}

/// Validated managed key material for one identifier set.
#[cfg(feature = "managed-certificates")]
#[derive(Clone)]
pub struct ManagedCertificate {
    pub domains: Vec<String>,
    pub key: Arc<CertifiedKey>,
}

#[cfg(feature = "managed-certificates")]
#[derive(Clone)]
pub struct ManagedCertificateSet(Arc<SniCertMap>);

#[cfg(feature = "managed-certificates")]
#[derive(Default)]
struct ManagedCatalogGeneration {
    listeners: HashMap<Arc<str>, ManagedCertificateSet>,
}

/// One atomic managed generation shared by TCP, QUIC and kTLS listener views.
#[cfg(feature = "managed-certificates")]
#[derive(Clone)]
pub struct ManagedCertificateCatalog(Arc<ArcSwap<ManagedCatalogGeneration>>);

#[cfg(feature = "managed-certificates")]
impl Default for ManagedCertificateCatalog {
    fn default() -> Self {
        Self(Arc::new(ArcSwap::from_pointee(
            ManagedCatalogGeneration::default(),
        )))
    }
}

#[cfg(feature = "managed-certificates")]
impl std::fmt::Debug for ManagedCertificateCatalog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ManagedCertificateCatalog")
    }
}

#[cfg(feature = "managed-certificates")]
#[derive(Clone, Debug)]
struct ManagedCatalogBinding {
    catalog: ManagedCertificateCatalog,
    listener: Arc<str>,
}

#[cfg(feature = "managed-certificates")]
pub struct PreparedManagedCatalog(Arc<ManagedCatalogGeneration>);

#[cfg(feature = "managed-certificates")]
impl ManagedCertificateCatalog {
    pub fn prepare(
        &self,
        listeners: impl IntoIterator<Item = (Arc<str>, ManagedCertificateSet)>,
    ) -> Result<PreparedManagedCatalog> {
        let mut generation = ManagedCatalogGeneration::default();
        for (name, certificates) in listeners {
            anyhow::ensure!(
                generation.listeners.insert(name, certificates).is_none(),
                "duplicate managed listener"
            );
        }
        Ok(PreparedManagedCatalog(Arc::new(generation)))
    }

    pub fn publish(&self, generation: PreparedManagedCatalog) {
        self.0.store(generation.0);
    }
}

/// Handle to live-reload a listener's TLS certificates (OPS9). Held by the
/// server; on SIGHUP it re-reads the configured cert files and swaps them into
/// the running resolver — an ACME renewal (new cert at the same path) takes
/// effect with no restart. Cheaply cloneable.
#[derive(Clone)]
pub struct CertReloadHandle(
    Arc<ArcSwap<SniWithDefault>>,
    Arc<ArcSwap<SniCertMap>>,
    #[cfg(feature = "ocsp")] Arc<arc_swap::ArcSwapOption<ocsp::Stapling>>,
);

impl CertReloadHandle {
    /// Atomically replace an explicitly managed SNI overlay. The caller validates
    /// trust, validity and the exact SAN set before this method; it rechecks the
    /// key pair and bounds here. File-based SIGHUP reloads cannot erase the overlay.
    /// This never changes client-certificate verification or listener properties.
    pub fn replace_managed(&self, domains: &[String], key: Arc<CertifiedKey>) -> Result<()> {
        #[cfg(feature = "managed-certificates")]
        anyhow::ensure!(
            self.1.load().catalog.is_none(),
            "managed overlay belongs to a shared catalog"
        );
        anyhow::ensure!(
            !domains.is_empty() && domains.len() <= 100,
            "invalid managed certificate domain count"
        );
        key.keys_match()
            .map_err(|_| anyhow!("managed certificate key mismatch"))?;
        let mut map = SniCertMap::new();
        for domain in domains {
            anyhow::ensure!(
                !domain.is_empty()
                    && domain.len() <= 253
                    && domain.is_ascii()
                    && !domain.strip_prefix("*.").unwrap_or(domain).contains('*'),
                "invalid managed certificate domain"
            );
            map.add(domain, key.clone());
        }
        #[cfg(feature = "ocsp")]
        if let Some(stapling) = self.2.load_full() {
            map.stapling = Some(stapling.register(map.keys())?);
        }
        self.1.store(Arc::new(map));
        Ok(())
    }

    #[cfg(feature = "managed-certificates")]
    pub fn prepare_managed_set(
        &self,
        certificates: &[ManagedCertificate],
    ) -> Result<ManagedCertificateSet> {
        let mut map = SniCertMap::new();
        for certificate in certificates {
            anyhow::ensure!(
                !certificate.domains.is_empty() && certificate.domains.len() <= 100,
                "invalid managed identifier count"
            );
            certificate
                .key
                .keys_match()
                .map_err(|_| anyhow!("managed certificate key mismatch"))?;
            for domain in &certificate.domains {
                let base = domain.strip_prefix("*.").unwrap_or(domain);
                anyhow::ensure!(
                    base.len() <= 253
                        && rustls::pki_types::DnsName::try_from(base.to_owned()).is_ok(),
                    "invalid managed certificate domain"
                );
                let lower = domain.to_ascii_lowercase();
                anyhow::ensure!(
                    !map.by_name.contains_key(&lower),
                    "duplicate managed certificate domain"
                );
                map.add(&lower, certificate.key.clone());
            }
        }
        #[cfg(feature = "ocsp")]
        if let Some(stapling) = self.2.load_full() {
            map.stapling = Some(stapling.register(map.keys())?);
        }
        Ok(ManagedCertificateSet(Arc::new(map)))
    }

    #[cfg(feature = "managed-certificates")]
    pub fn bind_managed_catalog(&self, catalog: ManagedCertificateCatalog, listener: Arc<str>) {
        let mut view = SniCertMap::new();
        view.catalog = Some(ManagedCatalogBinding { catalog, listener });
        self.1.store(Arc::new(view));
    }

    /// Re-read `listener`'s default + per-vhost certificates from `server` and
    /// atomically swap them into the live resolver. On any load error the CURRENT
    /// certs stay in place (a failed reload never breaks TLS); new handshakes use
    /// the new certs once this returns `Ok`.
    ///
    /// A vhost whose certificate cannot be loaded at reload time (unreadable after a
    /// renewal, a half-written PEM, a key that does not match) keeps the certificate it
    /// had before instead of silently falling back to the listener default, which would
    /// be a name mismatch (Cloudflare 526) until the next reload (#606).
    ///
    /// A generation built in ACME bootstrap mode has no listener default; a reload keeps
    /// it that way instead of requiring the default certificate bootstrap omits (#809).
    pub fn reload(&self, server: &ServerConfig, listener: &Listener) -> Result<()> {
        let previous = self.0.load_full();
        #[allow(unused_mut)]
        let mut next = if previous.default.is_none() {
            SniWithDefault {
                sni: build_sni_resolver_retaining(server, listener, Some(&previous.sni))
                    .with_context(|| {
                        format!("listener {}: building SNI resolver", listener.name)
                    })?,
                default: None,
                #[cfg(feature = "ocsp")]
                stapling: None,
            }
        } else {
            build_sni_with_default_retaining(server, listener, Some(&previous.sni))?
        };
        #[cfg(feature = "ocsp")]
        if let Some(stapling) = self.2.load_full() {
            next.stapling =
                Some(stapling.register(next.sni.keys().chain(next.default.iter().cloned()))?);
        }
        self.0.store(Arc::new(next));
        Ok(())
    }
}

/// Assemble the SNI map + listener default certificate for `listener` (reads the
/// cert/key files). Shared by [`build_server_config_inner`] (boot) and
/// [`CertReloadHandle::reload`] (SIGHUP) so the two can never diverge.
fn build_sni_with_default(server: &ServerConfig, listener: &Listener) -> Result<SniWithDefault> {
    build_sni_with_default_retaining(server, listener, None)
}

fn build_sni_with_default_retaining(
    server: &ServerConfig,
    listener: &Listener,
    previous: Option<&SniCertMap>,
) -> Result<SniWithDefault> {
    let tls = listener
        .tls
        .as_ref()
        .ok_or_else(|| anyhow!("listener {} has no TLS configuration", listener.name))?;
    let sni = build_sni_resolver_retaining(server, listener, previous)
        .with_context(|| format!("listener {}: building SNI resolver", listener.name))?;
    let default_ck = build_certified_key(
        &tls.cert_file,
        listener_chain_file(tls).as_deref(),
        &tls.key_file,
    )
    .with_context(|| {
        format!(
            "listener {}: loading default certificate {}",
            listener.name,
            tls.cert_file.display()
        )
    })?;
    Ok(SniWithDefault {
        sni,
        default: Some(Arc::new(default_ck)),
        #[cfg(feature = "ocsp")]
        stapling: None,
    })
}

/// Install the process-wide default [`rustls::crypto::CryptoProvider`].
///
/// Prefers `aws-lc-rs` (the rustls default in this build). Idempotent: if a
/// provider is already installed this is a no-op and returns `Ok(())`. Call
/// once at process startup, before constructing any [`rustls::ServerConfig`]
/// or [`rustls::ClientConfig`]; key loading in this crate relies on a provider
/// being present.
static CLASSICAL_KX_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Opt-in classical-only key exchange (X25519 / P-256 / P-384, excluding hybrid
/// PQ ML-KEM) for benchmarks or deployments that explicitly trade PQ hybrid KX
/// for lower TLS 1.3 handshake CPU. Must be called before `install_crypto_provider`.
pub fn configure_classical_kx(classical: bool) {
    CLASSICAL_KX_ONLY.store(classical, std::sync::atomic::Ordering::Relaxed);
}

pub fn install_crypto_provider() -> Result<()> {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return Ok(());
    }
    // `install_default` returns Err(existing) if another thread won the race;
    // that is fine — a provider is installed either way.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // (#349) Hardware-aware TLS 1.3 suite policy: serve AES_128_GCM_SHA256
    // (+ CHACHA20 for non-AES-NI clients) and EXCLUDE AES_256_GCM_SHA384.
    // rustls negotiates by CLIENT preference, and OpenSSL-family clients list
    // 256-GCM-SHA384 first — whose SHA-384 transcript/HKDF runs the software
    // SHA-512 core (a cold-handshake profile showed 15% of CPU in transcript
    // hashing alone) while this CPU has hardware SHA-NI for SHA-256, and
    // AES-256 costs ~20% more per record byte for no practical margin.
    // AES_128_GCM_SHA256 is the TLS 1.3 MANDATORY-to-implement suite (every
    // client has it; Cloudflare and Chrome prefer it themselves), so no
    // interoperability is lost. TLS 1.2 suites are untouched.
    // rustls negotiates by CLIENT order, so the SET is the only control:
    // TLS 1.3 keeps ONLY AES_128_GCM_SHA256 (otherwise OpenSSL-family
    // clients pick 256-GCM-SHA384 or CHACHA20 first — both slower here).
    // Origin TLS 1.3 traffic is Cloudflare's AES-NI edges; a non-AES-NI
    // client still interoperates (128-GCM in software), and TLS 1.2 keeps
    // its full suite set including CHACHA20.
    provider.cipher_suites.retain(|s| {
        !matches!(s, rustls::SupportedCipherSuite::Tls13(_))
            || s.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
    });
    // A client sends a key share for the first classical group as well. X25519 costs a dial
    // to an upstream a fraction of what P-384 does.
    provider
        .kx_groups
        .sort_by_key(|g| g.name() == rustls::NamedGroup::secp384r1);
    if CLASSICAL_KX_ONLY.load(std::sync::atomic::Ordering::Relaxed) {
        provider.kx_groups.retain(|g| {
            matches!(
                g.name(),
                rustls::NamedGroup::X25519
                    | rustls::NamedGroup::secp256r1
                    | rustls::NamedGroup::secp384r1
            )
        });
    }
    let _ = provider.install_default();
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        return Err(anyhow!(
            "failed to install a default rustls CryptoProvider (aws-lc-rs)"
        ));
    }
    Ok(())
}

/// Return the installed process-default crypto provider, erroring with a clear
/// message if [`install_crypto_provider`] was never called.
fn provider() -> Result<Arc<rustls::crypto::CryptoProvider>> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| {
            anyhow!("no default rustls CryptoProvider installed; call hj_tls::install_crypto_provider() at startup")
        })
}

/// Load a PEM certificate chain from `cert_file`. When `chain_file` is `Some`
/// (the vhost/listener has `cert_chain` set) the additional PEM certificates in
/// `chain_file` are **appended** after the leaf as server chain material.
///
/// If the chain file is itself a fullchain that begins by repeating the leaf
/// certificate, that duplicate leaf is dropped so the chain is well-formed
/// (`leaf, intermediate, ...`).
///
/// Returns at least one certificate (the leaf) or an error if `cert_file`
/// contained no certificates.
pub(crate) fn load_cert_chain(
    cert_file: &Path,
    chain_file: Option<&Path>,
) -> Result<Vec<CertificateDer<'static>>> {
    let mut chain = read_certs(cert_file)
        .with_context(|| format!("loading leaf certificate from {}", cert_file.display()))?;
    if chain.is_empty() {
        return Err(anyhow!("no certificates found in {}", cert_file.display()));
    }

    if let Some(chain_file) = chain_file {
        let extra = read_certs(chain_file).with_context(|| {
            format!(
                "loading server chain material from {}",
                chain_file.display()
            )
        })?;
        let leaf = chain[0].clone();
        for cert in extra {
            // Drop a repeated leaf (fullchain that starts with the leaf) and
            // skip any certificate already present to keep the chain minimal.
            if cert == leaf || chain.contains(&cert) {
                continue;
            }
            chain.push(cert);
        }
    }

    // RFC 8446 §4.4.2: omit redundant trailing self-signed root CAs from chains
    // that already include at least one intermediate (`chain.len() > 2`), saving
    // ~1.4 KiB TX on every cold TLS 1.3 handshake while keeping 2-cert chains intact.
    while chain.len() > 2
        && chain
            .last()
            .is_some_and(|cert| is_self_signed_cert(cert.as_ref()))
    {
        chain.pop();
    }

    Ok(chain)
}

/// Parse an ASN.1 DER TLV `(tag, value_slice, rest_slice)` without panicking.
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (first_len as usize, rest)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let (len_bytes, tail) = rest.split_at_checked(n)?;
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | (b as usize);
        }
        (len, tail)
    };
    let (val, tail) = rest.split_at_checked(len)?;
    Some((tag, val, tail))
}

/// Returns `true` if `der` is an X.509 certificate whose DER-encoded `issuer`
/// and `subject` fields are byte-identical (a self-signed root CA).
fn is_self_signed_cert(der: &[u8]) -> bool {
    let Some((0x30, cert_seq, _)) = der_tlv(der) else {
        return false;
    };
    let Some((0x30, mut tbs, _)) = der_tlv(cert_seq) else {
        return false;
    };
    // Optional explicit [0] version tag.
    if let Some((0xa0, _, rest)) = der_tlv(tbs) {
        tbs = rest;
    }
    // serialNumber (INTEGER)
    let Some((0x02, _, rest)) = der_tlv(tbs) else {
        return false;
    };
    // signature AlgorithmIdentifier (SEQUENCE)
    let Some((0x30, _, rest)) = der_tlv(rest) else {
        return false;
    };
    // issuer (SEQUENCE)
    let Some((0x30, issuer, rest)) = der_tlv(rest) else {
        return false;
    };
    // validity (SEQUENCE)
    let Some((0x30, _, rest)) = der_tlv(rest) else {
        return false;
    };
    // subject (SEQUENCE)
    let Some((0x30, subject, _)) = der_tlv(rest) else {
        return false;
    };
    !issuer.is_empty() && issuer == subject
}

/// Load and parse all PEM certificates from a file into DER form.
fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file =
        File::open(path).with_context(|| format!("opening certificate file {}", path.display()))?;
    let certs = CertificateDer::pem_reader_iter(file)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("parsing PEM certificates in {}", path.display()))?;
    Ok(certs)
}

/// Load the first PEM private key from `key_file` and turn it into a
/// [`SigningKey`] using the installed crypto provider's key provider.
///
/// Accepts PKCS#8, PKCS#1 (RSA) and SEC1 (EC) PEM key blocks.
pub(crate) fn load_private_key(key_file: &Path) -> Result<Arc<dyn SigningKey>> {
    let file = File::open(key_file)
        .with_context(|| format!("opening private key file {}", key_file.display()))?;
    let key = match PrivateKeyDer::from_pem_reader(file) {
        Ok(key) => key,
        Err(rustls::pki_types::pem::Error::NoItemsFound) => {
            return Err(anyhow!("no private key found in {}", key_file.display()));
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("parsing PEM private key in {}", key_file.display()));
        }
    };

    let provider = provider()?;
    provider
        .key_provider
        .load_private_key(key)
        .with_context(|| format!("loading signing key from {}", key_file.display()))
}

/// Assemble a [`CertifiedKey`] (cert chain + matching signing key) from a
/// cert file, optional chain file, and key file.
pub(crate) fn build_certified_key(
    cert_file: &Path,
    chain_file: Option<&Path>,
    key_file: &Path,
) -> Result<CertifiedKey> {
    let chain = load_cert_chain(cert_file, chain_file)?;
    let key = load_private_key(key_file)?;
    // Loading key material never fetches OCSP. The opt-in OCSP manager attaches
    // only authenticated, fresh responses through generation-bound resolver slots.
    // XML enableStapling alone does not initiate network traffic; the binary
    // requires an explicit responder endpoint and an OCSP-enabled build.
    let certified = CertifiedKey::new(chain, key);
    // A mismatched pair would otherwise install and fail every handshake for its
    // names. `Unknown` means the key cannot report its public half; allow it.
    match certified.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {
            Ok(certified)
        }
        Err(err) => Err(anyhow!(
            "certificate {} does not match private key {}: {err}",
            cert_file.display(),
            key_file.display()
        )),
    }
}

/// Domains whose previously loaded certificate a SIGHUP reload kept because the
/// vhost's certificate files could not be loaded (#606).
pub static CERT_RELOAD_RETAINED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Resolve the intermediate-chain PEM to append after the leaf when `cert_chain`
/// is enabled. Prefers an explicitly-configured chain file; otherwise, for the
/// ubiquitous Let's Encrypt layout where `cert_file` is a leaf-only `cert.pem`,
/// falls back to the sibling `chain.pem` (the intermediate). This makes httpjet
/// send `leaf, intermediate` rather than a bare leaf — a bare leaf trips strict
/// origin validation (e.g. Cloudflare Authenticated Origin Pull / Full-Strict).
/// Returns `None` when chaining is off or no chain material is found (the
/// `cert_file` may itself already be a fullchain, in which case `load_cert_chain`
/// already carries the intermediate and its de-dup keeps the chain minimal).
fn resolve_chain_file(
    cert_file: &Path,
    cert_chain: bool,
    explicit: Option<&Path>,
) -> Option<PathBuf> {
    if !cert_chain {
        return None;
    }
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let sibling = cert_file.parent()?.join("chain.pem");
    (sibling != cert_file && sibling.is_file()).then_some(sibling)
}

/// The chain-file argument for a [`VhSsl`]: when `cert_chain` is enabled, the
/// explicit `ca_cert_file` (server chain material) if set, else the LE sibling
/// `chain.pem`.
fn vhssl_chain_file(vhssl: &VhSsl) -> Option<PathBuf> {
    resolve_chain_file(
        &vhssl.cert_file,
        vhssl.cert_chain,
        vhssl.ca_cert_file.as_deref(),
    )
}

/// The chain-file argument for a listener's own default certificate. The
/// listener's `ca_cert_file` is the **client verifier** root (Cloudflare
/// origin-pull CA), NOT server chain material, so it is never appended. When
/// `cert_chain` is set we auto-discover the LE sibling `chain.pem` so a
/// leaf-only `cert.pem` still produces a complete `leaf, intermediate` chain.
fn listener_chain_file(tls: &ListenerTls) -> Option<PathBuf> {
    resolve_chain_file(&tls.cert_file, tls.cert_chain, None)
}

/// Build the per-listener SNI certificate resolver.
///
/// One [`CertifiedKey`] is registered for **each domain** the listener maps to
/// a vhost that has a [`VhSsl`] block. The catch-all domain `*` is not a real
/// SNI name and is skipped here (the listener's default certificate covers the
/// no-/non-matching-SNI case). Vhosts referenced by the listener but missing
/// from `server.vhosts`, or lacking a `vhssl` block, are skipped with a warning.
///
/// A vhost whose certificate fails to load is logged and skipped rather than
/// aborting the whole listener, so one bad vhost cert cannot take down TLS for
/// every other domain.
///
/// Following OLS (`VHostMapFindSslContext`), a configured domain is registered
/// to its vhost's certificate **without any certificate name-match check** —
/// the mapping is authoritative even when the cert's SAN/CN does not cover that
/// domain.
pub(crate) fn build_sni_resolver(server: &ServerConfig, listener: &Listener) -> Result<SniCertMap> {
    build_sni_resolver_retaining(server, listener, None)
}

/// [`build_sni_resolver`] for a reload: a vhost whose certificate fails to load
/// keeps the certificate each of its domains had in `previous`.
fn build_sni_resolver_retaining(
    server: &ServerConfig,
    listener: &Listener,
    previous: Option<&SniCertMap>,
) -> Result<SniCertMap> {
    let mut resolver = SniCertMap::new();
    let mut registered = 0usize;

    let routes = listener.domain_routes().routes;
    for (map_index, map) in listener.vhost_map.iter().enumerate() {
        // The SNI names this mapping owns, under the router's OLS mapDomainList rules (port
        // ignored, `www.` folded, a duplicate claimed by an earlier vhost dropped): the
        // configured spelling plus its `www.`-stripped key, and the `*` catch-all.
        let mut names: Vec<&str> = Vec::new();
        if map.domains.iter().any(|d| d.trim() == "*") {
            names.push("*");
        }
        for r in routes.iter().filter(|r| r.map_index == map_index) {
            for name in [r.literal.as_str(), r.key.as_str()] {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        let map_domains = &names;
        let Some(decl) = server.vhosts.get(&map.vhost) else {
            tracing::warn!(
                listener = %listener.name,
                vhost = %map.vhost,
                "listener vhostMap references unknown vhost; skipping for SNI"
            );
            continue;
        };
        let listener_default = |resolver: &mut SniCertMap| {
            for domain in map_domains {
                let domain = domain.trim();
                if !domain.is_empty() && domain != "*" {
                    resolver.add_listener_default(domain);
                }
            }
        };
        let Some(vhconf) = decl.config.as_ref() else {
            tracing::debug!(vhost = %map.vhost, "vhost config not loaded; skipping for SNI");
            listener_default(&mut resolver);
            continue;
        };
        let Some(vhssl) = vhconf.vhssl.as_ref() else {
            // No per-vhost cert: this domain will be served by the default cert.
            listener_default(&mut resolver);
            continue;
        };

        let ck = match build_certified_key(
            &vhssl.cert_file,
            vhssl_chain_file(vhssl).as_deref(),
            &vhssl.key_file,
        ) {
            Ok(ck) => Arc::new(ck),
            Err(err) => {
                let mut retained = 0usize;
                for domain in map_domains {
                    let domain = domain.trim();
                    let keys = previous.and_then(|previous| {
                        if domain == "*" {
                            (!previous.catch_all.is_empty()).then_some(&previous.catch_all)
                        } else {
                            previous.by_name.get(&domain.to_ascii_lowercase())
                        }
                    });
                    match keys {
                        Some(keys) => {
                            for key in keys {
                                if domain == "*" {
                                    resolver.add_catch_all(key.clone());
                                } else {
                                    resolver.add(domain, key.clone());
                                }
                            }
                            retained += 1;
                        }
                        None if !domain.is_empty() && domain != "*" => {
                            resolver.add_listener_default(domain);
                        }
                        None => {}
                    }
                }
                if retained > 0 {
                    CERT_RELOAD_RETAINED
                        .fetch_add(retained as u64, std::sync::atomic::Ordering::Relaxed);
                    registered += retained;
                    tracing::error!(
                        vhost = %map.vhost,
                        cert = %vhssl.cert_file.display(),
                        error = %err,
                        domains = retained,
                        "failed to reload vhost TLS certificate; retaining the previously loaded certificate"
                    );
                } else {
                    tracing::error!(
                        vhost = %map.vhost,
                        cert = %vhssl.cert_file.display(),
                        error = %err,
                        "failed to load vhost TLS certificate; skipping (its domains fall back to the default cert)"
                    );
                }
                continue;
            }
        };

        for domain in map_domains {
            let domain = domain.trim();
            if domain.is_empty() {
                continue;
            }
            if domain == "*" {
                resolver.add_catch_all(ck.clone());
                registered += 1;
                continue;
            }
            // OLS maps the configured domain straight to the vhost's cert with
            // no name-match check: present this vhost's cert for this domain
            // even if the cert's SAN/CN does not cover it.
            resolver.add(domain, ck.clone());
            registered += 1;
        }
    }

    tracing::debug!(
        listener = %listener.name,
        sni_domains = registered,
        "built SNI resolver"
    );
    Ok(resolver)
}

/// Build an *optional* client verifier: a client cert is verified against `ca`
/// when presented, but a connection with no client cert is still allowed.
fn build_optional_client_verifier(
    ca: &Path,
    crl_file: Option<&Path>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let roots = load_root_store(ca)?;
    let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider()?)
        .allow_unauthenticated();
    // (Tier 1.5) Optional revocation checking: a PEM CRL (or bundle) checked during
    // client-cert verification. Boot-loaded like the CA (rotating a CRL = restart or
    // a future reload path).
    if let Some(crl_path) = crl_file {
        let pem = std::fs::File::open(crl_path)
            .with_context(|| format!("reading CRL {}", crl_path.display()))?;
        let crls: Vec<rustls::pki_types::CertificateRevocationListDer<'static>> =
            rustls::pki_types::CertificateRevocationListDer::pem_reader_iter(pem)
                .collect::<std::result::Result<Vec<_>, _>>()
                .with_context(|| format!("parsing CRL {}", crl_path.display()))?;
        anyhow::ensure!(
            !crls.is_empty(),
            "CRL file {} contains no revocation lists",
            crl_path.display()
        );
        builder = builder.with_crls(crls);
    }
    let verifier = builder.build().with_context(|| {
        format!(
            "building optional client certificate verifier from {}",
            ca.display()
        )
    })?;
    Ok(verifier)
}

/// Wraps a [`ClientCertVerifier`] to additionally enforce the listener's `verifyDepth`
/// (OpenLiteSpeed's `SSL_CTX_set_verify_depth` parity): after the inner verifier validates a
/// PRESENTED client-cert chain to the CA, reject it if it carries more intermediate CA certificates
/// than `max_intermediates`. rustls/webpki expose no chain-depth knob, so `verifyDepth` was parsed
/// and stored but silently unenforced; this closes that gap. It can only ADD a rejection on top of
/// the inner verification — never weaken it — and is a no-op for the single-level Cloudflare AOP CA
/// in prod (a presented chain has 0 intermediates, so `0 <= verifyDepth` always holds).
#[derive(Debug)]
struct DepthLimitedClientVerifier {
    inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    max_intermediates: usize,
    /// DER of the configured trust anchors: a client that sends its root along with the
    /// chain is not one intermediate deeper (OpenSSL verify_depth counts the built path).
    anchors: Vec<CertificateDer<'static>>,
    /// Reuse a verified chain for an identical DER chain. With a CRL configured only for the
    /// identical verifier UnixTime (revocation can change); without one, for the memo's
    /// lifetime while the handshake time stays inside every certificate's validity window,
    /// since nothing else in the verdict depends on the time. The handshake signature is
    /// verified every time either way. Exact DER keys and per-policy verifier instances
    /// retain the trust boundary. Published via `ArcSwap` so the read hot path is lock-free
    /// and allocation-free.
    chain_memo: ArcSwap<Vec<ChainMemo>>,
    /// A CRL is checked by `inner`: then a verdict is only reused within the same second.
    crl_configured: bool,
    chain_memo_write: parking_lot::Mutex<()>,
}

#[derive(Clone)]
struct ChainMemo {
    end_entity: Box<[u8]>,
    intermediates: Box<[Box<[u8]>]>,
    verified_at: u64,
    valid_until: std::time::Instant,
    /// Unix seconds within which every certificate of the chain is valid (the latest
    /// notBefore and the earliest notAfter); a verdict outside them is never reused.
    window: (i64, i64),
}

impl ChainMemo {
    fn matches(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> bool {
        self.end_entity.as_ref() == end_entity.as_ref()
            && self.intermediates.len() == intermediates.len()
            && self
                .intermediates
                .iter()
                .zip(intermediates.iter())
                .all(|(a, b)| a.as_ref() == b.as_ref())
    }
}

impl std::fmt::Debug for ChainMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainMemo").finish_non_exhaustive()
    }
}

/// Retention bound; verdict reuse also requires an identical verifier time.
const CHAIN_MEMO_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// Distinct concurrently-remembered chains (prod sees one, plus a rotation
/// overlap); oldest entry is dropped beyond this.
const CHAIN_MEMO_CAP: usize = 8;

impl DepthLimitedClientVerifier {
    fn wrap(
        inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
        max_intermediates: usize,
        anchors: Vec<CertificateDer<'static>>,
        crl_configured: bool,
    ) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
        Arc::new(DepthLimitedClientVerifier {
            inner,
            max_intermediates,
            anchors,
            chain_memo: ArcSwap::from_pointee(Vec::new()),
            chain_memo_write: parking_lot::Mutex::new(()),
            crl_configured,
        })
    }
}

/// The span (Unix seconds) in which every certificate of the chain is valid, or `None`
/// when one does not parse (such a verdict is then never reused across seconds).
fn chain_validity_window(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Option<(i64, i64)> {
    let mut window = (i64::MIN, i64::MAX);
    for der in std::iter::once(end_entity).chain(intermediates) {
        let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
        let validity = cert.validity();
        window.0 = window.0.max(validity.not_before.timestamp());
        window.1 = window.1.min(validity.not_after.timestamp());
    }
    (window.0 <= window.1).then_some(window)
}

impl rustls::server::danger::ClientCertVerifier for DepthLimitedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }
    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        // OLS verifyDepth N == at most N intermediate CAs between the leaf and the trust anchor.
        // Checked FIRST (before webpki AND before the memo): a too-deep chain is rejected for
        // free, and a cached verdict can never bypass the depth limit.
        let depth = intermediates
            .iter()
            .filter(|c| !self.anchors.iter().any(|a| a.as_ref() == c.as_ref()))
            .count();
        if depth > self.max_intermediates {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "client certificate chain has {} intermediate(s), exceeding verifyDepth {}",
                        depth, self.max_intermediates
                    ),
                )))),
            ));
        }
        let mono_now = std::time::Instant::now();
        {
            let memo = self.chain_memo.load();
            let secs = now.as_secs();
            if memo.iter().any(|m| {
                m.valid_until > mono_now
                    && (m.verified_at == secs
                        || (!self.crl_configured
                            && m.window.0 <= secs as i64
                            && (secs as i64) < m.window.1))
                    && m.matches(end_entity, intermediates)
            }) {
                return Ok(rustls::server::danger::ClientCertVerified::assertion());
            }
        }
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let _write_guard = self.chain_memo_write.lock();
        let mut next: Vec<ChainMemo> = self
            .chain_memo
            .load()
            .iter()
            .filter(|m| m.valid_until > mono_now && !m.matches(end_entity, intermediates))
            .cloned()
            .collect();
        if next.len() >= CHAIN_MEMO_CAP {
            next.remove(0);
        }
        next.push(ChainMemo {
            end_entity: end_entity.as_ref().into(),
            intermediates: intermediates
                .iter()
                .map(|c| Box::<[u8]>::from(c.as_ref()))
                .collect(),
            verified_at: now.as_secs(),
            valid_until: mono_now + CHAIN_MEMO_TTL,
            // An unparsable chain gets an empty window: reused only within its own second.
            window: chain_validity_window(end_entity, intermediates).unwrap_or((1, 0)),
        });
        self.chain_memo.store(Arc::new(next));
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

/// Load a PEM file of CA certificates into a [`RootCertStore`].
fn load_root_store(ca: &Path) -> Result<RootCertStore> {
    let certs =
        read_certs(ca).with_context(|| format!("loading CA certificates from {}", ca.display()))?;
    if certs.is_empty() {
        return Err(anyhow!("no CA certificates found in {}", ca.display()));
    }
    let mut roots = RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(anyhow!(
            "no usable CA certificates in {} ({} unparsable)",
            ca.display(),
            ignored
        ));
    }
    if ignored > 0 {
        tracing::warn!(
            ca = %ca.display(),
            ignored,
            added,
            "some CA certificates in the verifier root file were unparsable"
        );
    }
    Ok(roots)
}

/// Build the unified [`rustls::ServerConfig`] for `listener`, shared by the TCP
/// (monoio-rustls) and QUIC (quinn-proto) transports.
///
/// Behaviour:
/// * SNI resolution per [`build_sni_resolver`], with the listener's own
///   `cert_file`/`key_file` as the default (non-matching-SNI) certificate.
/// * Client auth per `listener.tls.client_verify` (`2` = require — but enforced at the
///   application layer, not fail-closed at the handshake; `1` = optional, else none),
///   rooted solely at the listener's `ca_cert_file`.
/// * ALPN = `[h2, http/1.1]`; `max_early_data_size = 0`.
///
/// Errors if the listener has no TLS block, if a required CA file is missing
/// for client verification, or if the default certificate/key cannot load.
///
/// [`install_crypto_provider`] must have been called first.
///
/// This is the TCP-path entry point. The HTTP/3 path calls
/// [`build_server_config_alpn`] with `[b"h3"]` instead; both share the exact
/// same SNI resolver, default-cert fallback and client-cert verifier — only the
/// advertised ALPN differs.
pub fn build_server_config(
    cfg: &ServerConfig,
    listener: &Listener,
) -> Result<Arc<RustlsServerConfig>> {
    Ok(build_server_config_reloadable(cfg, listener)?.0)
}

/// Like [`build_server_config`] but also returns a [`CertReloadHandle`] for
/// live certificate reload (OPS9). The server uses this variant; tests that only
/// need the config use [`build_server_config`].
pub fn build_server_config_reloadable(
    cfg: &ServerConfig,
    listener: &Listener,
) -> Result<(Arc<RustlsServerConfig>, CertReloadHandle)> {
    build_server_config_inner(
        cfg,
        listener,
        ALPN_PROTOCOLS.iter().map(|p| p.to_vec()).collect(),
        false,
    )
}

/// Build the unified [`rustls::ServerConfig`] for `listener` advertising the
/// given `alpn` protocol list. Shared by the TCP and QUIC entry points so an
/// HTTP/3 request and an HTTP/2 request to the same listener get the same SNI
/// resolver, default-cert fallback and `max_early_data_size = 0`.
///
/// Both TCP and QUIC use the *optional* verifier for `clientVerify=2`: the TLS
/// handshake completes without a client cert, and the application layer then
/// refuses any non-loopback peer that presented none. On TCP
/// this is `server::is_trusted_internal_peer` in the https accept loop; on QUIC
/// it is the explicit check `h3_client_eligible` in
/// `crates/httpjet/src/uring/h3.rs` (the `require_client_cert` guard). A *presented* cert is always
/// validated against the CA by the optional verifier, so external peers still
/// need a valid Cloudflare authenticated-origin-pull certificate.
///
/// [`install_crypto_provider`] must have been called first.
fn build_server_config_inner(
    cfg: &ServerConfig,
    listener: &Listener,
    alpn: Vec<Vec<u8>>,
    bootstrap: bool,
) -> Result<(Arc<RustlsServerConfig>, CertReloadHandle)> {
    let tls = listener
        .tls
        .as_ref()
        .ok_or_else(|| anyhow!("listener {} has no TLS configuration", listener.name))?;

    let provider = provider()?;

    // 1. Client-cert verifier (see [`build_listener_verifier`] for the clientVerify semantics).
    let verifier = build_listener_verifier(tls, listener)?;

    // 2. SNI resolver + listener default certificate, held behind an ArcSwap so
    //    renewed certs can be live-reloaded (OPS9) without rebuilding this config.
    let cert_swap = Arc::new(ArcSwap::from_pointee(if bootstrap {
        SniWithDefault {
            sni: build_sni_resolver(cfg, listener)?,
            default: None,
            #[cfg(feature = "ocsp")]
            stapling: None,
        }
    } else {
        build_sni_with_default(cfg, listener)?
    }));
    let managed = Arc::new(ArcSwap::from_pointee(SniCertMap::new()));
    let resolver = Arc::new(ReloadableResolver(cert_swap.clone(), managed.clone()));

    // 3. Assemble the ServerConfig on the installed provider so the resolver,
    //    verifier, and key material all share one crypto backend.
    let mut config = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .with_context(|| format!("listener {}: selecting TLS versions", listener.name))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);

    config.alpn_protocols = alpn;
    config.max_early_data_size = 0; // 0-RTT stays off: replay risk for non-idempotent requests.

    // An abbreviated handshake restores an old client identity without running
    // the verifier at the current time. Client-auth listeners require full
    // handshakes; public listeners retain stateful resumption and no 0-RTT.
    let tickets = listener_session_tickets(tls.client_verify);
    config.session_storage = listener_session_storage(tls.client_verify);
    config.send_tls13_tickets = tickets;

    Ok((
        Arc::new(config),
        CertReloadHandle(
            cert_swap,
            managed,
            #[cfg(feature = "ocsp")]
            Arc::new(arc_swap::ArcSwapOption::empty()),
        ),
    ))
}

/// Resumable TLS sessions retained per process (stateful tickets / session IDs). 32 Ki
/// entries (~a few hundred bytes each) comfortably exceeds a node's live + churning
/// connection set, so the resumption hit rate stays high without unbounded growth.
const TLS_SESSION_CACHE_SIZE: usize = 1 << 15;
/// Session cache size with TLS 1.3 tickets off: only TLS 1.2 session IDs are stored then.
const TLS12_SESSION_CACHE_SIZE: usize = 256;

static SESSION_TICKETS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

/// TLS 1.3 tickets issued per full handshake by configs built after this call (rustls'
/// default is 2). 0 stops minting them: a peer that never resumes (Cloudflare origin pull)
/// otherwise costs two ticket records per handshake, and each stored session holds its
/// verified client-cert chain in the cache.
pub fn configure_session_tickets(tickets: usize) {
    SESSION_TICKETS.store(tickets, std::sync::atomic::Ordering::Relaxed);
}

fn session_tickets() -> usize {
    SESSION_TICKETS.load(std::sync::atomic::Ordering::Relaxed)
}

fn listener_session_tickets(client_verify: u8) -> usize {
    if client_verify == 0 {
        session_tickets()
    } else {
        0
    }
}

fn listener_session_storage(
    client_verify: u8,
) -> Arc<dyn rustls::server::StoresServerSessions + Send + Sync> {
    if client_verify == 0 {
        new_session_storage()
    } else {
        Arc::new(rustls::server::NoServerSessionStorage {})
    }
}

fn new_session_storage() -> Arc<dyn rustls::server::StoresServerSessions + Send + Sync> {
    session_storage_for(session_tickets())
}

const SESSION_CACHE_SHARDS: usize = 256;

#[derive(Debug)]
struct ShardedSessionCache([Arc<ServerSessionMemoryCache>; SESSION_CACHE_SHARDS]);

impl ShardedSessionCache {
    fn new(total_capacity: usize) -> Arc<Self> {
        let per_shard = total_capacity.div_ceil(SESSION_CACHE_SHARDS).max(1);
        Arc::new(Self(std::array::from_fn(|_| {
            ServerSessionMemoryCache::new(per_shard)
        })))
    }

    #[inline]
    fn shard(&self, key: &[u8]) -> Option<&ServerSessionMemoryCache> {
        let idx = key.first().copied().unwrap_or(0) as usize & (SESSION_CACHE_SHARDS - 1);
        self.0.get(idx).map(Arc::as_ref)
    }
}

impl rustls::server::StoresServerSessions for ShardedSessionCache {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        let Some(shard) = self.shard(&key) else {
            return false;
        };
        shard.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.shard(key)?.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.shard(key)?.take(key)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

fn session_storage_for(
    tickets: usize,
) -> Arc<dyn rustls::server::StoresServerSessions + Send + Sync> {
    ShardedSessionCache::new(if tickets == 0 {
        TLS12_SESSION_CACHE_SIZE
    } else {
        TLS_SESSION_CACHE_SIZE
    })
}

/// Build the listener's client-cert verifier from `clientVerify`.
///
/// clientVerify=2 uses the OPTIONAL verifier (the handshake completes without a cert; the
/// app layer then enforces the requirement) — it does NOT fail closed at the handshake. A
/// *presented* cert is always validated against the CA. 1/3 also map to OLS SSL_VERIFY_PEER
/// (optional, presented cert validated). `verifyDepth` is enforced on any chain-validating
/// mode (a no-op in prod: single-level CA ⇒ 0 intermediates).
fn build_listener_verifier(
    tls: &ListenerTls,
    listener: &Listener,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let base_verifier: Arc<dyn rustls::server::danger::ClientCertVerifier> = match tls.client_verify
    {
        2 => {
            let ca = tls.ca_cert_file.as_deref().ok_or_else(|| {
                anyhow!(
                    "listener {} requires client certificates (clientVerify=2) but has no CACertFile",
                    listener.name
                )
            })?;
            build_optional_client_verifier(ca, tls.crl_file.as_deref()).with_context(|| {
                format!(
                    "listener {}: building app-enforced client verifier",
                    listener.name
                )
            })?
        }
        1 | 3 => {
            let ca = tls.ca_cert_file.as_deref().ok_or_else(|| {
                anyhow!(
                    "listener {} has optional client verification (clientVerify={}) but no CACertFile",
                    listener.name,
                    tls.client_verify
                )
            })?;
            build_optional_client_verifier(ca, tls.crl_file.as_deref()).with_context(|| {
                format!(
                    "listener {}: building optional client verifier",
                    listener.name
                )
            })?
        }
        _ => WebPkiClientVerifier::no_client_auth(),
    };
    Ok(if matches!(tls.client_verify, 1 | 2 | 3) {
        let anchors = match tls.ca_cert_file.as_deref() {
            Some(ca) => read_certs(ca)?,
            None => Vec::new(),
        };
        DepthLimitedClientVerifier::wrap(
            base_verifier,
            tls.verify_depth as usize,
            anchors,
            tls.crl_file.is_some(),
        )
    } else {
        base_verifier
    })
}

/// Reusable assembly for building **per-connection** [`rustls::ServerConfig`]s that differ
/// only in their `key_log`. The expensive parts (provider, client-cert verifier, the
/// reloadable SNI/default-cert resolver, session cache) are built once and shared by Arc; a
/// per-connection config just re-runs the cheap builder assembly with a fresh `key_log`.
///
/// This exists only for the io_uring `--ktls` path: kTLS re-keying on a TLS 1.3 KeyUpdate
/// needs the raw traffic secrets, which rustls only surfaces through `KeyLog` — and a `KeyLog`
/// is per-`ServerConfig`, so each connection needs its own config to capture its own secrets
/// without cross-connection races. ALPN, `max_early_data_size=0`, and the shared session
/// cache match [`build_server_config_inner`].
pub struct KtlsConfigTemplate {
    provider: Arc<rustls::crypto::CryptoProvider>,
    verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    resolver: Arc<ReloadableResolver>,
    alpn: Vec<Vec<u8>>,
    session_storage: Arc<dyn rustls::server::StoresServerSessions + Send + Sync>,
    tickets: usize,
    #[cfg(feature = "ocsp")]
    ocsp_no_resumption: bool,
}

impl KtlsConfigTemplate {
    #[cfg(feature = "ocsp")]
    pub fn disable_ocsp_resumption(&mut self) {
        self.ocsp_no_resumption = true;
    }
    /// Assemble a fresh `ServerConfig` (cheap: shares the Arc'd verifier/resolver/cache)
    /// installing `key_log` as this connection's secret sink.
    pub fn server_config_with_key_log(
        &self,
        key_log: Arc<dyn rustls::KeyLog>,
    ) -> Result<Arc<RustlsServerConfig>> {
        let mut config = RustlsServerConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .context("ktls: selecting TLS versions")?
            .with_client_cert_verifier(self.verifier.clone())
            .with_cert_resolver(self.resolver.clone());
        config.alpn_protocols = self.alpn.clone();
        config.max_early_data_size = 0;
        config.session_storage = self.session_storage.clone();
        config.send_tls13_tickets = self.tickets;
        config.key_log = key_log;
        #[cfg(feature = "ocsp")]
        if self.ocsp_no_resumption {
            ocsp::disable_resumption(&mut config);
        }
        // kTLS programs the kernel TLS keys at the connection's CURRENT record sequence, which
        // we read from `dangerous_extract_secrets` after the handshake — so NewSessionTickets
        // (emitted under the server app key during the final flush, advancing the TX sequence)
        // are accounted for and resumption tickets stay enabled. `enable_secret_extraction`
        // makes that seq readable. (It does not change the wire handshake.)
        config.enable_secret_extraction = true;
        Ok(Arc::new(config))
    }
}

/// Explicit certificate-free bootstrap; verifier policy remains unchanged.
pub fn build_ktls_template_with_bootstrap(
    cfg: &ServerConfig,
    listener: &Listener,
    bootstrap: bool,
) -> Result<(KtlsConfigTemplate, CertReloadHandle)> {
    let tls = listener
        .tls
        .as_ref()
        .ok_or_else(|| anyhow!("listener {} has no TLS configuration", listener.name))?;
    let provider = provider()?;
    let verifier = build_listener_verifier(tls, listener)?;
    let cert_swap = Arc::new(ArcSwap::from_pointee(if bootstrap {
        SniWithDefault {
            sni: build_sni_resolver(cfg, listener)?,
            default: None,
            #[cfg(feature = "ocsp")]
            stapling: None,
        }
    } else {
        build_sni_with_default(cfg, listener)?
    }));
    let managed = Arc::new(ArcSwap::from_pointee(SniCertMap::new()));
    let resolver = Arc::new(ReloadableResolver(cert_swap.clone(), managed.clone()));
    let session_storage = listener_session_storage(tls.client_verify);
    let template = KtlsConfigTemplate {
        provider,
        verifier,
        resolver,
        alpn: ALPN_PROTOCOLS.iter().map(|p| p.to_vec()).collect(),
        session_storage,
        tickets: listener_session_tickets(tls.client_verify),
        #[cfg(feature = "ocsp")]
        ocsp_no_resumption: false,
    };
    Ok((
        template,
        CertReloadHandle(
            cert_swap,
            managed,
            #[cfg(feature = "ocsp")]
            Arc::new(arc_swap::ArcSwapOption::empty()),
        ),
    ))
}

/// QUIC/HTTP3 entry point. Like [`build_server_config`] (the TCP entry), uses
/// the *optional* verifier for `clientVerify=2`: the handshake completes without
/// a client cert, and the QUIC accept path enforces "a valid cert is required
/// UNLESS the peer is loopback" at the application layer
/// (see [`hj_core::is_trusted_internal_peer`] and `h3_client_eligible` in `httpjet`'s `uring/h3.rs`).
/// A *presented* cert is still validated against the CF origin-pull CA, so external
/// peers still need a valid one. See [`build_server_config_inner`] for the assembly.
pub fn build_server_config_alpn(
    cfg: &ServerConfig,
    listener: &Listener,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<RustlsServerConfig>> {
    Ok(build_server_config_alpn_reloadable(cfg, listener, alpn)?.0)
}

/// Like [`build_server_config_alpn`] but also returns a [`CertReloadHandle`].
pub fn build_server_config_alpn_reloadable(
    cfg: &ServerConfig,
    listener: &Listener,
    alpn: Vec<Vec<u8>>,
) -> Result<(Arc<RustlsServerConfig>, CertReloadHandle)> {
    build_server_config_inner(cfg, listener, alpn, false)
}

/// Opt-in ACME bootstrap with no default certificate. Unmanaged/no-SNI
/// handshakes without a configured vhost certificate FAIL until provisioned;
/// no self-signed identity or no-auth verifier is substituted. HTTP-01 can run
/// independently while TCP/QUIC client-auth requirements stay unchanged.
pub fn build_server_config_alpn_with_bootstrap(
    cfg: &ServerConfig,
    listener: &Listener,
    alpn: Vec<Vec<u8>>,
    bootstrap: bool,
) -> Result<(Arc<RustlsServerConfig>, CertReloadHandle)> {
    build_server_config_inner(cfg, listener, alpn, bootstrap)
}

/// A listener's transport configurations prepared from one certificate/verifier
/// load. New resource generations receive fresh session stores; TCP and kTLS
/// share their store, while QUIC has a separate resumption namespace.
///
/// Preparation does not publish or attach background certificate managers. One
/// certificate handle updates the shared resolver for every included transport.
pub struct PreparedListenerTls {
    pub tcp: Arc<RustlsServerConfig>,
    pub quic: Option<Arc<RustlsServerConfig>>,
    pub ktls: Option<KtlsConfigTemplate>,
    pub certificates: CertReloadHandle,
}

impl PreparedListenerTls {
    pub fn prepare(
        cfg: &ServerConfig,
        listener: &Listener,
        bootstrap: bool,
        quic: bool,
        ktls: bool,
    ) -> Result<Self> {
        // This builder owns the sole file/verifier read. Deriving the other
        // transports must not reread paths that may change during acquisition.
        let (template, certificates) =
            build_ktls_template_with_bootstrap(cfg, listener, bootstrap)?;
        let mut tcp = (*template.server_config_with_key_log(Arc::new(rustls::NoKeyLog))?).clone();
        tcp.enable_secret_extraction = false;
        let quic = quic.then(|| {
            let mut config = tcp.clone();
            config.alpn_protocols = vec![b"h3".to_vec()];
            if config.session_storage.can_cache() {
                config.session_storage = new_session_storage();
            }
            Arc::new(config)
        });
        Ok(Self {
            tcp: Arc::new(tcp),
            quic,
            ktls: ktls.then_some(template),
            certificates,
        })
    }
}

/// Extract the per-request [`TlsParams`] from a completed [`rustls::ServerConnection`]
/// (the server side of a TCP TLS connection, reachable via `tls.get_ref().1`).
///
/// Returns `None` only when no protocol version has been negotiated yet (i.e. the
/// handshake has not completed) — in that case there is nothing meaningful to
/// report. Once the handshake is done this yields the negotiated protocol/cipher
/// and, when the peer presented a leaf certificate, its parsed details.
///
/// The leaf is parsed with `x509-parser`. `verified` is set to `true`: rustls only
/// surfaces a `peer_certificate` after the configured [`WebPkiClientVerifier`] has
/// already validated the chain against the listener's CA, so any cert we see here
/// has been accepted. `not_before`/`not_after` are rendered as RFC3339 UTC strings.
pub fn tls_params_from_conn(conn: &rustls::ServerConnection) -> Option<TlsParams> {
    let protocol = match conn.protocol_version()? {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        other => other.as_str().unwrap_or("TLS"),
    };

    let cipher_static = conn
        .negotiated_cipher_suite()
        .and_then(|cs| cs.suite().as_str());
    let leaf = conn.peer_certificates().and_then(|certs| certs.first());

    if let Some(cipher) = cipher_static {
        return Some(tls_params_from_static_parts(protocol, cipher, leaf));
    }

    let cipher = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_default();

    Some(tls_params_from_parts(protocol, cipher, leaf))
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

const LOCAL_TLS_MEMO_CAP: usize = 4;

struct LocalPlainMemo {
    protocol: &'static str,
    cipher: &'static str,
    params: TlsParams,
}

struct LocalCertMemo {
    protocol: &'static str,
    cipher: String,
    leaf_hash: u64,
    leaf: Box<[u8]>,
    params: TlsParams,
}

thread_local! {
    static LOCAL_PLAIN_MEMO: std::cell::RefCell<Vec<LocalPlainMemo>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static LOCAL_CERT_MEMO: std::cell::RefCell<Vec<LocalCertMemo>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Lock-free, zero-allocation fast path for [`tls_params_from_parts`] when the
/// cipher suite name is a `&'static str` (every standard rustls suite and QUIC).
pub fn tls_params_from_static_parts(
    protocol: &'static str,
    cipher: &'static str,
    leaf: Option<&CertificateDer<'_>>,
) -> TlsParams {
    let Some(leaf) = leaf else {
        return LOCAL_PLAIN_MEMO.with(|cell| {
            let mut memo = cell.borrow_mut();
            if let Some(m) = memo
                .iter()
                .find(|m| m.protocol == protocol && m.cipher == cipher)
            {
                return m.params.clone();
            }
            let params = TlsParams::new(protocol, cipher.to_owned(), None);
            if memo.len() >= LOCAL_TLS_MEMO_CAP {
                memo.remove(0);
            }
            memo.push(LocalPlainMemo {
                protocol,
                cipher,
                params: params.clone(),
            });
            params
        });
    };
    let leaf_bytes = leaf.as_ref();
    let leaf_hash = fnv1a_64(leaf_bytes);
    if let Some(hit) = LOCAL_CERT_MEMO.with(|cell| {
        let memo = cell.borrow();
        memo.iter()
            .find(|m| {
                m.leaf_hash == leaf_hash
                    && m.protocol == protocol
                    && m.cipher == cipher
                    && m.leaf.as_ref() == leaf_bytes
            })
            .map(|m| m.params.clone())
    }) {
        return hit;
    }
    let params = tls_params_from_parts_shared(protocol, cipher, leaf);
    LOCAL_CERT_MEMO.with(|cell| {
        let mut memo = cell.borrow_mut();
        if memo.len() >= LOCAL_TLS_MEMO_CAP {
            memo.remove(0);
        }
        memo.push(LocalCertMemo {
            protocol,
            cipher: cipher.to_owned(),
            leaf_hash,
            leaf: leaf_bytes.into(),
            params: params.clone(),
        });
    });
    params
}

/// Assemble [`TlsParams`] from already-extracted parts: the negotiated protocol
/// string, the cipher name (may be empty), and the optional verified client leaf
/// certificate (DER). Shared by the TCP path ([`tls_params_from_conn`], which
/// reads them from a [`rustls::ServerConnection`]) and the QUIC/HTTP3 path, which
/// extracts them from the quinn-proto connection's handshake data + peer identity
/// — the sans-IO endpoint does not expose the inner `ServerConnection`, so the
/// QUIC side supplies the parts directly. A `leaf`, when present, has already been validated against
/// the configured CA by the active client-cert verifier.
pub fn tls_params_from_parts(
    protocol: &'static str,
    cipher: String,
    leaf: Option<&CertificateDer<'_>>,
) -> TlsParams {
    let Some(leaf) = leaf else {
        return TlsParams::new(protocol, cipher, None);
    };
    let leaf_bytes = leaf.as_ref();
    let leaf_hash = fnv1a_64(leaf_bytes);
    if let Some(hit) = LOCAL_CERT_MEMO.with(|cell| {
        let memo = cell.borrow();
        memo.iter()
            .find(|m| {
                m.leaf_hash == leaf_hash
                    && m.protocol == protocol
                    && m.cipher == cipher
                    && m.leaf.as_ref() == leaf_bytes
            })
            .map(|m| m.params.clone())
    }) {
        return hit;
    }
    let params = tls_params_from_parts_shared(protocol, &cipher, leaf);
    LOCAL_CERT_MEMO.with(|cell| {
        let mut memo = cell.borrow_mut();
        if memo.len() >= LOCAL_TLS_MEMO_CAP {
            memo.remove(0);
        }
        memo.push(LocalCertMemo {
            protocol,
            cipher,
            leaf_hash,
            leaf: leaf_bytes.into(),
            params: params.clone(),
        });
    });
    params
}

fn tls_params_from_parts_shared(
    protocol: &'static str,
    cipher: &str,
    leaf: &CertificateDer<'_>,
) -> TlsParams {
    {
        let memo = TLS_PARAMS_MEMO.lock();
        if let Some(m) = memo.iter().find(|m| {
            m.protocol == protocol && m.cipher == cipher && m.leaf.as_slice() == leaf.as_ref()
        }) {
            return m.params.clone();
        }
    }
    let params = TlsParams::new(protocol, cipher.to_owned(), parse_client_cert(leaf));
    let mut memo = TLS_PARAMS_MEMO.lock();
    if memo.len() >= TLS_PARAMS_MEMO_CAP {
        memo.remove(0);
    }
    memo.push(TlsParamsMemo {
        protocol,
        cipher: cipher.to_owned(),
        leaf: leaf.as_ref().to_vec(),
        params: params.clone(),
    });
    params
}

/// Per-connection TLS parameters for recently seen client certificates. Every Cloudflare
/// origin-pull connection presents the same leaf, and parsing it (x509 decode, two DN
/// renders, two timestamps) ran once per handshake. Keyed by the exact leaf DER bytes plus
/// protocol and cipher, so a hit is the value a fresh parse would build. Only certificates
/// the verifier accepted get here.
static TLS_PARAMS_MEMO: parking_lot::Mutex<Vec<TlsParamsMemo>> =
    parking_lot::Mutex::new(Vec::new());
const TLS_PARAMS_MEMO_CAP: usize = 8;

struct TlsParamsMemo {
    protocol: &'static str,
    cipher: String,
    leaf: Vec<u8>,
    params: TlsParams,
}

/// Parse a verified client leaf certificate (DER) into a [`ClientCert`].
///
/// Returns `None` if the DER fails to parse. `verified` is `true` because the
/// WebPkiClientVerifier already validated this certificate before rustls exposed it.
fn parse_client_cert(leaf: &CertificateDer<'_>) -> Option<ClientCert> {
    use x509_parser::prelude::FromDer;

    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(leaf.as_ref()).ok()?;
    let validity = cert.validity();
    Some(ClientCert {
        subject_dn: cert.subject().to_string(),
        issuer_dn: cert.issuer().to_string(),
        serial_hex: cert.raw_serial_as_string(),
        verified: true,
        not_before: fmt_asn1_time(&validity.not_before),
        not_after: fmt_asn1_time(&validity.not_after),
    })
}

/// Render an X.509 [`ASN1Time`](x509_parser::time::ASN1Time) as an RFC3339-style
/// UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`). ASN.1 cert times are always UTC.
fn fmt_asn1_time(t: &x509_parser::time::ASN1Time) -> String {
    let dt = t.to_datetime();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::Arc;

    use hj_config::model::{Listener, ListenerTls, VHostConfig, VHostDecl, VhSsl, VhostMap};

    const P256_SCHEMES: &[rustls::SignatureScheme] =
        &[rustls::SignatureScheme::ECDSA_NISTP256_SHA256];

    #[derive(Debug)]
    struct ExactSchemeKey {
        algorithm: rustls::SignatureAlgorithm,
        scheme: rustls::SignatureScheme,
    }

    impl rustls::sign::SigningKey for ExactSchemeKey {
        fn choose_scheme(
            &self,
            offered: &[rustls::SignatureScheme],
        ) -> Option<Box<dyn rustls::sign::Signer>> {
            offered
                .contains(&self.scheme)
                .then(|| Box::new(ExactSchemeSigner(self.scheme)) as Box<dyn rustls::sign::Signer>)
        }

        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            self.algorithm
        }
    }

    #[derive(Debug)]
    struct ExactSchemeSigner(rustls::SignatureScheme);

    impl rustls::sign::Signer for ExactSchemeSigner {
        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
            Ok(Vec::new())
        }

        fn scheme(&self) -> rustls::SignatureScheme {
            self.0
        }
    }

    fn exact_scheme_cert(
        algorithm: rustls::SignatureAlgorithm,
        scheme: rustls::SignatureScheme,
    ) -> Arc<CertifiedKey> {
        Arc::new(CertifiedKey::new(
            Vec::new(),
            Arc::new(ExactSchemeKey { algorithm, scheme }),
        ))
    }

    /// A generated leaf cert + key (PEM) for a set of SAN names.
    pub(crate) struct TestCert {
        pub(crate) cert_pem: String,
        pub(crate) key_pem: String,
    }

    pub(crate) fn gen_cert(names: &[&str]) -> TestCert {
        let certified = rcgen::generate_simple_self_signed(
            names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .expect("generate self-signed cert");
        TestCert {
            cert_pem: certified.cert.pem(),
            key_pem: certified.signing_key.serialize_pem(),
        }
    }

    pub(crate) fn write_tmp(dir: &Path, name: &str, contents: &str) -> PathBuf {
        let p = dir.join(name);
        let mut f = File::create(&p).expect("create temp file");
        f.write_all(contents.as_bytes()).expect("write temp file");
        p
    }

    pub(crate) fn tmpdir() -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "hj-tls-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("create tmpdir");
        base
    }

    pub(crate) fn ensure_provider() {
        install_crypto_provider().expect("install crypto provider");
    }

    fn make_vhost_decl(name: &str, vhssl: Option<VhSsl>) -> VHostDecl {
        let vhconf = VHostConfig {
            vhssl,
            ..Default::default()
        };
        VHostDecl {
            name: name.to_string(),
            vh_root: PathBuf::from("/tmp"),
            config_file: PathBuf::from("/tmp/x.xml"),
            allow_symbol_link: None,
            restrained: false,
            enable_script: false,
            config: Some(Arc::new(vhconf)),
        }
    }

    pub(crate) fn base_server() -> ServerConfig {
        ServerConfig {
            server_root: PathBuf::from("/tmp"),
            server_name: "test".into(),
            user: "nobody".into(),
            group: "nobody".into(),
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
            health_path: None,
            access_log_json: None,
        }
    }

    #[test]
    fn file_sni_selects_exact_then_longest_suffix_wildcard() {
        let scheme = rustls::SignatureScheme::ECDSA_NISTP256_SHA256;
        let make = || exact_scheme_cert(rustls::SignatureAlgorithm::ECDSA, scheme);
        let exact = make();
        let broad = make();
        let narrow = make();
        let fallback = make();
        let mut map = SniCertMap::new();
        map.add("*.example.test", broad.clone());
        map.add("*.nested.example.test", narrow.clone());
        map.add("a.nested.example.test", exact.clone());
        map.add_catch_all(fallback.clone());
        for (host, expected) in [
            ("a.nested.example.test", &exact),
            ("b.nested.example.test", &narrow),
            ("a.b.example.test", &broad),
            ("example.test", &fallback),
            ("badexample.test", &fallback),
        ] {
            assert!(Arc::ptr_eq(
                &map.select(Some(host), &[scheme]).unwrap(),
                expected
            ));
        }
        map.add_listener_default("*.private.example.test");
        assert!(
            map.select(Some("a.private.example.test"), &[scheme])
                .is_none()
        );
    }

    #[test]
    fn install_provider_is_idempotent() {
        ensure_provider();
        ensure_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }

    #[test]
    fn resolver_skips_ecdsa_key_incompatible_with_exact_client_schemes() {
        let p256 = exact_scheme_cert(
            rustls::SignatureAlgorithm::ECDSA,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
        );
        let rsa = exact_scheme_cert(
            rustls::SignatureAlgorithm::RSA,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        );
        let mut resolver = SniCertMap::new();
        resolver.add("dual.example", p256.clone());
        resolver.add("dual.example", rsa.clone());

        let offered = [
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ];
        let selected = resolver
            .resolve_name(Some("dual.example"), &offered)
            .expect("the compatible RSA certificate must be selected");
        assert!(
            Arc::ptr_eq(&selected, &rsa),
            "a broad ECDSA preference must not select an unusable P-256 key"
        );

        let selected = resolver
            .resolve_name(Some("dual.example"), P256_SCHEMES)
            .expect("an exactly compatible ECDSA certificate must remain preferred");
        assert!(Arc::ptr_eq(&selected, &p256));

        let selected = resolver
            .resolve_name(
                Some("dual.example"),
                &[rustls::SignatureScheme::ECDSA_NISTP384_SHA384],
            )
            .expect("a known name must not fall through to the listener default");
        assert!(
            Arc::ptr_eq(&selected, &p256),
            "rustls must reject the known mapping's original key at signing time"
        );
        assert!(
            resolver
                .resolve_name(Some("unmapped.example"), P256_SCHEMES)
                .is_none(),
            "only an unknown name may reach SniWithDefault's listener fallback"
        );
    }

    #[test]
    fn load_cert_and_key_roundtrip() {
        ensure_provider();
        let dir = tmpdir();
        let c = gen_cert(&["leaf.example.com"]);
        let cert = write_tmp(&dir, "cert.pem", &c.cert_pem);
        let key = write_tmp(&dir, "key.pem", &c.key_pem);

        let chain = load_cert_chain(&cert, None).expect("load chain");
        assert_eq!(chain.len(), 1, "single leaf cert");

        let _signing = load_private_key(&key).expect("load key");
        let ck = build_certified_key(&cert, None, &key).expect("certified key");
        assert_eq!(ck.cert.len(), 1);
    }

    #[test]
    fn fullchain_dedupes_repeated_leaf() {
        ensure_provider();
        let dir = tmpdir();
        let leaf = gen_cert(&["dedupe.example.com"]);
        let intermediate = gen_cert(&["intermediate.example.com"]);

        let cert = write_tmp(&dir, "cert.pem", &leaf.cert_pem);
        // chain file is a "fullchain": leaf repeated, then an intermediate.
        let fullchain = format!("{}\n{}", leaf.cert_pem, intermediate.cert_pem);
        let chain_file = write_tmp(&dir, "chain.pem", &fullchain);

        let chain = load_cert_chain(&cert, Some(&chain_file)).expect("load chain");
        // leaf + intermediate, with the duplicate leaf dropped.
        assert_eq!(chain.len(), 2, "duplicate leaf must be removed");
    }

    #[test]
    fn appends_distinct_chain_material() {
        ensure_provider();
        let dir = tmpdir();
        let leaf = gen_cert(&["chained.example.com"]);
        let intermediate = gen_cert(&["int.example.com"]);
        let cert = write_tmp(&dir, "cert.pem", &leaf.cert_pem);
        let chain_file = write_tmp(&dir, "chain.pem", &intermediate.cert_pem);

        let chain = load_cert_chain(&cert, Some(&chain_file)).expect("load chain");
        assert_eq!(chain.len(), 2, "leaf + appended intermediate");
    }

    #[test]
    fn empty_cert_file_errors() {
        ensure_provider();
        let dir = tmpdir();
        let cert = write_tmp(&dir, "empty.pem", "not a certificate\n");
        let err = load_cert_chain(&cert, None).unwrap_err();
        assert!(err.to_string().contains("no certificates"), "got: {err}");
    }

    #[test]
    fn build_sni_resolver_registers_domains() {
        ensure_provider();
        let dir = tmpdir();
        // vhost cert valid for two SAN names.
        let c = gen_cert(&["a.example.com", "alias.example.com"]);
        let cert = write_tmp(&dir, "vh-cert.pem", &c.cert_pem);
        let key = write_tmp(&dir, "vh-key.pem", &c.key_pem);

        let vhssl = VhSsl {
            key_file: key,
            cert_file: cert,
            cert_chain: false,
            ca_cert_file: None,
        };

        let mut server = base_server();
        server
            .vhosts
            .insert("vh1".into(), make_vhost_decl("vh1", Some(vhssl)));

        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            vhost_map: vec![VhostMap {
                vhost: "vh1".into(),
                domains: vec!["a.example.com".into(), "alias.example.com".into()],
            }],
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            tls: None,
        };

        let resolver = build_sni_resolver(&server, &listener).expect("resolver");
        // Both configured domains are registered (cert SAN happens to cover
        // them here, but the map does not depend on that).
        assert!(
            resolver
                .resolve_name(Some("a.example.com"), P256_SCHEMES)
                .is_some()
        );
        assert!(
            resolver
                .resolve_name(Some("alias.example.com"), P256_SCHEMES)
                .is_some()
        );
        // Case-insensitive lookup (OLS lowercases the servername).
        assert!(
            resolver
                .resolve_name(Some("A.Example.Com"), P256_SCHEMES)
                .is_some()
        );
        // Unmapped name yields None so the wrapper falls back to the default.
        assert!(
            resolver
                .resolve_name(Some("nope.example.com"), P256_SCHEMES)
                .is_none()
        );
        assert!(resolver.resolve_name(None, P256_SCHEMES).is_none());
    }

    #[test]
    fn build_sni_resolver_skips_star_and_unknown() {
        ensure_provider();
        let dir = tmpdir();
        let c = gen_cert(&["real.example.com"]);
        let cert = write_tmp(&dir, "c.pem", &c.cert_pem);
        let key = write_tmp(&dir, "k.pem", &c.key_pem);
        let vhssl = VhSsl {
            key_file: key,
            cert_file: cert,
            cert_chain: false,
            ca_cert_file: None,
        };

        let mut server = base_server();
        server
            .vhosts
            .insert("vh1".into(), make_vhost_decl("vh1", Some(vhssl)));

        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![
                VhostMap {
                    vhost: "vh1".into(),
                    domains: vec!["*".into(), "real.example.com".into()],
                },
                VhostMap {
                    // unknown vhost is skipped, not fatal
                    vhost: "ghost".into(),
                    domains: vec!["ghost.example.com".into()],
                },
            ],
            tls: None,
        };

        // Should not error even though `*` and an unknown vhost are present.
        let resolver = build_sni_resolver(&server, &listener).expect("resolver");
        // `*` is not an exact name (it is the catch-all) and the unknown
        // `ghost` vhost is skipped; only the single real domain is registered.
        assert!(
            resolver
                .resolve_name(Some("real.example.com"), P256_SCHEMES)
                .is_some()
        );
        assert!(resolver.resolve_name(Some("*"), P256_SCHEMES).is_none());
        assert!(
            resolver
                .resolve_name(Some("ghost.example.com"), P256_SCHEMES)
                .is_none()
        );
        // An unmapped name selects the catch-all vhost's (vh1's) cert.
        assert_eq!(
            resolver
                .select(Some("ghost.example.com"), P256_SCHEMES)
                .unwrap()
                .cert,
            resolver
                .resolve_name(Some("real.example.com"), P256_SCHEMES)
                .unwrap()
                .cert
        );
    }

    /// THE OLS-CORRECTNESS TEST: a domain mapped to a vhost whose certificate
    /// does NOT cover that domain (SAN/CN mismatch) is still served that
    /// vhost's configured cert — exactly as OLS `VHostMapFindSslContext` maps
    /// the configured domain to the vhost's `SslContext` without any cert
    /// name-match check. rustls's `ResolvesServerCertUsingSni` would have
    /// rejected this registration and silently fallen back to the default cert.
    #[test]
    fn sni_maps_to_cert_even_when_san_does_not_cover_name() {
        ensure_provider();
        let dir = tmpdir();

        // The publisher.example vhost cert. Its SAN does NOT include
        // news.forum.example — yet that domain is mapped to this vhost.
        let vh = gen_cert(&["publisher.example"]);
        let cert = write_tmp(&dir, "news-cert.pem", &vh.cert_pem);
        let key = write_tmp(&dir, "news-key.pem", &vh.key_pem);
        let vhssl = VhSsl {
            key_file: key,
            cert_file: cert,
            cert_chain: false,
            ca_cert_file: None,
        };

        let mut server = base_server();
        server.vhosts.insert(
            "publisher.example".into(),
            make_vhost_decl("publisher.example", Some(vhssl)),
        );

        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![VhostMap {
                vhost: "publisher.example".into(),
                // Both names map to the same vhost+cert.
                domains: vec!["publisher.example".into(), "news.forum.example".into()],
            }],
            tls: None,
        };

        let resolver = build_sni_resolver(&server, &listener).expect("resolver");

        let on_name = resolver
            .resolve_name(Some("publisher.example"), P256_SCHEMES)
            .expect("publisher.example resolves");
        let off_name = resolver
            .resolve_name(Some("news.forum.example"), P256_SCHEMES)
            .expect("news.forum.example resolves to the publisher.example cert");

        // It is the SAME configured cert for both names (the vhost's cert),
        // not a default fallback.
        assert!(
            Arc::ptr_eq(&on_name, &off_name),
            "both SNI names must resolve to the same configured vhost cert"
        );

        // And the resolved cert is genuinely the publisher.example leaf, i.e. a
        // cert that does not cover news.forum.example is still presented.
        let leaf = off_name.end_entity_cert().expect("leaf cert present");
        let expected_leaf =
            load_cert_chain(Path::new(&dir.join("news-cert.pem")), None).expect("reload leaf");
        assert_eq!(
            leaf.as_ref(),
            expected_leaf[0].as_ref(),
            "the publisher.example cert is presented for news.forum.example"
        );
    }

    /// End-to-end through `build_server_config`: the wrapped resolver presents
    /// the name-uncovered vhost cert for its mapped SNI, and the listener
    /// default cert for any unmapped/missing SNI.
    fn reload_fixture(dir: &Path, tag: &str) -> (ServerConfig, Listener, PathBuf) {
        let dflt = gen_cert(&["default.example.com"]);
        let d_cert = write_tmp(dir, &format!("{tag}-default-cert.pem"), &dflt.cert_pem);
        let d_key = write_tmp(dir, &format!("{tag}-default-key.pem"), &dflt.key_pem);
        let vh = gen_cert(&["publisher.example"]);
        let vh_cert = write_tmp(dir, &format!("{tag}-vh-cert.pem"), &vh.cert_pem);
        let vh_key = write_tmp(dir, &format!("{tag}-vh-key.pem"), &vh.key_pem);
        let mut server = base_server();
        server.vhosts.insert(
            "publisher.example".into(),
            make_vhost_decl(
                "publisher.example",
                Some(VhSsl {
                    key_file: vh_key.clone(),
                    cert_file: vh_cert,
                    cert_chain: false,
                    ca_cert_file: None,
                }),
            ),
        );
        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![VhostMap {
                vhost: "publisher.example".into(),
                domains: vec!["publisher.example".into(), "news.forum.example".into()],
            }],
            tls: Some(ListenerTls {
                key_file: d_key,
                cert_file: d_cert,
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 0,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };
        (server, listener, vh_key)
    }

    /// Regression (#809): in ACME bootstrap mode the listener default certificate is
    /// intentionally absent, so a SIGHUP reload must not require it. A rotated vhost
    /// certificate is picked up and the generation keeps no default identity.
    #[test]
    fn bootstrap_reload_rotates_vhost_cert_without_listener_default() {
        ensure_provider();
        let dir = tmpdir();
        let (server, listener, _vh_key) = reload_fixture(&dir, "reload-bootstrap");
        let tls = listener.tls.as_ref().unwrap();
        std::fs::remove_file(&tls.cert_file).unwrap();
        std::fs::remove_file(&tls.key_file).unwrap();
        let (_config, handle) =
            build_server_config_alpn_with_bootstrap(&server, &listener, vec![b"h2".to_vec()], true)
                .expect("bootstrap builds without a default cert");
        let leaf = |handle: &CertReloadHandle| {
            handle
                .0
                .load()
                .sni
                .resolve_name(Some("publisher.example"), P256_SCHEMES)
                .expect("vhost resolves")
                .cert[0]
                .as_ref()
                .to_vec()
        };
        let before = leaf(&handle);

        let renewed = gen_cert(&["publisher.example"]);
        let vh_cert = write_tmp(&dir, "reload-bootstrap-vh-cert.pem", &renewed.cert_pem);
        write_tmp(&dir, "reload-bootstrap-vh-key.pem", &renewed.key_pem);
        let expected = load_cert_chain(&vh_cert, None).unwrap()[0]
            .as_ref()
            .to_vec();
        assert_ne!(before, expected, "test sanity: the vhost cert changed");

        handle
            .reload(&server, &listener)
            .expect("bootstrap-mode reload succeeds without a listener default");
        assert_eq!(leaf(&handle), expected, "renewed vhost cert is live");
        assert!(
            handle.0.load().default.is_none(),
            "reload keeps bootstrap mode's absent default"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    /// Regression (#606): a vhost whose certificate cannot be loaded at SIGHUP time
    /// keeps its previous certificate instead of silently falling back to the listener
    /// default (a name mismatch, i.e. Cloudflare 526, until the next reload).
    #[test]
    fn reload_retains_previous_vhost_cert_when_its_files_are_unreadable() {
        ensure_provider();
        let dir = tmpdir();
        let (server, listener, vh_key) = reload_fixture(&dir, "reload-retain");
        let (_config, handle) = build_server_config_reloadable(&server, &listener).unwrap();
        let resolve = |name: &str| {
            handle
                .0
                .load()
                .sni
                .resolve_name(Some(name), P256_SCHEMES)
                .expect("mapped name resolves")
        };
        let before = resolve("news.forum.example");
        let default_before = handle.0.load().default.clone().unwrap();
        let retained_before = CERT_RELOAD_RETAINED.load(std::sync::atomic::Ordering::Relaxed);

        std::fs::remove_file(&vh_key).unwrap();
        handle
            .reload(&server, &listener)
            .expect("reload still succeeds");

        for name in ["news.forum.example", "publisher.example"] {
            let after = resolve(name);
            assert!(
                Arc::ptr_eq(&before, &after),
                "{name} keeps its previous cert"
            );
            assert!(
                !Arc::ptr_eq(&after, &default_before),
                "{name} is not downgraded"
            );
        }
        assert!(
            CERT_RELOAD_RETAINED.load(std::sync::atomic::Ordering::Relaxed) >= retained_before + 2
        );
    }

    /// OLS `VHostMapFindSslContext` (#820): an unmapped name gets the catch-all
    /// vhost's cert before the listener's, and a `www.` name that is unmapped (or
    /// only reaches the catch-all) is retried without the prefix. Exact mappings,
    /// vhosts without a certificate and missing SNI keep their old selection; the
    /// catch-all is retained across a failed reload like any other vhost cert.
    #[test]
    fn sni_select_uses_catch_all_and_www_retry_like_ols() {
        ensure_provider();
        let dir = tmpdir();
        let vh = |name: &str, server: &mut ServerConfig| {
            let c = gen_cert(&[name]);
            let cert = write_tmp(&dir, &format!("ols-{name}-cert.pem"), &c.cert_pem);
            let key = write_tmp(&dir, &format!("ols-{name}-key.pem"), &c.key_pem);
            server.vhosts.insert(
                name.into(),
                make_vhost_decl(
                    name,
                    Some(VhSsl {
                        key_file: key.clone(),
                        cert_file: cert,
                        cert_chain: false,
                        ca_cert_file: None,
                    }),
                ),
            );
            key
        };
        let mut server = base_server();
        let main_key = vh("main.example", &mut server);
        vh("pub.example", &mut server);
        server
            .vhosts
            .insert("plain".into(), make_vhost_decl("plain", None));
        let dflt = gen_cert(&["listener.example"]);
        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![
                VhostMap {
                    vhost: "main.example".into(),
                    domains: vec!["*".into(), "main.example".into()],
                },
                VhostMap {
                    vhost: "pub.example".into(),
                    domains: vec!["pub.example".into(), "www.alias.example".into()],
                },
                VhostMap {
                    vhost: "plain".into(),
                    domains: vec!["plain.example".into()],
                },
                // #940: a configured port is ignored, and a later vhost claiming an
                // already-mapped domain never adds its certificate for that name.
                VhostMap {
                    vhost: "pub.example".into(),
                    domains: vec!["port.example:8443".into()],
                },
                VhostMap {
                    vhost: "main.example".into(),
                    domains: vec!["pub.example".into()],
                },
            ],
            tls: Some(ListenerTls {
                key_file: write_tmp(&dir, "ols-listener-key.pem", &dflt.key_pem),
                cert_file: write_tmp(&dir, "ols-listener-cert.pem", &dflt.cert_pem),
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 0,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };
        let (_config, handle) = build_server_config_reloadable(&server, &listener).unwrap();
        let pick = |name: Option<&str>| {
            let generation = handle.0.load();
            generation
                .sni
                .select(name, P256_SCHEMES)
                .or_else(|| generation.default.clone())
                .unwrap()
        };
        let main = pick(Some("main.example"));
        let publ = pick(Some("pub.example"));
        let listener_ck = handle.0.load().default.clone().unwrap();
        assert!(main.cert != publ.cert && main.cert != listener_ck.cert);
        let check = |name: Option<&str>, want: &Arc<CertifiedKey>| {
            assert_eq!(pick(name).cert, want.cert, "{name:?}");
        };
        let check_all = |main: &Arc<CertifiedKey>| {
            check(Some("pub.example"), &publ);
            check(Some("www.pub.example"), &publ);
            check(Some("WWW.Pub.Example"), &publ);
            check(Some("www.alias.example"), &publ);
            // OLS mapDomainList strips the configured `www.` (#940), so the bare
            // `alias.example` maps to the same vhost as its configured www. form.
            check(Some("alias.example"), &publ);
            check(Some("port.example"), &publ);
            check(Some("unmapped.example"), main);
            check(Some("www.unmapped.example"), main);
            check(Some("www.main.example"), main);
            check(Some("sub.pub.example"), main);
            // A vhost without a certificate keeps the listener's, www. form too.
            check(Some("plain.example"), &listener_ck);
            check(Some("www.plain.example"), &listener_ck);
            check(None, &listener_ck);
        };
        check_all(&main);

        std::fs::remove_file(&main_key).unwrap();
        handle.reload(&server, &listener).expect("reload succeeds");
        check_all(&main);
    }

    /// Without a catch-all mapping, unmapped names keep the listener cert.
    #[test]
    fn sni_select_without_catch_all_falls_back_to_listener_cert() {
        let mut map = SniCertMap::new();
        let key = exact_scheme_cert(rustls::SignatureAlgorithm::ECDSA, P256_SCHEMES[0]);
        map.add("example.com", key.clone());
        assert!(Arc::ptr_eq(
            &map.select(Some("www.example.com"), P256_SCHEMES).unwrap(),
            &key
        ));
        assert!(map.select(Some("other.example"), P256_SCHEMES).is_none());
        assert!(map.select(Some("www."), P256_SCHEMES).is_none());
        assert!(map.select(None, P256_SCHEMES).is_none());
    }

    #[cfg(feature = "managed-certificates")]
    #[test]
    fn managed_catalog_keeps_independent_sites_and_publishes_all_listener_views() {
        ensure_provider();
        let catalog = ManagedCertificateCatalog::default();
        let a = exact_scheme_cert(rustls::SignatureAlgorithm::ECDSA, P256_SCHEMES[0]);
        let b = exact_scheme_cert(rustls::SignatureAlgorithm::ECDSA, P256_SCHEMES[0]);
        let make_set = |both: bool| {
            let mut map = SniCertMap::new();
            map.add("a.example", a.clone());
            if both {
                map.add("b.example", b.clone());
            }
            ManagedCertificateSet(Arc::new(map))
        };
        let mut tcp = SniCertMap::new();
        tcp.catalog = Some(ManagedCatalogBinding {
            catalog: catalog.clone(),
            listener: Arc::from("tcp"),
        });
        let mut quic = SniCertMap::new();
        quic.catalog = Some(ManagedCatalogBinding {
            catalog: catalog.clone(),
            listener: Arc::from("quic"),
        });
        let publish = |both| {
            catalog.publish(
                catalog
                    .prepare([
                        (Arc::from("tcp"), make_set(both)),
                        (Arc::from("quic"), make_set(both)),
                    ])
                    .unwrap(),
            )
        };
        publish(true);
        for view in [&tcp, &quic] {
            for (name, expected) in [("a.example", &a), ("b.example", &b)] {
                let ManagedResolve::Resolved(Some(key)) =
                    view.resolve_managed_name(Some(name), P256_SCHEMES)
                else {
                    panic!("expected a managed certificate for {name}");
                };
                assert!(Arc::ptr_eq(&key, expected));
            }
        }
        // Preparing a removal cannot change the live generation.
        let candidate = catalog
            .prepare([
                (Arc::from("tcp"), make_set(false)),
                (Arc::from("quic"), make_set(false)),
            ])
            .unwrap();
        assert!(
            tcp.resolve_managed_name(Some("b.example"), P256_SCHEMES)
                .is_some()
        );
        catalog.publish(candidate);
        for view in [&tcp, &quic] {
            assert!(
                view.resolve_managed_name(Some("a.example"), P256_SCHEMES)
                    .is_some()
            );
            assert!(
                view.resolve_managed_name(Some("b.example"), P256_SCHEMES)
                    .is_none()
            );
        }
        assert!(
            catalog
                .prepare([
                    (Arc::from("tcp"), make_set(false)),
                    (Arc::from("tcp"), make_set(true))
                ])
                .is_err()
        );
    }

    #[test]
    fn mismatched_key_pair_is_rejected() {
        ensure_provider();
        let dir = tmpdir();
        let a = gen_cert(&["a.example"]);
        let b = gen_cert(&["b.example"]);
        let a_cert = write_tmp(&dir, "mismatch-a-cert.pem", &a.cert_pem);
        let b_key = write_tmp(&dir, "mismatch-b-key.pem", &b.key_pem);
        let err = build_certified_key(&a_cert, None, &b_key)
            .err()
            .expect("a certificate with someone else's key must not load");
        assert!(err.to_string().contains("does not match"), "{err}");
        let a_key = write_tmp(&dir, "mismatch-a-key.pem", &a.key_pem);
        build_certified_key(&a_cert, None, &a_key).expect("a matching pair loads");
    }

    #[test]
    fn full_config_resolver_serves_uncovered_sni_and_default_fallback() {
        ensure_provider();
        let dir = tmpdir();

        // Listener default cert.
        let dflt = gen_cert(&["default.example.com"]);
        let d_cert = write_tmp(&dir, "fc-default-cert.pem", &dflt.cert_pem);
        let d_key = write_tmp(&dir, "fc-default-key.pem", &dflt.key_pem);

        // vhost cert that does NOT cover the mapped alias.
        let vh = gen_cert(&["publisher.example"]);
        let vh_cert = write_tmp(&dir, "fc-vh-cert.pem", &vh.cert_pem);
        let vh_key = write_tmp(&dir, "fc-vh-key.pem", &vh.key_pem);
        let vhssl = VhSsl {
            key_file: vh_key,
            cert_file: vh_cert,
            cert_chain: false,
            ca_cert_file: None,
        };

        let mut server = base_server();
        server.vhosts.insert(
            "publisher.example".into(),
            make_vhost_decl("publisher.example", Some(vhssl)),
        );

        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![VhostMap {
                vhost: "publisher.example".into(),
                domains: vec!["news.forum.example".into()],
            }],
            tls: Some(ListenerTls {
                key_file: d_key,
                cert_file: d_cert,
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 0,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };

        // Reconstruct the inner resolver the way build_server_config does, then
        // exercise the SniWithDefault wrapper directly (rustls ClientHello is
        // not publicly constructible, so we test resolve_name + default).
        let sni = build_sni_resolver(&server, &listener).expect("resolver");
        let default_ck = Arc::new(
            build_certified_key(
                &listener.tls.as_ref().unwrap().cert_file,
                None,
                &listener.tls.as_ref().unwrap().key_file,
            )
            .expect("default cert"),
        );
        let wrapper = SniWithDefault {
            sni,
            default: Some(default_ck.clone()),
            #[cfg(feature = "ocsp")]
            stapling: None,
        };

        // Mapped (but SAN-uncovered) name -> the vhost cert, not the default.
        let mapped = wrapper
            .sni
            .resolve_name(Some("news.forum.example"), P256_SCHEMES)
            .expect("mapped name resolves");
        assert!(
            !Arc::ptr_eq(&mapped, &default_ck),
            "mapped name must NOT fall back to the default cert"
        );

        // Unmapped / missing SNI -> default cert.
        assert!(
            wrapper
                .sni
                .resolve_name(Some("unmapped.example.com"), P256_SCHEMES)
                .is_none()
        );
        assert!(wrapper.sni.resolve_name(None, P256_SCHEMES).is_none());
        // And the full config still builds.
        let cfg = build_server_config(&server, &listener).expect("server config");
        assert_eq!(cfg.max_early_data_size, 0);
    }

    #[test]
    fn client_verify_3_uses_optional_verifier_not_no_client_auth() {
        // Regression (#11): clientVerify=3 (optional_no_ca) must take the OPTIONAL verifier path
        // (like 1/2), NOT fall through to no_client_auth(). The optional path REQUIRES a CACertFile,
        // so mode 3 without one now ERRORS (the old fall-through accepted it) and mode 3 WITH one
        // builds — proving rustls now requests + validates a presented client cert (the old bug
        // never requested one, then the app layer refused every external peer).
        ensure_provider();
        let dir = tmpdir();
        let dflt = gen_cert(&["default.example.com"]);
        let d_cert = write_tmp(&dir, "cv3-cert.pem", &dflt.cert_pem);
        let d_key = write_tmp(&dir, "cv3-key.pem", &dflt.key_pem);
        let ca = gen_cert(&["ca.example.com"]);
        let ca_file = write_tmp(&dir, "cv3-ca.pem", &ca.cert_pem);

        let mk = |client_verify: u8, ca: Option<PathBuf>| Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            vhost_map: vec![],
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            tls: Some(ListenerTls {
                key_file: d_key.clone(),
                cert_file: d_cert.clone(),
                cert_chain: false,
                ca_cert_file: ca,
                client_verify,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };
        let server = base_server();
        assert!(
            build_server_config(&server, &mk(3, Some(ca_file.clone()))).is_ok(),
            "mode 3 + CA builds"
        );
        assert!(
            build_server_config(&server, &mk(3, None)).is_err(),
            "mode 3 without a CA must error (optional path), not silently fall through to no_client_auth"
        );
        assert!(
            build_server_config(&server, &mk(0, None)).is_ok(),
            "mode 0 still builds with no CA"
        );
    }

    #[derive(Debug)]
    struct AlwaysOkVerifier;
    impl rustls::server::danger::ClientCertVerifier for AlwaysOkVerifier {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }
        fn verify_client_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![]
        }
    }

    #[test]
    fn depth_limited_verifier_rejects_overlong_chains() {
        // Regression (#12): verifyDepth is now enforced. With max_intermediates = 1, a presented
        // chain of 0 or 1 intermediate CAs is accepted (the inner verifier's verdict stands), but a
        // longer chain is rejected even though the inner verifier said OK — and the depth check can
        // only ever ADD a rejection, never accept what the inner verifier refused.
        use rustls::server::danger::ClientCertVerifier as _;
        let leaf = CertificateDer::from(vec![1u8, 2, 3, 4]);
        let root = CertificateDer::from(vec![9u8, 9, 9]);
        let v = DepthLimitedClientVerifier {
            inner: Arc::new(AlwaysOkVerifier),
            max_intermediates: 1,
            anchors: vec![root.clone()],
            chain_memo: ArcSwap::from_pointee(Vec::new()),
            chain_memo_write: parking_lot::Mutex::new(()),
            crl_configured: false,
        };
        let now = rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            1_700_000_000,
        ));
        assert!(
            v.verify_client_cert(&leaf, &[], now).is_ok(),
            "0 intermediates (prod shape) ok"
        );
        assert!(
            v.verify_client_cert(&leaf, std::slice::from_ref(&leaf), now)
                .is_ok(),
            "1 intermediate == depth ok"
        );
        assert!(
            v.verify_client_cert(&leaf, &[leaf.clone(), leaf.clone()], now)
                .is_err(),
            "2 intermediates exceeds verifyDepth 1 → rejected"
        );
        // #903: the client's copy of the trust anchor is not an intermediate.
        assert!(
            v.verify_client_cert(&leaf, &[leaf.clone(), root.clone()], now)
                .is_ok(),
            "leaf + intermediate + root is depth 1"
        );
    }

    #[test]
    fn prepared_listener_tls_shares_resolver_but_isolates_generation_sessions() {
        ensure_provider();
        let dir = tmpdir();
        let certificate = gen_cert(&["prepared.example.com"]);
        let listener = Listener {
            name: "TLS".into(),
            address: "127.0.0.1:8443".into(),
            secure: true,
            vhost_map: vec![],
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            tls: Some(ListenerTls {
                key_file: write_tmp(&dir, "key.pem", &certificate.key_pem),
                cert_file: write_tmp(&dir, "cert.pem", &certificate.cert_pem),
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 0,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };
        let server = base_server();
        let bundle = PreparedListenerTls::prepare(&server, &listener, false, true, true).unwrap();
        let quic = bundle.quic.as_ref().unwrap();
        let ktls = bundle
            .ktls
            .as_ref()
            .unwrap()
            .server_config_with_key_log(Arc::new(rustls::NoKeyLog))
            .unwrap();
        assert!(Arc::ptr_eq(&bundle.tcp.cert_resolver, &quic.cert_resolver));
        assert!(Arc::ptr_eq(&bundle.tcp.cert_resolver, &ktls.cert_resolver));
        assert!(Arc::ptr_eq(
            &bundle.tcp.session_storage,
            &ktls.session_storage
        ));
        assert!(!Arc::ptr_eq(
            &bundle.tcp.session_storage,
            &quic.session_storage
        ));
        assert_eq!(quic.alpn_protocols, vec![b"h3".to_vec()]);
        assert!(!bundle.tcp.enable_secret_extraction);
        assert!(!quic.enable_secret_extraction);
        assert!(ktls.enable_secret_extraction);
        assert_eq!(bundle.tcp.max_early_data_size, 0);
        assert_eq!(quic.max_early_data_size, 0);
        let next = PreparedListenerTls::prepare(&server, &listener, false, false, false).unwrap();
        assert!(next.quic.is_none() && next.ktls.is_none());
        assert!(!Arc::ptr_eq(
            &bundle.tcp.session_storage,
            &next.tcp.session_storage
        ));
        assert!(!Arc::ptr_eq(
            &bundle.tcp.cert_resolver,
            &next.tcp.cert_resolver
        ));
        let snapshot = bundle.certificates.0.load_full();
        std::fs::write(
            &listener.tls.as_ref().unwrap().cert_file,
            b"invalid certificate",
        )
        .unwrap();
        assert!(PreparedListenerTls::prepare(&server, &listener, false, true, true).is_err());
        assert!(Arc::ptr_eq(&snapshot, &bundle.certificates.0.load_full()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// (OPS9) Live cert reload: overwriting the cert file at the SAME path (the
    /// ACME-renewal case) and calling `CertReloadHandle::reload` swaps the new
    /// cert into the live resolver — observed through the handle's ArcSwap — while
    /// the rustls ServerConfig itself is untouched.
    #[test]
    fn cert_reload_swaps_in_renewed_cert() {
        ensure_provider();
        let dir = tmpdir();

        // Initial default cert (A).
        let a = gen_cert(&["default.example.com"]);
        let cert_path = write_tmp(&dir, "reload-cert.pem", &a.cert_pem);
        let key_path = write_tmp(&dir, "reload-key.pem", &a.key_pem);

        let server = base_server();
        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            vhost_map: vec![],
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            tls: Some(ListenerTls {
                key_file: key_path,
                cert_file: cert_path.clone(),
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 0,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };

        let (_cfg, handle) =
            build_server_config_reloadable(&server, &listener).expect("build reloadable config");

        let leaf_now = || {
            handle.0.load().default.as_ref().unwrap().cert[0]
                .as_ref()
                .to_vec()
        };
        let expect_a = load_cert_chain(&cert_path, None).expect("load A")[0]
            .as_ref()
            .to_vec();
        assert_eq!(leaf_now(), expect_a, "resolver initially presents cert A");
        let managed_a = Arc::new(
            build_certified_key(&cert_path, None, &listener.tls.as_ref().unwrap().key_file)
                .unwrap(),
        );
        handle
            .replace_managed(&["managed.example.com".to_owned()], managed_a)
            .unwrap();
        let wildcard_key = handle
            .1
            .load()
            .resolve_name(Some("managed.example.com"), P256_SCHEMES)
            .unwrap();
        let mut wildcard = SniCertMap::new();
        wildcard.add("*.example.com", wildcard_key);
        assert!(
            wildcard
                .resolve_managed_name(Some("one.example.com"), P256_SCHEMES)
                .is_some()
        );
        assert!(
            wildcard
                .resolve_managed_name(Some("two.one.example.com"), P256_SCHEMES)
                .is_none()
        );
        assert!(
            wildcard
                .resolve_managed_name(Some("example.com"), P256_SCHEMES)
                .is_none()
        );

        // Renew: overwrite the SAME paths with a fresh cert/key (B).
        let b = gen_cert(&["default.example.com"]);
        write_tmp(&dir, "reload-cert.pem", &b.cert_pem);
        write_tmp(&dir, "reload-key.pem", &b.key_pem);
        let expect_b = load_cert_chain(&cert_path, None).expect("load B")[0]
            .as_ref()
            .to_vec();
        assert_ne!(expect_a, expect_b, "test sanity: A and B differ");

        // No change until reload is invoked.
        assert_eq!(leaf_now(), expect_a, "cert must NOT change before reload()");

        // Reload re-reads the files and swaps the new cert into the live resolver.
        handle.reload(&server, &listener).expect("reload certs");
        assert_eq!(
            leaf_now(),
            expect_b,
            "resolver presents cert B after reload()"
        );
        assert_eq!(
            handle
                .1
                .load()
                .resolve_name(Some("managed.example.com"), P256_SCHEMES)
                .unwrap()
                .cert[0]
                .as_ref(),
            expect_a
        );
        let bootstrap =
            build_server_config_alpn_with_bootstrap(&server, &listener, vec![b"h2".to_vec()], true)
                .unwrap();
        assert!(
            bootstrap.1.0.load().default.is_none(),
            "bootstrap never substitutes an untrusted default identity"
        );
        let mut missing_ca = listener.clone();
        missing_ca.tls.as_mut().unwrap().client_verify = 1;
        assert!(
            build_server_config_alpn_with_bootstrap(
                &server,
                &missing_ca,
                vec![b"h2".to_vec()],
                true
            )
            .is_err(),
            "bootstrap cannot bypass client CA validation"
        );
    }

    #[test]
    fn build_server_config_no_client_auth() {
        ensure_provider();
        let dir = tmpdir();
        let c = gen_cert(&["default.example.com"]);
        let cert = write_tmp(&dir, "d-cert.pem", &c.cert_pem);
        let key = write_tmp(&dir, "d-key.pem", &c.key_pem);

        let server = base_server();
        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            vhost_map: vec![],
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            tls: Some(ListenerTls {
                key_file: key,
                cert_file: cert,
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 0,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };

        let cfg = build_server_config(&server, &listener).expect("server config");
        assert_eq!(
            cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(cfg.max_early_data_size, 0);
    }

    /// The HTTP/3 variant advertises only `h3` while sharing the TCP path's
    /// resolver/verifier wiring. This is the config quinn wraps for QUIC.
    #[test]
    fn build_server_config_alpn_h3_advertises_h3() {
        ensure_provider();
        let dir = tmpdir();
        let c = gen_cert(&["default.example.com"]);
        let cert = write_tmp(&dir, "h3-cert.pem", &c.cert_pem);
        let key = write_tmp(&dir, "h3-key.pem", &c.key_pem);

        let server = base_server();
        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            vhost_map: vec![],
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            tls: Some(ListenerTls {
                key_file: key,
                cert_file: cert,
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 0,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };

        let cfg = build_server_config_alpn(&server, &listener, vec![b"h3".to_vec()])
            .expect("h3 server config");
        assert_eq!(cfg.alpn_protocols, vec![b"h3".to_vec()]);
        assert_eq!(cfg.max_early_data_size, 0);
    }

    #[test]
    fn build_server_config_requires_ca_when_verify_required() {
        ensure_provider();
        let dir = tmpdir();
        let c = gen_cert(&["default.example.com"]);
        let cert = write_tmp(&dir, "d2-cert.pem", &c.cert_pem);
        let key = write_tmp(&dir, "d2-key.pem", &c.key_pem);

        let server = base_server();
        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            vhost_map: vec![],
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            tls: Some(ListenerTls {
                key_file: key,
                cert_file: cert,
                cert_chain: false,
                ca_cert_file: None, // missing on purpose
                client_verify: 2,   // require -> must fail closed (error)
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };

        let err = build_server_config(&server, &listener).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("CACertFile"),
            "expected CACertFile error, got: {msg}"
        );
    }

    #[test]
    fn optional_verifier_allows_missing_client_cert() {
        ensure_provider();
        let dir = tmpdir();
        let ca = gen_cert(&["ca.example.com"]);
        let ca_file = write_tmp(&dir, "ca.pem", &ca.cert_pem);

        let verifier = build_optional_client_verifier(&ca_file, None).expect("optional verifier");
        assert!(
            !verifier.client_auth_mandatory(),
            "optional verifier must allow connections with no client cert"
        );
    }

    /// Drive a real (in-memory) TLS handshake against the config returned by the
    /// given builder, with a client that trusts the server leaf and presents NO
    /// client certificate. Returns `Ok(())` if the handshake completes, `Err` with
    /// the server-side error otherwise. This is the ground truth for whether
    /// `clientVerify=2` fails closed at the handshake (mandatory) or completes and
    /// defers enforcement to the app layer (relaxed).
    fn handshake_without_client_cert(
        build: impl Fn(&ServerConfig, &Listener) -> Result<Arc<RustlsServerConfig>>,
    ) -> std::result::Result<(), rustls::Error> {
        use rustls::pki_types::ServerName;
        use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection};

        ensure_provider();
        let dir = tmpdir();
        let leaf = gen_cert(&["forum.example"]);
        let cert = write_tmp(&dir, "cert.pem", &leaf.cert_pem);
        let key = write_tmp(&dir, "key.pem", &leaf.key_pem);
        let ca = gen_cert(&["origin-pull-ca.example.com"]);
        let ca_file = write_tmp(&dir, "ca.pem", &ca.cert_pem);

        let server = base_server();
        let listener = Listener {
            name: "TLS".into(),
            address: "*:443".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![],
            tls: Some(ListenerTls {
                key_file: key,
                cert_file: cert,
                cert_chain: false,
                ca_cert_file: Some(ca_file),
                client_verify: 2,
                verify_depth: 1,
                enable_stapling: true,
                crl_file: None,
            }),
        };
        let server_cfg = build(&server, &listener).expect("server config");

        // Client trusts the server leaf and offers no client certificate.
        let mut roots = RootCertStore::empty();
        let leaf_der = CertificateDer::from_pem_slice(leaf.cert_pem.as_bytes()).unwrap();
        roots.add(leaf_der).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(crate::provider().unwrap())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let name = ServerName::try_from("forum.example").unwrap();
        let mut client = ClientConnection::new(Arc::new(client_cfg), name).unwrap();
        let mut srv = ServerConnection::new(server_cfg).unwrap();

        // Pump bytes between the two endpoints until the handshake settles.
        for _ in 0..16 {
            let mut c2s = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut c2s).unwrap();
            }
            if !c2s.is_empty() {
                let mut sl = &c2s[..];
                while !sl.is_empty() {
                    srv.read_tls(&mut sl).unwrap();
                }
                srv.process_new_packets()?; // server-side verdict (the thing under test)
            }
            let mut s2c = Vec::new();
            while srv.wants_write() {
                srv.write_tls(&mut s2c).unwrap();
            }
            if !s2c.is_empty() {
                let mut sl = &s2c[..];
                while !sl.is_empty() {
                    client.read_tls(&mut sl).unwrap();
                }
                let _ = client.process_new_packets();
            }
            if !client.is_handshaking() && !srv.is_handshaking() {
                break;
            }
        }
        if srv.is_handshaking() {
            return Err(rustls::Error::General("handshake did not complete".into()));
        }
        Ok(())
    }

    #[test]
    fn tcp_clientverify2_completes_handshake_without_client_cert() {
        // The TCP entry point relaxes clientVerify=2 to the optional verifier so a
        // loopback / internal caller with no Cloudflare cert can still reach the
        // origin (enforcement happens at the app layer afterwards).
        handshake_without_client_cert(build_server_config)
            .expect("relaxed TCP config must complete a no-client-cert handshake");
    }

    #[test]
    fn quic_clientverify2_completes_handshake_without_client_cert() {
        // Both TCP and QUIC use the optional verifier: the handshake completes without
        // a client cert, and the app layer (`h3_client_eligible`) refuses any
        // non-loopback peer that presented none. This test pins
        // that invariant — the handshake MUST succeed here; enforcement is post-handshake.
        handshake_without_client_cert(|cfg, l| {
            build_server_config_alpn(cfg, l, vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        })
        .expect("QUIC config with optional verifier must complete a no-client-cert handshake");
    }

    /// Both TCP and QUIC build the same optional verifier for `clientVerify=2`:
    /// neither path uses [`build_client_verifier`] (fail-closed at handshake).
    /// Pinning this prevents a future `relax_mtls=false` reintroduction from
    /// silently re-enabling handshake-layer rejection and breaking the loopback
    /// exemption without a test failure.
    #[test]
    fn clientverify2_uses_optional_verifier_not_mandatory() {
        ensure_provider();
        let dir = tmpdir();
        let c = gen_cert(&["default.example.com"]);
        let cert = write_tmp(&dir, "cv2-cert.pem", &c.cert_pem);
        let key = write_tmp(&dir, "cv2-key.pem", &c.key_pem);
        let ca = gen_cert(&["origin-pull-ca.example.com"]);
        let ca_file = write_tmp(&dir, "cv2-ca.pem", &ca.cert_pem);

        let server = base_server();
        let listener = Listener {
            name: "TLS".into(),
            address: "*:443".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![],
            tls: Some(ListenerTls {
                key_file: key.clone(),
                cert_file: cert.clone(),
                cert_chain: false,
                ca_cert_file: Some(ca_file.clone()),
                client_verify: 2,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };

        // Both entry points must produce an optional verifier: the verifier does
        // NOT make client auth mandatory — missing cert is allowed at the handshake.
        let tcp_cfg =
            build_server_config(&server, &listener).expect("TCP clientVerify=2 must build");
        let quic_cfg = build_server_config_alpn(&server, &listener, vec![b"h3".to_vec()])
            .expect("QUIC clientVerify=2 must build");

        // A rustls ServerConfig does not directly expose the verifier's mandatory
        // flag, but the handshake behaviour is already pinned by
        // `tcp_clientverify2_completes_handshake_without_client_cert` and
        // `quic_clientverify2_completes_handshake_without_client_cert`. Here we
        // verify the configs are structurally equivalent (same ALPN shape and
        // early-data guard) and both build without error — confirming neither
        // regressed to the fail-closed branch.
        assert_eq!(tcp_cfg.max_early_data_size, 0);
        assert_eq!(quic_cfg.max_early_data_size, 0);
        assert_eq!(
            tcp_cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(quic_cfg.alpn_protocols, vec![b"h3".to_vec()]);
    }

    #[test]
    fn build_full_config_with_required_mtls_and_sni() {
        ensure_provider();
        let dir = tmpdir();

        // Default listener cert.
        let dflt = gen_cert(&["default.example.com"]);
        let cert = write_tmp(&dir, "l-cert.pem", &dflt.cert_pem);
        let key = write_tmp(&dir, "l-key.pem", &dflt.key_pem);

        // Client-verify CA (Cloudflare origin-pull analogue).
        let ca = gen_cert(&["origin-pull-ca.example.com"]);
        let ca_file = write_tmp(&dir, "ca.pem", &ca.cert_pem);

        // One SNI vhost.
        let vh = gen_cert(&["sni.example.com"]);
        let vh_cert = write_tmp(&dir, "vh-cert.pem", &vh.cert_pem);
        let vh_key = write_tmp(&dir, "vh-key.pem", &vh.key_pem);
        let vhssl = VhSsl {
            key_file: vh_key,
            cert_file: vh_cert,
            cert_chain: false,
            ca_cert_file: None,
        };

        let mut server = base_server();
        server
            .vhosts
            .insert("vh1".into(), make_vhost_decl("vh1", Some(vhssl)));

        let listener = Listener {
            name: "TLS".into(),
            address: "*:8443".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![VhostMap {
                vhost: "vh1".into(),
                domains: vec!["sni.example.com".into()],
            }],
            tls: Some(ListenerTls {
                key_file: key,
                cert_file: cert,
                cert_chain: false,
                ca_cert_file: Some(ca_file),
                client_verify: 2,
                verify_depth: 1,
                enable_stapling: true,
                crl_file: None,
            }),
        };

        let cfg = build_server_config(&server, &listener).expect("full config");
        assert_eq!(cfg.max_early_data_size, 0);
        assert!(!cfg.alpn_protocols.is_empty());
        // It is shareable across transports.
        let _shared: Arc<RustlsServerConfig> = cfg;
    }

    /// Live-config smoke test: build configs straight from the running LiteSpeed
    /// install. Skipped automatically if the config (or its referenced cert
    /// files under /etc/letsencrypt, /etc/cloudflare) is absent.
    #[test]
    #[ignore = "reads /usr/local/lsws + /etc cert files; run explicitly"]
    fn live_lsws_tls_listener_builds() {
        ensure_provider();
        let root = "/usr/local/lsws";
        if !Path::new(root).join("conf/httpd_config.xml").exists() {
            eprintln!("skip: no live LSWS config");
            return;
        }
        let cfg = match hj_config::load(root) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("skip: could not load live config: {e}");
                return;
            }
        };
        let Some(tls_listener) = cfg.listeners.iter().find(|l| l.secure && l.tls.is_some()) else {
            eprintln!("skip: no TLS listener in live config");
            return;
        };
        let tls = tls_listener.tls.as_ref().unwrap();
        if !tls.cert_file.exists() || !tls.key_file.exists() {
            eprintln!("skip: listener cert/key not present on disk");
            return;
        }
        if tls.client_verify == 2 {
            match tls.ca_cert_file.as_deref() {
                Some(ca) if ca.exists() => {}
                _ => {
                    eprintln!("skip: required client-verify CA not present");
                    return;
                }
            }
        }
        let built = build_server_config(&cfg, tls_listener).expect("build live TLS config");
        assert_eq!(built.max_early_data_size, 0);
        assert_eq!(
            built.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    /// Live-config SNI audit (#820): for every mapped domain, its `www.` form and
    /// a set of unmapped names, compare the exact-or-listener selection (the
    /// pre-#820 resolver) with [`SniCertMap::select`]. A name whose old
    /// certificate covered it must keep that certificate.
    #[test]
    #[ignore = "reads /usr/local/lsws + /etc cert files; run explicitly"]
    fn live_sni_selection_keeps_every_covered_name() {
        ensure_provider();
        let root = "/usr/local/lsws";
        if !Path::new(root).join("conf/httpd_config.xml").exists() {
            eprintln!("skip: no live LSWS config");
            return;
        }
        let cfg = hj_config::load(root).expect("live config loads");
        let describe = |ck: &CertifiedKey| -> (String, Vec<String>) {
            let (_, cert) = x509_parser::parse_x509_certificate(ck.cert[0].as_ref()).unwrap();
            let cn = cert
                .subject()
                .iter_common_name()
                .next()
                .and_then(|c| c.as_str().ok())
                .unwrap_or("?")
                .to_string();
            let sans = cert
                .subject_alternative_name()
                .ok()
                .flatten()
                .map(|ext| {
                    ext.value
                        .general_names
                        .iter()
                        .filter_map(|n| match n {
                            x509_parser::extensions::GeneralName::DNSName(d) => {
                                Some(d.to_ascii_lowercase())
                            }
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            (cn, sans)
        };
        let covers = |sans: &[String], name: &str| {
            sans.iter().any(|san| {
                san == name
                    || san.strip_prefix("*.").is_some_and(|suffix| {
                        name.split_once('.').is_some_and(|(_, rest)| rest == suffix)
                    })
            })
        };
        let mut regressions = Vec::new();
        let mut checked = 0usize;
        for listener in cfg.listeners.iter().filter(|l| l.secure && l.tls.is_some()) {
            let generation = build_sni_with_default(&cfg, listener).expect("live SNI builds");
            let mut names: Vec<String> = vec![
                "windowsforum.com".into(),
                "moontimenow.com".into(),
                "thisdayinhistory.ai".into(),
                "windowsnews.ai".into(),
                "httpjet.net".into(),
                "mfara.com".into(),
                "news.windowsforum.com".into(),
                "admin.windowsforum.com".into(),
                "node.windowsforum.com".into(),
                "unmapped.example".into(),
            ];
            names.extend(cfg.vhosts.keys().cloned());
            for map in &listener.vhost_map {
                names.extend(map.domains.iter().map(|d| d.trim().to_ascii_lowercase()));
            }
            names.retain(|n| !n.is_empty() && n != "*");
            let bare: Vec<String> = names.clone();
            for n in bare {
                if let Some(rest) = n.strip_prefix("www.") {
                    names.push(rest.to_string());
                } else {
                    names.push(format!("www.{n}"));
                }
            }
            names.sort();
            names.dedup();
            println!(
                "listener {} (default cert {}):",
                listener.name,
                listener.tls.as_ref().unwrap().cert_file.display()
            );
            println!(
                "  {:<40} {:<32} {:<5} {:<32} {:<5} {:<13} changed",
                "name", "before", "ok", "after", "ok", "after-source"
            );
            for name in &names {
                let schemes = &[
                    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                    rustls::SignatureScheme::RSA_PSS_SHA256,
                    rustls::SignatureScheme::RSA_PKCS1_SHA256,
                ];
                let before = generation
                    .sni
                    .resolve_name(Some(name), schemes)
                    .or_else(|| generation.default.clone())
                    .unwrap();
                let after = generation
                    .sni
                    .select(Some(name), schemes)
                    .or_else(|| generation.default.clone())
                    .unwrap();
                let (b_cn, b_sans) = describe(&before);
                let (a_cn, a_sans) = describe(&after);
                let changed = before.cert != after.cert;
                let b_ok = covers(&b_sans, name);
                let a_ok = covers(&a_sans, name);
                let source = if generation.sni.resolve_name(Some(name), schemes).is_some() {
                    "exact"
                } else if generation.sni.default_names.contains(name.as_str()) {
                    "vhost-no-cert"
                } else if name.strip_prefix("www.").is_some_and(|bare| {
                    generation.sni.by_name.contains_key(bare)
                        || generation.sni.default_names.contains(bare)
                }) {
                    "www-retry"
                } else if !generation.sni.catch_all.is_empty() {
                    "catch-all"
                } else {
                    "listener"
                };
                println!(
                    "  {name:<40} {b_cn:<32} {b_ok:<5} {a_cn:<32} {a_ok:<5} {source:<13} {}",
                    if changed { "CHANGED" } else { "-" }
                );
                if changed && b_ok {
                    regressions.push(format!("{}: {name}", listener.name));
                }
                checked += 1;
            }
            let none_before = generation.default.clone().unwrap();
            let none_after = generation
                .sni
                .select(None, &[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                .or_else(|| generation.default.clone())
                .unwrap();
            assert_eq!(
                none_before.cert, none_after.cert,
                "no-SNI keeps the listener cert"
            );
        }
        assert!(checked > 0);
        assert!(
            regressions.is_empty(),
            "covered names changed: {regressions:?}"
        );
    }
}

#[cfg(test)]
mod resumption_tests {
    use super::*;
    use crate::tests::{base_server, ensure_provider, gen_cert, tmpdir, write_tmp};

    /// A repeat client certificate reuses the TlsParams built for it; a different leaf or
    /// cipher gets its own, and every value equals a fresh parse.
    #[test]
    fn repeat_client_cert_reuses_its_tls_params() {
        let der = |name: &str| {
            rcgen::generate_simple_self_signed(vec![name.to_string()])
                .expect("generate cert")
                .cert
                .der()
                .clone()
        };
        let (a, b) = (der("memo-a.example"), der("memo-b.example"));
        let cipher = "TEST_MEMO_CIPHER".to_string();
        let first = tls_params_from_parts("TLSv1.3", cipher.clone(), Some(&a));
        let again = tls_params_from_parts("TLSv1.3", cipher.clone(), Some(&a));
        assert!(
            std::ptr::eq(&*first, &*again),
            "repeat leaf reuses the memo"
        );
        let fresh = parse_client_cert(&a).expect("parse");
        let got = first.client_cert.as_ref().expect("client cert");
        assert_eq!(got.subject_dn, fresh.subject_dn);
        assert_eq!(got.serial_hex, fresh.serial_hex);
        assert_eq!(got.not_after, fresh.not_after);

        let other = tls_params_from_parts("TLSv1.3", cipher.clone(), Some(&b));
        assert!(!std::ptr::eq(&*first, &*other));
        assert_ne!(
            other.client_cert.as_ref().unwrap().serial_hex,
            got.serial_hex
        );
        let other_cipher = tls_params_from_parts("TLSv1.3", "TEST_MEMO_OTHER".into(), Some(&a));
        assert!(!std::ptr::eq(&*first, &*other_cipher));
        assert_eq!(other_cipher.cipher, "TEST_MEMO_OTHER");
        assert!(
            tls_params_from_parts("TLSv1.3", cipher, None)
                .client_cert
                .is_none()
        );
        let static_plain1 =
            tls_params_from_static_parts("TLSv1.3", "TLS13_AES_128_GCM_SHA256", None);
        let static_plain2 =
            tls_params_from_static_parts("TLSv1.3", "TLS13_AES_128_GCM_SHA256", None);
        assert!(std::ptr::eq(&*static_plain1, &*static_plain2));
        let static_cert1 =
            tls_params_from_static_parts("TLSv1.3", "TLS13_AES_128_GCM_SHA256", Some(&a));
        let static_cert2 =
            tls_params_from_static_parts("TLSv1.3", "TLS13_AES_128_GCM_SHA256", Some(&a));
        assert!(std::ptr::eq(&*static_cert1, &*static_cert2));
    }

    #[test]
    fn session_cache_shrinks_when_tickets_are_off() {
        use rustls::server::StoresServerSessions;
        let fill = |store: &Arc<dyn StoresServerSessions + Send + Sync>| {
            for i in 0..1000u32 {
                store.put(i.to_le_bytes().to_vec(), vec![0; 8]);
            }
            (0..1000u32)
                .filter(|i| store.get(&i.to_le_bytes()).is_some())
                .count()
        };
        assert!(fill(&session_storage_for(0)) <= TLS12_SESSION_CACHE_SIZE);
        assert_eq!(fill(&session_storage_for(2)), 1000);
    }

    /// (#301) The depth-limited verifier memoizes POSITIVE chain verdicts by
    /// exact DER bytes and verifier time: the second check in the same second
    /// skips webpki, while a rejected chain is re-verified every time (negatives
    /// never enter the memo).
    #[test]
    fn client_chain_memo_dedups_positive_verifications() {
        ensure_provider();
        use std::sync::atomic::{AtomicUsize, Ordering};

        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
        use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};

        #[derive(Debug)]
        struct CountingVerifier {
            inner: Arc<dyn ClientCertVerifier>,
            calls: AtomicUsize,
        }
        impl ClientCertVerifier for CountingVerifier {
            fn offer_client_auth(&self) -> bool {
                self.inner.offer_client_auth()
            }
            fn client_auth_mandatory(&self) -> bool {
                self.inner.client_auth_mandatory()
            }
            fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
                self.inner.root_hint_subjects()
            }
            fn verify_client_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                intermediates: &[CertificateDer<'_>],
                now: rustls::pki_types::UnixTime,
            ) -> Result<ClientCertVerified, rustls::Error> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.inner
                    .verify_client_cert(end_entity, intermediates, now)
            }
            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                self.inner.verify_tls12_signature(message, cert, dss)
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                self.inner.verify_tls13_signature(message, cert, dss)
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.inner.supported_verify_schemes()
            }
            fn requires_raw_public_keys(&self) -> bool {
                self.inner.requires_raw_public_keys()
            }
        }

        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca cert");

        let client_key = KeyPair::generate().expect("client key");
        let mut client_params =
            CertificateParams::new(vec!["client.test".to_string()]).expect("client params");
        client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client_cert = client_params
            .signed_by(&client_key, &ca)
            .expect("client cert");

        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).expect("add ca root");
        let webpki = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider().expect("provider"),
        )
        .build()
        .expect("webpki verifier");
        let counting = Arc::new(CountingVerifier {
            inner: webpki,
            calls: AtomicUsize::new(0),
        });
        let verifier = DepthLimitedClientVerifier::wrap(counting.clone(), 3, Vec::new(), false);

        let now = rustls::pki_types::UnixTime::now();
        let leaf = client_cert.der().clone();
        assert!(verifier.verify_client_cert(&leaf, &[], now).is_ok());
        assert!(verifier.verify_client_cert(&leaf, &[], now).is_ok());
        assert_eq!(
            counting.calls.load(Ordering::Relaxed),
            1,
            "second identical chain must be served from the memo"
        );

        let later = rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            now.as_secs() + 1,
        ));
        assert!(verifier.verify_client_cert(&leaf, &[], later).is_ok());
        assert_eq!(
            counting.calls.load(Ordering::Relaxed),
            1,
            "without a CRL, a later handshake inside the validity window reuses the verdict"
        );
        let with_crl = DepthLimitedClientVerifier::wrap(counting.clone(), 3, Vec::new(), true);
        assert!(with_crl.verify_client_cert(&leaf, &[], now).is_ok());
        assert!(with_crl.verify_client_cert(&leaf, &[], later).is_ok());
        assert_eq!(
            counting.calls.load(Ordering::Relaxed),
            3,
            "with a CRL, a different handshake time requires fresh verification"
        );
        let expired =
            rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(
                (x509_parser::parse_x509_certificate(leaf.as_ref())
                    .unwrap()
                    .1
                    .validity()
                    .not_after
                    .timestamp()
                    + 1) as u64,
            ));
        assert!(verifier.verify_client_cert(&leaf, &[], expired).is_err());
        let bad_key = KeyPair::generate().expect("bad key");
        let bad_params = CertificateParams::new(vec!["bad.test".to_string()]).expect("bad params");
        let bad_cert = bad_params.self_signed(&bad_key).expect("bad cert");
        let bad_leaf = bad_cert.der().clone();
        let before = counting.calls.load(Ordering::Relaxed);
        assert!(verifier.verify_client_cert(&bad_leaf, &[], now).is_err());
        assert!(verifier.verify_client_cert(&bad_leaf, &[], now).is_err());
        assert_eq!(
            counting.calls.load(Ordering::Relaxed) - before,
            2,
            "a rejected chain is re-verified every time (negatives never memoized)"
        );
    }

    #[test]
    fn client_auth_resumption_policy_is_disabled_in_all_modes() {
        assert!(listener_session_storage(0).can_cache());
        for mode in [1, 2, 3] {
            assert!(!listener_session_storage(mode).can_cache());
            assert_eq!(listener_session_tickets(mode), 0);
        }
    }

    // Client-auth listeners always revalidate the presented chain on reconnect.

    use rustls::{ClientConfig, ClientConnection, ServerConnection};

    struct ResumptionFixture {
        server_cfg: Arc<RustlsServerConfig>,
        client_cfg: Arc<ClientConfig>,
        name: rustls::pki_types::ServerName<'static>,
    }

    fn resumption_fixture(with_client_cert: bool) -> ResumptionFixture {
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
        use rustls::pki_types::ServerName;

        ensure_provider();
        let dir = tmpdir();
        let leaf = gen_cert(&["forum.example"]);
        let cert = write_tmp(&dir, "cert.pem", &leaf.cert_pem);
        let key = write_tmp(&dir, "key.pem", &leaf.key_pem);

        // A real CA + a client leaf it signed (clientAuth EKU): the server's
        // clientCertVerifier validates the presented chain against this CA.
        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca cert");
        let ca_file = write_tmp(&dir, "ca.pem", &ca.pem());

        let server = base_server();
        let listener = Listener {
            name: "TLS".into(),
            address: "*:443".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![],
            tls: Some(ListenerTls {
                key_file: key,
                cert_file: cert,
                cert_chain: false,
                ca_cert_file: Some(ca_file),
                client_verify: 2,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        };
        let server_cfg = build_server_config(&server, &listener).expect("server config");

        // The client trusts the server's self-signed leaf and — when the fixture is
        // built with a cert — presents the CA-signed client chain.
        let mut roots = RootCertStore::empty();
        let leaf_der = CertificateDer::from_pem_slice(leaf.cert_pem.as_bytes()).unwrap();
        roots.add(leaf_der).unwrap();
        let builder = ClientConfig::builder_with_provider(crate::provider().unwrap())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let client_cfg = if with_client_cert {
            let client_key = KeyPair::generate().expect("client key");
            let mut client_params =
                CertificateParams::new(vec!["client.test".to_string()]).expect("client params");
            client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            let client_cert = client_params
                .signed_by(&client_key, &ca)
                .expect("client cert");
            builder
                .with_client_auth_cert(
                    vec![client_cert.der().clone()],
                    PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
                )
                .expect("client auth")
        } else {
            builder.with_no_client_auth()
        };

        ResumptionFixture {
            server_cfg,
            client_cfg: Arc::new(client_cfg),
            name: ServerName::try_from("forum.example").unwrap(),
        }
    }

    /// Move bytes between the two endpoints, including the post-handshake
    /// NewSessionTicket flight (the client stores tickets only while processing
    /// server records). Bounded rounds; a settled pair no-ops.
    fn settle(client: &mut ClientConnection, server: &mut ServerConnection) {
        for _ in 0..24 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut sl = &buf[..];
                while !sl.is_empty() {
                    server.read_tls(&mut sl).unwrap();
                }
                server.process_new_packets().unwrap();
            }
            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut sl = &buf[..];
                while !sl.is_empty() {
                    client.read_tls(&mut sl).unwrap();
                }
                client.process_new_packets().unwrap();
            }
        }
    }

    #[test]
    fn async_receive_preserves_full_record_room_and_interrupted_prefix() {
        use std::io::{Read, Write};

        let fx = resumption_fixture(true);
        let mut srv = ServerConnection::new(fx.server_cfg).unwrap();
        let mut client = ClientConnection::new(fx.client_cfg, fx.name).unwrap();
        let (initial, limit) = srv.take_read_tls_buf().unwrap().unwrap();
        assert!(initial.is_empty());
        assert!(initial.capacity() >= limit);
        assert!(limit > 16 * 1024);
        srv.restore_read_tls_buf(initial);
        settle(&mut client, &mut srv);
        assert!(!srv.is_handshaking() && !client.is_handshaking());
        assert!(srv.peer_certificates().is_some_and(|c| !c.is_empty()));

        let mut payload = vec![0x59; 16 * 1024];
        for round in 0..2 {
            payload[0] = round;
            client.writer().write_all(&payload).unwrap();
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            assert!(wire.len() > payload.len());
            let (mut buf, max) = srv.take_read_tls_buf().unwrap().unwrap();
            assert!(buf.is_empty());
            assert_eq!(max, limit);
            if round == 0 {
                assert!(buf.capacity() >= limit);
                let first = 4096;
                buf.extend_from_slice(&wire[..first]);
                srv.commit_read_tls_buf(buf, first);
                assert_eq!(
                    srv.process_new_packets().unwrap().plaintext_bytes_to_read(),
                    0
                );
                let (pending, bound) = srv.take_read_tls_buf().unwrap().unwrap();
                assert_eq!(pending, wire[..first]);
                assert_eq!(bound, limit);
                assert!(pending.capacity() >= limit);
                // An interrupted receive returns exactly the same prefix.
                srv.restore_read_tls_buf(pending);
                buf = srv.take_read_tls_buf().unwrap().unwrap().0;
                assert_eq!(buf, wire[..first]);
            }
            assert!(buf.capacity().min(max) >= wire.len());
            let n = wire.len() - buf.len();
            buf.extend_from_slice(&wire[buf.len()..]);
            srv.commit_read_tls_buf(buf, n);
            srv.process_new_packets().unwrap();
            let mut got = vec![0; payload.len()];
            srv.reader().read_exact(&mut got).unwrap();
            assert_eq!(got, payload);
        }
    }

    #[test]
    fn clientverify2_requires_fresh_full_handshakes() {
        let fx = resumption_fixture(true);
        let name = fx.name.clone();

        // Connection 1: FULL handshake; cert presented, verified, session stored.
        let mut client = ClientConnection::new(fx.client_cfg.clone(), name.clone()).unwrap();
        let mut srv = ServerConnection::new(fx.server_cfg.clone()).unwrap();
        settle(&mut client, &mut srv);
        assert!(matches!(
            srv.handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        ));
        assert!(
            srv.peer_certificates().is_some_and(|c| !c.is_empty()),
            "full handshake verified the presented chain"
        );

        // Reconnect must be a full handshake with current verifier time.
        let mut client2 = ClientConnection::new(fx.client_cfg.clone(), name).unwrap();
        let mut srv2 = ServerConnection::new(fx.server_cfg.clone()).unwrap();
        settle(&mut client2, &mut srv2);
        assert_eq!(
            srv2.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "client-authenticated listeners must not resume"
        );
        assert!(
            srv2.peer_certificates().is_some_and(|c| !c.is_empty()),
            "the fresh handshake verifies the presented chain"
        );
    }

    #[test]
    fn clientverify2_uncertified_reconnect_has_no_chain() {
        let fx = resumption_fixture(false);
        let name = fx.name.clone();

        let mut client = ClientConnection::new(fx.client_cfg.clone(), name.clone()).unwrap();
        let mut srv = ServerConnection::new(fx.server_cfg.clone()).unwrap();
        settle(&mut client, &mut srv);
        assert!(matches!(
            srv.handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        ));
        assert!(srv.peer_certificates().is_none());

        // Optional client authentication still exposes no identity for an uncertified peer.
        let mut client2 = ClientConnection::new(fx.client_cfg.clone(), name).unwrap();
        let mut srv2 = ServerConnection::new(fx.server_cfg.clone()).unwrap();
        settle(&mut client2, &mut srv2);
        assert_eq!(srv2.handshake_kind(), Some(rustls::HandshakeKind::Full));
        assert!(
            srv2.peer_certificates().is_none(),
            "uncertified reconnect must not fabricate a client chain"
        );
    }

    #[test]
    fn sharded_session_cache_round_trips_across_shards() {
        use rustls::server::StoresServerSessions as _;
        let cache = ShardedSessionCache::new(1024);
        assert!(cache.can_cache());
        for first_byte in [0u8, 1, 63, 64, 127, 255] {
            let key = vec![first_byte, 0xaa, 0xbb];
            let val = vec![first_byte, 1, 2, 3];
            assert!(cache.put(key.clone(), val.clone()));
            assert_eq!(cache.get(&key), Some(val.clone()));
            assert_eq!(cache.take(&key), Some(val));
            assert_eq!(cache.get(&key), None);
        }
    }
}
