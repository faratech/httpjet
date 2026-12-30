//! Explicit managed certificate sets, coherent resolver publication and durable retirement.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, MutexGuard};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::acme_runtime::{AcmeArgs, Prepared as Worker, Routing};
use crate::listener_plan::{TcpLaunchPolicy, TcpPlan};
use hj_config::ServerConfig;

type Key = Arc<hj_acme::ValidatedCertificate>;
type Handles = Vec<(Arc<str>, hj_tls::CertReloadHandle)>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dns {
    webhook: String,
    zones: Vec<String>,
    #[serde(default)]
    token_file: Option<PathBuf>,
    #[serde(default)]
    test_root: Option<PathBuf>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    id: String,
    directory: String,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vhost: Option<String>,
    store: PathBuf,
    accept_terms: bool,
    tls_listeners: Vec<String>,
    #[serde(default)]
    http_listener: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redirect_https_to: Option<String>,
    #[serde(default)]
    dns: Option<Dns>,
    #[serde(default)]
    bootstrap: bool,
    #[serde(default)]
    test_mode: bool,
    #[serde(default)]
    test_ca_root: Option<PathBuf>,
    #[serde(default)]
    test_issuer_root: Option<PathBuf>,
    #[serde(default)]
    reconcile_order: Option<String>,
}

impl Site {
    fn args(&self) -> AcmeArgs {
        AcmeArgs {
            acme_directory: Some(self.directory.clone()),
            acme_domains: self.domains.clone(),
            acme_store: Some(self.store.clone()),
            acme_accept_terms: self.accept_terms,
            acme_bootstrap: self.bootstrap,
            acme_test_mode: self.test_mode,
            acme_test_ca_root: self.test_ca_root.clone(),
            acme_test_issuer_root: self.test_issuer_root.clone(),
            acme_reconcile_order: self.reconcile_order.clone(),
            acme_dns_webhook: self.dns.as_ref().map(|dns| dns.webhook.clone()),
            acme_dns_zones: self
                .dns
                .as_ref()
                .map(|dns| dns.zones.clone())
                .unwrap_or_default(),
            acme_dns_token_file: self.dns.as_ref().and_then(|dns| dns.token_file.clone()),
            acme_dns_test_root: self.dns.as_ref().and_then(|dns| dns.test_root.clone()),
            acme_sites: None,
            acme_vhosts: Vec::new(),
            acme_enroll_store: None,
        }
    }

    fn normalize(mut self) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !self.id.is_empty()
                && self.id.len() <= 128
                && self
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)),
            "invalid managed site id"
        );
        let directory = hj_acme::Directory::parse(&self.directory, self.test_mode)?;
        self.directory = directory.uri().to_string();
        let domains: Vec<_> = self.domains.iter().map(String::as_str).collect();
        let config = if self.dns.is_some() {
            hj_acme::AcmeConfig::new_dns01(
                directory,
                &domains,
                self.store.clone(),
                self.accept_terms,
            )?
        } else {
            hj_acme::AcmeConfig::new(directory, &domains, self.store.clone(), self.accept_terms)?
        };
        self.domains = config
            .domains()
            .iter()
            .map(|domain| domain.as_str().to_owned())
            .collect();
        self.tls_listeners.sort();
        self.tls_listeners.dedup();
        anyhow::ensure!(
            !self.tls_listeners.is_empty(),
            "managed site has no TLS listener binding"
        );
        if let Some(target) = &self.redirect_https_to {
            anyhow::ensure!(
                self.http_listener.is_some() && self.tls_listeners.contains(target),
                "redirect_https_to requires http_listener and a destination in tls_listeners"
            );
        }
        if let Some(dns) = &mut self.dns {
            dns.zones.sort();
            dns.zones.dedup();
            hj_acme::DnsScope::new(&dns.zones.iter().map(String::as_str).collect::<Vec<_>>())?;
        }
        Ok(self)
    }

    fn fingerprint(&self) -> anyhow::Result<String> {
        // Listener bindings, bootstrap permission and an order to recover can change without
        // replacing the account owner.
        Ok(serde_json::to_string(&(
            &self.directory,
            &self.domains,
            &self.store,
            self.accept_terms,
            &self.dns,
            self.test_mode,
            &self.test_ca_root,
            &self.test_issuer_root,
        ))?)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    state_store: PathBuf,
    sites: Vec<Site>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    profiles: Vec<Site>,
}

enum Source {
    Legacy(Site),
    Manifest(PathBuf),
    Named(Box<NamedEnrollment>),
}

struct NamedEnrollment {
    vhosts: Vec<String>,
    store: PathBuf,
    directory: String,
    test_mode: bool,
    test_ca_root: Option<PathBuf>,
    test_issuer_root: Option<PathBuf>,
}

impl NamedEnrollment {
    fn new(args: &AcmeArgs) -> anyhow::Result<Self> {
        anyhow::ensure!(
            args.acme_accept_terms,
            "managed enrollment requires explicit acceptance of the CA terms"
        );
        let mut vhosts = args.acme_vhosts.clone();
        vhosts.sort();
        anyhow::ensure!(
            !vhosts.is_empty()
                && vhosts.len() <= 100
                && vhosts.windows(2).all(|pair| pair[0] != pair[1]),
            "managed enrollment requires 1–100 distinct vhost names"
        );
        Ok(Self {
            vhosts,
            store: args
                .acme_enroll_store
                .clone()
                .unwrap_or_else(|| PathBuf::from("/var/lib/httpjet/acme-managed")),
            directory: args
                .acme_directory
                .clone()
                .unwrap_or_else(|| "https://acme-v02.api.letsencrypt.org/directory".into()),
            test_mode: args.acme_test_mode,
            test_ca_root: args.acme_test_ca_root.clone(),
            test_issuer_root: args.acme_test_issuer_root.clone(),
        })
    }

    fn sites(&self, server: &Arc<ServerConfig>, plan: &TcpPlan<'_>) -> anyhow::Result<Vec<Site>> {
        let router = hj_core::Router::build(server.clone());
        let mut sites = Vec::with_capacity(self.vhosts.len());
        for vhost in &self.vhosts {
            anyhow::ensure!(
                server
                    .vhosts
                    .get(vhost)
                    .and_then(|decl| decl.config.as_ref())
                    .is_some_and(|config| !config.disabled),
                "enrolled vhost {vhost:?} is missing or disabled"
            );
            let mut tls = plan.targets.iter().filter(|target| {
                target.identity.tls
                    && target.listener.is_some_and(|listener| {
                        listener.domain_routes().routes.iter().any(|route| {
                            route.vhost == *vhost && hj_acme::Domain::parse(&route.literal).is_ok()
                        })
                    })
            });
            let tls_name = tls.next().ok_or_else(|| anyhow::anyhow!(
                "enrolled vhost {vhost:?} has no active TLS listener with exact hostname mappings"
            ))?.identity.name.to_string();
            anyhow::ensure!(
                tls.next().is_none(),
                "enrolled vhost {vhost:?} has multiple TLS listeners; specify bindings in a managed site manifest"
            );

            let id = named_storage_key("vhost-", vhost.as_bytes());
            let spec = Site {
                store: self.store.join(&id),
                id,
                directory: self.directory.clone(),
                domains: Vec::new(),
                vhost: Some(vhost.clone()),
                accept_terms: true,
                tls_listeners: vec![tls_name.clone()],
                http_listener: None,
                redirect_https_to: None,
                dns: None,
                bootstrap: true,
                test_mode: self.test_mode,
                test_ca_root: self.test_ca_root.clone(),
                test_issuer_root: self.test_issuer_root.clone(),
                reconcile_order: None,
            };
            let mut spec = expand_vhosts(vec![spec], server)?
                .pop()
                .expect("one vhost")
                .normalize()?;
            let mut plain = plan.targets.iter().filter(|target| {
                !target.identity.tls
                    && (self.test_mode && target.address.ip().is_loopback()
                        || !self.test_mode && target.address.port() == 80)
                    && spec.domains.iter().all(|domain| {
                        router
                            .resolve_with_match(target.identity.name.as_ref(), Some(domain))
                            .is_some_and(|(route, kind)| {
                                kind.is_configured() && route.name == *vhost
                            })
                    })
            });
            spec.http_listener = Some(plain.next().ok_or_else(|| anyhow::anyhow!(
                "enrolled vhost {vhost:?} needs an HTTP-01 listener mapping all its names"
            ))?.identity.name.to_string());
            anyhow::ensure!(
                plain.next().is_none(),
                "enrolled vhost {vhost:?} has multiple HTTP-01 listeners; specify bindings in a managed site manifest"
            );
            spec.redirect_https_to = Some(tls_name);
            // A changed identifier set or issuer gets a new account profile.
            // Listener changes keep the same account and certificate store.
            let profile = serde_json::to_vec(&(
                vhost,
                &spec.directory,
                &spec.domains,
                spec.test_mode,
                &spec.test_ca_root,
                &spec.test_issuer_root,
            ))?;
            spec.store = self.store.join(named_storage_key("account-", &profile));
            sites.push(spec);
        }
        Ok(sites)
    }
}

/// Give the `VHOST=URL` of `--acme-reconcile-order` to the site of that enrolled vhost.
/// Only at boot: a later reload may open a new account, which has no order to recover.
fn reconcile_named(named: &NamedEnrollment, order: &str, sites: &mut [Site]) -> anyhow::Result<()> {
    let (vhost, url) = named
        .vhosts
        .iter()
        .find_map(|vhost| Some((vhost, order.strip_prefix(vhost)?.strip_prefix('=')?)))
        .ok_or_else(|| {
            anyhow::anyhow!("--acme-reconcile-order needs VHOST=URL, with an enrolled vhost")
        })?;
    let id = named_storage_key("vhost-", vhost.as_bytes());
    for site in sites.iter_mut().filter(|site| site.id == id) {
        site.reconcile_order = Some(url.to_owned());
    }
    Ok(())
}

fn named_storage_key(prefix: &str, input: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut key = String::with_capacity(prefix.len() + 64);
    key.push_str(prefix);
    for byte in Sha256::digest(input) {
        write!(key, "{byte:02x}").expect("writing to a String cannot fail");
    }
    key
}

fn provision_named_stores(source: &Source, specs: &BTreeMap<String, Site>) -> anyhow::Result<()> {
    if matches!(source, Source::Named(_)) {
        for site in specs.values() {
            // Existing accounts may already be locked by their active worker.
            // Slot::open validates the provisioned directory before using it.
            if let Err(error) = std::fs::symlink_metadata(&site.store) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    return Err(error.into());
                }
                hj_acme::PrivateStore::open_or_create_directory(&site.store)?;
            }
        }
    }
    Ok(())
}

fn read_manifest(path: &Path) -> anyhow::Result<Manifest> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    anyhow::ensure!(
        path.is_absolute(),
        "managed site manifest path must be absolute"
    );
    let file = std::fs::File::from(rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    anyhow::ensure!(
        metadata.is_file()
            && [0, uid].contains(&metadata.uid())
            && metadata.mode() & 0o022 == 0
            && metadata.nlink() == 1,
        "unsafe managed site manifest metadata"
    );
    let mut bytes = Vec::new();
    file.take((16 << 20) + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= 16 << 20,
        "managed site manifest exceeds 16 MiB"
    );
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        manifest.version == 1,
        "unsupported managed site manifest version"
    );
    Ok(manifest)
}

#[derive(Clone)]
struct Binding {
    listener: String,
    domain: String,
    vhost: String,
}

fn owner(server: &Arc<ServerConfig>, listener: &str, domain: &str) -> anyhow::Result<String> {
    if domain.starts_with("*.") {
        let configured = server
            .listeners
            .iter()
            .find(|entry| entry.name == listener)
            .ok_or_else(|| anyhow::anyhow!("managed TLS listener is missing"))?;
        let route = configured
            .domain_routes()
            .routes
            .into_iter()
            .find(|route| route.literal == domain)
            .ok_or_else(|| anyhow::anyhow!("managed wildcard has no explicit vhost mapping"))?;
        anyhow::ensure!(
            server
                .vhosts
                .get(&route.vhost)
                .is_some_and(|vhost| vhost.config.is_some()),
            "managed vhost did not load"
        );
        return Ok(route.vhost);
    }
    let router = hj_core::Router::build(server.clone());
    let (route, kind) = router
        .resolve_with_match(listener, Some(domain))
        .ok_or_else(|| anyhow::anyhow!("managed identifier has no vhost"))?;
    anyhow::ensure!(
        kind.is_configured(),
        "managed identifier requires an explicit exact or wildcard mapping"
    );
    Ok(route.name)
}

fn bindings(
    site: &Site,
    server: &Arc<ServerConfig>,
    plan: &TcpPlan<'_>,
) -> anyhow::Result<Vec<Binding>> {
    let mut bindings = Vec::new();
    let plain = if site.dns.is_none() || site.redirect_https_to.is_some() {
        let name = site.http_listener.as_deref().ok_or_else(|| {
            anyhow::anyhow!("HTTP-01 and managed HTTPS redirects require http_listener")
        })?;
        let target = plan
            .targets
            .iter()
            .find(|target| !target.identity.tls && target.identity.name.as_ref() == name)
            .ok_or_else(|| anyhow::anyhow!("managed HTTP listener is not active"))?;
        anyhow::ensure!(
            (!site.test_mode || target.address.ip().is_loopback())
                && (site.dns.is_some() || site.test_mode || target.address.port() == 80),
            "HTTP-01 requires public port 80 or explicit loopback test mode"
        );
        Some(target)
    } else {
        None
    };
    for name in &site.tls_listeners {
        let target = plan
            .targets
            .iter()
            .find(|target| target.identity.tls && target.identity.name.as_ref() == name)
            .ok_or_else(|| anyhow::anyhow!("managed TLS listener is not active"))?;
        anyhow::ensure!(
            !site.test_mode || target.address.ip().is_loopback(),
            "ACME test mode requires loopback serving"
        );
        for domain in &site.domains {
            let vhost = owner(server, name, domain)?;
            if let Some(plain) = plain {
                let plain_vhost = owner(server, plain.identity.name.as_ref(), domain)?;
                anyhow::ensure!(
                    plain_vhost == vhost,
                    "managed HTTP/TLS vhost mappings differ"
                );
                if !bindings.iter().any(|binding: &Binding| {
                    binding.listener == plain.identity.name.as_ref() && binding.domain == *domain
                }) {
                    bindings.push(Binding {
                        listener: plain.identity.name.to_string(),
                        domain: domain.clone(),
                        vhost: vhost.clone(),
                    });
                }
            }
            bindings.push(Binding {
                listener: name.clone(),
                domain: domain.clone(),
                vhost,
            });
        }
    }
    Ok(bindings)
}

pub(crate) struct Routes {
    entries: Vec<Arc<Routing>>,
    bindings: Vec<Binding>,
    redirects: HashMap<String, RedirectHosts>,
    targets: CertificateTargets,
}

#[derive(Default)]
struct RedirectHosts {
    exact: HashMap<String, RedirectHost>,
    wildcard: HashMap<String, RedirectHost>,
}

struct RedirectHost {
    vhost: String,
    rule: Arc<HttpsRedirect>,
}

struct HttpsRedirect {
    site: String,
    tls: String,
    port: u16,
}

impl Routes {
    pub(crate) fn validate_reload(&self, server: Arc<ServerConfig>) -> Result<(), String> {
        for binding in &self.bindings {
            if owner(&server, &binding.listener, &binding.domain)
                .map_err(|error| error.to_string())?
                != binding.vhost
            {
                return Err(
                    "managed certificate binding changed without a matching manifest reload".into(),
                );
            }
        }
        Ok(())
    }

    fn redirect_host(&self, listener: &str, host: &str) -> Option<&RedirectHost> {
        let hosts = self.redirects.get(listener)?;
        hosts.exact.get(host).or_else(|| {
            let (label, suffix) = host.split_once('.')?;
            if label.is_empty() {
                return None;
            }
            hosts.wildcard.get(suffix)
        })
    }

    pub(crate) fn may_redirect(
        &self,
        listener: &str,
        uri: &http::Uri,
        headers: &http::HeaderMap,
    ) -> bool {
        if !self.redirects.contains_key(listener) {
            return false;
        }
        let authority = headers
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .or_else(|| uri.authority().map(http::uri::Authority::as_str));
        authority.is_some_and(|authority| {
            let host = hj_core::host_without_port_cow(authority);
            self.redirect_host(listener, &host).is_some()
        })
    }

    pub(crate) fn https_location(
        &self,
        listener: &str,
        host: &str,
        vhost: &str,
        uri: &http::Uri,
        router: &hj_core::Router,
    ) -> Option<String> {
        if !self.redirects.contains_key(listener)
            || !uri.path().starts_with('/')
            || uri.path().starts_with("/.well-known/acme-challenge/")
        {
            return None;
        }
        let authority = host.parse::<http::uri::Authority>().ok()?;
        let host = authority.host();
        // The redirect cannot use userinfo, an unconfigured Host, or the port
        // the client supplied. A wildcard certificate covers one label only.
        if authority.as_str().contains('@') {
            return None;
        }
        let host = hj_acme::Domain::parse(host).ok()?;
        let host = host.as_str();
        let redirect = self.redirect_host(listener, host)?;
        if redirect.vhost != vhost {
            return None;
        }
        let rule = &redirect.rule;
        let (route, kind) = router.resolve_with_match(&rule.tls, Some(host))?;
        if !kind.is_configured() || route.name != vhost || route.config.disabled {
            return None;
        }
        let now = rustls::pki_types::UnixTime::now().as_secs();
        let state = self.targets.state.lock();
        let active = state.sites.get(&rule.site)?;
        if !active
            .redirect
            .as_ref()
            .is_some_and(|published| Arc::ptr_eq(published, rule))
            || !active.served().is_some_and(|(key, domains)| {
                key.expires_unix() > now
                    && (active.key.is_some() || domains.iter().any(|name| covers(name, host)))
            })
            || !state
                .handles
                .iter()
                .any(|(name, _)| name.as_ref() == rule.tls)
        {
            return None;
        }
        // An installed exact certificate wins in SNI even when expired.
        if !active.domains.iter().any(|domain| domain == host)
            && state.sites.values().any(|site| {
                site.listeners.contains(&rule.tls)
                    && site.served().is_some_and(|(key, domains)| {
                        key.expires_unix() <= now && domains.iter().any(|domain| domain == host)
                    })
            })
        {
            return None;
        }
        drop(state);
        let path = uri.path_and_query()?.as_str();
        Some(if rule.port == 443 {
            format!("https://{host}{path}")
        } else {
            format!("https://{host}:{}{path}", rule.port)
        })
    }

    pub(crate) fn response(
        &self,
        listener: &str,
        request: &hj_core::Request,
        tls: bool,
    ) -> Option<hj_core::Response> {
        if tls
            || !request
                .uri()
                .path()
                .starts_with("/.well-known/acme-challenge/")
        {
            return None;
        }
        let authority = request
            .headers()
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .or_else(|| {
                request
                    .uri()
                    .authority()
                    .map(|authority| authority.as_str())
            })?;
        let host = hj_core::host_without_port_cow(authority);
        self.entries
            .iter()
            .find(|entry| {
                !entry.dns01
                    && entry.listener == listener
                    && entry
                        .bindings
                        .iter()
                        .any(|(domain, _)| domain.eq_ignore_ascii_case(&host))
            })?
            .response(listener, request, tls)
    }
}

/// Whether a certificate issued for `name` (exact, or a wildcard for one label) is valid
/// for `host`, which may be a wildcard itself.
fn covers(name: &str, host: &str) -> bool {
    name == host
        || name.strip_prefix("*.").is_some_and(|suffix| {
            host.split_once('.')
                .is_some_and(|(label, parent)| label != "*" && parent == suffix)
        })
}

#[derive(Clone)]
struct TargetSite {
    lease: Arc<()>,
    store: PathBuf,
    domains: Vec<String>,
    listeners: Vec<String>,
    key: Option<Key>,
    /// Serves until `key` is installed for the first time.
    interim: Option<Interim>,
    redirect: Option<Arc<HttpsRedirect>>,
    defaultless: bool,
}

/// The certificate of an earlier account profile, for the names of the site it still
/// covers. A changed identifier set gets a new profile, and its first issuance can take
/// minutes or fail for days; a name both sets share must not lose its certificate then.
#[derive(Clone)]
struct Interim {
    key: Key,
    /// Names the certificate was issued for, and the store it came from.
    issued: Vec<String>,
    store: PathBuf,
    /// The site's names among them.
    domains: Vec<String>,
}

impl Interim {
    fn new(key: Key, issued: &[String], store: &Path, wanted: &[String]) -> Option<Self> {
        let now = rustls::pki_types::UnixTime::now().as_secs();
        let domains: Vec<_> = wanted
            .iter()
            .filter(|wanted| issued.iter().any(|name| covers(name, wanted)))
            .cloned()
            .collect();
        (!domains.is_empty() && key.expires_unix() > now).then(|| Self {
            key,
            issued: issued.to_vec(),
            store: store.to_path_buf(),
            domains,
        })
    }

    /// The one that covers most of the site's names, then the one valid longest.
    fn best(candidates: impl IntoIterator<Item = Self>) -> Option<Self> {
        candidates
            .into_iter()
            .max_by_key(|c| (c.domains.len(), c.key.expires_unix()))
    }
}

impl TargetSite {
    /// The certificate this site serves, and the names it serves it for.
    fn served(&self) -> Option<(&Key, &[String])> {
        match (&self.key, &self.interim) {
            (Some(key), _) => Some((key, &self.domains)),
            (None, Some(interim)) => Some((&interim.key, &interim.domains)),
            (None, None) => None,
        }
    }

    /// Whether it serves the certificate of the profile in `store` in place of its own first one.
    fn borrows(&self, store: &Path) -> bool {
        self.key.is_none() && self.interim.as_ref().is_some_and(|i| i.store == store)
    }

    /// This site's own certificate, or the one it borrows, for `names` of another profile.
    fn interim_for(&self, names: &[String]) -> Option<Interim> {
        let (key, issued, store) = match (&self.key, &self.interim) {
            (Some(key), _) => (key, &self.domains, &self.store),
            (None, Some(interim)) => (&interim.key, &interim.issued, &interim.store),
            (None, None) => return None,
        };
        Interim::new(key.clone(), issued, store, names)
    }
}

#[derive(Default)]
struct TargetState {
    handles: Handles,
    sites: BTreeMap<String, TargetSite>,
}

#[derive(Clone, Default)]
pub(crate) struct CertificateTargets {
    state: Arc<Mutex<TargetState>>,
    catalog: hj_tls::ManagedCertificateCatalog,
}

struct TargetCommit<'a> {
    target: &'a CertificateTargets,
    state: MutexGuard<'a, TargetState>,
    handles: Handles,
    sites: BTreeMap<String, TargetSite>,
    catalog: hj_tls::PreparedManagedCatalog,
}

impl CertificateTargets {
    fn prepare_locked<'a>(
        &'a self,
        state: MutexGuard<'a, TargetState>,
        sites: BTreeMap<String, TargetSite>,
        handles: Handles,
    ) -> anyhow::Result<TargetCommit<'a>> {
        let mut listeners = Vec::new();
        for (name, handle) in &handles {
            let certificates: Vec<_> = sites
                .values()
                .filter(|site| {
                    site.listeners
                        .iter()
                        .any(|listener| listener == name.as_ref())
                })
                .filter_map(|site| {
                    site.served()
                        .map(|(key, domains)| hj_tls::ManagedCertificate {
                            domains: domains.to_vec(),
                            key: key.certified_key(),
                        })
                })
                .collect();
            listeners.push((name.clone(), handle.prepare_managed_set(&certificates)?));
        }
        let catalog = self.catalog.prepare(listeners)?;
        Ok(TargetCommit {
            target: self,
            state,
            handles,
            sites,
            catalog,
        })
    }

    fn prepare<'a>(
        &'a self,
        mut sites: BTreeMap<String, TargetSite>,
        handles: Option<Handles>,
    ) -> anyhow::Result<TargetCommit<'a>> {
        let state = self.state.lock();
        let handles = handles.unwrap_or_else(|| state.handles.clone());
        for site in sites.values_mut() {
            if let Some(previous) = state
                .sites
                .values()
                .find(|previous| Arc::ptr_eq(&previous.lease, &site.lease))
            {
                site.key = previous.key.clone().or_else(|| site.key.clone());
            }
            if site.key.is_none() {
                site.interim = Interim::best(
                    state
                        .sites
                        .values()
                        .filter_map(|previous| previous.interim_for(&site.domains))
                        .chain(site.interim.take()),
                );
            }
        }
        self.prepare_locked(state, sites, handles)
    }

    pub(crate) fn replace(&self, handles: Handles) -> anyhow::Result<()> {
        let state = self.state.lock();
        let sites = state.sites.clone();
        self.prepare_locked(state, sites, handles)?.publish();
        Ok(())
    }

    fn install(&self, lease: &Arc<()>, key: Key) -> anyhow::Result<()> {
        let state = self.state.lock();
        let mut sites = state.sites.clone();
        let Some(site) = sites
            .values_mut()
            .find(|site| Arc::ptr_eq(&site.lease, lease))
        else {
            return Ok(());
        };
        site.key = Some(key.clone());
        site.interim = None;
        site.defaultless = true;
        let (issued, store) = (site.domains.clone(), site.store.clone());
        for borrower in sites.values_mut() {
            if borrower.borrows(&store) {
                borrower.interim = Interim::new(key.clone(), &issued, &store, &borrower.domains);
            }
        }
        let handles = state.handles.clone();
        self.prepare_locked(state, sites, handles)?.publish();
        Ok(())
    }

    /// Stop serving borrowed certificates that have expired: another one, managed or from
    /// a file, may cover their names.
    fn drop_expired(&self) -> anyhow::Result<()> {
        let now = rustls::pki_types::UnixTime::now().as_secs();
        let state = self.state.lock();
        let expired = |site: &TargetSite| {
            site.interim
                .as_ref()
                .is_some_and(|i| i.key.expires_unix() <= now)
        };
        if !state.sites.values().any(expired) {
            return Ok(());
        }
        let mut sites = state.sites.clone();
        for site in sites.values_mut().filter(|site| expired(site)) {
            site.interim = None;
        }
        let handles = state.handles.clone();
        self.prepare_locked(state, sites, handles)?.publish();
        Ok(())
    }

    /// Whether a site still serves the certificate of the profile in `store` in place of its
    /// own first one.
    fn borrows_from(&self, store: &Path) -> bool {
        self.state
            .lock()
            .sites
            .values()
            .any(|site| site.borrows(store))
    }

    pub(crate) fn same_owner(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }

    pub(crate) fn requires_tls(&self) -> bool {
        !self.state.lock().sites.is_empty()
    }
    pub(crate) fn bootstrap_for(&self, listener: &str) -> bool {
        self.state
            .lock()
            .sites
            .values()
            .any(|site| site.defaultless && site.listeners.iter().any(|name| name == listener))
    }
    #[cfg(test)]
    pub(crate) fn names(&self) -> Vec<Arc<str>> {
        self.state
            .lock()
            .handles
            .iter()
            .map(|(name, _)| name.clone())
            .collect()
    }
}

impl TargetCommit<'_> {
    fn publish(mut self) {
        for (name, handle) in &self.handles {
            handle.bind_managed_catalog(self.target.catalog.clone(), name.clone());
        }
        self.state.handles = self.handles;
        self.state.sites = self.sites;
        self.target.catalog.publish(self.catalog);
    }
}

struct WorkerState {
    prepared: Option<Worker>,
    task: Option<tokio::task::JoinHandle<()>>,
    retry_after: Option<Instant>,
}

struct Slot {
    spec: Site,
    fingerprint: String,
    lease: Arc<()>,
    challenges: hj_acme::ChallengeRegistry,
    history: Arc<AtomicBool>,
    cleaned: Arc<AtomicBool>,
    gate: CancellationToken,
    stop: CancellationToken,
    cleanup_only: bool,
    worker: Mutex<WorkerState>,
}

impl Slot {
    fn open(spec: &Site, cleanup_only: bool) -> anyhow::Result<Arc<Self>> {
        let worker = Worker::open(&spec.args())?;
        Ok(Arc::new(Self {
            spec: spec.clone(),
            fingerprint: spec.fingerprint()?,
            lease: Arc::new(()),
            challenges: worker.challenges(),
            history: Arc::new(AtomicBool::new(worker.has_installed())),
            cleaned: Arc::new(AtomicBool::new(false)),
            gate: CancellationToken::new(),
            stop: CancellationToken::new(),
            cleanup_only,
            worker: Mutex::new(WorkerState {
                prepared: Some(worker),
                task: None,
                retry_after: None,
            }),
        }))
    }

    /// The certificate this slot's store holds, while its worker has not started.
    fn installed(&self) -> Option<Key> {
        let worker = self.worker.lock();
        match worker.prepared.as_ref()?.installed() {
            Ok(key) => key,
            Err(error) => {
                tracing::warn!(site = %self.spec.id, %error, "stored managed certificate requires renewal");
                None
            }
        }
    }

    fn reusable(&self) -> bool {
        let worker = self.worker.lock();
        worker.prepared.is_some()
            || worker.task.as_ref().is_some_and(|task| !task.is_finished())
                && !self.stop.is_cancelled()
    }

    fn finished(&self) -> bool {
        self.worker
            .lock()
            .task
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }

    fn start(
        &self,
        runtime: &tokio::runtime::Handle,
        global: CancellationToken,
        targets: CertificateTargets,
        retiring: bool,
    ) {
        let mut state = self.worker.lock();
        let Some(worker) = state.prepared.take() else {
            return;
        };
        let gate = self.gate.clone();
        let stop = self.stop.clone();
        let lease = self.lease.clone();
        let cleaned = self.cleaned.clone();
        let history = self.history.clone();
        let cleanup_only = self.cleanup_only || retiring;
        let id = self.spec.id.clone();
        state.task = Some(runtime.spawn(async move {
            if cleanup_only {
                global.cancelled().await;
                gate.cancelled().await;
            } else {
                tokio::select! { biased; _ = stop.cancelled() => return, _ = global.cancelled() => {} }
                tokio::select! { biased; _ = stop.cancelled() => return, _ = gate.cancelled() => {} }
            }
            let result = if cleanup_only {
                worker.cleanup_only().await
            } else {
                worker.run(stop, move |key| { history.store(true, Ordering::Release); targets.install(&lease, key) }).await
            };
            if result.is_ok() { cleaned.store(true, Ordering::Release); }
            else if let Err(error) = result { tracing::error!(%error, "managed certificate worker stopped"); }
        }.instrument(tracing::info_span!("acme_site", site = %id))));
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = self.worker.get_mut().task.take() {
            task.abort();
        }
    }
}

struct Selected {
    sites: BTreeMap<String, Site>,
    slots: BTreeMap<String, Arc<Slot>>,
    routes: Arc<Routes>,
}

struct RegistryState {
    revision: u64,
    selected: Arc<Selected>,
    retired: Vec<Arc<Slot>>,
    runtime: Option<tokio::runtime::Handle>,
}

struct Registry {
    source: Source,
    state_store: Option<PathBuf>,
    journal: Option<Mutex<hj_acme::PrivateStore>>,
    launch: TcpLaunchPolicy,
    targets: CertificateTargets,
    state: Mutex<RegistryState>,
    active: CancellationToken,
}

#[derive(Clone)]
pub(crate) struct Control(Arc<Registry>);

pub(crate) struct Prepared {
    control: Control,
    pub(crate) routing: Arc<Routes>,
}

pub(crate) struct Update {
    control: Control,
    base: u64,
    selected: Arc<Selected>,
    target_sites: BTreeMap<String, TargetSite>,
    server: Arc<ServerConfig>,
}

pub(crate) struct Commit<'a> {
    registry: &'a Registry,
    state: MutexGuard<'a, RegistryState>,
    selected: Arc<Selected>,
    retired: Vec<Arc<Slot>>,
    next_revision: u64,
    targets: Option<TargetCommit<'a>>,
}

/// Expand only explicitly enrolled vhosts. Journal entries keep the resulting
/// identifiers, so retirement never depends on a vhost still being configured.
fn expand_vhosts(mut sites: Vec<Site>, server: &ServerConfig) -> anyhow::Result<Vec<Site>> {
    for site in &mut sites {
        let Some(vhost) = site.vhost.take() else {
            continue;
        };
        anyhow::ensure!(
            site.domains.is_empty(),
            "managed site {:?} must specify domains or vhost, not both",
            site.id
        );
        anyhow::ensure!(
            server
                .vhosts
                .get(&vhost)
                .and_then(|decl| decl.config.as_ref())
                .is_some_and(|config| !config.disabled),
            "managed site {:?} names a missing or disabled vhost {:?}",
            site.id,
            vhost
        );
        // Certify only exact names explicitly mapped to this vhost on every
        // selected TLS listener. Wildcards require explicit domains and DNS-01.
        let mut names: Option<std::collections::BTreeSet<String>> = None;
        for listener in &site.tls_listeners {
            let configured = server
                .listeners
                .iter()
                .find(|entry| entry.secure && entry.name == *listener)
                .ok_or_else(|| anyhow::anyhow!("managed TLS listener {:?} is missing", listener))?;
            let on_listener: std::collections::BTreeSet<_> = configured
                .domain_routes()
                .routes
                .into_iter()
                .filter(|route| {
                    route.vhost == vhost
                        && !route.literal.contains('*')
                        && route.literal.parse::<std::net::IpAddr>().is_err()
                })
                .map(|route| route.literal)
                .collect();
            if let Some(names) = &mut names {
                names.retain(|name| on_listener.contains(name));
            } else {
                names = Some(on_listener);
            }
        }
        site.domains = names.unwrap_or_default().into_iter().collect();
        anyhow::ensure!(
            !site.domains.is_empty(),
            "managed vhost {:?} has no common exact TLS hostname mappings",
            vhost
        );
    }
    Ok(sites)
}

fn normalized(sites: Vec<Site>) -> anyhow::Result<BTreeMap<String, Site>> {
    let mut selected = BTreeMap::new();
    let mut stores = HashSet::new();
    let mut domains = HashSet::new();
    for site in sites {
        let site = site.normalize()?;
        anyhow::ensure!(
            stores.insert(site.store.clone()),
            "two managed sites share an account store"
        );
        for listener in &site.tls_listeners {
            for domain in &site.domains {
                anyhow::ensure!(
                    domains.insert((listener.clone(), domain.clone())),
                    "two managed sites own the same listener identifier"
                );
            }
        }
        anyhow::ensure!(
            !selected.contains_key(&site.id),
            "duplicate managed site id"
        );
        selected.insert(site.id.clone(), site);
    }
    Ok(selected)
}

fn select(
    specs: BTreeMap<String, Site>,
    previous: Option<&Selected>,
    server: &Arc<ServerConfig>,
    plan: &TcpPlan<'_>,
    targets: &CertificateTargets,
    legacy: bool,
) -> anyhow::Result<(Arc<Selected>, BTreeMap<String, TargetSite>)> {
    let mut slots = BTreeMap::new();
    let mut entries = Vec::new();
    let mut all_bindings = Vec::new();
    let mut redirects = HashMap::<String, RedirectHosts>::new();
    let mut target_sites = BTreeMap::new();
    for (id, spec) in &specs {
        let site_bindings = bindings(spec, server, plan)?;
        let fingerprint = spec.fingerprint()?;
        let old = previous.and_then(|previous| {
            previous
                .slots
                .values()
                .find(|slot| slot.spec.store == spec.store)
        });
        if let Some(old) = old {
            anyhow::ensure!(
                old.fingerprint == fingerprint,
                "changing an active account profile requires a distinct private store or a restart"
            );
            anyhow::ensure!(
                spec.reconcile_order.is_none() || spec.reconcile_order == old.spec.reconcile_order,
                "an order is recovered at a restart, not a reload"
            );
        }
        let slot = match old.filter(|slot| slot.reusable()) {
            Some(slot) => slot.clone(),
            None => Slot::open(spec, false)?,
        };
        let key = slot.installed().or_else(|| {
            let state = targets.state.lock();
            let mut sites = state.sites.values();
            sites
                .find(|site| Arc::ptr_eq(&site.lease, &slot.lease))
                .and_then(|site| site.key.clone())
        });
        let history = slot.history.load(Ordering::Acquire);
        anyhow::ensure!(
            legacy || spec.bootstrap || history || key.is_some(),
            "first managed issuance requires explicit bootstrap permission"
        );
        let http_bindings = site_bindings
            .iter()
            .filter(|binding| spec.http_listener.as_deref() == Some(binding.listener.as_str()))
            .map(|binding| (binding.domain.clone(), binding.vhost.clone()))
            .collect();
        entries.push(Arc::new(Routing {
            registry: slot.challenges.clone(),
            listener: spec.http_listener.clone().unwrap_or_default(),
            bindings: http_bindings,
            dns01: spec.dns.is_some(),
        }));
        let redirect = if let Some(name) = &spec.redirect_https_to {
            let target = plan
                .targets
                .iter()
                .find(|target| target.identity.tls && target.identity.name.as_ref() == name)
                .ok_or_else(|| anyhow::anyhow!("managed HTTPS redirect target is not active"))?;
            anyhow::ensure!(
                target.address.port() != 0,
                "managed HTTPS redirect requires a fixed TLS port"
            );
            let rule = Arc::new(HttpsRedirect {
                site: id.clone(),
                tls: name.clone(),
                port: target.address.port(),
            });
            let hosts = redirects
                .entry(
                    spec.http_listener
                        .clone()
                        .expect("validated redirect source"),
                )
                .or_default();
            for binding in site_bindings
                .iter()
                .filter(|binding| binding.listener == *name)
            {
                let redirect = RedirectHost {
                    vhost: binding.vhost.clone(),
                    rule: rule.clone(),
                };
                if let Some(suffix) = binding.domain.strip_prefix("*.") {
                    hosts.wildcard.insert(suffix.to_owned(), redirect);
                } else {
                    hosts.exact.insert(binding.domain.clone(), redirect);
                }
            }
            Some(rule)
        } else {
            None
        };
        all_bindings.extend(site_bindings);
        target_sites.insert(
            id.clone(),
            TargetSite {
                lease: slot.lease.clone(),
                store: spec.store.clone(),
                domains: spec.domains.clone(),
                listeners: spec.tls_listeners.clone(),
                key,
                interim: None,
                redirect,
                defaultless: spec.bootstrap || !legacy && history,
            },
        );
        slots.insert(id.clone(), slot);
    }
    Ok((
        Arc::new(Selected {
            sites: specs,
            slots,
            routes: Arc::new(Routes {
                entries,
                bindings: all_bindings,
                redirects,
                targets: targets.clone(),
            }),
        }),
        target_sites,
    ))
}

fn write_journal(
    store: &Mutex<hj_acme::PrivateStore>,
    profiles: impl IntoIterator<Item = Site>,
) -> anyhow::Result<()> {
    let mut unique = BTreeMap::new();
    for mut site in profiles {
        // The journal owns ACME recovery only. Redirect policy is read from
        // the current manifest and need not change the journal format.
        site.redirect_https_to = None;
        site.reconcile_order = None;
        if let Some(previous) = unique.insert(site.store.clone(), site.clone()) {
            anyhow::ensure!(
                previous.fingerprint()? == site.fingerprint()?,
                "private store has conflicting lifecycle profiles"
            );
        }
    }
    store.lock().replace(&serde_json::to_vec(&Journal {
        version: 1,
        profiles: unique.into_values().collect(),
    })?)?;
    Ok(())
}

impl Prepared {
    pub(crate) fn open(
        args: &AcmeArgs,
        server: Arc<ServerConfig>,
        launch: TcpLaunchPolicy,
    ) -> anyhow::Result<Option<Self>> {
        if args.acme_sites.is_none() && args.acme_directory.is_none() && args.acme_vhosts.is_empty()
        {
            anyhow::ensure!(
                args.acme_reconcile_order.is_none(),
                "--acme-reconcile-order requires --acme-directory or --acme-vhosts"
            );
            return Ok(None);
        }
        let plan = launch.plan(&server)?;
        let (source, state_store, journal, specs) = if let Some(path) = &args.acme_sites {
            let manifest = read_manifest(path)?;
            let store = hj_acme::PrivateStore::open_directory(&manifest.state_store)?;
            (
                Source::Manifest(path.clone()),
                Some(manifest.state_store),
                Some(Mutex::new(store)),
                manifest.sites,
            )
        } else if !args.acme_vhosts.is_empty() {
            let named = NamedEnrollment::new(args)?;
            let mut sites = named.sites(&server, &plan)?;
            if let Some(order) = &args.acme_reconcile_order {
                reconcile_named(&named, order, &mut sites)?;
            }
            let state_store = named.store.clone();
            let store = hj_acme::PrivateStore::open_or_create_directory(&state_store)?;
            (
                Source::Named(Box::new(named)),
                Some(state_store),
                Some(Mutex::new(store)),
                sites,
            )
        } else if let Some(directory) = &args.acme_directory {
            let tls = plan
                .primary_https()
                .ok_or_else(|| anyhow::anyhow!("ACME requires an enabled TLS listener"))?;
            let plain = plan
                .primary_http()
                .map(|target| target.identity.name.to_string());
            let dns = args.acme_dns_webhook.as_ref().map(|webhook| Dns {
                webhook: webhook.clone(),
                zones: args.acme_dns_zones.clone(),
                token_file: args.acme_dns_token_file.clone(),
                test_root: args.acme_dns_test_root.clone(),
            });
            let site = Site {
                id: "legacy".into(),
                directory: directory.clone(),
                domains: args.acme_domains.clone(),
                vhost: None,
                store: args
                    .acme_store
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("ACME store is missing"))?,
                accept_terms: args.acme_accept_terms,
                tls_listeners: vec![tls.identity.name.to_string()],
                http_listener: plain,
                redirect_https_to: None,
                dns,
                bootstrap: args.acme_bootstrap,
                test_mode: args.acme_test_mode,
                test_ca_root: args.acme_test_ca_root.clone(),
                test_issuer_root: args.acme_test_issuer_root.clone(),
                reconcile_order: args.acme_reconcile_order.clone(),
            }
            .normalize()?;
            (Source::Legacy(site.clone()), None, None, vec![site])
        } else {
            return Ok(None);
        };
        let legacy = matches!(&source, Source::Legacy(_));
        let specs = normalized(expand_vhosts(specs, &server)?)?;
        anyhow::ensure!(
            !specs
                .values()
                .any(|site| Some(&site.store) == state_store.as_ref()),
            "registry and account stores must differ"
        );
        provision_named_stores(&source, &specs)?;
        let targets = CertificateTargets::default();
        let (selected, mut target_sites) = select(specs, None, &server, &plan, &targets, legacy)?;
        let mut retired: Vec<Arc<Slot>> = Vec::new();
        if let Some(journal) = &journal {
            if let Some(bytes) = journal.lock().read()? {
                let recorded: Journal = serde_json::from_slice(&bytes)?;
                anyhow::ensure!(
                    recorded.version == 1,
                    "unsupported managed registry journal version"
                );
                for profile in recorded.profiles {
                    let profile = profile.normalize()?;
                    if let Some(active) = selected
                        .sites
                        .values()
                        .find(|active| active.store == profile.store)
                    {
                        anyhow::ensure!(
                            active.fingerprint()? == profile.fingerprint()?,
                            "private store has conflicting recovery ownership"
                        );
                    } else {
                        retired.push(Slot::open(&profile, true)?);
                    }
                }
            }
            write_journal(
                journal,
                retired
                    .iter()
                    .map(|slot| slot.spec.clone())
                    .chain(selected.sites.values().cloned()),
            )?;
        }
        let earlier: Vec<_> = retired
            .iter()
            .filter_map(|slot| Some((slot.installed()?, &slot.spec)))
            .collect();
        for site in target_sites.values_mut() {
            site.interim = Interim::best(earlier.iter().filter_map(|(key, spec)| {
                Interim::new(key.clone(), &spec.domains, &spec.store, &site.domains)
            }));
        }
        targets.prepare(target_sites, None)?.publish();
        let routing = selected.routes.clone();
        let registry = Arc::new(Registry {
            source,
            state_store,
            journal,
            launch,
            targets,
            state: Mutex::new(RegistryState {
                revision: 0,
                selected,
                retired,
                runtime: None,
            }),
            active: CancellationToken::new(),
        });
        Ok(Some(Self {
            control: Control(registry),
            routing,
        }))
    }

    pub(crate) fn control(&self) -> Control {
        self.control.clone()
    }
    pub(crate) fn certificate_targets(&self) -> CertificateTargets {
        self.control.0.targets.clone()
    }
    pub(crate) fn attach_handles(&mut self, handles: Handles) -> anyhow::Result<()> {
        self.control.0.targets.replace(handles)
    }
    pub(crate) fn bootstrap_for(&self, listener: &str) -> bool {
        self.control.0.targets.bootstrap_for(listener)
    }

    pub(crate) async fn run(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let runtime = tokio::runtime::Handle::current();
        {
            let mut state = self.control.0.state.lock();
            state.runtime = Some(runtime.clone());
            for slot in state.selected.slots.values() {
                slot.start(
                    &runtime,
                    self.control.0.active.clone(),
                    self.control.0.targets.clone(),
                    false,
                );
                slot.gate.cancel();
            }
            for slot in &state.retired {
                slot.start(
                    &runtime,
                    self.control.0.active.clone(),
                    self.control.0.targets.clone(),
                    true,
                );
                slot.gate.cancel();
            }
        }
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! { _ = shutdown.cancelled() => break, _ = interval.tick() => {} }
            if let Err(error) = self.control.reap() {
                tracing::error!(%error, "managed retirement journal remains pending");
            }
        }
        let slots: Vec<_> = {
            let state = self.control.0.state.lock();
            state
                .selected
                .slots
                .values()
                .chain(state.retired.iter())
                .cloned()
                .collect()
        };
        for slot in &slots {
            slot.stop.cancel();
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(18);
        while slots.iter().any(|slot| !slot.finished()) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        for slot in &slots {
            if let Some(task) = slot.worker.lock().task.as_ref() {
                if !task.is_finished() {
                    task.abort();
                }
            }
        }
        self.control.reap()?;
        Ok(())
    }
}

impl Control {
    pub(crate) fn activate(&self) {
        self.0.active.cancel();
    }

    pub(crate) fn prepare_reload(&self, server: Arc<ServerConfig>) -> anyhow::Result<Update> {
        let (base, previous, retired, runtime) = {
            let state = self.0.state.lock();
            (
                state.revision,
                state.selected.clone(),
                state.retired.clone(),
                state.runtime.clone(),
            )
        };
        let plan = self.0.launch.plan(&server)?;
        let sites = match &self.0.source {
            Source::Legacy(site) => {
                previous
                    .routes
                    .validate_reload(server.clone())
                    .map_err(anyhow::Error::msg)?;
                vec![site.clone()]
            }
            Source::Named(named) => named.sites(&server, &plan)?,
            Source::Manifest(path) => {
                let manifest = read_manifest(path)?;
                anyhow::ensure!(
                    Some(&manifest.state_store) == self.0.state_store.as_ref(),
                    "managed registry store changes require restart"
                );
                manifest.sites
            }
        };
        let specs = normalized(expand_vhosts(sites, &server)?)?;
        anyhow::ensure!(
            !specs
                .values()
                .any(|site| Some(&site.store) == self.0.state_store.as_ref()),
            "registry and account stores must differ"
        );
        provision_named_stores(&self.0.source, &specs)?;
        let (selected, target_sites) = select(
            specs,
            Some(&previous),
            &server,
            &plan,
            &self.0.targets,
            matches!(&self.0.source, Source::Legacy(_)),
        )?;
        if let Some(journal) = &self.0.journal {
            write_journal(
                journal,
                retired
                    .iter()
                    .map(|slot| slot.spec.clone())
                    .chain(previous.sites.values().cloned())
                    .chain(selected.sites.values().cloned()),
            )?;
        }
        if let Some(runtime) = runtime {
            for slot in selected.slots.values() {
                slot.start(
                    &runtime,
                    self.0.active.clone(),
                    self.0.targets.clone(),
                    false,
                );
            }
        }
        Ok(Update {
            control: self.clone(),
            base,
            selected,
            target_sites,
            server,
        })
    }

    fn reap(&self) -> anyhow::Result<()> {
        self.0.targets.drop_expired()?;
        let mut state = self.0.state.lock();
        let mut retained = Vec::new();
        for slot in &state.retired {
            if slot.finished() && slot.cleaned.load(Ordering::Acquire) {
                // Its certificate still serves in place of a successor's first one: keep the
                // profile in the journal, so a restart finds it.
                if self.0.targets.borrows_from(&slot.spec.store) {
                    retained.push(slot.clone());
                }
                continue;
            }
            if slot.finished() {
                let mut worker = slot.worker.lock();
                if worker
                    .retry_after
                    .is_none_or(|retry| retry <= Instant::now())
                {
                    match Worker::open(&slot.spec.args()) {
                        Ok(prepared) => {
                            worker.prepared = Some(prepared);
                            worker.task.take();
                        }
                        Err(error) => {
                            tracing::warn!(site = %slot.spec.id, %error, "retired account cleanup will retry")
                        }
                    }
                    worker.retry_after = Some(Instant::now() + Duration::from_secs(30));
                }
            }
            if let Some(runtime) = &state.runtime {
                slot.start(runtime, self.0.active.clone(), self.0.targets.clone(), true);
                slot.gate.cancel();
            }
            retained.push(slot.clone());
        }
        if retained.len() != state.retired.len() {
            if let Some(journal) = &self.0.journal {
                write_journal(
                    journal,
                    retained
                        .iter()
                        .map(|slot| slot.spec.clone())
                        .chain(state.selected.sites.values().cloned()),
                )?;
            }
            state.retired = retained;
        }
        Ok(())
    }
}

impl Update {
    pub(crate) fn belongs_to(&self, targets: &CertificateTargets) -> bool {
        self.control.0.targets.same_owner(targets)
    }

    pub(crate) fn routing(&self) -> Arc<Routes> {
        self.selected.routes.clone()
    }

    pub(crate) fn prepare_commit<'a>(
        &'a self,
        server: &Arc<ServerConfig>,
        handles: Option<Handles>,
    ) -> anyhow::Result<Commit<'a>> {
        anyhow::ensure!(
            Arc::ptr_eq(server, &self.server),
            "managed update belongs to another application candidate"
        );
        let state = self.control.0.state.lock();
        anyhow::ensure!(
            state.revision == self.base,
            "managed site revision conflict"
        );
        let next_revision = state
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("managed revision exhausted"))?;
        let mut retired = state.retired.clone();
        for old in state.selected.slots.values() {
            let retained = self.selected.slots.values().any(|next| {
                Arc::ptr_eq(old, next)
                    || old.spec.store == next.spec.store && old.fingerprint == next.fingerprint
            });
            if !retained {
                retired.push(old.clone());
            }
        }
        if let Some(journal) = &self.control.0.journal {
            write_journal(
                journal,
                retired
                    .iter()
                    .map(|slot| slot.spec.clone())
                    .chain(state.selected.sites.values().cloned())
                    .chain(self.selected.sites.values().cloned()),
            )?;
        }
        let targets = self
            .control
            .0
            .targets
            .prepare(self.target_sites.clone(), handles)?;
        Ok(Commit {
            registry: &self.control.0,
            state,
            selected: self.selected.clone(),
            retired,
            next_revision,
            targets: Some(targets),
        })
    }
}

impl Commit<'_> {
    pub(crate) fn publish_catalog(&mut self) {
        if let Some(targets) = self.targets.take() {
            targets.publish();
        }
    }

    pub(crate) fn finish(mut self) {
        self.state.selected = self.selected;
        self.state.retired = self.retired;
        self.state.revision = self.next_revision;
        for slot in self.state.selected.slots.values() {
            slot.gate.cancel();
        }
        for slot in &self.state.retired {
            slot.stop.cancel();
            slot.gate.cancel();
        }
        let _ = self.registry;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(id: &str, domain: &str) -> Site {
        Site {
            id: id.into(),
            directory: "https://acme-staging-v02.api.letsencrypt.org/directory".into(),
            domains: vec![domain.into()],
            vhost: None,
            store: PathBuf::from(format!("/var/lib/httpjet/acme/{id}")),
            accept_terms: true,
            tls_listeners: vec!["TLS".into()],
            http_listener: Some("HTTP".into()),
            redirect_https_to: None,
            dns: None,
            bootstrap: true,
            test_mode: false,
            test_ca_root: None,
            test_issuer_root: None,
            reconcile_order: None,
        }
    }

    #[test]
    fn vhost_enrollment_uses_only_common_exact_mappings() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/litespeed");
        let mut server = hj_config::load(&root).unwrap();
        let mut tls = server.listeners[0].clone();
        tls.name = "TLS".into();
        tls.secure = true;
        tls.vhost_map[0].domains.push("*.example.test".into());
        let mut second = tls.clone();
        second.name = "second".into();
        second.vhost_map[0].domains = vec!["example.test".into(), "*".into()];
        server.listeners.extend([tls, second]);
        let mut enrolled = site("fixture", "explicit.test");
        enrolled.vhost = Some("example.test".into());
        enrolled.tls_listeners.push("second".into());
        assert!(expand_vhosts(vec![enrolled.clone()], &server).is_err());
        enrolled.domains.clear();
        let expanded = expand_vhosts(vec![enrolled.clone()], &server).unwrap();
        assert_eq!(expanded[0].domains, ["example.test"]);
        assert!(expanded[0].vhost.is_none());
        enrolled.vhost = Some("unmapped.test".into());
        assert!(expand_vhosts(vec![enrolled], &server).is_err());
    }

    /// #1494: a name added to an enrolled vhost starts a new account profile, and the valid
    /// certificate for the names it had was dropped until the first issuance succeeded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn an_added_hostname_keeps_the_certificate_of_the_others() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("hj-acme-interim-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = |names: &[&str]| {
            let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/litespeed");
            let mut server = hj_config::load(&examples).unwrap();
            server.listeners[0].vhost_map[0].domains =
                names.iter().map(|name| (*name).to_string()).collect();
            let mut tls = server.listeners[0].clone();
            tls.name = "TLS".into();
            tls.secure = true;
            tls.address = "127.0.0.1:8443".into();
            server.listeners.push(tls);
            Arc::new(server)
        };
        let launch = TcpLaunchPolicy {
            mode: crate::listener_plan::ListenerMode::Xml,
            http: "127.0.0.1:0".parse().unwrap(),
            https: None,
        };
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["example.test".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let issuer = root.join("issuer.pem");
        std::fs::write(&issuer, certificate.pem()).unwrap();
        // Nothing listens there: every issuance fails.
        let directory = "http://127.0.0.1:1/dir";
        let args = AcmeArgs {
            acme_directory: Some(directory.into()),
            acme_vhosts: vec!["example.test".into()],
            acme_enroll_store: Some(root.join("enrolled")),
            acme_accept_terms: true,
            acme_test_mode: true,
            acme_test_issuer_root: Some(issuer),
            ..Default::default()
        };
        let served = |targets: &CertificateTargets| {
            let state = targets.state.lock();
            assert_eq!(state.sites.len(), 1);
            let site = state.sites.values().next().unwrap();
            site.served().map(|(_, names)| names.to_vec())
        };

        let (one, two) = (
            config(&["example.test"]),
            config(&["example.test", "www.example.test"]),
        );
        let account = {
            let prepared = Prepared::open(&args, one.clone(), launch).unwrap().unwrap();
            assert_eq!(served(&prepared.certificate_targets()), None);
            let state = prepared.control.0.state.lock();
            state.selected.sites.values().next().unwrap().store.clone()
        };
        let mut manager = hj_acme::AcmeManager::open(
            hj_acme::AcmeConfig::new(
                hj_acme::Directory::parse(directory, true).unwrap(),
                &["example.test"],
                account.clone(),
                true,
            )
            .unwrap(),
            None,
        )
        .unwrap();
        let validator =
            hj_acme::CertificateValidator::new(Some(certificate.pem().as_bytes())).unwrap();
        let issued = hj_acme::IssuedCertificate {
            certificate_pem: certificate.pem(),
            private_key_pem: key.serialize_pem(),
        };
        manager.install(issued, &validator).unwrap();
        drop(manager);

        let prepared = Prepared::open(&args, one, launch).unwrap().unwrap();
        let (control, targets) = (prepared.control(), prepared.certificate_targets());
        let first = Some(vec!["example.test".to_owned()]);
        assert_eq!(served(&targets), first);
        let shutdown = CancellationToken::new();
        let running = tokio::spawn(prepared.run(shutdown.clone()));
        while control.0.state.lock().runtime.is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        control.activate();
        let update = control.prepare_reload(two.clone()).unwrap();
        let routes = update.routing();
        let mut commit = update.prepare_commit(&two, None).unwrap();
        commit.publish_catalog();
        commit.finish();
        assert_eq!(served(&targets), first, "after the reload");
        // The old profile's worker has ended: it leaves the journal only once the new
        // certificate is there.
        let retired = || control.0.state.lock().retired.clone();
        for _ in 0..200 {
            if retired().iter().all(|slot| slot.finished()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        control.reap().unwrap();
        assert_eq!(retired().len(), 1);
        assert_eq!(retired()[0].spec.store, account);
        shutdown.cancel();
        running.await.unwrap().unwrap();
        drop((update, routes, targets, control));

        let prepared = Prepared::open(&args, two, launch).unwrap().unwrap();
        let (control, targets) = (prepared.control(), prepared.certificate_targets());
        assert_eq!(served(&targets), first, "after a restart");
        let own = {
            let state = targets.state.lock();
            let site = state.sites.values().next().unwrap();
            (site.lease.clone(), site.served().unwrap().0.clone())
        };
        targets.install(&own.0, own.1).unwrap();
        let all = Some(vec!["example.test".to_owned(), "www.example.test".into()]);
        assert_eq!(served(&targets), all);
        assert!(!targets.borrows_from(&account));
        drop((prepared, control, targets));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// #1531: an enrolled vhost whose newOrder answer was lost had no way to be given the
    /// order's URL, and a site given one could not start again without it.
    #[test]
    fn an_enrolled_vhost_recovers_an_uncertain_order_once() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("hj-acme-recover-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/litespeed");
        let mut server = hj_config::load(&examples).unwrap();
        server.listeners[0].vhost_map[0].domains = vec!["example.test".into()];
        let mut tls = server.listeners[0].clone();
        tls.name = "TLS".into();
        tls.secure = true;
        tls.address = "127.0.0.1:8443".into();
        server.listeners.push(tls);
        let server = Arc::new(server);
        let launch = TcpLaunchPolicy {
            mode: crate::listener_plan::ListenerMode::Xml,
            http: "127.0.0.1:0".parse().unwrap(),
            https: None,
        };
        let args = |reconcile: Option<&str>| AcmeArgs {
            acme_directory: Some("http://127.0.0.1:1/dir".into()),
            acme_vhosts: vec!["example.test".into()],
            acme_enroll_store: Some(root.join("enrolled")),
            acme_accept_terms: true,
            acme_test_mode: true,
            acme_reconcile_order: reconcile.map(str::to_owned),
            ..Default::default()
        };
        let open =
            |reconcile: Option<&str>| Prepared::open(&args(reconcile), server.clone(), launch);
        // A process another test forks holds a store's lock until it executes its program.
        fn settled<T, E: std::fmt::Debug>(mut open: impl FnMut() -> Result<T, E>) -> T {
            for _ in 0..200 {
                if let Ok(opened) = open() {
                    return opened;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            open().unwrap()
        }
        let account = {
            let prepared = settled(|| open(None)).unwrap();
            let state = prepared.control.0.state.lock();
            state.selected.sites.values().next().unwrap().store.clone()
        };
        let order_url = || {
            let store = settled(|| hj_acme::PrivateStore::open_directory(&account));
            let state: serde_json::Value =
                serde_json::from_slice(&store.read().unwrap().unwrap()).unwrap();
            state["order"]["url"].as_str().map(str::to_owned)
        };
        {
            let mut store = settled(|| hj_acme::PrivateStore::open_directory(&account));
            let mut state: serde_json::Value =
                serde_json::from_slice(&store.read().unwrap().unwrap()).unwrap();
            state["order"] = serde_json::json!({"url": null, "private_key": "k", "csr": []});
            store.replace(&serde_json::to_vec(&state).unwrap()).unwrap();
        }
        let url = "http://127.0.0.1:1/order/1";
        for refused in [url, "other.test=http://127.0.0.1:1/order/1"] {
            assert!(
                open(Some(refused)).is_err(),
                "{refused}: names no enrolled vhost"
            );
        }
        assert_eq!(order_url(), None);
        // Given again before the order has completed, it changes nothing.
        let named = format!("example.test={url}");
        for _ in 0..2 {
            assert!(settled(|| open(Some(&named))).is_some());
            assert_eq!(order_url().as_deref(), Some(url));
        }
        assert!(settled(|| open(None)).is_some(), "and starts without it");
        std::fs::remove_dir_all(root).unwrap();
    }

    /// #1520: a site went on serving its copy of another profile's certificate after that
    /// one was renewed, and after the copy had expired.
    #[test]
    fn a_borrowed_certificate_is_renewed_and_expires_with_its_owner() {
        let issue = |names: &[String], valid: Duration| -> Key {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(names.to_vec()).unwrap();
            params.not_after = (std::time::SystemTime::now() + valid).into();
            let certificate = params.self_signed(&key).unwrap().pem();
            let config = hj_acme::AcmeConfig::new(
                hj_acme::Directory::parse("https://ca.test/dir", false).unwrap(),
                &names.iter().map(String::as_str).collect::<Vec<_>>(),
                "/tmp/not-opened".into(),
                true,
            )
            .unwrap();
            let issued = hj_acme::IssuedCertificate {
                certificate_pem: certificate.clone(),
                private_key_pem: key.serialize_pem(),
            };
            let validator =
                hj_acme::CertificateValidator::new(Some(certificate.as_bytes())).unwrap();
            Arc::new(validator.validate(&issued, &config).unwrap())
        };
        let site = |store: &str, names: &[&str]| TargetSite {
            lease: Arc::new(()),
            store: store.into(),
            domains: names.iter().map(|name| (*name).to_owned()).collect(),
            listeners: Vec::new(),
            key: None,
            interim: None,
            redirect: None,
            defaultless: false,
        };
        let mut owner = site("/owner", &["a.test", "www.a.test"]);
        let mut borrower = site("/borrower", &["www.a.test", "new.a.test"]);
        owner.key = Some(issue(&owner.domains, Duration::from_secs(3600)));
        borrower.interim = owner.interim_for(&borrower.domains);
        let targets = CertificateTargets::default();
        let install = |key: &Key| {
            targets.install(&owner.lease, key.clone()).unwrap();
            let state = targets.state.lock();
            let (served, names) = state.sites["borrower"].served().unwrap();
            assert_eq!(names, ["www.a.test"]);
            assert!(Arc::ptr_eq(served, key), "the old certificate is served");
        };
        targets.state.lock().sites = BTreeMap::from([
            ("owner".to_owned(), owner.clone()),
            ("borrower".to_owned(), borrower),
        ]);
        install(&issue(&owner.domains, Duration::from_secs(7200)));
        targets.drop_expired().unwrap();
        assert!(targets.borrows_from(Path::new("/owner")));

        install(&issue(&owner.domains, Duration::from_secs(2)));
        std::thread::sleep(Duration::from_secs(2));
        targets.drop_expired().unwrap();
        assert!(targets.state.lock().sites["borrower"].served().is_none());
        assert!(!targets.borrows_from(Path::new("/owner")));
    }

    #[test]
    fn a_certificate_covers_its_names_and_one_wildcard_label() {
        assert!(covers("a.test", "a.test"));
        assert!(covers("*.a.test", "www.a.test"));
        assert!(covers("*.a.test", "*.a.test"));
        for host in ["a.test", "b.www.a.test", "*.www.a.test", "www.b.test"] {
            assert!(!covers("*.a.test", host), "{host}");
        }
        assert!(!covers("www.a.test", "*.a.test"));
    }

    #[test]
    fn account_profiles_have_independent_identity_and_explicit_ownership() {
        let a = site("a", "a.example");
        let b = site("b", "b.example");
        assert_eq!(normalized(vec![a.clone(), b.clone()]).unwrap().len(), 2);
        let mut duplicate_id = b.clone();
        duplicate_id.id = a.id.clone();
        assert!(normalized(vec![a.clone(), duplicate_id]).is_err());
        let mut duplicate_store = b.clone();
        duplicate_store.store = a.store.clone();
        assert!(normalized(vec![a.clone(), duplicate_store]).is_err());
        let mut duplicate_domain = b.clone();
        duplicate_domain.domains = a.domains.clone();
        assert!(normalized(vec![a.clone(), duplicate_domain]).is_err());
        let mut rebound = a.clone();
        rebound.tls_listeners = vec!["other".into()];
        rebound.bootstrap = false;
        rebound.reconcile_order = Some("https://a.example/order/1".into());
        assert_eq!(a.fingerprint().unwrap(), rebound.fingerprint().unwrap());
        rebound.domains = b.domains;
        assert_ne!(a.fingerprint().unwrap(), rebound.fingerprint().unwrap());
    }

    #[test]
    fn redirect_destination_is_explicit_and_keeps_the_account_profile() {
        let original = site("a", "a.example");
        let mut redirect = original.clone();
        redirect.redirect_https_to = Some("other".into());
        assert!(redirect.clone().normalize().is_err());
        redirect.redirect_https_to = Some("TLS".into());
        assert!(redirect.clone().normalize().is_ok());
        assert_eq!(
            redirect.fingerprint().unwrap(),
            original.fingerprint().unwrap()
        );
        redirect.http_listener = None;
        assert!(redirect.normalize().is_err());
    }

    #[test]
    fn unknown_manifest_fields_cannot_silently_disable_protections() {
        assert!(
            serde_json::from_str::<Manifest>(
                r#"{"version":1,"state_store":"/state","sites":[],"automatic":true}"#
            )
            .is_err()
        );
        let mut invalid = site("../tenant", "tenant.example");
        assert!(invalid.clone().normalize().is_err());
        invalid.id = "tenant".into();
        invalid.tls_listeners.clear();
        assert!(invalid.normalize().is_err());
    }
}
