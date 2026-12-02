//! Pure listener topology planning under immutable operator launch policy.
use crate::uring::worker_group::TcpListenerId;
use hj_core::config::{Listener, ServerConfig};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum ListenerMode {
    Xml,
    Legacy,
}

impl ListenerMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Xml => "xml",
            Self::Legacy => "legacy",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TcpLaunchPolicy {
    pub(crate) mode: ListenerMode,
    pub(crate) http: SocketAddr,
    pub(crate) https: Option<SocketAddr>,
}

#[derive(Clone)]
pub(crate) struct UdsLaunchPolicy {
    pub(crate) path: PathBuf,
}

pub(crate) struct TcpTarget<'a> {
    pub(crate) identity: TcpListenerId,
    pub(crate) address: SocketAddr,
    pub(crate) listener: Option<&'a Listener>,
}

#[derive(Clone)]
pub(crate) struct UdsTarget {
    pub(crate) name: Arc<str>,
    pub(crate) path: PathBuf,
}

pub(crate) struct TcpPlan<'a> {
    pub(crate) targets: Vec<TcpTarget<'a>>,
    pub(crate) unix: Vec<UdsTarget>,
}

pub(crate) struct AcquiredTcpPlan {
    pub(crate) targets: HashMap<TcpListenerId, crate::uring::worker_group::PreparedTcpHandoff>,
    pub(crate) new_workers: HashMap<TcpListenerId, usize>,
    pub(crate) quic_new: HashSet<Arc<str>>,
    pub(crate) reload_quic_topology: bool,
}

pub(crate) struct AcquiredUdsTarget {
    pub(crate) target: UdsTarget,
    pub(crate) handoff: Option<crate::uring::worker_group::PreparedUdsHandoff>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TcpTransition {
    Handoff {
        source: TcpListenerId,
        target: TcpListenerId,
        address: SocketAddr,
    },
    Add {
        target: TcpListenerId,
        address: SocketAddr,
    },
    Remove {
        source: TcpListenerId,
        address: SocketAddr,
    },
}

impl TcpPlan<'_> {
    pub(crate) fn primary_http(&self) -> Option<&TcpTarget<'_>> {
        self.targets.iter().find(|target| !target.identity.tls)
    }

    pub(crate) fn primary_https(&self) -> Option<&TcpTarget<'_>> {
        self.targets.iter().find(|target| target.identity.tls)
    }

    pub(crate) fn fallback_name(&self) -> Arc<str> {
        self.primary_http()
            .or_else(|| self.targets.first())
            .map(|target| target.identity.name.clone())
            .or_else(|| self.unix.first().map(|target| target.name.clone()))
            .unwrap_or_else(|| Arc::from("Default"))
    }

    pub(crate) fn with_uds(mut self, extra: Option<&UdsLaunchPolicy>) -> anyhow::Result<Self> {
        if let Some(extra) = extra {
            if self.unix.iter().any(|target| target.path == extra.path) {
                anyhow::bail!("Unix listener {} is configured twice", extra.path.display());
            }
            self.unix.push(UdsTarget {
                name: self.fallback_name(),
                path: extra.path.clone(),
            });
        }
        if self.targets.is_empty() && self.unix.is_empty() {
            anyhow::bail!("no serving listeners are configured");
        }
        Ok(self)
    }

    pub(crate) fn transitions_from(&self, previous: &TcpPlan<'_>) -> Vec<TcpTransition> {
        let mut matched = HashSet::new();
        let mut changes = Vec::new();
        for old in &previous.targets {
            if let Some(new) = self
                .targets
                .iter()
                .find(|new| new.address == old.address && new.identity.tls == old.identity.tls)
            {
                matched.insert(new.identity.clone());
                changes.push(TcpTransition::Handoff {
                    source: old.identity.clone(),
                    target: new.identity.clone(),
                    address: new.address,
                });
            } else {
                changes.push(TcpTransition::Remove {
                    source: old.identity.clone(),
                    address: old.address,
                });
            }
        }
        for new in &self.targets {
            if !matched.contains(&new.identity) {
                changes.push(TcpTransition::Add {
                    target: new.identity.clone(),
                    address: new.address,
                });
            }
        }
        changes
    }
}

/// Shared by native and portable package validation and startup.
pub(crate) fn packaged_settings(root: &std::path::Path) -> anyhow::Result<TcpLaunchPolicy> {
    let path = root.join("listeners.env");
    // Native systemd can read its EnvironmentFile before dropping privileges.
    if let Ok(mode) = std::env::var("HTTPJET_LISTENER_MODE") {
        let https = std::env::var("HTTPJET_HTTPS_ADDR").unwrap_or_default();
        return packaged_policy(&path, &mode, &https);
    }
    let settings = match std::fs::read_to_string(&path) {
        Ok(settings) => settings,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(anyhow::anyhow!("{}: {error}", path.display())),
    };
    let mut mode = "legacy";
    let mut https = "";
    for line in settings.lines() {
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .or_else(|| {
                value
                    .strip_prefix('\'')
                    .and_then(|value| value.strip_suffix('\''))
            })
            .unwrap_or(value);
        match key.trim() {
            "HTTPJET_LISTENER_MODE" => mode = value,
            "HTTPJET_HTTPS_ADDR" => https = value,
            _ => {}
        }
    }
    packaged_policy(&path, mode, https)
}

fn packaged_policy(
    path: &std::path::Path,
    mode: &str,
    https: &str,
) -> anyhow::Result<TcpLaunchPolicy> {
    let mode = match mode {
        "legacy" => ListenerMode::Legacy,
        "xml" => ListenerMode::Xml,
        _ => anyhow::bail!(
            "{}: HTTPJET_LISTENER_MODE must be legacy or xml",
            path.display()
        ),
    };
    let https = if mode == ListenerMode::Legacy && !https.is_empty() {
        Some(
            https
                .parse()
                .map_err(|_| anyhow::anyhow!("{}: invalid HTTPJET_HTTPS_ADDR", path.display()))?,
        )
    } else {
        None
    };
    Ok(TcpLaunchPolicy {
        mode,
        http: SocketAddr::from(([0, 0, 0, 0], 80)),
        https,
    })
}

impl TcpLaunchPolicy {
    pub(crate) fn plan(self, config: &ServerConfig) -> anyhow::Result<TcpPlan<'_>> {
        let mut names = HashSet::new();
        for listener in &config.listeners {
            if listener.name.is_empty() || !names.insert(listener.name.as_str()) {
                anyhow::bail!(
                    "listener name {:?} is empty or declared more than once",
                    listener.name
                );
            }
        }
        let secure_listener = config
            .listeners
            .iter()
            .find(|listener| listener.secure && listener.uds_path.is_none());
        let mut targets = Vec::new();
        let mut unix = Vec::new();
        match self.mode {
            ListenerMode::Legacy => {
                let plain = config
                    .listeners
                    .iter()
                    .find(|listener| !listener.secure && listener.uds_path.is_none())
                    .or_else(|| {
                        config
                            .listeners
                            .iter()
                            .find(|listener| listener.uds_path.is_none())
                    });
                targets.push(tcp_target(plain, self.http, false));
                if let (Some(listener), Some(address)) = (secure_listener, self.https) {
                    targets.push(tcp_target(Some(listener), address, true));
                }
            }
            ListenerMode::Xml => {
                for listener in &config.listeners {
                    if let Some(path) = &listener.uds_path {
                        if listener.secure {
                            anyhow::bail!(
                                "listener {} requests unsupported TLS over Unix socket",
                                listener.name
                            );
                        }
                        if !Path::new(path).is_absolute() {
                            anyhow::bail!(
                                "listener {} Unix socket path must be absolute",
                                listener.name
                            );
                        }
                        if unix.iter().any(|target: &UdsTarget| target.path == *path) {
                            anyhow::bail!(
                                "listener {} duplicates Unix socket {}",
                                listener.name,
                                path.display()
                            );
                        }
                        unix.push(UdsTarget {
                            name: listener.name.clone().into(),
                            path: path.clone(),
                        });
                    } else {
                        let address = parse_address(&listener.address).map_err(|error| {
                            anyhow::anyhow!("listener {}: {error}", listener.name)
                        })?;
                        targets.push(tcp_target(Some(listener), address, listener.secure));
                    }
                }
            }
        }
        for (index, target) in targets.iter().enumerate() {
            if let Some(other) = targets[..index]
                .iter()
                .find(|other| addresses_overlap(other.address, target.address))
            {
                anyhow::bail!(
                    "listeners {} and {} have conflicting bind addresses {} and {}",
                    other.identity.name,
                    target.identity.name,
                    other.address,
                    target.address
                );
            }
        }
        Ok(TcpPlan { targets, unix })
    }
}

fn tcp_target(listener: Option<&Listener>, address: SocketAddr, tls: bool) -> TcpTarget<'_> {
    TcpTarget {
        identity: TcpListenerId {
            name: listener
                .map_or("Default", |listener| listener.name.as_str())
                .into(),
            tls,
        },
        address,
        listener,
    }
}

pub(crate) fn parse_address(address: &str) -> anyhow::Result<SocketAddr> {
    let address = address.trim();
    let expanded;
    let address = if let Some(port) = address.strip_prefix("*:") {
        expanded = format!("0.0.0.0:{port}");
        expanded.as_str()
    } else {
        address
    };
    address
        .parse()
        .map_err(|error| anyhow::anyhow!("invalid listener address {address:?}: {error}"))
}

pub(crate) fn addresses_overlap(first: SocketAddr, second: SocketAddr) -> bool {
    first.port() == second.port()
        && first.is_ipv4() == second.is_ipv4()
        && (first.ip() == second.ip()
            || first.ip().is_unspecified()
            || second.ip().is_unspecified())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(name: &str, address: &str, secure: bool) -> Listener {
        Listener {
            name: name.into(),
            address: address.into(),
            secure,
            vhost_map: Vec::new(),
            tls: None,
            uds_path: None,
            proxy_protocol: false,
            proxy_protocol_peers: Vec::new(),
        }
    }

    fn policy(mode: ListenerMode) -> TcpLaunchPolicy {
        TcpLaunchPolicy {
            mode,
            http: "127.0.0.1:18080".parse().unwrap(),
            https: Some("127.0.0.1:18443".parse().unwrap()),
        }
    }

    #[test]
    fn xml_serves_every_declared_address_and_legacy_preserves_cli_binds() {
        let config = ServerConfig {
            listeners: vec![
                listener("one", "127.0.0.1:18001", false),
                listener("two", "127.0.0.1:18002", false),
                listener("tls", "[::1]:18443", true),
            ],
            ..Default::default()
        };
        let xml = policy(ListenerMode::Xml).plan(&config).unwrap();
        assert_eq!(xml.targets.len(), 3);
        assert_eq!(xml.targets[1].address.port(), 18002);
        assert!(xml.primary_https().unwrap().address.is_ipv6());
        let legacy = policy(ListenerMode::Legacy).plan(&config).unwrap();
        assert_eq!(legacy.targets.len(), 2);
        assert_eq!(legacy.primary_http().unwrap().address.port(), 18080);
        assert_eq!(
            legacy.primary_https().unwrap().identity.name.as_ref(),
            "tls"
        );
    }

    #[test]
    fn rename_handoffs_are_distinct_from_topology_changes() {
        let config = ServerConfig {
            listeners: vec![listener("one", "127.0.0.1:18001", false)],
            ..Default::default()
        };
        let mut next = config.clone();
        next.listeners[0].name = "renamed".into();
        let launch = policy(ListenerMode::Xml);
        let old = launch.plan(&config).unwrap();
        let changes = launch.plan(&next).unwrap().transitions_from(&old);
        assert!(
            matches!(&changes[0], TcpTransition::Handoff { source, target, .. }
            if source.name.as_ref() == "one" && target.name.as_ref() == "renamed")
        );
        next.listeners[0].address = "127.0.0.1:18002".into();
        let changes = launch.plan(&next).unwrap().transitions_from(&old);
        assert!(
            changes
                .iter()
                .any(|change| matches!(change, TcpTransition::Remove { .. }))
        );
        assert!(
            changes
                .iter()
                .any(|change| matches!(change, TcpTransition::Add { .. }))
        );
    }

    #[test]
    fn tls_only_xml_does_not_create_an_unconfigured_plain_listener() {
        let config = ServerConfig {
            listeners: vec![listener("tls", "127.0.0.1:18443", true)],
            ..Default::default()
        };
        let xml = policy(ListenerMode::Xml).plan(&config).unwrap();
        assert!(xml.primary_http().is_none());
        assert_eq!(xml.targets.len(), 1);
        let legacy = policy(ListenerMode::Legacy).plan(&config).unwrap();
        assert_eq!(legacy.targets.len(), 2);
    }

    #[test]
    fn duplicate_names_and_overlapping_addresses_fail_before_acquisition() {
        let launch = policy(ListenerMode::Xml);
        let mut config = ServerConfig {
            listeners: vec![
                listener("one", "*:80", false),
                listener("two", "127.0.0.1:80", true),
            ],
            ..Default::default()
        };
        assert!(launch.plan(&config).is_err());
        config.listeners[1].address = "127.0.0.1:81".into();
        config.listeners[1].name = "one".into();
        assert!(launch.plan(&config).is_err());
    }
}

/// Certificate material prepared before worker ownership and acceptance begin.
pub(crate) struct ListenerTlsConfig {
    pub(crate) tcp: Option<Arc<rustls::ServerConfig>>,
    pub(crate) ktls: Option<Arc<hj_tls::KtlsConfigTemplate>>,
    pub(crate) quic: Option<Arc<rustls::ServerConfig>>,
    pub(crate) certificates: hj_tls::CertReloadHandle,
}

impl ListenerTlsConfig {
    pub(crate) fn prepare(
        config: &ServerConfig,
        listener: &Listener,
        bootstrap: bool,
        ktls: bool,
    ) -> anyhow::Result<Self> {
        let bundle = hj_tls::PreparedListenerTls::prepare(
            config,
            listener,
            bootstrap,
            config.quic_enable,
            ktls,
        )?;
        Ok(Self {
            tcp: Some(bundle.tcp),
            ktls: bundle.ktls.map(Arc::new),
            quic: bundle.quic,
            certificates: bundle.certificates,
        })
    }
}
