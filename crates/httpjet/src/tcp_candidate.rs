//! Candidate TCP worker acquisition. Publication belongs to the coordinator.
use crate::{
    listener_plan::{AcquiredTcpPlan, AcquiredUdsTarget, TcpPlan},
    serving_generation::ServingView,
    uring,
};
use std::sync::Arc;

/// Already-prepared TLS policy. Certificate-manager attachment must happen
/// before these configs are shared with candidate workers.
pub(crate) struct TcpTlsPolicy {
    candidate: Arc<crate::state::ServerState>,
    listener: crate::uring::worker_group::TcpListenerId,
    config: Arc<rustls::ServerConfig>,
    quic: Option<Arc<rustls::ServerConfig>>,
    client_auth: uring::ClientAuth,
    ktls: Option<Arc<hj_tls::KtlsConfigTemplate>>,
    certificates: hj_tls::CertReloadHandle,
    #[cfg(feature = "ocsp")]
    ocsp: Option<Arc<hj_tls::ocsp::Stapling>>,
    #[cfg(feature = "ocsp")]
    ocsp_policy: Option<crate::ocsp_runtime::OcspArgs>,
}

impl TcpTlsPolicy {
    pub(crate) fn prepare(
        candidate: Arc<crate::state::ServerState>,
        identity: crate::uring::worker_group::TcpListenerId,
        bootstrap: bool,
        ktls: bool,
    ) -> anyhow::Result<Self> {
        let mut matches = candidate
            .server
            .listeners
            .iter()
            .filter(|l| l.secure && l.name == identity.name.as_ref());
        let listener = matches
            .next()
            .ok_or_else(|| anyhow::anyhow!("candidate TLS listener is missing"))?;
        if !identity.tls || matches.next().is_some() {
            anyhow::bail!("candidate TLS listener identity is ambiguous");
        }
        let client_auth = uring::ClientAuth::for_listener(listener);
        let bundle = hj_tls::PreparedListenerTls::prepare(
            &candidate.server,
            listener,
            bootstrap,
            candidate.server.quic_enable,
            ktls,
        )?;
        Ok(Self {
            candidate,
            listener: identity,
            config: bundle.tcp,
            quic: bundle.quic,
            client_auth,
            ktls: bundle.ktls.map(Arc::new),
            certificates: bundle.certificates,
            #[cfg(feature = "ocsp")]
            ocsp: None,
            #[cfg(feature = "ocsp")]
            ocsp_policy: None,
        })
    }

    #[cfg(feature = "ocsp")]
    pub(crate) fn with_ocsp(
        mut self,
        args: &crate::ocsp_runtime::OcspArgs,
        http: std::net::SocketAddr,
        https: std::net::SocketAddr,
    ) -> anyhow::Result<Self> {
        let mut tcp = Some(self.config);
        let mut quic = self.quic;
        self.ocsp = crate::ocsp_runtime::prepare(
            args,
            http,
            Some(https),
            &mut tcp,
            &mut self.ktls,
            &mut quic,
            std::iter::once(self.certificates.clone()),
        )?;
        self.config = tcp.expect("OCSP preparation retains TCP config");
        self.quic = quic;
        self.ocsp_policy = Some(args.clone());
        Ok(self)
    }

    #[cfg(feature = "ocsp")]
    pub(crate) fn matches_ocsp(&self, expected: Option<&crate::ocsp_runtime::OcspArgs>) -> bool {
        match expected.filter(|p| p.enabled()) {
            Some(expected) => self.ocsp.is_some() && self.ocsp_policy.as_ref() == Some(expected),
            None => self.ocsp.is_none(),
        }
    }
}

/// Stage a complete listener generation without activating any new worker.
pub(crate) fn prepare(
    mut acquired: AcquiredTcpPlan,
    plan: TcpPlan<'_>,
    uds: Vec<AcquiredUdsTarget>,
    view: ServingView,
    tls: Vec<TcpTlsPolicy>,
    admission: uring::bridge::BridgeAdmission,
) -> anyhow::Result<crate::resource_generation::TransportResources> {
    let epoch = view.trust_epoch();
    let mut policies = std::collections::HashMap::new();
    for policy in tls {
        if !Arc::ptr_eq(&policy.candidate, &view.load_full())
            || policies.insert(policy.listener.clone(), policy).is_some()
        {
            anyhow::bail!("TLS policy belongs to a different candidate or duplicates a listener");
        }
    }
    if acquired.targets.len() + acquired.new_workers.len() != plan.targets.len()
        || policies.len()
            != plan
                .targets
                .iter()
                .filter(|target| target.identity.tls)
                .count()
        || uds.len() != plan.unix.len()
    {
        anyhow::bail!("candidate listener resources do not match the plan");
    }
    for target in &plan.targets {
        if acquired.targets.get(&target.identity).map_or_else(
            || {
                acquired
                    .new_workers
                    .get(&target.identity)
                    .is_none_or(|n| *n == 0)
            },
            |handoff| handoff.listeners.is_empty(),
        ) || target.identity.tls && !policies.contains_key(&target.identity)
        {
            anyhow::bail!(
                "candidate listener {} has no owned descriptors or TLS policy",
                target.identity.name
            );
        }
    }
    for unix in &uds {
        if !plan
            .unix
            .iter()
            .any(|target| target.path == unix.target.path && target.name == unix.target.name)
        {
            anyhow::bail!("candidate Unix listener differs from the plan");
        }
    }
    let mut quic_policies = Vec::new();
    let mut quic_additions = Vec::new();
    let quic_enabled = view.load_full().server.quic_enable;
    let mut groups = Vec::with_capacity(plan.targets.len() + uds.len());
    let mut certificates = Vec::new();
    #[cfg(feature = "ocsp")]
    let mut ocsp = Vec::new();
    for target in plan.targets {
        let (workers, listeners, predecessor) =
            if let Some(handoff) = acquired.targets.remove(&target.identity) {
                (
                    handoff.listeners.len(),
                    Some(handoff.listeners),
                    Some(handoff.predecessor),
                )
            } else {
                (acquired.new_workers[&target.identity], None, None)
            };
        let binding = uring::ListenerBinding {
            proxy_protocol: target
                .listener
                .is_some_and(|listener| listener.proxy_protocol),
        };
        let group = if target.identity.tls {
            let policy = policies
                .remove(&target.identity)
                .ok_or_else(|| anyhow::anyhow!("candidate TLS policy is missing"))?;
            anyhow::ensure!(
                policy.quic.is_some() == quic_enabled,
                "candidate QUIC policy does not match configured topology"
            );
            if let Some(quic) = policy.quic {
                let name = target.identity.name.clone();
                if acquired.quic_new.contains(&name) {
                    let (group, handle) = uring::spawn_uring_h3(
                        view.clone(),
                        name.clone(),
                        target.address,
                        workers,
                        quic,
                        policy.client_auth,
                        None,
                        admission.clone(),
                    )?;
                    quic_additions.push(crate::resource_generation::QuicResources::new(
                        name, group, handle, &epoch,
                    )?);
                } else {
                    quic_policies.push((
                        name,
                        uring::h3::PreparedQuicPolicy::prepare(
                            view.clone(),
                            quic,
                            policy.client_auth,
                        )?,
                    ));
                }
            }
            certificates.push((policy.listener.clone(), policy.certificates));
            #[cfg(feature = "ocsp")]
            if let Some(manager) = policy.ocsp.clone() {
                ocsp.push(manager);
            }
            uring::spawn_uring_https(
                view.clone(),
                target.identity.name,
                target.address,
                workers,
                policy.config,
                policy.client_auth,
                policy.ktls,
                listeners,
                admission.clone(),
                binding,
            )?
        } else {
            uring::spawn_uring_http(
                view.clone(),
                target.identity.name,
                target.address,
                workers,
                listeners,
                admission.clone(),
                binding,
            )?
        };
        if let Some(predecessor) = predecessor {
            group.follow_acceptors(predecessor)?;
        }
        groups.push(group);
    }
    for unix in uds {
        groups.push(uring::spawn_uring_uds(
            view.clone(),
            unix.target.name,
            unix.target.path,
            unix.handoff.map(uring::UdsListenerInput::Handoff),
            admission.clone(),
        )?);
    }
    let mut resources = crate::resource_generation::TransportResources::new(epoch, groups)?;
    resources.reload_quic_topology = acquired.reload_quic_topology;
    resources.quic_additions = quic_additions;
    for (identity, handle) in certificates {
        resources = resources.with_certificate(identity, handle)?;
    }
    for (name, policy) in quic_policies {
        resources = resources.with_quic_policy(name, policy)?;
    }
    #[cfg(feature = "ocsp")]
    for manager in ocsp {
        resources = resources.with_ocsp(manager, &view.load_full().shutdown)?;
    }
    Ok(resources)
}
