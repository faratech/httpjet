use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use hj_core::config::{Listener, MimeMap, ServerConfig, Tuning, VHostConfig, VHostDecl};

pub fn make_server(
    listeners: Vec<Listener>,
    vhosts: BTreeMap<String, VHostDecl>,
) -> Arc<ServerConfig> {
    Arc::new(ServerConfig {
        server_root: PathBuf::from("/tmp"),
        server_name: "test".into(),
        user: "nobody".into(),
        group: "nobody".into(),
        index_files: vec!["index.html".into()],
        tuning: Tuning::default(),
        quic_enable: false,
        use_ip_in_proxy_header: 0,
        expires: Default::default(),
        cache: Default::default(),
        security: Default::default(),
        suexec: Default::default(),
        ext_processors: vec![],
        php_config: None,
        listeners,
        vhosts,
        vhost_order: vec![],
        mime: MimeMap {
            by_suffix: BTreeMap::new(),
            default_type: None,
        },
        ..ServerConfig::default()
    })
}

pub fn make_vhost_decl(name: &str) -> VHostDecl {
    VHostDecl {
        name: name.into(),
        vh_root: PathBuf::from("/tmp"),
        config_file: PathBuf::from("/tmp/vhost.xml"),
        allow_symbol_link: None,
        restrained: false,
        enable_script: false,
        config: Some(Arc::new(VHostConfig::default())),
    }
}
