use hj_acl::AccessControl;
use hj_core::config::{AccessRule, Security};
use std::net::IpAddr;

pub fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Security with allow-ALL and a trusted CF range (173.245.48.0/20).
pub fn acl_with_cf_trusted() -> AccessControl {
    let rules = vec![
        AccessRule {
            spec: "ALL".into(),
            trusted: false,
            allow: true,
        },
        AccessRule {
            spec: "173.245.48.0/20".into(),
            trusted: true,
            allow: true,
        },
    ];
    AccessControl::from_security(&Security {
        follow_symlink: false,
        access_deny_dir: vec![],
        access_control: rules,
        cgi_cpu_limit_secs: None,
        ..Default::default()
    })
    .unwrap()
}
