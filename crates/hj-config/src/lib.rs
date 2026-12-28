//! httpjet configuration: object model + parser for LiteSpeed's XML config.
//!
//! Entry point: [`parse::load`] reads `conf/httpd_config.xml` under a server
//! root and every referenced vhost file, returning a normalized
//! [`model::ServerConfig`].

pub mod domain_map;
pub mod error;
pub mod model;
pub(crate) mod parse;
pub(crate) mod subst;
pub mod units;

pub use error::{ConfigError, Result};
pub use model::*;
pub use parse::{load, load_report, load_toml, parse_bundle};

/// Redacted failure for an in-memory configuration submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid configuration submission")]
pub struct BundleError;

/// Whether a domain uses a wildcard form outside the supported suffix and catch-all forms.
pub fn is_unsupported_wildcard_domain(domain: &str) -> bool {
    domain != "*"
        && !domain_map::is_suffix_wildcard(domain)
        && domain.bytes().any(|b| b == b'*' || b == b'?')
}

#[cfg(test)]
mod wildcard_domain_tests {
    use super::is_unsupported_wildcard_domain;
    #[test]
    fn classifies_wildcard_domains() {
        assert!(!is_unsupported_wildcard_domain("*")); // the supported catch-all
        assert!(!is_unsupported_wildcard_domain("example.com")); // plain exact domain
        assert!(!is_unsupported_wildcard_domain("news.forum.example"));
        assert!(!is_unsupported_wildcard_domain("*.example.com"));
        assert!(is_unsupported_wildcard_domain("a?b.example.com")); // single-char glob — unsupported
        assert!(is_unsupported_wildcard_domain("foo*.example.com"));
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;

    const LSWS_ROOT: &str = "/usr/local/lsws";

    fn live_config_available() -> bool {
        std::path::Path::new(LSWS_ROOT)
            .join("conf/httpd_config.xml")
            .exists()
    }

    #[test]
    fn parses_reference_server_config() {
        // Keep coverage on machines without a LiteSpeed installation and
        // on origins which map only explicit names or use different backends.
        let xml = r#"<httpServerConfig>
          <tuning><maxConnections>65000</maxConnections></tuning>
          <quic><quicEnable>1</quicEnable></quic>
          <security><accessControl><allow>192.0.2.0/24T</allow></accessControl></security>
          <extProcessorList>
            <extProcessor><name>php8</name><type>lsapi</type>
              <address>uds://run/example-php.sock</address><backlog>512</backlog>
            </extProcessor>
            <extProcessor><name>backend</name><type>proxy</type>
              <address>127.0.0.1:8002</address>
            </extProcessor>
          </extProcessorList>
          <phpConfig><backlog>4096</backlog><phpHandler><id>php</id>
            <command>/usr/local/bin/lsphp</command><suffixes>html</suffixes>
          </phpHandler></phpConfig>
          <virtualHostList><virtualHost><name>example.test</name>
            <vhRoot>$SERVER_ROOT/site</vhRoot><configFile>conf/example.xml</configFile>
          </virtualHost></virtualHostList>
          <listenerList>
            <listener><name>Default</name><address>127.0.0.1:80</address></listener>
            <listener><name>TLS</name><address>127.0.0.1:443</address><secure>1</secure>
              <certFile>conf/site.crt</certFile><keyFile>conf/site.key</keyFile>
              <clientVerify>2</clientVerify><CACertFile>conf/cloudflare.crt</CACertFile>
              <vhostMapList><vhostMap><vhost>example.test</vhost><domain>*</domain></vhostMap></vhostMapList>
            </listener>
          </listenerList>
        </httpServerConfig>"#;
        let vhosts = std::collections::BTreeMap::from([(
            "example.test".into(),
            "<virtualHostConfig><docRoot>$VH_ROOT/public</docRoot></virtualHostConfig>".into(),
        )]);
        let parse =
            |text: &str| parse_bundle(std::path::Path::new("/example"), text, &vhosts, "").unwrap();
        let cfg = parse(xml);
        let no_backlog = parse(&xml.replace("<backlog>4096</backlog>", ""));
        assert_eq!(no_backlog.php_config.unwrap().backlog, 1024);

        // Listeners: Default (:80) and TLS (:443, mTLS).
        assert!(
            cfg.listeners
                .iter()
                .any(|l| l.address.ends_with(":80") && !l.secure)
        );
        let tls = cfg
            .listeners
            .iter()
            .find(|l| l.secure)
            .expect("TLS listener present");
        let tls_cfg = tls.tls.as_ref().expect("TLS listener has tls config");
        // clientVerify=2 (mandatory mTLS) + Cloudflare CA.
        assert_eq!(tls_cfg.client_verify, 2, "mandatory mTLS expected");
        assert!(
            tls_cfg
                .ca_cert_file
                .as_ref()
                .map(|p| p.to_string_lossy().contains("cloudflare"))
                .unwrap_or(false),
            "Cloudflare origin-pull CA expected as client verifier"
        );

        // A wildcard default vhost is present.
        let default_map = tls
            .vhost_map
            .iter()
            .find(|m| m.domains.iter().any(|d| d == "*"));
        assert!(default_map.is_some(), "wildcard default vhost map expected");

        // php8 lsapi ext processor over UDS, plus proxy backends.
        let php = cfg
            .ext_processors
            .iter()
            .find(|e| e.kind == ExtKind::Lsapi)
            .expect("lsapi ext processor");
        assert!(matches!(php.address, ExtAddress::Uds(_)), "php8 over UDS");
        assert!(
            cfg.ext_processors.iter().any(|e| e.kind == ExtKind::Proxy
                && matches!(&e.address, ExtAddress::Tcp(sa) if sa.port() == 8002)),
            "proxy backend on :8002 expected"
        );

        // PHP handler maps both php AND html (the static-server trap).
        let php_cfg = cfg.php_config.as_ref().expect("phpConfig present");
        // The PHP setting is independent of an external processor's backlog.
        assert_eq!(php_cfg.backlog, 4096);
        assert!(
            php_cfg.suffixes.iter().any(|s| s == "html"),
            ".html handled as PHP"
        );
        assert!(
            php_cfg.suffixes.contains(&php_cfg.handler_id),
            "the phpHandler id is a handled suffix (#1027)"
        );

        // Tuning sanity.
        assert_eq!(cfg.tuning.max_connections, 65000);
        assert!(cfg.quic_enable, "QUIC enabled server-wide");

        // A T suffix marks the configured range as trusted.
        assert!(
            cfg.security.access_control.iter().any(|r| r.trusted),
            "trusted (T) CIDR expected"
        );
    }

    #[test]
    fn relative_xml_root_and_autoindex_on_reload() {
        use std::fs;
        use std::path::{Path, PathBuf};

        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "hj-xml-root-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("conf")).unwrap();
        let relative: PathBuf = std::iter::repeat_n(
            "..",
            std::env::current_dir().unwrap().components().count() - 1,
        )
        .collect::<PathBuf>()
        .join(root.strip_prefix("/").unwrap());
        let expected_root = std::path::absolute(&relative).unwrap();
        let server_xml = "<httpServerConfig>
            <index><indexFiles>home.html</indexFiles><autoIndex>YES</autoIndex></index>
            <virtualHostList><virtualHost>
              <name>example.test</name><vhRoot>$SERVER_ROOT/site</vhRoot>
              <configFile>$VH_ROOT/../conf/site.xml</configFile>
            </virtualHost></virtualHostList>
          </httpServerConfig>";
        fs::create_dir(root.join("site")).unwrap();
        fs::write(root.join("conf/httpd_config.xml"), server_xml).unwrap();
        let vhost = root.join("conf/site.xml");
        let write_vhost = |settings: &str| {
            fs::write(&vhost, format!("<virtualHostConfig><docRoot>$VH_ROOT/html</docRoot>{settings}</virtualHostConfig>")).unwrap();
        };
        write_vhost("<index><autoIndex>-1</autoIndex></index>");
        let (server, skipped) = load_report(&relative).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(server.server_root, expected_root);
        assert_eq!(server.index_files, ["home.html"]);
        let declaration = &server.vhosts["example.test"];
        assert_eq!(
            declaration.config_file,
            expected_root.join("site/../conf/site.xml")
        );
        let config = declaration.config.as_ref().unwrap();
        assert_eq!(config.doc_root, expected_root.join("site/html"));
        assert!(config.autoindex);

        write_vhost(
            "<index><autoIndex>OFF</autoIndex><autoIndexURI>/ignored.php</autoIndexURI></index>",
        );
        assert!(
            !load(&relative).unwrap().vhosts["example.test"]
                .config
                .as_ref()
                .unwrap()
                .autoindex
        );
        write_vhost(
            "<index><autoIndex>1</autoIndex><autoIndexURI>/custom.php</autoIndexURI></index>",
        );
        assert!(matches!(
            load(&relative).unwrap_err(),
            ConfigError::InvalidValue {
                directive: "autoIndexURI",
                ..
            }
        ));
        write_vhost("<autoIndex>maybe</autoIndex>");
        assert!(matches!(
            load(&relative).unwrap_err(),
            ConfigError::InvalidValue {
                directive: "autoIndex",
                ..
            }
        ));
        write_vhost(
            "<index><autoIndex>1</autoIndex><autoIndexURI>/_autoindex/default.php</autoIndexURI></index>",
        );
        assert!(
            load(&relative).unwrap().vhosts["example.test"]
                .config
                .as_ref()
                .unwrap()
                .autoindex
        );
        assert!(
            parse_bundle(
                Path::new("/srv"),
                server_xml,
                &std::collections::BTreeMap::from([(
                    "example.test".to_owned(),
                    fs::read_to_string(vhost).unwrap()
                ),]),
                ""
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn loads_vhost_files_with_subst() {
        if !live_config_available() {
            eprintln!("skipping: live LSWS config not present");
            return;
        }
        let cfg = load(LSWS_ROOT).expect("load");
        // A websocket vhost: docRoot != vhRoot, with inline rewrite rules.
        if let Some(decl) = cfg.vhosts.values().find(|decl| {
            decl.config
                .as_ref()
                .is_some_and(|vc| vc.websockets.iter().any(|w| w.uri == "/ws"))
        }) {
            let vc = decl.config.as_ref().expect("mcp vhost loaded");
            assert_eq!(vc.doc_root.to_string_lossy(), "/web/mcp-static");
            assert!(vc.rewrite.enable, "mcp inline rewrite enabled");
            assert!(!vc.rewrite.rules.is_empty(), "mcp has rewrite rules text");
            assert!(
                vc.rewrite.auto_load_htaccess,
                "mcp autoLoadHtaccess enables .htaccess (allowOverride unset)"
            );
            assert!(
                vc.websockets.iter().any(|w| w.uri == "/ws"),
                "mcp /ws websocket map expected"
            );
            // mcp static <context> with location override + extraHeaders.
            let c = vc
                .contexts
                .iter()
                .find(|c| c.uri == "/")
                .expect("mcp / static context");
            assert!(c.extra_headers.iter().any(|(k, _)| k == "Vary"));
            assert!(c.location.is_some(), "mcp static location override");
        }
        // Every vhost that enables .htaccess resolves its configured access-file name.
        for vc in cfg
            .vhosts
            .values()
            .filter_map(|decl| decl.config.as_ref())
            .filter(|vc| vc.htaccess_allowed())
        {
            assert_eq!(vc.access_file_name_or_default(), ".htaccess");
        }
        // A per-vhost scriptHandlerList maps php -> php8 (lsapi).
        if let Some(decl) = cfg.vhosts.values().find(|decl| {
            decl.config.as_ref().is_some_and(|vc| {
                vc.script_handlers
                    .iter()
                    .any(|sh| sh.suffix == "php" && sh.handler == "php8")
            })
        }) {
            let vc = decl.config.as_ref().expect("script-handler vhost loaded");
            assert!(
                vc.script_handlers
                    .iter()
                    .any(|sh| sh.suffix == "php" && sh.handler == "php8"),
                "vhost php->php8 scriptHandler expected"
            );
        }
        // A per-vhost extProcessorList exposes `stats_api` for proxy contexts.
        if let Some(decl) = cfg.vhosts.values().find(|decl| {
            decl.config.as_ref().is_some_and(|vc| {
                vc.extra_ext_processors
                    .iter()
                    .any(|processor| processor.name == "stats_api")
            })
        }) {
            let vc = decl.config.as_ref().expect("status vhost loaded");
            assert!(
                vc.extra_ext_processors
                    .iter()
                    .any(|e| e.name == "stats_api"),
                "status stats_api ext processor expected"
            );
        }
        // At least one vhost config should have loaded successfully.
        let loaded = cfg.vhosts.values().filter(|d| d.config.is_some()).count();
        assert!(loaded >= 1, "expected at least one vhost file to load");
    }

    /// Regression (#1001): OLS fails a vhost without a document root; an empty
    /// docRoot used to become "" and resolve against the process cwd.
    #[test]
    fn vhost_config_without_doc_root_is_refused() {
        use crate::subst::SubstCtx;
        let ctx = SubstCtx {
            server_root: "/usr/local/lsws".into(),
            ..Default::default()
        };
        for xml in [
            "<virtualHostConfig/>",
            "<virtualHostConfig><docRoot></docRoot></virtualHostConfig>",
            "<virtualHostConfig><docRoot>  </docRoot></virtualHostConfig>",
        ] {
            assert!(
                matches!(
                    parse::parse_vhost_config(xml, &ctx),
                    Err(ConfigError::MissingDirective {
                        directive: "docRoot",
                        ..
                    })
                ),
                "{xml}"
            );
        }
        let vc = parse::parse_vhost_config(
            "<virtualHostConfig><docRoot>/web</docRoot></virtualHostConfig>",
            &ctx,
        )
        .expect("a minimal vhost config parses");
        assert!(!vc.rewrite.enable && !vc.disabled);
    }
}
