//! Offline compatibility inspection. Nothing here runs on a serving thread.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub(crate) enum CheckFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Serialize)]
pub(crate) struct Diagnostic {
    pub severity: &'static str,
    pub code: &'static str,
    pub file: PathBuf,
    pub line: usize,
    pub directive: String,
    pub action: String,
    pub explanation: String,
}

impl Diagnostic {
    pub(super) fn error(file: &Path, code: &'static str, explanation: impl Into<String>) -> Self {
        Self {
            severity: "error",
            code,
            file: file.into(),
            line: 1,
            directive: String::new(),
            action: String::new(),
            explanation: explanation.into(),
        }
    }
}

pub(crate) fn collect(
    root: &Path,
    config: &hj_config::ServerConfig,
    recursive: bool,
    additional_roots: &[PathBuf],
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let allowed_roots: HashSet<_> = additional_roots
        .iter()
        .filter_map(|path| match path.canonicalize() {
            Ok(canonical) if canonical.is_dir() => Some(canonical),
            result => {
                let reason = match result {
                    Err(error) => error.to_string(),
                    Ok(_) => "expected a directory".into(),
                };
                diagnostics.push(Diagnostic::error(
                    path,
                    "access_inspection_incomplete",
                    format!("cannot inspect the requested external access root: {reason}"),
                ));
                None
            }
        })
        .collect();
    let mut xml_files = HashSet::from([root.join("conf/httpd_config.xml")]);
    let mut access_files = HashSet::new();
    let acl = hj_acl::AccessControl::from_security(&config.security).ok();
    for declaration in config.vhosts.values() {
        xml_files.insert(declaration.config_file.clone());
        let Some(vhost) = declaration.config.as_ref() else {
            continue;
        };
        if vhost.autoindex && !vhost.disabled {
            for context in vhost.contexts.iter().filter(|context| {
                context.enabled
                    && context.kind == hj_config::ContextKind::Static
                    && context.allow_browse
                    && context.location.as_ref().is_some_and(|location| {
                        location != &vhost.doc_root || !context.uri.trim_matches('/').is_empty()
                    })
                    && !vhost
                        .autoindex_off_contexts
                        .iter()
                        .any(|scope| crate::pipeline::context_uri_matches(&context.uri, scope))
            }) {
                diagnostics.push(Diagnostic {
                    severity: "warning",
                    code: "xml_autoindex_mapped_context",
                    file: declaration.config_file.clone(),
                    line: 1,
                    directive: "autoIndex".into(),
                    action: String::new(),
                    explanation: format!(
                        "directory listings stay off under the static location mapping {:?}",
                        context.uri
                    ),
                });
            }
        }
        if !vhost.overrides_enabled(vhost.rewrite.auto_load_htaccess) {
            continue;
        }
        let filename = vhost.access_file_name_or_default();
        if recursive {
            discover_access_files(
                &vhost.doc_root,
                filename,
                vhost.allow_symbol_link,
                acl.as_ref(),
                &allowed_roots,
                &mut access_files,
                &mut diagnostics,
            );
        } else {
            access_files.insert(vhost.doc_root.join(filename));
        }
    }
    for file in xml_files {
        match read_bounded(&file) {
            Ok(text) => diagnostics.extend(inspect_xml(&file, &text)),
            Err(error) => diagnostics.push(Diagnostic::error(
                &file,
                "config_inspection_incomplete",
                error,
            )),
        }
    }
    for file in access_files {
        let text = match read_bounded(&file) {
            Ok(text) => text,
            Err(_error) if !recursive && !file.exists() => continue,
            Err(error) => {
                diagnostics.push(Diagnostic::error(
                    &file,
                    "access_inspection_incomplete",
                    error,
                ));
                continue;
            }
        };
        let findings = hj_rewrite::Htaccess::header_compatibility_diagnostics(&text);
        for finding in findings {
            diagnostics.push(Diagnostic {
                severity: "error",
                code: "unsupported_header_directive",
                file: file.clone(),
                line: finding.line,
                directive: finding.directive,
                action: finding.action,
                explanation: finding.reason.into(),
            });
        }
        let mut ignored = Vec::new();
        let parsed = if recursive {
            hj_rewrite::Htaccess::inspect_directives(&text, &mut ignored)
        } else {
            hj_rewrite::Htaccess::parse_deferred(&text).map(|_| ())
        };
        for (line, directive) in ignored {
            diagnostics.push(Diagnostic {
                severity: "error",
                code: "ignored_access_directive",
                file: file.clone(),
                line,
                directive,
                action: String::new(),
                explanation: "HTTPJet ignores this directive or container; review the original behavior before migration".into(),
            });
        }
        if let Err(error) = parsed {
            let line = match &error {
                hj_rewrite::RewriteError::BadRegex { line, .. }
                | hj_rewrite::RewriteError::Malformed { line, .. } => *line,
            };
            let mut finding = Diagnostic::error(&file, "access_file_rejected", error.to_string());
            finding.line = line;
            diagnostics.push(finding);
        }
    }
    diagnostics.sort_by(|a, b| (&a.file, a.line, a.code).cmp(&(&b.file, b.line, b.code)));
    diagnostics
}

fn read_bounded(file: &Path) -> Result<String, String> {
    const MAX_BYTES: u64 = 16 << 20;
    let input = std::fs::File::open(file).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    input
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("file exceeds 16 MiB inspection limit".into());
    }
    String::from_utf8(bytes).map_err(|_| "file is not UTF-8".into())
}

fn discover_access_files(
    root: &Path,
    filename: &str,
    follow_links: bool,
    acl: Option<&hj_acl::AccessControl>,
    allowed_roots: &HashSet<PathBuf>,
    files: &mut HashSet<PathBuf>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let canonical_root = match root.canonicalize() {
        Ok(path) => path,
        Err(error) => {
            diagnostics.push(Diagnostic::error(
                root,
                "access_inspection_incomplete",
                error.to_string(),
            ));
            return;
        }
    };
    let within_scope = |path: &Path| {
        path.starts_with(&canonical_root) || allowed_roots.iter().any(|root| path.starts_with(root))
    };
    let mut pending = vec![root.to_path_buf()];
    let mut visited = HashSet::new();
    while let Some(directory) = pending.pop() {
        let canonical = match directory.canonicalize() {
            Ok(path) => path,
            Err(error) => {
                diagnostics.push(Diagnostic::error(
                    &directory,
                    "access_inspection_incomplete",
                    error.to_string(),
                ));
                continue;
            }
        };
        if acl.is_some_and(|acl| acl.deny_dir_match(&canonical)) {
            continue;
        }
        if !within_scope(&canonical) {
            diagnostics.push(Diagnostic::error(
                &directory,
                "access_inspection_incomplete",
                "reachable directory leaves the document root and explicitly selected access roots",
            ));
            continue;
        }
        if !visited.insert(canonical.clone()) {
            continue;
        }
        let entries = match std::fs::read_dir(&canonical) {
            Ok(entries) => entries,
            Err(error) => {
                diagnostics.push(Diagnostic::error(
                    &directory,
                    "access_inspection_incomplete",
                    error.to_string(),
                ));
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    diagnostics.push(Diagnostic::error(
                        &directory,
                        "access_inspection_incomplete",
                        error.to_string(),
                    ));
                    continue;
                }
            };
            let path = entry.path();
            if entry.file_name() == filename {
                let candidate = path.canonicalize().and_then(|canonical| {
                    if within_scope(&canonical) && canonical.is_file() {
                        Ok(canonical)
                    } else {
                        Err(std::io::Error::other(
                            "access file is outside the inspected roots or is not a regular file",
                        ))
                    }
                });
                match candidate {
                    Ok(canonical) => {
                        // Serving access files as content is forbidden by default.
                        // Inspect them as configuration when their directory is in scope.
                        if !canonical
                            .parent()
                            .is_some_and(|parent| acl.is_some_and(|acl| acl.deny_dir_match(parent)))
                        {
                            files.insert(canonical);
                        }
                    }
                    Err(error) => diagnostics.push(Diagnostic::error(
                        &path,
                        "access_inspection_incomplete",
                        error.to_string(),
                    )),
                }
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(kind) if kind.is_symlink() && follow_links => match std::fs::metadata(&path) {
                    Ok(metadata) if metadata.is_dir() => pending.push(path),
                    Ok(_) => {}
                    Err(error) => diagnostics.push(Diagnostic::error(
                        &path,
                        "access_inspection_incomplete",
                        error.to_string(),
                    )),
                },
                Ok(_) => {}
                Err(error) => diagnostics.push(Diagnostic::error(
                    &path,
                    "access_inspection_incomplete",
                    error.to_string(),
                )),
            }
        }
    }
}

fn inspect_xml(file: &Path, text: &str) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for tag in super::xml_tags(text).filter(|tag| !tag.closing) {
        let name = tag.name.to_ascii_lowercase();
        if !matches!(
            name.as_str(),
            "lsrecaptcha"
                | "censorshipcontrol"
                | "requiredpermissionmask"
                | "restrictedpermissionmask"
                | "restrictedscriptpermissionmask"
                | "restricteddirpermissionmask"
        ) {
            continue;
        }
        let contents = if tag.empty {
            ""
        } else {
            let mut depth = 1usize;
            let end = super::xml_tags(&text[tag.end..]).find_map(|next| {
                if !next.name.eq_ignore_ascii_case(tag.name) {
                    return None;
                }
                if next.closing {
                    depth = depth.saturating_sub(1);
                } else if !next.empty {
                    depth += 1;
                }
                (depth == 0).then_some(tag.end + next.start)
            });
            match end {
                Some(end) => &text[tag.end..end],
                None => &text[tag.end..],
            }
        };
        let disabled = match name.as_str() {
            "lsrecaptcha" => super::first_element_text(contents, "enabled")
                .or_else(|| super::first_element_text(contents, "enable"))
                .is_some_and(explicitly_disabled),
            "censorshipcontrol" => super::first_element_text(contents, "enableCensorship")
                .is_some_and(explicitly_disabled),
            _ => {
                let mask = contents.trim();
                !mask.is_empty() && mask.bytes().all(|byte| byte == b'0')
            }
        };
        diagnostics.push(Diagnostic {
            severity: if disabled { "warning" } else { "error" },
            code: if disabled {
                "disabled_unsupported_protection"
            } else {
                "unsupported_protection"
            },
            file: file.into(),
            line: text[..tag.start]
                .bytes()
                .filter(|&byte| byte == b'\n')
                .count()
                + 1,
            directive: tag.name.into(),
            action: String::new(),
            explanation: if disabled {
                "protection is explicitly disabled and has no HTTPJet implementation"
            } else {
                "configured protection has no HTTPJet implementation"
            }
            .into(),
        });
    }
    diagnostics
}

fn explicitly_disabled(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "off" | "false" | "no"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recursive_scan_only_follows_named_external_roots() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let fixture = std::env::temp_dir().join(format!(
            "httpjet-migration-roots-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = fixture.join("docroot");
        let allowed = fixture.join("release");
        let denied = fixture.join("release-other");
        for path in [&root, &allowed, &denied, &allowed.join("nested")] {
            fs::create_dir_all(path).unwrap();
        }
        fs::write(allowed.join("nested/.htaccess"), "# approved\n").unwrap();
        fs::write(denied.join(".htaccess"), "# outside\n").unwrap();
        symlink(&allowed, root.join("allowed")).unwrap();
        symlink(&denied, root.join("denied")).unwrap();
        symlink(denied.join(".htaccess"), allowed.join(".htaccess")).unwrap();
        symlink(&root, allowed.join("cycle")).unwrap();

        let acl = hj_acl::AccessControl::from_security(&hj_config::Security::default()).unwrap();
        assert!(acl.deny_dir_match(&allowed.join("nested/.htaccess")));
        let mut files = HashSet::new();
        let mut diagnostics = Vec::new();
        discover_access_files(
            &root,
            ".htaccess",
            true,
            Some(&acl),
            &HashSet::new(),
            &mut files,
            &mut diagnostics,
        );
        assert!(files.is_empty());
        assert_eq!(diagnostics.len(), 2);

        diagnostics.clear();
        discover_access_files(
            &root,
            ".htaccess",
            true,
            Some(&acl),
            &HashSet::from([allowed.clone()]),
            &mut files,
            &mut diagnostics,
        );
        assert_eq!(files, HashSet::from([allowed.join("nested/.htaccess")]));
        assert_eq!(diagnostics.len(), 2);
        assert!(
            diagnostics
                .iter()
                .any(|item| item.file == root.join("denied"))
        );
        assert!(
            diagnostics
                .iter()
                .any(|item| item.file == allowed.join(".htaccess"))
        );
        fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn inventory_reports_ignored_directives_without_arguments() {
        let text = "# comment\nDirectoryIndex index.html\nAddOutputFilterByType INCLUDES text/html\n<IfDefine SECRET>\nExampleUnknown secret-value\n</IfDefine>\n";
        let mut findings = Vec::new();
        hj_rewrite::Htaccess::inspect_directives(text, &mut findings).unwrap();
        assert_eq!(
            findings,
            [
                (3, "AddOutputFilterByType".into()),
                (4, "<IfDefine>".into()),
                (5, "ExampleUnknown".into()),
            ]
        );
        assert!(hj_rewrite::Htaccess::parse_deferred(text).is_ok());
    }

    #[test]
    fn inventory_distinguishes_static_etag_directives_from_unsupported_forms() {
        let text = "FileETag Off\nFileETag MTime Size\nFileETag -INode\nFileETag Digest\n";
        let mut ignored = Vec::new();
        hj_rewrite::Htaccess::inspect_directives(text, &mut ignored).unwrap();
        assert_eq!(ignored, [(4, "FileETag".into())]);
    }

    #[test]
    fn inventory_accepts_deflate_rules_and_flags_other_output_filters() {
        let text = "AddOutputFilterByType DEFLATE application/atom+xml application/ld+json\n\
                    AddOutputFilterByType INCLUDES;DEFLATE text/html\n\
                    AddOutputFilterByType DEFLATE missing-subtype\n";
        let mut ignored = Vec::new();
        hj_rewrite::Htaccess::inspect_directives(text, &mut ignored).unwrap();
        assert_eq!(
            ignored,
            [
                (2, "AddOutputFilterByType".into()),
                (3, "AddOutputFilterByType".into()),
            ]
        );
    }

    #[test]
    fn inventory_accepts_h2_early_hints_switch_and_flags_invalid_values() {
        let mut ignored = Vec::new();
        hj_rewrite::Htaccess::inspect_directives(
            "H2EarlyHints on\nH2EarlyHints off\nH2EarlyHints maybe\n",
            &mut ignored,
        )
        .unwrap();
        assert_eq!(ignored, [(3, "H2EarlyHints".into())]);
    }

    #[test]
    fn security_diagnostics_include_source_and_activation() {
        let xml = "<security>\n<!-- <lsrecaptcha/> -->\n<lsrecaptcha><enabled>0</enabled></lsrecaptcha>\n<censorshipControl><enableCensorship>1</enableCensorship></censorshipControl>\n<requiredPermissionMask>000</requiredPermissionMask></security>";
        let findings = inspect_xml(Path::new("fixture.xml"), xml);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].line, 3);
        assert_eq!(findings[0].severity, "warning");
        assert_eq!(findings[1].line, 4);
        assert_eq!(findings[1].severity, "error");
        assert_eq!(findings[2].severity, "warning");
        assert_eq!(findings[1].file, Path::new("fixture.xml"));
    }
}
