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
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut xml_files = HashSet::from([root.join("conf/httpd_config.xml")]);
    let mut access_files = HashSet::new();
    let acl = hj_acl::AccessControl::from_security(&config.security).ok();
    for declaration in config.vhosts.values() {
        xml_files.insert(declaration.config_file.clone());
        let Some(vhost) = declaration.config.as_ref() else {
            continue;
        };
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
        if let Err(error) = hj_rewrite::Htaccess::parse_deferred(&text) {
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
        if !canonical.starts_with(&canonical_root) {
            diagnostics.push(Diagnostic::error(
                &directory,
                "access_inspection_incomplete",
                "reachable directory leaves the inspected document root",
            ));
            continue;
        }
        if !visited.insert(canonical) {
            continue;
        }
        let entries = match std::fs::read_dir(&directory) {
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
                files.insert(path.clone());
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
