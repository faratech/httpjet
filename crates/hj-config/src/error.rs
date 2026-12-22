use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("config file {path} is {len} bytes, over the {max}-byte limit")]
    TooLarge { path: PathBuf, len: u64, max: u64 },
    #[error("failed to parse XML in {path}: {msg}")]
    Xml { path: PathBuf, msg: String },
    #[error("failed to parse TOML in {path}: {msg}")]
    Toml { path: PathBuf, msg: String },
    #[error("invalid <{directive}> value {value:?} in {path}: {reason}")]
    InvalidValue {
        path: PathBuf,
        directive: &'static str,
        value: String,
        reason: String,
    },
    /// A vhost file lacks a directive the vhost cannot be configured without.
    /// Like OLS, the load skips only that vhost.
    #[error("missing <{directive}> in {path}: {reason}")]
    MissingDirective {
        path: PathBuf,
        directive: &'static str,
        reason: String,
    },
}

pub type Result<T> = std::result::Result<T, ConfigError>;

/// `error` with the causes below it that its own text leaves out. `quick_xml` says "ill-formed
/// XML" and names the tag only in the error's source.
pub(crate) fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        let part = error.to_string();
        if !text.contains(&part) {
            text = format!("{text}: {part}");
        }
        cause = error.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::with_causes;

    #[test]
    fn a_malformed_file_names_its_broken_tag() {
        #[derive(serde::Deserialize, Debug)]
        struct Any {
            #[serde(rename = "b")]
            _b: Option<String>,
        }
        for (text, named) in [
            ("<a><listener></listner></a>", "listner"),
            ("<a><b>&nosuch;</b></a>", "nosuch"),
        ] {
            let error = match quick_xml::de::from_str::<Any>(text) {
                Err(error) => error,
                Ok(any) => panic!("{text} parsed as {any:?}"),
            };
            let message = with_causes(&error);
            assert!(message.contains(named), "{text}: {message}");
        }
    }
}
