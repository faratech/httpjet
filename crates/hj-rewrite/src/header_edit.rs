//! Bounded Apache header substitutions, compiled when an access file is loaded.

use std::collections::HashSet;
use std::sync::Mutex;

use fancy_regex::RegexBuilder;
use http::{HeaderMap, HeaderName, HeaderValue};
use regex_automata::meta;

use crate::RewriteError;

pub const HEADER_MUTATION_MAX_BYTES: usize = 64 * 1024;
const MAX_REPLACEMENTS: usize = 1024;

/// How much value text [`constant_value`] may keep for the life of the process.
const CONSTANT_VALUES_MAX_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct ConstantValues {
    kept: HashSet<&'static str>,
    bytes: usize,
}

impl ConstantValues {
    fn get(&mut self, value: &str, max_bytes: usize) -> Option<&'static str> {
        if let Some(kept) = self.kept.get(value) {
            return Some(kept);
        }
        if self.bytes.saturating_add(value.len()) > max_bytes {
            return None;
        }
        let kept: &'static str = Box::leak(Box::from(value));
        self.bytes += value.len();
        self.kept.insert(kept);
        Some(kept)
    }
}

/// A field value that comes from configuration and goes into many replies.
///
/// Copying an ordinary `HeaderValue` counts a reference, and all serving cores count on the
/// same cache line. The text is therefore kept for good and copied without a count. A
/// reloaded file finds its values again; past the limit, or with bytes outside visible
/// ASCII, the value is an ordinary one.
pub fn constant_value(value: &str) -> Option<HeaderValue> {
    static VALUES: Mutex<Option<ConstantValues>> = Mutex::new(None);
    let visible = |b: u8| (0x20..0x7f).contains(&b) || b == b'\t';
    if value.bytes().all(visible) {
        let mut values = VALUES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kept = values
            .get_or_insert_default()
            .get(value, CONSTANT_VALUES_MAX_BYTES);
        if let Some(kept) = kept {
            return Some(HeaderValue::from_static(kept));
        }
    }
    HeaderValue::from_str(value).ok()
}

#[derive(Debug, Clone)]
enum HeaderRegex {
    Fast(meta::Regex),
    Fancy(fancy_regex::Regex),
}

#[derive(Debug, Clone)]
pub struct HeaderEdit {
    pattern: Box<str>,
    regex: HeaderRegex,
}

impl PartialEq for HeaderEdit {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for HeaderEdit {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeaderMutationError {
    #[error("header substitution exceeds its resource limit")]
    Limit,
    #[error("header substitution hit regex backtrack limit")]
    BacktrackLimit,
    #[error("header substitution could not evaluate its pattern")]
    Regex,
    #[error("header substitution produces an invalid field value")]
    InvalidValue,
}

/// Apply a parsed mutation. Names, static values, and regexes are prepared at load time.
pub fn apply_header_mutation(
    headers: &mut HeaderMap,
    kind: crate::HeaderOpKind,
    name: &HeaderName,
    value: &str,
    field_value: Option<&HeaderValue>,
    edit: Option<&HeaderEdit>,
) -> Result<(), HeaderMutationError> {
    use crate::HeaderOpKind;
    let built = || match field_value {
        Some(value) => Ok(value.clone()),
        None => HeaderValue::from_str(value).map_err(|_| HeaderMutationError::InvalidValue),
    };
    match kind {
        HeaderOpKind::Unset => {
            headers.remove(name);
        }
        HeaderOpKind::SetIfEmpty => {
            if let http::header::Entry::Vacant(slot) = headers.entry(name) {
                slot.insert(built()?);
            }
        }
        HeaderOpKind::Set => {
            headers.insert(name, built()?);
        }
        HeaderOpKind::Add => {
            headers.append(name, built()?);
        }
        HeaderOpKind::Edit | HeaderOpKind::EditAll => {
            let edit = edit.ok_or(HeaderMutationError::Regex)?;
            edit.apply(headers, name, value, kind == HeaderOpKind::EditAll)?;
        }
        HeaderOpKind::Append | HeaderOpKind::Merge => {
            if kind == HeaderOpKind::Merge
                && headers.get_all(name).iter().any(|field| {
                    field
                        .as_bytes()
                        .split(|&byte| byte == b',')
                        .any(|part| part.trim_ascii() == value.trim().as_bytes())
                })
            {
                return Ok(());
            }
            if *name == http::header::SET_COOKIE {
                headers.append(name, built()?);
                return Ok(());
            }
            let mut existing_len = 0usize;
            let mut field_count = 0usize;
            for field in headers.get_all(name) {
                if field_count > 0 {
                    existing_len = existing_len.saturating_add(2);
                }
                existing_len = existing_len.saturating_add(field.as_bytes().len());
                field_count += 1;
            }
            let merged_len = existing_len
                .saturating_add(if existing_len > 0 { 2 } else { 0 })
                .saturating_add(value.len());
            if merged_len > HEADER_MUTATION_MAX_BYTES {
                return Err(HeaderMutationError::Limit);
            }
            let merged = if merged_len <= 256 {
                use std::io::Write;
                const STACK_LEN: usize = 256;
                let mut stack = [0u8; STACK_LEN];
                let mut dst = stack.as_mut_slice();
                for (idx, field) in headers.get_all(name).iter().enumerate() {
                    if idx > 0 {
                        let _ = dst.write_all(b", ");
                    }
                    let _ = dst.write_all(field.as_bytes());
                }
                let used = STACK_LEN.saturating_sub(dst.len());
                if used > 0 {
                    let _ = dst.write_all(b", ");
                }
                let _ = dst.write_all(value.as_bytes());
                let total = STACK_LEN.saturating_sub(dst.len());
                let slice = stack.get(..total).ok_or(HeaderMutationError::Limit)?;
                HeaderValue::from_bytes(slice).map_err(|_| HeaderMutationError::InvalidValue)?
            } else {
                let mut merged = Vec::with_capacity(merged_len);
                for (idx, field) in headers.get_all(name).iter().enumerate() {
                    if idx > 0 {
                        merged.extend_from_slice(b", ");
                    }
                    merged.extend_from_slice(field.as_bytes());
                }
                if !merged.is_empty() {
                    merged.extend_from_slice(b", ");
                }
                merged.extend_from_slice(value.as_bytes());
                HeaderValue::from_bytes(&merged).map_err(|_| HeaderMutationError::InvalidValue)?
            };
            headers.insert(name, merged);
        }
    }
    Ok(())
}

impl HeaderEdit {
    pub fn matches(&self, name: &str) -> bool {
        match &self.regex {
            HeaderRegex::Fast(re) => re.is_match(name),
            HeaderRegex::Fancy(re) => match re.is_match(name) {
                Ok(matched) => matched,
                Err(error) => {
                    tracing::warn!(%error, header = name, "header match regex skipped");
                    false
                }
            },
        }
    }

    pub fn compile(pattern: &str, line: usize) -> Result<Self, RewriteError> {
        if pattern.len() > 8192 {
            return Err(RewriteError::Malformed {
                line,
                msg: "Header edit pattern exceeds 8192 bytes".into(),
            });
        }
        let pattern = crate::rules::pcre_literal_escapes(pattern);
        let regex = match meta::Regex::new(pattern.as_ref()) {
            Ok(re) => HeaderRegex::Fast(re),
            Err(_) => {
                let re = RegexBuilder::new(pattern.as_ref())
                    .backtrack_limit(10_000)
                    .build()
                    .map_err(|source| RewriteError::BadRegex {
                        line,
                        pattern: pattern.to_string(),
                        source: Box::new(source),
                    })?;
                HeaderRegex::Fancy(re)
            }
        };
        Ok(Self {
            pattern: pattern.into_owned().into_boxed_str(),
            regex,
        })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Build every replacement before modifying any of this field's lines.
    pub fn apply(
        &self,
        headers: &mut HeaderMap,
        name: &HeaderName,
        replacement: &str,
        all: bool,
    ) -> Result<(), HeaderMutationError> {
        if !headers.contains_key(name) {
            return Ok(());
        }
        let mut values = Vec::new();
        let mut total = 0usize;
        for value in headers.get_all(name) {
            let input = value
                .to_str()
                .map_err(|_| HeaderMutationError::InvalidValue)?;
            let edited = self.replace(input, replacement, all)?;
            total = total.saturating_add(edited.len());
            if total > HEADER_MUTATION_MAX_BYTES {
                return Err(HeaderMutationError::Limit);
            }
            values.push(
                HeaderValue::from_str(&edited).map_err(|_| HeaderMutationError::InvalidValue)?,
            );
        }
        headers.remove(name);
        for value in values {
            headers.append(name, value);
        }
        Ok(())
    }

    fn replace(
        &self,
        input: &str,
        replacement: &str,
        all: bool,
    ) -> Result<String, HeaderMutationError> {
        if input.len() > HEADER_MUTATION_MAX_BYTES || replacement.len() > HEADER_MUTATION_MAX_BYTES
        {
            return Err(HeaderMutationError::Limit);
        }
        let mut output = String::with_capacity(input.len());
        let mut offset = 0;
        match &self.regex {
            HeaderRegex::Fast(re) => {
                let has_refs = replacement
                    .as_bytes()
                    .windows(2)
                    .any(|w| (w[0] == b'$' || w[0] == b'\\') && w[1].is_ascii_digit());
                if !has_refs {
                    for (index, matched) in re.find_iter(input).enumerate() {
                        if index >= MAX_REPLACEMENTS {
                            return Err(HeaderMutationError::Limit);
                        }
                        append_bounded(&mut output, &input[offset..matched.start()])?;
                        append_bounded(&mut output, replacement)?;
                        offset = matched.end();
                        if !all {
                            break;
                        }
                    }
                } else {
                    for (index, captures) in re.captures_iter(input).enumerate() {
                        if index >= MAX_REPLACEMENTS {
                            return Err(HeaderMutationError::Limit);
                        }
                        let matched = captures.get_match().ok_or(HeaderMutationError::Regex)?;
                        append_bounded(&mut output, &input[offset..matched.start()])?;
                        let mut chars = replacement.char_indices().peekable();
                        let mut literal_start = 0;
                        while let Some((position, character)) = chars.next() {
                            if character != '$' && character != '\\' {
                                continue;
                            }
                            let Some(&(next_position, next)) = chars.peek() else {
                                continue;
                            };
                            if !next.is_ascii_digit() {
                                continue;
                            }
                            append_bounded(&mut output, &replacement[literal_start..position])?;
                            chars.next();
                            if let Some(span) = captures.get_group((next as u8 - b'0') as usize) {
                                append_bounded(&mut output, &input[span.start..span.end])?;
                            }
                            literal_start = next_position + next.len_utf8();
                        }
                        append_bounded(&mut output, &replacement[literal_start..])?;
                        offset = matched.end();
                        if !all {
                            break;
                        }
                    }
                }
            }
            HeaderRegex::Fancy(re) => {
                for (index, captures) in re.captures_iter(input).enumerate() {
                    if index >= MAX_REPLACEMENTS {
                        return Err(HeaderMutationError::Limit);
                    }
                    let captures = captures.map_err(|err| match err {
                        fancy_regex::Error::RuntimeError(
                            fancy_regex::RuntimeError::BacktrackLimitExceeded
                            | fancy_regex::RuntimeError::StackOverflow,
                        ) => HeaderMutationError::BacktrackLimit,
                        _ => HeaderMutationError::Regex,
                    })?;
                    let matched = captures.get(0).ok_or(HeaderMutationError::Regex)?;
                    append_bounded(&mut output, &input[offset..matched.start()])?;
                    let mut chars = replacement.char_indices().peekable();
                    let mut literal_start = 0;
                    while let Some((position, character)) = chars.next() {
                        if character != '$' && character != '\\' {
                            continue;
                        }
                        let Some(&(next_position, next)) = chars.peek() else {
                            continue;
                        };
                        if !next.is_ascii_digit() {
                            continue;
                        }
                        append_bounded(&mut output, &replacement[literal_start..position])?;
                        chars.next();
                        if let Some(group) = captures.get((next as u8 - b'0') as usize) {
                            append_bounded(&mut output, group.as_str())?;
                        }
                        literal_start = next_position + next.len_utf8();
                    }
                    append_bounded(&mut output, &replacement[literal_start..])?;
                    offset = matched.end();
                    if !all {
                        break;
                    }
                }
            }
        }
        append_bounded(&mut output, &input[offset..])?;
        Ok(output)
    }
}

fn append_bounded(output: &mut String, value: &str) -> Result<(), HeaderMutationError> {
    if value.len() > HEADER_MUTATION_MAX_BYTES.saturating_sub(output.len()) {
        return Err(HeaderMutationError::Limit);
    }
    output.push_str(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_preserve_lines_and_expand_backreferences() {
        let name = HeaderName::from_static("set-cookie");
        let mut headers = HeaderMap::new();
        headers.append(&name, HeaderValue::from_static("a=1; insecure; insecure"));
        headers.append(&name, HeaderValue::from_static("b=2; insecure"));
        let edit = HeaderEdit::compile("(in)secure", 1).unwrap();
        edit.apply(&mut headers, &name, "$1valid", false).unwrap();
        let values: Vec<_> = headers
            .get_all(&name)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(values, ["a=1; invalid; insecure", "b=2; invalid"]);
        edit.apply(&mut headers, &name, "secure", true).unwrap();
        assert_eq!(headers[&name], "a=1; invalid; secure");
    }

    #[test]
    fn constant_values_are_kept_once_and_within_a_limit() {
        let mut values = ConstantValues::default();
        let first = values.get("nosniff", 10).unwrap();
        assert!(std::ptr::eq(first, values.get("nosniff", 10).unwrap()));
        assert_eq!(values.bytes, 7);
        assert!(values.get("SAMEORIGIN", 10).is_none());
        assert_eq!((values.bytes, values.kept.len()), (7, 1));
    }

    #[test]
    fn constant_values_equal_ordinary_ones() {
        for value in ["", "a\tb", "max-age=600; x=\"y\"", "caf\u{e9}"] {
            assert_eq!(constant_value(value), HeaderValue::from_str(value).ok());
        }
        assert_eq!(constant_value("a\r\nb"), None);
    }

    #[test]
    fn invalid_or_excessive_edits_are_atomic() {
        let name = HeaderName::from_static("x-example");
        let mut headers = HeaderMap::new();
        headers.append(&name, HeaderValue::from_static("first"));
        headers.append(&name, HeaderValue::from_static("second"));
        let original = headers.clone();
        let edit = HeaderEdit::compile(".*", 1).unwrap();
        assert_eq!(
            edit.apply(&mut headers, &name, "bad\r\nvalue", false),
            Err(HeaderMutationError::InvalidValue)
        );
        assert_eq!(headers, original);
        assert_eq!(
            edit.apply(
                &mut headers,
                &name,
                &"x".repeat(HEADER_MUTATION_MAX_BYTES + 1),
                true
            ),
            Err(HeaderMutationError::Limit)
        );
        assert_eq!(headers, original);
    }
}
