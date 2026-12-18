use anyhow::{Context, Result};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};

use crate::config::RuleConfig;

/// A host pattern: `example.com`, `*.example.com` or `*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    Any,
    Exact(String),
    /// Holds the leading dot: `.example.com`.
    Subdomain(String),
}

pub fn normalize_host(host: &str) -> String {
    host.trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Self> {
        // The wildcard is checked before the host is normalized: normalizing drops a trailing dot,
        // and `*.` must not silently become `*` (every host).
        let text = text.trim().to_ascii_lowercase();
        if text == "*" {
            return Ok(Pattern::Any);
        }
        if let Some(rest) = text.strip_prefix("*.") {
            let rest = normalize_host(rest);
            if rest.is_empty() || rest.contains('*') {
                anyhow::bail!("the host pattern {text:?} is not valid");
            }
            return Ok(Pattern::Subdomain(format!(".{rest}")));
        }
        let host = normalize_host(&text);
        if host.is_empty() {
            anyhow::bail!("an empty host pattern");
        }
        if host.contains('*') {
            anyhow::bail!(
                "the host pattern {text:?} is not valid: `*` is allowed only as `*` or as a leading `*.`"
            );
        }
        Ok(Pattern::Exact(host))
    }

    pub fn matches(&self, host: &str) -> bool {
        match self {
            Pattern::Any => true,
            Pattern::Exact(name) => *name == normalize_host(host),
            Pattern::Subdomain(suffix) => normalize_host(host).ends_with(suffix.as_str()),
        }
    }
}

#[derive(Debug, Default)]
pub struct Patterns(Vec<Pattern>);

impl Patterns {
    pub fn parse(items: &[String]) -> Result<Self> {
        items
            .iter()
            .map(|item| Pattern::parse(item).with_context(|| format!("bypass {item:?}")))
            .collect::<Result<Vec<_>>>()
            .map(Patterns)
    }

    pub fn matches(&self, host: &str) -> bool {
        self.0.iter().any(|pattern| pattern.matches(host))
    }
}

#[derive(Debug)]
struct Rule {
    pattern: Pattern,
    set: Vec<(HeaderName, HeaderValue)>,
    add: Vec<(HeaderName, HeaderValue)>,
    remove: Vec<HeaderName>,
}

#[derive(Debug, Default)]
pub struct Rules(Vec<Rule>);

fn pairs<'a>(
    items: impl Iterator<Item = (&'a String, &'a String)>,
) -> Result<Vec<(HeaderName, HeaderValue)>> {
    items
        .map(|(name, value)| {
            let header = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("{name:?} is not a header name"))?;
            let value = HeaderValue::from_str(value)
                .with_context(|| format!("the value of {name} is not valid"))?;
            Ok((header, value))
        })
        .collect()
}

impl Rules {
    pub fn from_config(rules: &[RuleConfig]) -> Result<Self> {
        let compiled = rules
            .iter()
            .map(|rule| {
                let context = || format!("rule for {:?}", rule.domain);
                Ok(Rule {
                    pattern: Pattern::parse(&rule.domain).with_context(context)?,
                    set: pairs(rule.set.iter()).with_context(context)?,
                    add: pairs(rule.add.iter()).with_context(context)?,
                    remove: rule
                        .remove
                        .iter()
                        .map(|name| {
                            HeaderName::from_bytes(name.as_bytes())
                                .with_context(|| format!("{name:?} is not a header name"))
                        })
                        .collect::<Result<_>>()
                        .with_context(context)?,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Rules(compiled))
    }

    /// Applies every matching rule in the file order: remove, then set, then add.
    /// Returns whether any rule matched.
    pub fn apply(&self, host: &str, headers: &mut HeaderMap) -> bool {
        let mut matched = false;
        for rule in self.0.iter().filter(|rule| rule.pattern.matches(host)) {
            matched = true;
            for name in &rule.remove {
                headers.remove(name);
            }
            for (name, value) in &rule.set {
                headers.insert(name.clone(), value.clone());
            }
            for (name, value) in &rule.add {
                headers.append(name.clone(), value.clone());
            }
        }
        matched
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn map(items: &[(&str, &str)]) -> BTreeMap<String, String> {
        items
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn patterns() {
        let exact = Pattern::parse("Example.com.").unwrap();
        assert!(exact.matches("example.com"));
        assert!(exact.matches("EXAMPLE.COM"));
        assert!(!exact.matches("www.example.com"));

        let sub = Pattern::parse("*.example.com").unwrap();
        assert!(sub.matches("www.example.com"));
        assert!(sub.matches("a.b.example.com"));
        assert!(!sub.matches("example.com"));
        assert!(!sub.matches("badexample.com"));

        assert!(Pattern::parse("*").unwrap().matches("anything.test"));
        assert!(Pattern::parse("a*b.com").is_err());
        assert!(Pattern::parse("*.").is_err());
        assert!(Pattern::parse("").is_err());
    }

    #[test]
    fn ipv6_literal_is_matched_without_brackets() {
        assert!(Pattern::parse("::1").unwrap().matches("[::1]"));
    }

    #[test]
    fn applies_remove_set_add_in_order() {
        let rules = Rules::from_config(&[RuleConfig {
            domain: "*.example.com".into(),
            set: map(&[("x-debug", "1")]),
            add: map(&[("x-tag", "b")]),
            remove: vec!["cookie".into()],
        }])
        .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert("cookie", HeaderValue::from_static("a=b"));
        headers.insert("x-debug", HeaderValue::from_static("0"));
        headers.insert("x-tag", HeaderValue::from_static("a"));

        assert!(rules.apply("www.example.com", &mut headers));
        assert!(!headers.contains_key("cookie"));
        assert_eq!(headers["x-debug"], "1");
        let tags: Vec<_> = headers.get_all("x-tag").iter().collect();
        assert_eq!(tags, ["a", "b"]);

        let mut other = HeaderMap::new();
        other.insert("cookie", HeaderValue::from_static("a=b"));
        assert!(!rules.apply("example.org", &mut other));
        assert!(other.contains_key("cookie"));
    }

    #[test]
    fn invalid_header_is_rejected_at_load() {
        let bad = Rules::from_config(&[RuleConfig {
            domain: "example.com".into(),
            set: map(&[("bad name", "1")]),
            add: BTreeMap::new(),
            remove: vec![],
        }]);
        assert!(bad.is_err());
    }
}
