use anyhow::{Context, Result};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use regex::{Regex, RegexBuilder};

use crate::config::RuleConfig;

/// A host pattern: `example.com`, `*.example.com`, `*`, or a regular expression between slashes.
#[derive(Debug, Clone)]
pub enum Pattern {
    Any,
    Exact(String),
    /// Holds the leading dot: `.example.com`.
    Subdomain(String),
    /// Always matched against the whole host, ignoring the case.
    Regex(Regex),
}

pub fn normalize_host(host: &str) -> String {
    host.trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        // A regular expression is taken before anything is lowercased: `\S` is not `\s`.
        if let Some(body) = text
            .strip_prefix('/')
            .and_then(|rest| rest.strip_suffix('/'))
            .filter(|body| !body.is_empty())
        {
            // The expression is anchored on both ends. A pattern that may match a part of the host would
            // also catch `www.example.com.attacker.test`, and the rules can carry credentials.
            let regex = RegexBuilder::new(&format!("^(?:{body})$"))
                .case_insensitive(true)
                .build()
                .with_context(|| format!("the regular expression {text:?} is not valid"))?;
            return Ok(Pattern::Regex(regex));
        }

        // The wildcard is checked before the host is normalized: normalizing drops a trailing dot,
        // and `*.` must not silently become `*` (every host).
        let text = text.to_ascii_lowercase();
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
            Pattern::Regex(regex) => regex.is_match(&normalize_host(host)),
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

/// What a rule is matched against.
#[derive(Debug)]
enum Matcher {
    Host(Pattern),
    Url(Regex),
}

impl Matcher {
    fn matches(&self, host: &str, url: &str) -> bool {
        match self {
            Matcher::Host(pattern) => pattern.matches(host),
            Matcher::Url(regex) => regex.is_match(url),
        }
    }
}

#[derive(Debug)]
struct Rule {
    matcher: Matcher,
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

fn compile_rule(rule: &RuleConfig) -> Result<Rule> {
    let matcher = match (&rule.domain, &rule.url) {
        (Some(domain), None) => Matcher::Host(
            Pattern::parse(domain).with_context(|| format!("rule for domain {domain:?}"))?,
        ),
        (None, Some(url)) => {
            // Anchored on both ends, like the host patterns: a rule may carry credentials, and a pattern
            // that matches a part of the URL would also catch https://example.com.attacker.test/...
            // The case counts: the path is case-sensitive. The scheme and the host are lowercased before.
            let regex = Regex::new(&format!("^(?:{url})$"))
                .with_context(|| format!("rule for url {url:?}: not a valid regular expression"))?;
            Matcher::Url(regex)
        }
        _ => anyhow::bail!("a rule needs exactly one of `domain` and `url`: {rule:?}"),
    };
    let context = || format!("rule {matcher:?}");
    Ok(Rule {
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
        matcher,
    })
}

impl Rules {
    pub fn from_config(rules: &[RuleConfig]) -> Result<Self> {
        rules
            .iter()
            .map(compile_rule)
            .collect::<Result<_>>()
            .map(Rules)
    }

    /// Applies every matching rule in the file order: remove, then set, then add.
    /// `url` is the normalized URL of the request, see `proxy::match_url`.
    /// Returns whether any rule matched.
    pub fn apply(&self, host: &str, url: &str, headers: &mut HeaderMap) -> bool {
        let mut matched = false;
        for rule in self.0.iter().filter(|rule| rule.matcher.matches(host, url)) {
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
    fn regex_pattern_is_anchored_and_ignores_the_case() {
        let pattern = Pattern::parse(r"/www\.[a-z]{4}\.example\.com/").unwrap();
        assert!(pattern.matches("www.abcd.example.com"));
        assert!(pattern.matches("WWW.ABCD.Example.com."));
        // `{4}`: not 3, not 5.
        assert!(!pattern.matches("www.abc.example.com"));
        assert!(!pattern.matches("www.abcde.example.com"));
        // A part of the host is not enough: the rule may carry credentials.
        assert!(!pattern.matches("www.abcd.example.com.attacker.test"));
        assert!(!pattern.matches("xwww.abcd.example.com"));
        assert!(!pattern.matches("www.abcd.example.com.evil"));
        // The dots were escaped.
        assert!(!pattern.matches("www.abcd.exampleXcom"));
    }

    #[test]
    fn regex_with_its_own_anchors_is_fine() {
        let pattern = Pattern::parse(r"/^api-[a-z]{4}\.example\.org$/").unwrap();
        assert!(pattern.matches("api-abcd.example.org"));
        assert!(!pattern.matches("api-abc.example.org"));
        assert!(!pattern.matches("api-abcd.example.org.attacker.test"));
        assert!(!pattern.matches("www.api-abcd.example.org"));
    }

    #[test]
    fn a_dot_in_brackets_is_a_literal_dot() {
        let pattern = Pattern::parse("/www[.][a-z]{4}[.]example[.]com/").unwrap();
        assert!(pattern.matches("www.abcd.example.com"));
        // A bare `.` would have matched a host with other characters in place of the dots.
        assert!(!pattern.matches("wwwxabcdxexamplexcom"));
        assert!(!pattern.matches("www.abcd.example.com.attacker.test"));
    }

    #[test]
    fn regex_alternation_stays_inside_the_anchors() {
        let pattern = Pattern::parse("/a\\.test|b\\.test/").unwrap();
        assert!(pattern.matches("a.test"));
        assert!(pattern.matches("b.test"));
        assert!(!pattern.matches("xa.test"));
        assert!(!pattern.matches("b.testx"));
    }

    #[test]
    fn invalid_regex_is_rejected_at_load() {
        assert!(Pattern::parse("/(unclosed/").is_err());
        // A lone slash or `//` is not a regex: it falls through to the host rules and is rejected there
        // or kept as a literal host.
        assert!(Pattern::parse("/").is_ok());
        assert!(!Pattern::parse("/").unwrap().matches("example.com"));
    }

    #[test]
    fn ipv6_literal_is_matched_without_brackets() {
        assert!(Pattern::parse("::1").unwrap().matches("[::1]"));
    }

    #[test]
    fn applies_remove_set_add_in_order() {
        let rules = Rules::from_config(&[RuleConfig {
            domain: Some("*.example.com".into()),
            url: None,
            set: map(&[("x-debug", "1")]),
            add: map(&[("x-tag", "b")]),
            remove: vec!["cookie".into()],
        }])
        .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert("cookie", HeaderValue::from_static("a=b"));
        headers.insert("x-debug", HeaderValue::from_static("0"));
        headers.insert("x-tag", HeaderValue::from_static("a"));

        assert!(rules.apply("www.example.com", "https://www.example.com/", &mut headers));
        assert!(!headers.contains_key("cookie"));
        assert_eq!(headers["x-debug"], "1");
        let tags: Vec<_> = headers.get_all("x-tag").iter().collect();
        assert_eq!(tags, ["a", "b"]);

        let mut other = HeaderMap::new();
        other.insert("cookie", HeaderValue::from_static("a=b"));
        assert!(!rules.apply("example.org", "https://example.org/", &mut other));
        assert!(other.contains_key("cookie"));
    }

    #[test]
    fn invalid_header_is_rejected_at_load() {
        let bad = Rules::from_config(&[RuleConfig {
            domain: Some("example.com".into()),
            url: None,
            set: map(&[("bad name", "1")]),
            add: BTreeMap::new(),
            remove: vec![],
        }]);
        assert!(bad.is_err());
    }

    fn url_rule(url: &str) -> Rules {
        Rules::from_config(&[RuleConfig {
            domain: None,
            url: Some(url.into()),
            set: map(&[("x-test", "1")]),
            add: BTreeMap::new(),
            remove: vec![],
        }])
        .unwrap()
    }

    fn fires(rules: &Rules, url: &str) -> bool {
        let host = url.split('/').nth(2).unwrap();
        rules.apply(host, url, &mut HeaderMap::new())
    }

    #[test]
    fn url_rule_matches_the_whole_url() {
        let rules =
            url_rule("^https?://example[.]com/app/test_[a-z]{1,10}(?:[1-9][0-9]{0,2})?/.*$");
        assert!(fires(&rules, "https://example.com/app/test_abc/"));
        assert!(fires(&rules, "http://example.com/app/test_abc12/x/y?z=1"));
        assert!(fires(&rules, "https://example.com/app/test_a999/index.php"));
        // the name: 1 to 10 letters, then at most 3 digits that do not start with 0
        assert!(!fires(&rules, "https://example.com/app/test_/"));
        assert!(!fires(&rules, "https://example.com/app/test_abcdefghijk/"));
        assert!(!fires(&rules, "https://example.com/app/test_abc0/"));
        assert!(!fires(&rules, "https://example.com/app/test_abc1234/"));
        // the case counts in the path
        assert!(!fires(&rules, "https://example.com/app/test_ABC/"));
        // another path, another host, another scheme
        assert!(!fires(&rules, "https://example.com/xapp/test_abc/"));
        assert!(!fires(&rules, "https://example.com/other/"));
        assert!(!fires(&rules, "https://other.test/app/test_abc/"));
        assert!(!fires(&rules, "ftp://example.com/app/test_abc/"));
        // a part of the URL is not enough: the rule may carry credentials
        assert!(!fires(
            &rules,
            "https://example.com.attacker.test/app/test_abc/"
        ));
        assert!(!fires(
            &rules,
            "https://attacker.test/?u=https://example.com/app/test_abc/"
        ));
    }

    #[test]
    fn url_rule_without_its_own_anchors_is_still_anchored() {
        let rules = url_rule("https://example[.]com/app/");
        assert!(fires(&rules, "https://example.com/app/"));
        assert!(!fires(&rules, "https://example.com/app/more"));
        assert!(!fires(&rules, "xhttps://example.com/app/"));
    }

    #[test]
    fn a_rule_needs_exactly_one_of_domain_and_url() {
        let both = RuleConfig {
            domain: Some("example.com".into()),
            url: Some("^https://example[.]com/$".into()),
            set: BTreeMap::new(),
            add: BTreeMap::new(),
            remove: vec![],
        };
        let neither = RuleConfig {
            domain: None,
            url: None,
            set: BTreeMap::new(),
            add: BTreeMap::new(),
            remove: vec![],
        };
        assert!(Rules::from_config(&[both]).is_err());
        assert!(Rules::from_config(&[neither]).is_err());
        assert!(
            Rules::from_config(&[RuleConfig {
                domain: None,
                url: Some("(unclosed".into()),
                set: BTreeMap::new(),
                add: BTreeMap::new(),
                remove: vec![],
            }])
            .is_err()
        );
    }
}
