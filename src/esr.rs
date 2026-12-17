//! Extended support releases that share a product with the regular release:
//! Firefox ESR 140.6 and Firefox 146.0 are both "Firefox" (`esr_lines` in the
//! catalog). A version X.Y with Y above 0 belongs to the ESR line X.
//!
//! Mozilla's records list the first fixed version of each line ("140.6 up to
//! 140.*", "146 and later") and leave every other version affected. A record
//! that does not name a supported ESR line says nothing about it: the flaw
//! came after the line branched, or its fix was not backported. Either way no
//! ESR release will ever clear it, so an up-to-date ESR would carry a growing
//! list of findings nobody can act on. Such a line is read as unaffected.
//! Lines whose support had ended when the CVE was published stay affected.
use crate::feed::{Affected, Span};
use chrono::{DateTime, Duration, Utc};
use std::collections::{BTreeMap, HashSet};

/// ESR releases come every four to eight weeks; a line is taken as supported
/// this long after the last record that names it.
const SUPPORTED_AFTER: Duration = Duration::days(70);
/// Records of one release day are not all published the same day.
const SUPPORTED_BEFORE: Duration = Duration::days(14);

fn numbers(version: &str) -> impl Iterator<Item = u64> + '_ {
    version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse().ok())
}

/// The ESR line a fixed range names: 140 for "140.6 up to 140.*".
fn named_line(span: &Span) -> Option<u64> {
    if span.affected {
        return None;
    }
    let (start, end) = (span.start.as_deref()?, span.end.as_deref()?);
    let mut start = numbers(start);
    let (major, minor) = (start.next()?, start.next()?);
    (minor > 0 && end == format!("{major}.*")).then_some(major)
}

/// The regular release that fixes an entry: 146 for "146 and later".
fn regular_fix(entry: &Affected) -> Option<u64> {
    entry
        .spans
        .iter()
        .filter(|span| !span.affected && span.end.is_none())
        .filter_map(|span| numbers(span.start.as_deref()?).next())
        .min()
}

/// Whether an entry is written as fixed releases only.
fn lists_fixes(entry: &Affected) -> bool {
    entry.default_affected && entry.spans.iter().all(|span| !span.affected)
}

/// Marks the supported ESR lines an entry does not name as unaffected, for
/// every product in `products`. Returns how many entries changed.
pub fn apply<'a>(
    entries: impl Iterator<Item = &'a mut Affected>,
    products: &HashSet<&str>,
    published: &dyn Fn(&str) -> Option<DateTime<Utc>>,
) -> usize {
    let mut entries: Vec<(&mut Affected, DateTime<Utc>)> = entries
        .filter(|entry| products.contains(entry.product.as_str()) && lists_fixes(entry))
        .filter_map(|entry| {
            let date = published(&entry.cve)?;
            Some((entry, date))
        })
        .collect();
    // When each line of each product was named first and last.
    let mut lines: BTreeMap<(String, u64), (DateTime<Utc>, DateTime<Utc>)> = BTreeMap::new();
    for (entry, date) in &entries {
        for line in entry.spans.iter().filter_map(named_line) {
            let seen = lines
                .entry((entry.product.clone(), line))
                .or_insert((*date, *date));
            seen.0 = seen.0.min(*date);
            seen.1 = seen.1.max(*date);
        }
    }
    let mut changed = 0;
    for (entry, date) in &mut entries {
        let Some(fix) = regular_fix(entry) else {
            continue;
        };
        let named: Vec<u64> = entry.spans.iter().filter_map(named_line).collect();
        let supported: Vec<u64> = lines
            .range((entry.product.clone(), 0)..(entry.product.clone(), fix))
            .filter(|((_, line), (first, last))| {
                !named.contains(line)
                    && *date >= *first - SUPPORTED_BEFORE
                    && *date <= *last + SUPPORTED_AFTER
            })
            .map(|((_, line), _)| *line)
            .collect();
        for line in &supported {
            entry.spans.push(Span {
                affected: false,
                start: Some(format!("{line}.1")),
                start_inclusive: true,
                end: Some(format!("{line}.*")),
                end_inclusive: true,
                module_builds: false,
            });
        }
        changed += usize::from(!supported.is_empty());
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::VersionScheme;

    fn fixed_from(start: &str, end: Option<&str>) -> Span {
        Span {
            affected: false,
            start: Some(start.into()),
            start_inclusive: true,
            end: end.map(String::from),
            end_inclusive: end.is_some(),
            module_builds: false,
        }
    }

    fn entry(cve: &str, spans: Vec<Span>) -> Affected {
        Affected {
            cve: cve.into(),
            product: "mozilla-firefox".into(),
            spans,
            default_affected: true,
            fixed: None,
            fix_url: None,
            scheme: VersionScheme::Generic,
        }
    }

    #[test]
    fn supported_lines_a_record_does_not_name_are_unaffected() {
        let day = |text: &str| {
            DateTime::parse_from_rfc3339(&format!("{text}T00:00:00Z"))
                .unwrap()
                .with_timezone(&Utc)
        };
        let dates: BTreeMap<&str, DateTime<Utc>> = [
            // ESR 128 was last named in March, ESR 140 from June on.
            ("CVE-A", day("2026-03-10")),
            ("CVE-B", day("2026-06-02")),
            ("CVE-C", day("2026-10-13")),
            ("CVE-D", day("2026-10-20")),
            ("CVE-E", day("2026-10-20")),
        ]
        .into();
        let mut entries = vec![
            entry(
                "CVE-A",
                vec![fixed_from("128.9", Some("128.*")), fixed_from("137", None)],
            ),
            entry(
                "CVE-B",
                vec![fixed_from("140.1", Some("140.*")), fixed_from("141", None)],
            ),
            entry(
                "CVE-C",
                vec![fixed_from("140.4", Some("140.*")), fixed_from("144", None)],
            ),
            // Fixed in the regular release only.
            entry("CVE-D", vec![fixed_from("144.0.2", None)]),
            // Ranges of affected versions are left as written.
            Affected {
                default_affected: false,
                spans: vec![Span {
                    affected: true,
                    start: None,
                    start_inclusive: true,
                    end: Some("144".into()),
                    end_inclusive: false,
                    module_builds: false,
                }],
                ..entry("CVE-E", vec![])
            },
        ];
        let products = HashSet::from(["mozilla-firefox"]);
        let changed = apply(entries.iter_mut(), &products, &|cve| {
            dates.get(cve).copied()
        });
        assert_eq!(changed, 1);
        let only_regular = &entries[3];
        // The supported ESR line is not held against the record; the regular
        // release and the line whose support ended are.
        assert_eq!(only_regular.affects("140.4.0"), Some(false));
        assert_eq!(only_regular.affects("140.1.0"), Some(false));
        assert_eq!(only_regular.affects("144.0.1"), Some(true));
        assert_eq!(only_regular.affects("140.0.4"), Some(true));
        assert_eq!(only_regular.affects("128.14.0"), Some(true));
        assert_eq!(only_regular.affects("144.0.2"), Some(false));
        // A record that names the line keeps its own fix.
        assert_eq!(entries[2].affects("140.3.0"), Some(true));
        assert_eq!(entries[2].affects("140.4.0"), Some(false));
        assert_eq!(entries[4].affects("140.4.0"), Some(true));
        // Other products are untouched.
        let mut other = vec![Affected {
            product: "other".into(),
            ..entry("CVE-D", vec![fixed_from("144.0.2", None)])
        }];
        assert_eq!(
            apply(other.iter_mut(), &products, &|cve| dates.get(cve).copied()),
            0
        );
    }
}
