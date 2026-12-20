//! CVE JSON 5 records from a CVEProject/cvelistV5 checkout, indexed
//! incrementally with `git diff` so a run reparses only changed records.
use crate::catalog::{Catalog, Listing};
use crate::feed::{
    compare_versions, Affected, Confidence, CveRecord, Kev, Matcher, Product, Score, ScoreOrigin,
    Span, Ssvc, VersionScheme,
};
use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    process::Command,
};

const MAX_DESCRIPTION_CHARS: usize = 2000;
const MAX_REFERENCES: usize = 8;

/// What a record contributes to the feed. KEV and EPSS are merged later.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Parsed {
    pub record: CveRecord,
    pub affected: Vec<Affected>,
    /// Windows releases named by this record.
    #[serde(default)]
    pub windows: Vec<Product>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Index {
    pub commit: Option<String>,
    pub records: BTreeMap<String, Parsed>,
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn timestamp(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .ok()
        .or_else(|| {
            NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
                .ok()
                .map(|time| time.and_utc())
        })
}

fn truncate(value: &str, max: usize) -> String {
    let value = value.trim();
    match value.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &value[..end]),
        None => value.to_string(),
    }
}

/// A usable version from a CVE "version"/"lessThan" field, or None for
/// placeholders such as "0", "*", "n/a" or "unspecified".
fn clean(value: &str) -> Option<String> {
    // Microsoft has pasted zero-width spaces after a build number.
    let value = value.replace(['\u{200b}', '\u{200c}', '\u{200d}', '\u{feff}'], "");
    let value = value.trim().trim_start_matches(['<', '>', '=', ' ']).trim();
    // ZDI writes "24.08 (x64)".
    let value = value.split(" (").next().unwrap_or("").trim();
    // "v8.4.4" and Mozilla's "ESR68.6": endpoints report the bare number, and
    // a leading word would sort below every version.
    let value = ["v", "V", "ESR", "esr"]
        .iter()
        .find_map(|prefix| value.strip_prefix(prefix))
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(value);
    let lower = value.to_ascii_lowercase();
    let placeholder =
        ["0", "*", "-", "n/a", "na", "unspecified", "unknown", "all"].contains(&lower.as_str());
    (!placeholder && value.chars().any(|c| c.is_ascii_digit()) && !value.contains(' '))
        .then(|| value.to_string())
}

/// GitHub-style expressions: "< 2.43.7", ">= 2.44.0-rc0, < 2.44.4".
fn constraint(expression: &str, affected: bool) -> Option<Span> {
    let mut span = Span {
        affected,
        start: None,
        start_inclusive: true,
        end: None,
        end_inclusive: false,
        module_builds: false,
    };
    for part in expression
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let (operator, version) = ["<=", ">=", "<", ">", "="]
            .iter()
            .find_map(|operator| part.strip_prefix(operator).map(|rest| (*operator, rest)))?;
        let version = clean(version)?;
        match operator {
            "<" => (span.end, span.end_inclusive) = (Some(version), false),
            "<=" => (span.end, span.end_inclusive) = (Some(version), true),
            ">" => (span.start, span.start_inclusive) = (Some(version), false),
            ">=" => (span.start, span.start_inclusive) = (Some(version), true),
            _ => {
                span.start = Some(version.clone());
                span.end = Some(version);
                span.end_inclusive = true;
            }
        }
    }
    (span.start.is_some() || span.end.is_some()).then_some(span)
}

fn span(entry: &Value) -> Option<Span> {
    let affected = match text(entry, "status") {
        "affected" => true,
        "unaffected" => false,
        _ => return None,
    };
    if text(entry, "versionType").eq_ignore_ascii_case("git") {
        return None;
    }
    let version = text(entry, "version");
    let less = entry.get("lessThan").and_then(Value::as_str);
    let less_equal = entry.get("lessThanOrEqual").and_then(Value::as_str);
    if less.is_none() && less_equal.is_none() && version.trim_start().starts_with(['<', '>', '=']) {
        return constraint(version, affected);
    }
    let mut start = clean(version);
    let (end, end_inclusive) = match (less, less_equal) {
        (Some(bound), _) | (None, Some(bound)) if bound.trim() == "*" => (None, false),
        (Some(bound), _) => (Some(clean(bound)?), false),
        (None, Some(bound)) => (Some(clean(bound)?), true),
        // A single version.
        (None, None) => (Some(start.clone()?), true),
    };
    // Google writes "version X, lessThan X" for "below X".
    if less.is_some() && start == end {
        start = None;
    }
    Some(Span {
        affected,
        start,
        start_inclusive: true,
        end,
        end_inclusive,
        module_builds: false,
    })
}

/// The release line of a version: its first number and the one after it
/// ((15, Some(3)) for "15.3").
fn line(version: &str) -> Option<(u64, Option<u64>)> {
    let mut numbers = version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u64>().ok());
    Some((numbers.next()??, numbers.next().flatten()))
}

/// Vendors list one "below X" range per release line (Apple's "< 13.7.5",
/// "< 14.7.5", "< 15.3"); without lower bounds a patched 14.7.5 would fall
/// below 15.3. Each range above the lowest starts right after the line of
/// the range before it, so a line the record skips ("< 15.8", "< 27") stays
/// affected. Lines are major versions, or minor versions where the ranges
/// share a major ("< 10.14.6", "< 10.15.2").
pub(crate) fn branch_ranges(spans: &mut [Span]) {
    let open: Vec<usize> = (0..spans.len()).filter(|&i| spans[i].affected).collect();
    if open.len() < 2
        || open
            .iter()
            .any(|&i| spans[i].start.is_some() || spans[i].end.is_none())
    {
        return;
    }
    let mut ordered = open;
    ordered.sort_by(|&a, &b| {
        compare_versions(
            spans[a].end.as_deref().unwrap(),
            spans[b].end.as_deref().unwrap(),
        )
    });
    let mut previous: Option<(u64, Option<u64>)> = None;
    for index in ordered {
        let current = spans[index].end.as_deref().and_then(line);
        if let (Some((major, minor)), Some((current_major, current_minor))) = (previous, current) {
            if current_major > major {
                spans[index].start = Some((major + 1).to_string());
            } else if current_major == major {
                if let (Some(minor), Some(current_minor)) = (minor, current_minor) {
                    if current_minor > minor {
                        spans[index].start = Some(format!("{major}.{}", minor + 1));
                    }
                }
            }
        }
        previous = current.or(previous);
    }
}

/// Oracle's notation: each listed version is the newest affected version of
/// its release line, so "8u451" covers 8u0..=8u451 and "17.0.15" covers
/// 17.0.0..=17.0.15. Values may name several products ("Java SE: 7u251,
/// 8u241, 11.0.6", "Oracle Java SE:8u311", "Oracle GraalVM ...:21.3.0");
/// only Java SE ones count, without the separate "-perf" packs. Unlisted
/// lines are not affected: Oracle does not assess end-of-life releases.
fn latest_per_line(entry: &Value) -> Option<Vec<Span>> {
    let mut spans = Vec::new();
    for version in entry
        .get("versions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|version| text(version, "status") == "affected")
    {
        let raw = text(version, "version");
        let (prefix, list) = match raw.rsplit_once(':') {
            Some((prefix, list)) => (prefix.trim(), list),
            None => ("", raw),
        };
        let lower = prefix.to_ascii_lowercase();
        if !prefix.is_empty()
            && (!lower.contains("java se")
                || lower.contains("embedded")
                || lower.contains("graalvm"))
        {
            continue;
        }
        for value in list.split(',').map(str::trim) {
            if value.is_empty()
                || value.contains('-')
                || !value.starts_with(|c: char| c.is_ascii_digit())
            {
                continue;
            }
            // "8u451" -> "8u0"; "17.0.15" -> "17.0.0"; "27" -> just 27.
            let start = if let Some((release, _)) = value.split_once('u') {
                format!("{release}u0")
            } else {
                let parts: Vec<&str> = value.split('.').collect();
                if parts.len() >= 2 {
                    format!("{}.{}.0", parts[0], parts[1])
                } else {
                    value.to_string()
                }
            };
            spans.push(Span {
                affected: true,
                start: Some(start),
                start_inclusive: true,
                end: Some(value.to_string()),
                end_inclusive: true,
                module_builds: false,
            });
        }
    }
    (!spans.is_empty()).then_some(spans)
}

/// Spans and default status of an "affected" entry; None when unusable.
fn entry_spans(
    entry: &Value,
    transform: &dyn Fn(&str) -> Option<String>,
) -> Option<(Vec<Span>, bool)> {
    let spans: Vec<Span> = entry
        .get("versions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(span)
        .filter_map(|mut span| {
            span.start = match span.start {
                Some(start) => Some(transform(&start)?),
                None => None,
            };
            span.end = match span.end {
                Some(end) => Some(transform(&end)?),
                None => None,
            };
            Some(span)
        })
        .collect();
    if spans.is_empty() {
        return None;
    }
    // Some CNAs set defaultStatus "affected" next to explicit upper bounds;
    // honour it only for records that list nothing but fixed releases.
    let any_affected = spans.iter().any(|span| span.affected);
    let default_affected = !any_affected && text(entry, "defaultStatus") != "unaffected";
    Some((spans, default_affected))
}

/// Whether the entry names nothing but single affected versions ("24.08").
/// Researchers' advisories list the version they tested, not the range: such
/// an entry says where the vulnerability was found, and ranges from CISA or
/// NVD are added to it instead of being ignored.
pub(crate) fn points_only(spans: &[Span], default_affected: bool) -> bool {
    !default_affected
        && !spans.is_empty()
        && spans.iter().all(|span| {
            span.affected && span.end_inclusive && span.start.is_some() && span.start == span.end
        })
}

/// Node.js records list the newest affected release of each supported line
/// as a single version ("22.22.3", "24.16.0"): the releases of that major
/// line up to it are affected (`Entry::latest_of_major`).
fn extend_to_major_lines(spans: &mut [Span]) {
    for span in spans.iter_mut().filter(|span| {
        span.affected && span.end_inclusive && span.start.is_some() && span.start == span.end
    }) {
        if let Some((major, _)) = span.end.as_deref().and_then(line) {
            span.start = Some(major.to_string());
        }
    }
}

/// On the release lines before the one a record names, a product listed in
/// `updated_by` carries the fix (Safari updates WebKit on older macOS
/// releases). When the record lists one of those products too, each "below
/// X" range of `spans` starts at X's release line; the older lines are
/// judged by the other product's installed version.
fn start_at_named_lines(spans: &mut [Span]) {
    for span in spans
        .iter_mut()
        .filter(|span| span.affected && span.start.is_none())
    {
        if let Some((major, _)) = span.end.as_deref().and_then(line) {
            span.start = Some(major.to_string());
        }
    }
}

/// The fixes worth showing: upper bounds of affected ranges, else the first
/// fixed release of each line.
pub fn fixed_text(spans: &[Span]) -> Option<String> {
    let mut fixes: Vec<&str> = spans
        .iter()
        .filter(|span| span.affected && !span.end_inclusive)
        .filter_map(|span| span.end.as_deref())
        .collect();
    if fixes.is_empty() {
        fixes = spans
            .iter()
            .filter(|span| !span.affected)
            .filter_map(|span| span.start.as_deref())
            .collect();
    }
    fixes.retain(|fix| !fix.contains('*'));
    fixes.sort_by(|a, b| compare_versions(b, a));
    fixes.dedup();
    fixes.truncate(3);
    (!fixes.is_empty()).then(|| fixes.join(", "))
}

/// The build of "10.0.<build>.<revision>"; None for "10.0.0", which names no
/// release (Windows 10 began with build 10240).
fn windows_build(version: &str) -> Option<u32> {
    let build: u32 = version
        .trim()
        .strip_prefix("10.0.")?
        .split('.')
        .next()?
        .parse()
        .ok()?;
    (build >= 10240).then_some(build)
}

/// Builds of the Windows client releases, by the label in Microsoft's
/// product names ("Windows 10 Version 21H2", "Windows 11 version 24H2").
const WINDOWS_CLIENT_RELEASES: &[(&str, &str, u32)] = &[
    ("windows 10", "1507", 10240),
    ("windows 10", "1511", 10586),
    ("windows 10", "1607", 14393),
    ("windows 10", "1703", 15063),
    ("windows 10", "1709", 16299),
    ("windows 10", "1803", 17134),
    ("windows 10", "1809", 17763),
    ("windows 10", "1903", 18362),
    ("windows 10", "1909", 18363),
    ("windows 10", "2004", 19041),
    ("windows 10", "20h2", 19042),
    ("windows 10", "21h1", 19043),
    ("windows 10", "21h2", 19044),
    ("windows 10", "22h2", 19045),
    ("windows 11", "21h2", 22000),
    ("windows 11", "22h2", 22621),
    ("windows 11", "23h2", 22631),
    ("windows 11", "24h2", 26100),
    ("windows 11", "25h2", 26200),
];

/// Releases that are one code base and get the same update revisions: a fix
/// in 19041.3803 is in 19044.3803 too.
const WINDOWS_SERVICING: &[&[u32]] = &[
    &[18362, 18363],
    &[19041, 19042, 19043, 19044, 19045],
    &[22621, 22631],
    &[26100, 26200],
];

fn same_servicing(left: u32, right: u32) -> bool {
    left == right
        || WINDOWS_SERVICING
            .iter()
            .any(|builds| builds.contains(&left) && builds.contains(&right))
}

/// Windows release named by Microsoft's CVE product and version entry, e.g.
/// ("Windows 11 Version 24H2", 10.0.26100.0 up to 10.0.26100.1742) ->
/// (false, 26100). Microsoft's records mix the numbers up, so the release is
/// taken from the product name where it carries one, then from the first
/// affected version, then from the fixed build:
///
/// - the first affected version has been "10.0.0" (Windows 11 21H2 through
///   2024) and the build of the release before ("10.0.19043.0" for Windows
///   10 21H2 from 2022 to 2024);
/// - the fixed build has been a sibling's ("10.0.19041.3803" for Windows 10
///   21H2, "10.0.26200.4349" for Windows Server 2025), which is the same
///   revision (`same_servicing`);
/// - a fixed build of an unrelated release ("10.0.22621.1574" for Windows
///   11 21H2) says nothing usable, and the entry is skipped.
fn windows_release(vendor: &str, product: &str, version: &Value) -> Option<(bool, u32, String)> {
    if !vendor.trim().eq_ignore_ascii_case("microsoft") {
        return None;
    }
    let lower = product.trim().to_ascii_lowercase();
    let server = lower.starts_with("windows server");
    if !(server || lower.starts_with("windows 10") || lower.starts_with("windows 11")) {
        return None;
    }
    let named = WINDOWS_CLIENT_RELEASES
        .iter()
        .find(|(system, label, _)| {
            !server
                && lower.starts_with(system)
                && lower.split_whitespace().any(|word| word == *label)
        })
        .map(|(_, _, build)| *build);
    let fixed = ["lessThan", "lessThanOrEqual"]
        .iter()
        .find_map(|key| windows_build(text(version, key)));
    let first = windows_build(text(version, "version"));
    // Without a build in either field the entry sets no range ("N/A").
    let build = named
        .filter(|_| first.or(fixed).is_some())
        .or(first)
        .or(fixed)
        .map(|build| if server { server_build(build) } else { build })?;
    if fixed.is_some_and(|fixed| !same_servicing(fixed, build)) {
        return None;
    }
    let name = product
        .trim()
        .replace(" (Server Core installation)", "")
        .replace(" version ", " Version ");
    Some((server, build, name))
}

/// The build a Windows Server release reports. Windows Server 2025 shares
/// its updates with Windows 11 25H2 and some of its records name that
/// release's build (26200), which no server reports.
fn server_build(build: u32) -> u32 {
    match build {
        26200 => 26100,
        other => other,
    }
}

fn windows_version(build: u32) -> impl Fn(&str) -> Option<String> {
    move |version: &str| {
        let rest = version.trim().strip_prefix("10.0.")?;
        (rest.split('.').next()?.parse::<u32>().ok()? == build).then(|| rest.to_string())
    }
}

/// A Windows version entry written in the builds of its release: a first
/// affected version of "10.0.0" or of another release ("10.0.19043.0" up to
/// "10.0.19044.2486") becomes the release's first build, and a fixed build
/// of a sibling release keeps its revision ("10.0.19041.3803" of Windows 10
/// 21H2 is "10.0.19044.3803").
fn windows_entry(version: &Value, build: u32) -> Value {
    let mut entry = version.clone();
    if windows_build(text(version, "version")) != Some(build) {
        entry["version"] = Value::String(format!("10.0.{build}.0"));
    }
    for key in ["lessThan", "lessThanOrEqual"] {
        let bound = text(version, key).trim();
        if windows_build(bound).is_some_and(|written| written != build) {
            let revision = bound.splitn(4, '.').nth(3).unwrap_or("0");
            entry[key] = Value::String(format!("10.0.{build}.{revision}"));
        }
    }
    entry
}

fn scores(container: &Value, origin: ScoreOrigin, provider: &str) -> Vec<Score> {
    let mut scores = Vec::new();
    for metric in container
        .get("metrics")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for (key, version) in [
            ("cvssV4_0", "4.0"),
            ("cvssV3_1", "3.1"),
            ("cvssV3_0", "3.0"),
            ("cvssV2_0", "2.0"),
        ] {
            let Some(cvss) = metric.get(key) else {
                continue;
            };
            let Some(base_score) = cvss.get("baseScore").and_then(Value::as_f64) else {
                continue;
            };
            let score = Score {
                origin,
                provider: provider.to_string(),
                version: version.into(),
                base_score: base_score as f32,
                vector: cvss
                    .get("vectorString")
                    .and_then(Value::as_str)
                    .map(|vector| truncate(vector, 200)),
            };
            if !scores.contains(&score) {
                scores.push(score);
            }
        }
    }
    scores
}

fn adp_extras(adp: &Value, ssvc: &mut Option<Ssvc>, kev: &mut Option<Kev>) {
    for metric in adp
        .get("metrics")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(other) = metric.get("other") else {
            continue;
        };
        let content = other.get("content").unwrap_or(&Value::Null);
        match text(other, "type") {
            "ssvc" => {
                let option = |name: &str| {
                    content
                        .get("options")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .find_map(|option| option.get(name).and_then(Value::as_str))
                        .map(str::to_ascii_lowercase)
                };
                if let Some(exploitation) = option("Exploitation") {
                    *ssvc = Some(Ssvc {
                        exploitation,
                        automatable: option("Automatable").map(|value| value == "yes"),
                        technical_impact: option("Technical Impact"),
                    });
                }
            }
            "kev" => {
                if let Ok(added) = NaiveDate::parse_from_str(text(content, "dateAdded"), "%Y-%m-%d")
                {
                    kev.get_or_insert(Kev {
                        added,
                        due: None,
                        ransomware: false,
                    });
                }
            }
            _ => {}
        }
    }
}

fn references(containers: &[&Value]) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for container in containers {
        for reference in container
            .get("references")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let url = text(reference, "url").trim();
            if (url.starts_with("https://") || url.starts_with("http://"))
                && url.len() <= 500
                && !urls.iter().any(|known| known == url)
            {
                urls.push(url.to_string());
            }
        }
    }
    urls.truncate(MAX_REFERENCES);
    urls
}

fn merge(
    affected: &mut Vec<Affected>,
    cve: &str,
    product: &str,
    spans: Vec<Span>,
    default_affected: bool,
) {
    match affected.iter_mut().find(|entry| entry.product == product) {
        Some(entry) => {
            for span in spans {
                if !entry.spans.contains(&span) {
                    entry.spans.push(span);
                }
            }
            entry.default_affected |= default_affected;
            entry.fixed = fixed_text(&entry.spans);
        }
        None => affected.push(Affected {
            cve: cve.to_string(),
            product: product.to_string(),
            fixed: fixed_text(&spans),
            spans,
            default_affected,
            fix_url: None,
            scheme: VersionScheme::Generic,
        }),
    }
}

/// Parses one CVE JSON 5 document. None for rejected or unrelated records.
#[cfg(test)]
pub fn parse(document: &Value, catalog: &Catalog) -> Option<Parsed> {
    parse_record(document, catalog, true)
}

fn parse_record(document: &Value, catalog: &Catalog, require_affected: bool) -> Option<Parsed> {
    let metadata = document.get("cveMetadata")?;
    if !text(metadata, "state").eq_ignore_ascii_case("PUBLISHED") {
        return None;
    }
    let id = text(metadata, "cveId").to_string();
    let published_year = {
        use chrono::Datelike;
        timestamp(text(metadata, "datePublished")).map(|date| date.year())
    };
    let containers = document.get("containers")?;
    let cna = containers.get("cna")?;
    let adps: Vec<&Value> = containers
        .get("adp")
        .and_then(Value::as_array)
        .map(|adps| adps.iter().collect())
        .unwrap_or_default();

    let mut affected: Vec<Affected> = Vec::new();
    let mut windows: Vec<Product> = Vec::new();
    // ADP entries (e.g. CISA's CPE-based ranges) fill in products the CNA
    // did not describe in comparable terms.
    for (source, container) in
        std::iter::once((true, cna)).chain(adps.iter().map(|adp| (false, *adp)))
    {
        let mut found: Vec<(String, Vec<Span>, bool)> = Vec::new();
        for entry in container
            .get("affected")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let vendor = text(entry, "vendor");
            let product = text(entry, "product");
            let cpes: Vec<String> = entry
                .get("cpes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect();
            let selected = catalog.select(vendor, product, &cpes);
            for (selected, fixed_only) in &selected {
                let spans = match selected.versions {
                    Listing::Ranges => entry_spans(entry, &|v| selected.bound(v, published_year)),
                    Listing::LatestPerLine => latest_per_line(entry).map(|spans| (spans, false)),
                };
                if let Some((mut spans, default_affected)) = spans {
                    if selected.latest_of_major {
                        extend_to_major_lines(&mut spans);
                    }
                    // The product reads this name only where it lists the
                    // fixed releases of every line (`Selector::fixed_only`).
                    if *fixed_only && spans.iter().any(|span| span.affected) {
                        continue;
                    }
                    found.push((selected.key.clone(), spans, default_affected));
                }
            }
            // Products the catalog does not curate: the CNA's or CISA's
            // versions under each application CPE named, for the inferred
            // products of the "main" channel (`crate::translate`).
            if selected.is_empty() {
                let mut named: Vec<String> = cpes
                    .iter()
                    .filter(|cpe| cpe.starts_with("cpe:2.3:a:"))
                    .filter_map(|cpe| crate::catalog::cpe_product(cpe))
                    .collect();
                named.sort();
                named.dedup();
                for vendor_product in named {
                    let years = catalog.years(&vendor_product);
                    if let Some((spans, default_affected)) = entry_spans(entry, &|v| years.bound(v))
                    {
                        found.push((
                            crate::translate::product_key(&vendor_product),
                            spans,
                            default_affected,
                        ));
                    }
                }
            }
            for version in entry
                .get("versions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some((server, build, name)) = windows_release(vendor, product, version) else {
                    continue;
                };
                let key = format!(
                    "windows-{}-{build}",
                    if server { "server" } else { "client" }
                );
                let single = serde_json::json!({"versions": [windows_entry(version, build)]});
                if let Some((spans, default_affected)) =
                    entry_spans(&single, &windows_version(build))
                {
                    found.push((key.clone(), spans, default_affected));
                    if !windows.iter().any(|product| product.key == key) {
                        windows.push(Product {
                            key,
                            name,
                            matchers: vec![Matcher::Windows { server, build }],
                            confidence: Confidence::Curated,
                        });
                    }
                }
            }
        }
        for (product, spans, default_affected) in found {
            // The CNA's description of a product wins over ADP additions,
            // unless it only names the versions the vulnerability was seen in.
            if !source
                && affected.iter().any(|entry| {
                    entry.product == product && !points_only(&entry.spans, entry.default_affected)
                })
            {
                continue;
            }
            merge(&mut affected, &id, &product, spans, default_affected);
        }
    }
    // Release lines are told apart once every entry of a product is merged:
    // Apple and Mozilla have listed each line as an entry of its own.
    let listed: Vec<String> = affected.iter().map(|entry| entry.product.clone()).collect();
    for entry in &mut affected {
        branch_ranges(&mut entry.spans);
        let updated_elsewhere = catalog.products.iter().any(|product| {
            product.key == entry.product
                && product.updated_by.iter().any(|key| listed.contains(key))
        });
        if updated_elsewhere {
            start_at_named_lines(&mut entry.spans);
        }
        entry.fixed = fixed_text(&entry.spans);
    }
    if require_affected && affected.is_empty() {
        return None;
    }

    let provider = cna
        .get("providerMetadata")
        .map(|metadata| text(metadata, "shortName"))
        .unwrap_or("")
        .to_string();
    let mut all_scores = scores(cna, ScoreOrigin::Cna, &provider);
    let mut ssvc = None;
    let mut kev = None;
    for adp in &adps {
        let provider = adp
            .get("providerMetadata")
            .map(|metadata| text(metadata, "shortName"))
            .unwrap_or("ADP");
        for score in scores(adp, ScoreOrigin::Adp, provider) {
            if !all_scores.contains(&score) {
                all_scores.push(score);
            }
        }
        adp_extras(adp, &mut ssvc, &mut kev);
    }
    let description = cna
        .get("descriptions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|description| {
            text(description, "lang")
                .to_ascii_lowercase()
                .starts_with("en")
        })
        .map(|description| truncate(text(description, "value"), MAX_DESCRIPTION_CHARS))
        .unwrap_or_default();
    let title = Some(truncate(text(cna, "title"), 300)).filter(|title| !title.is_empty());
    let mut containers = vec![cna];
    containers.extend(adps.iter().copied());
    let references = references(&containers);
    // Oracle names no fixed version: point to its Critical Patch Update.
    if let Some(advisory) = references
        .iter()
        .find(|url| url.contains("oracle.com/security-alerts/"))
    {
        for entry in affected.iter_mut().filter(|entry| {
            catalog.products.iter().any(|product| {
                product.key == entry.product && product.versions == Listing::LatestPerLine
            })
        }) {
            entry.fix_url = Some(advisory.clone());
        }
    }
    Some(Parsed {
        record: CveRecord {
            id,
            published: timestamp(text(metadata, "datePublished")),
            modified: timestamp(text(metadata, "dateUpdated")),
            title,
            description,
            scores: all_scores,
            epss: None,
            kev,
            ssvc,
            references,
        },
        affected,
        windows,
    })
}

fn parse_file(path: &Path, catalog: &Catalog, require_affected: bool) -> Result<Option<Parsed>> {
    let bytes = std::fs::read(path).with_context(|| format!("Cannot read {}", path.display()))?;
    let document: Value = match serde_json::from_slice(&bytes) {
        Ok(document) => document,
        Err(error) => {
            eprintln!("warning: skipping {}: {error}", path.display());
            return Ok(None);
        }
    };
    Ok(parse_record(&document, catalog, require_affected))
}

/// cves/2025/10xxx/CVE-2025-10585.json for CVE-2025-10585.
pub fn record_path(repo: &Path, id: &str) -> Option<PathBuf> {
    let mut parts = id.split('-');
    let (_, year, number) = (parts.next()?, parts.next()?, parts.next()?);
    let thousands = number.parse::<u64>().ok()? / 1000;
    Some(
        repo.join("cves")
            .join(year)
            .join(format!("{thousands}xxx"))
            .join(format!("{id}.json")),
    )
}

/// A published record by ID, even when the catalog selects none of its
/// products (MSRC, NVD or a distribution names the product instead).
pub fn load_any(repo: &Path, id: &str, catalog: &Catalog) -> Result<Option<Parsed>> {
    match record_path(repo, id) {
        Some(path) if path.exists() => parse_file(&path, catalog, false),
        _ => Ok(None),
    }
}

fn git(repo: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

fn walk(directory: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(directory)
        .with_context(|| format!("Cannot list {}", directory.display()))?
    {
        let path = entry?.path();
        if path.is_dir() {
            walk(&path, files)?;
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("CVE-") && name.ends_with(".json"))
        {
            files.push(path);
        }
    }
    Ok(())
}

fn id_of(path: &Path) -> Option<String> {
    path.file_stem()?.to_str().map(String::from)
}

/// Brings the index up to date. With a known previous commit only the files
/// `git diff` reports are reparsed; otherwise (first run, a non-git copy or a
/// catalog change) every record is. Records are kept when the catalog
/// selects one of their products or when another source (NVD, OSV) names
/// them in `wanted`.
pub fn update(
    repo: &Path,
    catalog: &Catalog,
    wanted: &HashSet<String>,
    index: &mut Index,
    full: bool,
) -> Result<usize> {
    let head = git(repo, &["rev-parse", "HEAD"]).map(|head| head.trim().to_string());
    let changed = match (&index.commit, &head) {
        _ if full => None,
        (Some(old), Some(new)) if old == new => Some(Vec::new()),
        (Some(old), Some(new)) => git(
            repo,
            &[
                "diff",
                "--name-only",
                "--no-renames",
                old,
                new,
                "--",
                "cves",
            ],
        )
        .map(|output| {
            output
                .lines()
                .map(|line| repo.join(line))
                .collect::<Vec<_>>()
        }),
        _ => None,
    };
    let files = match changed {
        Some(files) => files,
        None => {
            index.records.clear();
            let mut files = Vec::new();
            walk(&repo.join("cves"), &mut files)?;
            files
        }
    };
    let mut parsed = 0;
    for path in &files {
        let Some(id) = id_of(path) else { continue };
        let record = if path.exists() {
            parse_file(path, catalog, !wanted.contains(&id))?
        } else {
            None
        };
        match record {
            Some(record) => {
                index.records.insert(id, record);
            }
            None => {
                index.records.remove(&id);
            }
        }
        parsed += 1;
    }
    // Newly wanted records from unchanged files, and ones no longer wanted.
    for id in wanted {
        if !index.records.contains_key(id) {
            if let Some(record) = load_any(repo, id, catalog)? {
                index.records.insert(id.clone(), record);
                parsed += 1;
            }
        }
    }
    index.records.retain(|id, record| {
        wanted.contains(id) || !record.affected.is_empty() || !record.windows.is_empty()
    });
    index.commit = head;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Catalog {
        Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml")).unwrap()
    }

    fn document(affected: Value) -> Value {
        serde_json::json!({
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2025-0001", "state": "PUBLISHED",
                "datePublished": "2025-01-02T03:04:05.000Z", "dateUpdated": "2025-02-01T00:00:00"},
            "containers": {
                "cna": {
                    "providerMetadata": {"shortName": "vendor"},
                    "title": "Example",
                    "descriptions": [{"lang": "en", "value": "Bug."}],
                    "affected": affected,
                    "metrics": [{"cvssV3_1": {"baseScore": 8.8, "vectorString": "CVSS:3.1/AV:N"}}],
                    "references": [{"url": "https://example.com/a"}, {"url": "javascript:alert(1)"}]
                },
                "adp": [{
                    "providerMetadata": {"shortName": "CISA-ADP"},
                    "metrics": [
                        {"cvssV3_1": {"baseScore": 9.8}},
                        {"other": {"type": "ssvc", "content": {"options": [
                            {"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]}}},
                        {"other": {"type": "kev", "content": {"dateAdded": "2025-01-03"}}}
                    ]
                }]
            }
        })
    }

    fn spans_of(parsed: &Parsed, product: &str) -> Vec<Span> {
        parsed
            .affected
            .iter()
            .find(|a| a.product == product)
            .unwrap()
            .spans
            .clone()
    }

    #[test]
    fn records_carry_scores_ssvc_kev_and_safe_references() {
        let parsed = parse(
            &document(serde_json::json!([{"vendor": "Google", "product": "Chrome", "versions": [
                {"version": "140.0.7339.185", "status": "affected", "lessThan": "140.0.7339.185", "versionType": "custom"}]}])),
            &catalog(),
        )
        .unwrap();
        let record = &parsed.record;
        assert_eq!(record.title.as_deref(), Some("Example"));
        assert_eq!(record.scores.len(), 2);
        assert_eq!(record.scores[0].origin, ScoreOrigin::Cna);
        assert_eq!(record.ssvc.as_ref().unwrap().exploitation, "active");
        assert!(record.kev.is_some());
        assert_eq!(record.references, vec!["https://example.com/a"]);
        assert!(record.modified.is_some());
        let affected = &parsed.affected[0];
        assert_eq!(affected.product, "google-chrome");
        assert_eq!(affected.fixed.as_deref(), Some("140.0.7339.185"));
        assert_eq!(affected.affects("140.0.7339.80"), Some(true));
        assert_eq!(affected.affects("140.0.7339.185"), Some(false));
    }

    #[test]
    fn vendor_version_styles_become_comparable_spans() {
        let catalog = catalog();
        let parse_one = |vendor: &str, product: &str, versions: Value, default: Option<&str>| {
            let mut entry =
                serde_json::json!({"vendor": vendor, "product": product, "versions": versions});
            if let Some(default) = default {
                entry["defaultStatus"] = default.into();
            }
            parse(&document(serde_json::json!([entry])), &catalog)
        };

        // Mozilla: fixed release lines only.
        let firefox = parse_one("Mozilla", "Firefox", serde_json::json!([
            {"status": "unaffected", "version": "115.23.1", "lessThanOrEqual": "115.*", "versionType": "rpm"},
            {"status": "unaffected", "version": "138.0.4", "lessThanOrEqual": "*", "versionType": "rpm"}]), None).unwrap();
        let entry = &firefox.affected[0];
        assert!(entry.default_affected);
        assert_eq!(entry.affects("137.0.2"), Some(true));
        assert_eq!(entry.affects("115.23.1"), Some(false));
        assert_eq!(entry.fixed.as_deref(), Some("138.0.4, 115.23.1"));

        // GitHub: constraint expressions.
        let git = parse_one(
            "git",
            "git",
            serde_json::json!([
            {"version": "< 2.43.7", "status": "affected"},
            {"version": ">= 2.44.0-rc0, < 2.44.4", "status": "affected"}]),
            None,
        )
        .unwrap();
        let entry = &git.affected[0];
        assert_eq!(entry.affects("2.43.6"), Some(true));
        assert_eq!(entry.affects("2.43.7"), Some(false));
        assert_eq!(entry.affects("2.44.1"), Some(true));
        assert_eq!(entry.affects("2.44.4"), Some(false));

        // Adobe: defaultStatus "affected" next to an explicit bound is ignored.
        let adobe = parse_one("Adobe", "Acrobat Reader", serde_json::json!([
            {"lessThanOrEqual": "25.001.20428", "status": "affected", "version": "0", "versionType": "semver"}]), Some("affected")).unwrap();
        let entry = &adobe.affected[0];
        assert!(!entry.default_affected);
        assert_eq!(entry.affects("25.001.20428"), Some(true));
        assert_eq!(entry.affects("25.001.20474"), Some(false));

        // LibreOffice: operator inside lessThan; ZDI: exact versions with a suffix.
        let libreoffice = parse_one("The Document Foundation", "LibreOffice", serde_json::json!([
            {"lessThan": "< 24.8.5", "status": "affected", "version": "24.8", "versionType": "24.8 series"}]), Some("unknown")).unwrap();
        assert_eq!(libreoffice.affected[0].affects("24.8.4.2"), Some(true));
        assert_eq!(libreoffice.affected[0].affects("25.2.0"), Some(false));
        let zip = parse_one(
            "7-Zip",
            "7-Zip",
            serde_json::json!([{"version": "24.08 (x64)", "status": "affected"}]),
            Some("unknown"),
        )
        .unwrap();
        assert_eq!(zip.affected[0].affects("24.08"), Some(true));
        assert_eq!(zip.affected[0].affects("24.09"), Some(false));

        // Unusable versions and unrelated products yield nothing.
        assert!(parse_one(
            "Zoom Video Communications, Inc.",
            "Zoom",
            serde_json::json!([{"version": "see references", "status": "affected"}]),
            None
        )
        .is_none());
        assert!(parse_one(
            "Google",
            "Chrome",
            serde_json::json!([{"version": "n/a", "status": "affected"}]),
            None
        )
        .is_none());
    }

    #[test]
    fn apple_release_lines_get_lower_bounds() {
        let parsed = parse(
            &document(serde_json::json!([{"vendor": "Apple", "product": "macOS", "versions": [
                {"version": "0", "status": "affected", "lessThan": "13.7.5", "versionType": "custom"},
                {"version": "0", "status": "affected", "lessThan": "14.7.5", "versionType": "custom"},
                {"version": "0", "status": "affected", "lessThan": "15.3", "versionType": "custom"}]}])),
            &catalog(),
        )
        .unwrap();
        let entry = &parsed.affected[0];
        assert_eq!(
            entry.affects("14.7.5"),
            Some(false),
            "{:?}",
            spans_of(&parsed, "macos")
        );
        assert_eq!(entry.affects("14.7.4"), Some(true));
        assert_eq!(entry.affects("15.2"), Some(true));
        assert_eq!(entry.affects("15.3"), Some(false));
        assert_eq!(entry.affects("12.7"), Some(true));
        assert_eq!(entry.affects("13.7.6"), Some(false));
    }

    #[test]
    fn release_lines_listed_as_separate_entries_get_lower_bounds() {
        let below = |product: &str, bounds: &[&str]| -> Value {
            bounds
                .iter()
                .map(|bound| {
                    serde_json::json!({"vendor": "Apple", "product": product, "versions": [
                        {"version": "unspecified", "status": "affected", "lessThan": bound, "versionType": "custom"}]})
                })
                .collect()
        };
        let entry = |bounds: &[&str]| {
            // Published when macOS 27 was out (`released` in the catalog).
            let mut record = document(below("macOS", bounds));
            record["cveMetadata"]["datePublished"] = "2026-09-15T17:00:00.000Z".into();
            parse(&record, &catalog()).unwrap().affected.remove(0)
        };
        // Apple's records of 2017 to 2023: one entry per line.
        let lines = entry(&["13.6.1", "12.7.1", "14.1"]);
        assert_eq!(lines.affects("12.7.1"), Some(false), "{:?}", lines.spans);
        assert_eq!(lines.affects("13.6"), Some(true));
        assert_eq!(lines.affects("13.6.1"), Some(false));
        assert_eq!(lines.affects("14.0"), Some(true));
        assert_eq!(lines.affects("11.7.10"), Some(true));
        assert_eq!(lines.fixed.as_deref(), Some("14.1, 13.6.1, 12.7.1"));
        // A line the record skips stays affected: it has no fix.
        let skipped = entry(&["15.8", "27"]);
        assert_eq!(skipped.affects("15.8"), Some(false), "{:?}", skipped.spans);
        assert_eq!(skipped.affects("15.7.4"), Some(true));
        assert_eq!(skipped.affects("26.7.3"), Some(true));
        assert_eq!(skipped.affects("27.0"), Some(false));
        // Lines within one major version.
        let minor = entry(&["10.15.2", "10.14.6", "10.13.6"]);
        assert_eq!(minor.affects("10.14.6"), Some(false), "{:?}", minor.spans);
        assert_eq!(minor.affects("10.14.5"), Some(true));
        assert_eq!(minor.affects("10.15.1"), Some(true));
        assert_eq!(minor.affects("10.12.6"), Some(true));
        // Builds of one line are not lines of their own.
        let builds = entry(&["14.7.1", "14.7.2"]);
        assert_eq!(builds.affects("14.7.1"), Some(true), "{:?}", builds.spans);
    }

    #[test]
    fn mozilla_esr_lines_are_read_from_the_firefox_entry() {
        let catalog = catalog();
        let entry = |parsed: &Parsed, product: &str| {
            parsed
                .affected
                .iter()
                .find(|a| a.product == product)
                .cloned()
        };
        // Since 2025: "Firefox" lists the first fixed version of each line.
        let current = parse(
            &document(serde_json::json!([{"vendor": "Mozilla", "product": "Firefox", "versions": [
                {"status": "unaffected", "version": "140.6", "lessThanOrEqual": "140.*", "versionType": "rpm"},
                {"status": "unaffected", "version": "146", "lessThanOrEqual": "*", "versionType": "rpm"}]}])),
            &catalog,
        )
        .unwrap();
        let esr = entry(&current, "mozilla-firefox-esr").unwrap();
        assert_eq!(esr.affects("140.5.0"), Some(true));
        assert_eq!(esr.affects("140.6.0"), Some(false));
        assert_eq!(esr.affects("128.14.0"), Some(true));
        assert_eq!(
            entry(&current, "mozilla-firefox"),
            Some(Affected {
                product: "mozilla-firefox".into(),
                ..esr.clone()
            })
        );
        // Until 2024: "Firefox" says nothing about ESR, which has an entry
        // of its own, with one "below" range per line.
        let earlier = parse(
            &document(serde_json::json!([
                {"vendor": "Mozilla", "product": "Firefox", "versions": [
                    {"version": "unspecified", "status": "affected", "lessThan": "131", "versionType": "custom"}]},
                {"vendor": "Mozilla", "product": "Firefox ESR", "versions": [
                    {"version": "unspecified", "status": "affected", "lessThan": "128.3", "versionType": "custom"}]},
                {"vendor": "Mozilla", "product": "Firefox ESR", "versions": [
                    {"version": "unspecified", "status": "affected", "lessThan": "115.16", "versionType": "custom"}]},
                {"vendor": "Mozilla", "product": "Thunderbird", "versions": [
                    {"version": "unspecified", "status": "affected", "lessThan": "128.3", "versionType": "custom"}]},
                {"vendor": "Mozilla", "product": "Thunderbird", "versions": [
                    {"version": "unspecified", "status": "affected", "lessThan": "131", "versionType": "custom"}]}
            ])),
            &catalog,
        )
        .unwrap();
        let esr = entry(&earlier, "mozilla-firefox-esr").unwrap();
        assert_eq!(esr.affects("115.16.0"), Some(false), "{:?}", esr.spans);
        assert_eq!(esr.affects("115.15.0"), Some(true));
        assert_eq!(esr.affects("128.2.0"), Some(true));
        assert_eq!(esr.affects("128.3.0"), Some(false));
        let firefox = entry(&earlier, "mozilla-firefox").unwrap();
        assert_eq!(firefox.affects("130.0.1"), Some(true));
        assert_eq!(firefox.affects("131.0"), Some(false));
        let thunderbird = entry(&earlier, "mozilla-thunderbird").unwrap();
        assert_eq!(
            thunderbird.affects("128.3.0"),
            Some(false),
            "{:?}",
            thunderbird.spans
        );
        assert_eq!(thunderbird.affects("130.0"), Some(true));
        assert_eq!(thunderbird.affects("128.2.3"), Some(true));
        // A release-only "Firefox" entry of that time is none of ESR's.
        let regular = parse(
            &document(serde_json::json!([{"vendor": "Mozilla", "product": "Firefox", "versions": [
                {"version": "unspecified", "status": "affected", "lessThan": "131", "versionType": "custom"}]}])),
            &catalog,
        )
        .unwrap();
        assert!(entry(&regular, "mozilla-firefox-esr").is_none());
        // "ESR68.6" is 68.6.
        let named = parse(
            &document(serde_json::json!([{"vendor": "Mozilla", "product": "Firefox", "versions": [
                {"version": "unspecified", "status": "affected", "lessThan": "74", "versionType": "custom"},
                {"version": "unspecified", "status": "affected", "lessThan": "ESR68.6", "versionType": "custom"}]}])),
            &catalog,
        )
        .unwrap();
        let firefox = entry(&named, "mozilla-firefox").unwrap();
        assert_eq!(firefox.affects("73.0.1"), Some(true), "{:?}", firefox.spans);
        assert_eq!(firefox.affects("68.5.0"), Some(true));
        assert_eq!(firefox.affects("68.6.0"), Some(false));
    }

    #[test]
    fn a_leading_v_is_not_part_of_the_version() {
        // CVE-2022-32168 writes "v8.4.4"; a word would sort below 8.4.3.
        let parsed = parse(
            &document(serde_json::json!([{"vendor": "Notepad++", "product": "Notepad++", "versions": [
                {"version": "0", "status": "affected", "lessThanOrEqual": "v8.4.4", "versionType": "custom"}]}])),
            &catalog(),
        )
        .unwrap();
        let entry = &parsed.affected[0];
        assert_eq!(entry.affects("8.4.3"), Some(true), "{:?}", entry.spans);
        assert_eq!(entry.affects("8.4.4"), Some(true));
        assert_eq!(entry.affects("8.4.5"), Some(false));
        assert_eq!(clean("V2.0").as_deref(), Some("2.0"));
        // Words that are part of the version stay.
        assert_eq!(clean("vista2").as_deref(), Some("vista2"));
        assert_eq!(clean("r1234").as_deref(), Some("r1234"));
    }

    #[test]
    fn apple_security_updates_are_not_macos_versions() {
        // CVE-2021-30657: fixed in 11.3 and, for older releases, in
        // "Security Update 2021-002", which the record lists as "2021".
        let parsed = parse(
            &document(serde_json::json!([
                {"vendor": "Apple", "product": "macOS", "versions": [
                    {"version": "unspecified", "status": "affected", "lessThan": "11.3", "versionType": "custom"}]},
                {"vendor": "Apple", "product": "macOS", "versions": [
                    {"version": "unspecified", "status": "affected", "lessThan": "2021", "versionType": "custom"}]}
            ])),
            &catalog(),
        )
        .unwrap();
        let entry = &parsed.affected[0];
        assert_eq!(entry.spans.len(), 1, "{:?}", entry.spans);
        assert_eq!(entry.affects("11.2.3"), Some(true));
        assert_eq!(entry.affects("11.3"), Some(false));
        assert_eq!(entry.affects("15.7.2"), Some(false));
        assert_eq!(entry.fixed.as_deref(), Some("11.3"));
        // A record that names nothing but a security update says nothing
        // about macOS versions.
        assert!(parse(
            &document(serde_json::json!([{"vendor": "Apple", "product": "macOS", "versions": [
                {"version": "unspecified", "status": "affected", "lessThan": "2021-005", "versionType": "custom"}]}])),
            &catalog(),
        )
        .is_none());
    }

    #[test]
    fn versions_of_later_release_lines_are_not_macos_versions() {
        // CVE-2021-30881: iOS 15.1 and watchOS 8.1 listed under macOS, three
        // years before macOS 15.
        let mut record = document(serde_json::json!([
            {"vendor": "Apple", "product": "macOS", "versions": [
                {"version": "unspecified", "status": "affected", "lessThan": "12.0", "versionType": "custom"}]},
            {"vendor": "Apple", "product": "macOS", "versions": [
                {"version": "unspecified", "status": "affected", "lessThan": "11.6", "versionType": "custom"}]},
            {"vendor": "Apple", "product": "macOS", "versions": [
                {"version": "unspecified", "status": "affected", "lessThan": "8.1", "versionType": "custom"}]},
            {"vendor": "Apple", "product": "macOS", "versions": [
                {"version": "unspecified", "status": "affected", "lessThan": "15.1", "versionType": "custom"}]}
        ]));
        record["cveMetadata"]["datePublished"] = "2021-10-28T18:15:00.000Z".into();
        let parsed = parse(&record, &catalog()).unwrap();
        let entry = &parsed.affected[0];
        for (version, expected) in [
            ("10.15.7", true),
            ("11.5.2", true),
            ("11.6", false),
            ("12.0", false),
            ("13.7.8", false),
            ("14.8", false),
            ("15.0.1", false),
        ] {
            assert_eq!(entry.affects(version), Some(expected), "{version}");
        }
        assert_eq!(entry.fixed.as_deref(), Some("12.0, 11.6, 8.1"));
        // The same bound in a record from when macOS 15 was out is a fix.
        record["cveMetadata"]["datePublished"] = "2024-10-28T18:15:00.000Z".into();
        let parsed = parse(&record, &catalog()).unwrap();
        assert_eq!(parsed.affected[0].affects("15.0.1"), Some(true));
        assert_eq!(parsed.affected[0].affects("15.1"), Some(false));
    }

    #[test]
    fn adobe_four_digit_years_compare_with_installed_versions() {
        // CVE-2019-16470 and CVE-2020-24426 (continuous and classic tracks).
        for (bound, affected, fixed) in [
            ("2019.021.20056", "19.021.20056", "19.021.20058"),
            ("2020.012.20048", "20.012.20048", "20.013.20064"),
            ("2017.011.30175", "17.011.30175", "17.011.30180"),
        ] {
            let parsed = parse(
                &document(serde_json::json!([{"vendor": "Adobe", "product": "Acrobat Reader",
                    "defaultStatus": "affected", "versions": [
                    {"lessThanOrEqual": bound, "status": "affected", "version": "0", "versionType": "semver"}]}])),
                &catalog(),
            )
            .unwrap();
            let entry = &parsed.affected[0];
            assert_eq!(entry.affects(affected), Some(true), "{bound}");
            assert_eq!(entry.affects(fixed), Some(false), "{bound}");
            assert_eq!(entry.affects("26.003.20112"), Some(false), "{bound}");
        }
    }

    #[test]
    fn microsoft_windows_records_become_release_products() {
        let parsed = parse(
            &document(serde_json::json!([
                {"vendor": "Microsoft", "product": "Windows 11 version 24H2", "versions": [
                    {"version": "10.0.26100.0", "lessThan": "10.0.26100.6899", "versionType": "custom", "status": "affected"}]},
                {"vendor": "Microsoft", "product": "Windows Server 2025 (Server Core installation)", "versions": [
                    {"version": "10.0.26100.0", "lessThan": "10.0.26100.6899", "versionType": "custom", "status": "affected"}]},
                {"vendor": "Microsoft", "product": "Windows Server 2008 Service Pack 2", "versions": [
                    {"version": "6.0.6003.0", "lessThan": "6.0.6003.23070", "versionType": "custom", "status": "affected"}]}
            ])),
            &catalog(),
        )
        .unwrap();
        let keys: Vec<&str> = parsed.windows.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(keys, vec!["windows-client-26100", "windows-server-26100"]);
        assert_eq!(parsed.windows[0].name, "Windows 11 Version 24H2");
        assert_eq!(parsed.windows[1].name, "Windows Server 2025");
        let client = parsed
            .affected
            .iter()
            .find(|a| a.product == "windows-client-26100")
            .unwrap();
        assert_eq!(client.affects("26100.6584"), Some(true));
        assert_eq!(client.affects("26100.6899"), Some(false));
        assert_eq!(client.fixed.as_deref(), Some("26100.6899"));

        // CVE-2024-6768 names "10.0.0" and no fixed build: no release.
        let odd = |product: &str, version: Value| {
            parse(
                &document(
                    serde_json::json!([{"vendor": "Microsoft", "product": product, "versions": [version]}]),
                ),
                &catalog(),
            )
        };
        assert!(odd(
            "Windows 10",
            serde_json::json!({"version": "10.0.0", "status": "affected"})
        )
        .is_none());
    }

    #[test]
    fn webkit_fixes_reach_older_macos_releases_through_safari() {
        let below = |product: &str, versions: &[&str]| {
            let versions: Vec<Value> = versions
                .iter()
                .map(|version| serde_json::json!({"version": "0", "status": "affected", "lessThan": version, "versionType": "custom"}))
                .collect();
            serde_json::json!({"vendor": "Apple", "product": product, "versions": versions})
        };
        let entry_of = |parsed: &Parsed, product: &str| {
            parsed
                .affected
                .iter()
                .find(|entry| entry.product == product)
                .unwrap()
                .clone()
        };
        // CVE-2025-43529: WebKit, fixed in Safari 26.2 and macOS 26.2.
        let webkit = parse(
            &document(serde_json::json!([
                below("Safari", &["26.2"]),
                below("macOS", &["26.2"])
            ])),
            &catalog(),
        )
        .unwrap();
        let macos = entry_of(&webkit, "macos");
        assert_eq!(macos.affects("26.1"), Some(true));
        assert_eq!(macos.affects("26.2"), Some(false));
        assert_eq!(macos.affects("15.7.4"), Some(false), "{:?}", macos.spans);
        let safari = entry_of(&webkit, "safari");
        assert_eq!(safari.affects("18.6"), Some(true));
        assert_eq!(safari.affects("26.2"), Some(false));
        // Each line the record names starts at itself.
        let lines = parse(
            &document(serde_json::json!([
                below("Safari", &["26.2"]),
                below("macOS", &["14.8.3", "15.7.3", "26.2"])
            ])),
            &catalog(),
        )
        .unwrap();
        let macos = entry_of(&lines, "macos");
        assert_eq!(macos.affects("13.7.8"), Some(false));
        assert_eq!(macos.affects("14.8.2"), Some(true));
        assert_eq!(macos.affects("15.7.3"), Some(false));
        // Without Safari in the record the older releases stay affected.
        let system = parse(
            &document(serde_json::json!([below("macOS", &["26.3"])])),
            &catalog(),
        )
        .unwrap();
        assert_eq!(entry_of(&system, "macos").affects("15.7.4"), Some(true));
    }

    #[test]
    fn node_lists_the_newest_affected_release_of_each_line() {
        // CVE-2026-48615.
        let parsed = parse(
            &document(serde_json::json!([{"vendor": "nodejs", "product": "node", "versions": [
                {"version": "22.22.3", "status": "affected", "lessThanOrEqual": "22.22.3", "versionType": "semver"},
                {"version": "24.16.0", "status": "affected", "lessThanOrEqual": "24.16.0", "versionType": "semver"},
                {"version": "4.0", "status": "affected", "lessThan": "4.*", "versionType": "semver"}]}])),
            &catalog(),
        )
        .unwrap();
        let entry = &parsed.affected[0];
        assert_eq!(entry.product, "nodejs");
        assert_eq!(entry.affects("22.11.0"), Some(true), "{:?}", entry.spans);
        assert_eq!(entry.affects("22.22.3"), Some(true));
        assert_eq!(entry.affects("22.22.4"), Some(false));
        assert_eq!(entry.affects("23.5.0"), Some(false));
        assert_eq!(entry.affects("24.16.0"), Some(true));
        assert_eq!(entry.affects("4.9.1"), Some(true));
        assert_eq!(entry.affects("21.7.3"), Some(false));
    }

    #[test]
    fn ranges_from_cisa_are_added_to_a_tested_version() {
        // CVE-2025-0411: the CNA names the version the researcher tested.
        let mut document = document(serde_json::json!([{"vendor": "7-Zip", "product": "7-Zip",
            "versions": [{"version": "24.08 (x64)", "status": "affected"}]}]));
        document["containers"]["adp"][0]["affected"] = serde_json::json!([{
            "vendor": "7-zip", "product": "7-zip", "cpes": ["cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*"],
            "versions": [{"version": "0", "lessThan": "24.09", "status": "affected", "versionType": "custom"}]}]);
        let parsed = parse(&document, &catalog()).unwrap();
        let entry = &parsed.affected[0];
        assert_eq!(entry.product, "7-zip");
        assert_eq!(entry.affects("23.01"), Some(true), "{:?}", entry.spans);
        assert_eq!(entry.affects("24.08"), Some(true));
        assert_eq!(entry.affects("24.09"), Some(false));
        assert_eq!(entry.fixed.as_deref(), Some("24.09"));

        // A range the CNA gave is not widened by an ADP.
        let mut ranged = self::document(serde_json::json!([{"vendor": "7-Zip", "product": "7-Zip",
            "versions": [{"version": "24.00", "lessThan": "24.09", "status": "affected", "versionType": "custom"}]}]));
        ranged["containers"]["adp"][0]["affected"] = serde_json::json!([{
            "vendor": "7-zip", "product": "7-zip",
            "versions": [{"version": "0", "lessThan": "25.00", "status": "affected", "versionType": "custom"}]}]);
        let parsed = parse(&ranged, &catalog()).unwrap();
        assert_eq!(parsed.affected[0].affects("23.01"), Some(false));
        assert_eq!(parsed.affected[0].affects("24.10"), Some(false));
    }

    #[test]
    fn windows_releases_are_told_by_the_fixed_build_and_the_product_name() {
        let release = |product: &str, version: &str, less_than: &str| {
            let parsed = parse(
                &document(serde_json::json!([{"vendor": "Microsoft", "product": product, "versions": [
                    {"version": version, "lessThan": less_than, "versionType": "custom", "status": "affected"}]}])),
                &catalog(),
            )
            .unwrap();
            assert_eq!(parsed.windows.len(), 1);
            (parsed.windows[0].clone(), parsed.affected[0].clone())
        };
        // Windows 11 21H2 through 2024: the first affected version is "10.0.0".
        let (product, entry) = release("Windows 11 version 21H2", "10.0.0", "10.0.22000.3197");
        assert_eq!(product.key, "windows-client-22000");
        assert_eq!(product.name, "Windows 11 Version 21H2");
        assert_eq!(entry.affects("22000.3079"), Some(true));
        assert_eq!(entry.affects("22000.3197"), Some(false));
        // Windows 10 21H2 from 2022 to 2024: it starts at the build of 21H1.
        let (product, entry) =
            release("Windows 10 Version 21H2", "10.0.19043.0", "10.0.19044.4780");
        assert_eq!(product.key, "windows-client-19044");
        assert_eq!(entry.affects("19044.4651"), Some(true));
        assert_eq!(entry.affects("19044.4780"), Some(false));
        // Fixed builds written with a sibling release's number keep the revision.
        for less_than in ["10.0.19043.1466", "10.0.19041.3803"] {
            let (product, entry) = release("Windows 10 Version 21H2", "10.0.19043.0", less_than);
            assert_eq!(product.key, "windows-client-19044", "{less_than}");
            assert_eq!(product.name, "Windows 10 Version 21H2");
            let revision = less_than.rsplit('.').next().unwrap();
            assert_eq!(entry.fixed, Some(format!("19044.{revision}")));
            assert_eq!(entry.affects("19044.1"), Some(true));
            assert_eq!(entry.affects(&format!("19044.{revision}")), Some(false));
        }
        let (product, _) = release("Windows 10 Version 21H1", "10.0.0", "10.0.19043.1415");
        assert_eq!(product.key, "windows-client-19043");
        let (product, _) = release("Windows 10 Version 1809", "10.0.0", "10.0.17763.2366");
        assert_eq!(product.key, "windows-client-17763");
        let (product, _) = release("Windows Server 2022", "10.0.20348.0", "10.0.20348.2655");
        assert_eq!(product.key, "windows-server-20348");
        // CVE-2025-49735: Windows Server 2025 fixed in "10.0.26200.4349".
        let (product, entry) = release("Windows Server 2025", "10.0.26100.0", "10.0.26200.4349");
        assert_eq!(product.key, "windows-server-26100");
        assert_eq!(entry.fixed.as_deref(), Some("26100.4349"));
        // The same record with a first version that names no build.
        let (product, entry) = release("Windows Server 2025", "10.0.0", "10.0.26200.4349");
        assert_eq!(product.key, "windows-server-26100");
        assert_eq!(entry.fixed.as_deref(), Some("26100.4349"));
        // Windows 11 25H2 is a release of its own.
        let (product, _) = release("Windows 11 Version 25H2", "10.0.0", "10.0.26200.4349");
        assert_eq!(product.key, "windows-client-26200");
        // CVE-2024-43513: zero-width spaces after the build.
        let (_, entry) = release(
            "Windows 10 Version 22H2",
            "10.0.19045.0",
            "10.0.19045.5000\u{200b}\u{200b}",
        );
        assert_eq!(entry.fixed.as_deref(), Some("19045.5000"));
        // CVE-2013-3900: every version, which a build cannot tell.
        assert!(parse(
            &document(
                serde_json::json!([{"vendor": "Microsoft", "product": "Windows 11 Version 24H2",
                "versions": [{"version": "N/A", "status": "affected"}]}])
            ),
            &catalog(),
        )
        .is_none());
        // CVE-2023-21684: Windows 11 21H2 "fixed" in a build of 22H2.
        let unrelated = parse(
            &document(
                serde_json::json!([{"vendor": "Microsoft", "product": "Windows 11 version 21H2", "versions": [
                {"version": "10.0.0", "lessThan": "10.0.22621.1574", "versionType": "custom", "status": "affected"}]}]),
            ),
            &catalog(),
        );
        assert!(unrelated.is_none());
    }

    #[test]
    fn oracle_java_lists_the_newest_affected_version_per_line() {
        let java = |versions: Value| {
            parse(
                &document(serde_json::json!([{
                    "vendor": "Oracle Corporation", "product": "Oracle Java SE", "versions": versions
                }])),
                &catalog(),
            )
            .unwrap()
            .affected
            .remove(0)
        };
        // 2025: one version per entry.
        let entry = java(serde_json::json!([
            {"version": "8u451", "status": "affected"}, {"version": "8u451-perf", "status": "affected"},
            {"version": "17.0.15", "status": "affected"}, {"version": "21.0.7", "status": "affected"},
            {"version": "24.0.1", "status": "affected"}]));
        assert_eq!(entry.product, "oracle-java-se");
        assert_eq!(entry.affects("8u441"), Some(true));
        assert_eq!(entry.affects("8u451"), Some(true));
        assert_eq!(entry.affects("8u461"), Some(false));
        assert_eq!(entry.affects("17.0.14.0"), Some(true));
        assert_eq!(entry.affects("17.0.16.0"), Some(false));
        assert_eq!(entry.affects("24.0.1"), Some(true));
        // Lines not listed (11 here, end-of-life 22) are not assessed.
        assert_eq!(entry.affects("11.0.20"), Some(false));
        assert_eq!(entry.affects("22.0.2"), Some(false));
        // 2020-2024: product prefixes, several products and lists in one value.
        let entry = java(serde_json::json!([
            {"version": "Java SE: 7u251, 8u241, 11.0.6, 14", "status": "affected"},
            {"version": "Java SE Embedded: 8u241", "status": "affected"},
            {"version": "Oracle GraalVM Enterprise Edition:21.3.0", "status": "affected"}]));
        assert_eq!(entry.affects("8u241"), Some(true));
        assert_eq!(entry.affects("7u80"), Some(true));
        assert_eq!(entry.affects("14"), Some(true));
        assert_eq!(entry.affects("14.0.1"), Some(false));
        assert_eq!(entry.affects("21.3.0"), Some(false));
        let entry = java(
            serde_json::json!([{"version": "Oracle Java SE:21.0.12.1", "status": "affected"}]),
        );
        assert_eq!(entry.affects("21.0.12.0"), Some(true));
        assert_eq!(entry.affects("21.0.13.0"), Some(false));
        // Oracle names no fixed version: findings link to the patch update.
        let mut record = document(serde_json::json!([{
            "vendor": "Oracle Corporation", "product": "Oracle Java SE",
            "versions": [{"version": "17.0.15", "status": "affected"}]}]));
        record["containers"]["cna"]["references"] =
            serde_json::json!([{"url": "https://www.oracle.com/security-alerts/cpuapr2025.html"}]);
        let parsed = parse(&record, &catalog()).unwrap();
        assert_eq!(
            parsed.affected[0].fix_url.as_deref(),
            Some("https://www.oracle.com/security-alerts/cpuapr2025.html")
        );
    }

    #[test]
    fn uncurated_products_are_named_by_their_cpes() {
        let parsed = parse(
            &document(serde_json::json!([{
                "vendor": "TeamViewer", "product": "Remote Full Client",
                "cpes": ["cpe:2.3:a:teamviewer:teamviewer:*:*:*:*:*:*:*:*"],
                "versions": [{"version": "0", "lessThan": "15.70.3", "status": "affected", "versionType": "custom"}]
            }])),
            &catalog(),
        )
        .unwrap();
        assert_eq!(parsed.affected.len(), 1);
        assert_eq!(parsed.affected[0].product, "cpe:teamviewer:teamviewer");
        assert_eq!(parsed.affected[0].affects("15.70.2"), Some(true));
        // Curated products keep their catalog keys.
        let chrome = parse(
            &document(serde_json::json!([{
                "vendor": "Google", "product": "Chrome",
                "cpes": ["cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"],
                "versions": [{"version": "0", "lessThan": "141.0", "status": "affected"}]
            }])),
            &catalog(),
        )
        .unwrap();
        assert_eq!(chrome.affected[0].product, "google-chrome");
        assert_eq!(chrome.affected.len(), 1);
    }

    #[test]
    fn rejected_records_and_record_paths() {
        let mut rejected = document(
            serde_json::json!([{"vendor": "Google", "product": "Chrome", "versions": [{"version": "1.0", "status": "affected"}]}]),
        );
        rejected["cveMetadata"]["state"] = "REJECTED".into();
        assert!(parse(&rejected, &catalog()).is_none());
        assert_eq!(
            record_path(Path::new("/repo"), "CVE-2025-10585").unwrap(),
            Path::new("/repo/cves/2025/10xxx/CVE-2025-10585.json")
        );
        assert_eq!(
            record_path(Path::new("/repo"), "CVE-2025-0411").unwrap(),
            Path::new("/repo/cves/2025/0xxx/CVE-2025-0411.json")
        );
    }
}
