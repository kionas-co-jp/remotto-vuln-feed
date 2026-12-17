//! Linux distribution advisories from OSV.dev: Debian and Ubuntu per-CVE
//! records and Red Hat, AlmaLinux and Rocky Linux errata. The first run reads
//! each ecosystem's all.zip; later runs fetch only the records listed as
//! changed in its modified_id.csv.
//!
//! Every release found in the records is kept; `active_releases` picks those
//! still receiving advisories, so new releases need no catalog change.
use crate::feed::{self, Confidence, Matcher, Product, Span, VersionScheme};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
};

pub const BASE_URL: &str = "https://storage.googleapis.com/osv-vulnerabilities";
/// More changed records than this since the last run: reread all.zip.
const MAX_INCREMENTAL: usize = 3000;

/// An OSV ecosystem directory and the records used from it.
pub struct Source {
    pub directory: &'static str,
    /// Record ID prefixes: per-CVE records or errata, not both.
    prefixes: &'static [&'static str],
}

pub const SOURCES: &[Source] = &[
    Source {
        directory: "Debian",
        prefixes: &["DEBIAN-CVE-"],
    },
    Source {
        directory: "Ubuntu",
        prefixes: &["UBUNTU-CVE-"],
    },
    Source {
        directory: "Red Hat",
        prefixes: &["RHSA-"],
    },
    Source {
        directory: "AlmaLinux",
        prefixes: &["ALSA-"],
    },
    Source {
        directory: "Rocky Linux",
        prefixes: &["RLSA-"],
    },
];

impl Source {
    fn wants(&self, id: &str) -> bool {
        self.prefixes.iter().any(|prefix| id.starts_with(prefix))
    }

    fn url(&self, file: &str) -> String {
        format!("{BASE_URL}/{}/{file}", self.directory.replace(' ', "%20"))
    }

    fn slug(&self) -> String {
        self.directory.to_ascii_lowercase().replace(' ', "-")
    }
}

/// Versions of one package affected by one CVE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub cve: String,
    /// Feed product key, e.g. "deb:debian:12:openssl" or "rpm:rhel:9:openssl".
    pub product: String,
    pub spans: Vec<Span>,
    /// Minor release of a Red Hat stream ("10.2"); later streams win.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<u32>,
    /// Module stream whose versions the package follows ("16" for
    /// postgresql 16.14 of "postgresql:16"): the fix is for that line only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Index {
    /// Newest modified_id.csv timestamp applied.
    pub modified: Option<String>,
    pub records: BTreeMap<String, Vec<Entry>>,
    /// Publication time of each record in `records`.
    #[serde(default)]
    pub published: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    modified: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Option<Vec<String>>,
    #[serde(default)]
    upstream: Option<Vec<String>>,
    #[serde(default)]
    related: Option<Vec<String>>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Deserialize)]
struct Affected {
    package: Package,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    ecosystem_specific: Option<Specific>,
}

#[derive(Deserialize)]
struct Specific {
    #[serde(default)]
    urgency: Option<String>,
}

impl Affected {
    /// Debian's "unimportant": the flaw does not affect the binary packages
    /// (code that is not built, a non-issue in practice). Its tracker does
    /// not count such packages as vulnerable, with or without a fixed version.
    fn unimportant(&self) -> bool {
        self.ecosystem_specific
            .as_ref()
            .and_then(|specific| specific.urgency.as_deref())
            .is_some_and(|urgency| urgency.eq_ignore_ascii_case("unimportant"))
    }
}

#[derive(Deserialize)]
struct Package {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<BTreeMap<String, String>>,
}

/// "26.04", "12", "9": a release number rather than a stream name.
fn is_release(release: &str) -> bool {
    release.starts_with(|c: char| c.is_ascii_digit())
        && release.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Feed product key, matcher and stream for an OSV package, or None for
/// Pro, FIPS, EUS and debug packages.
pub fn product(ecosystem: &str, package: &str) -> Option<(String, Matcher, Option<u32>)> {
    let parts: Vec<&str> = ecosystem.split(':').collect();
    let deb = |distro: &str, release: &str| {
        (
            format!("deb:{distro}:{release}:{package}"),
            Matcher::DebPackage {
                distro: distro.into(),
                release: release.into(),
                source: package.into(),
            },
            None,
        )
    };
    let rpm = |distro: &str, release: &str, stream: Option<u32>| {
        (
            format!("rpm:{distro}:{release}:{package}"),
            Matcher::RpmPackage {
                distro: distro.into(),
                release: release.into(),
                name: package.into(),
            },
            stream,
        )
    };
    if package.ends_with("-debuginfo") || package.ends_with("-debugsource") {
        return None;
    }
    match parts.as_slice() {
        ["Debian", release] if is_release(release) => Some(deb("debian", release)),
        // "Ubuntu:24.04:LTS", "Ubuntu:25.10"; Pro and FIPS streams need a
        // subscription.
        ["Ubuntu", release] | ["Ubuntu", release, "LTS"] if is_release(release) => {
            Some(deb("ubuntu", release))
        }
        // "Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:10.2".
        ["Red Hat", "enterprise_linux", version, ..] => {
            let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
            is_release(major).then(|| rpm("rhel", major, minor.parse().ok()))
        }
        ["AlmaLinux", release] if is_release(release) => Some(rpm("almalinux", release, None)),
        ["Rocky Linux", release] if is_release(release) => Some(rpm("rocky", release, None)),
        _ => None,
    }
}

/// The stream of a module erratum, when numeric: "16" for "Red Hat Security
/// Advisory: postgresql:16 security update" or "Important: postgresql:16
/// security update", "2.4" for "httpd:2.4/mod_http2".
fn module_stream(summary: &str) -> Option<&str> {
    let (_, stream) = summary
        .split_whitespace()
        .find(|word| word.contains(':') && !word.ends_with(':'))?
        .split_once(':')?;
    let end = stream
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(stream.len());
    let stream = stream[..end].trim_end_matches('.');
    stream
        .starts_with(|c: char| c.is_ascii_digit())
        .then_some(stream)
}

/// "epoch:" prefix (kept as written) and upstream version of an RPM version.
fn rpm_upstream(version: &str) -> (&str, &str) {
    let (epoch, rest) = match version.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            (&version[..=epoch.len()], rest)
        }
        _ => ("", version),
    };
    (epoch, rest.split('-').next().unwrap_or(rest))
}

/// The release line a module erratum fixes for a package. A module is
/// fixed once per stream ("nodejs:22", "nodejs:24"), and the packages of
/// one stream never move to another: nodejs 24.21.0 of "nodejs:24" is on
/// line "24". A package numbered on its own (npm 11.6.2 in that module)
/// is on the line of its major version, "11", which keeps the fix away
/// from the npm 10 of "nodejs:22". Streams without a number ("virt:rhel")
/// are the only one of their module and have no line.
fn module_line(summary: Option<&str>, spans: &[Span]) -> Option<String> {
    let [span] = spans else {
        return None;
    };
    let fixed = span.end.as_deref().filter(|_| span.start.is_none())?;
    if !fixed.contains(".module") {
        return None;
    }
    let stream = module_stream(summary?)?;
    let (_, upstream) = rpm_upstream(fixed);
    let follows = upstream
        .strip_prefix(stream)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'));
    if follows {
        return Some(stream.to_string());
    }
    let major: String = upstream.chars().take_while(char::is_ascii_digit).collect();
    (!major.is_empty()).then_some(major)
}

/// The stream after "16" is "17", after "10.11" is "10.12".
fn next_line(line: &str) -> Option<String> {
    let (head, last) = match line.rsplit_once('.') {
        Some((head, last)) => (Some(head), last),
        None => (None, line),
    };
    let next = last.parse::<u64>().ok()? + 1;
    Some(match head {
        Some(head) => format!("{head}.{next}"),
        None => next.to_string(),
    })
}

pub fn scheme(product: &str) -> VersionScheme {
    if product.starts_with("deb:") {
        VersionScheme::Dpkg
    } else {
        VersionScheme::Rpm
    }
}

/// OSV ECOSYSTEM events as spans: introduced..fixed (exclusive) or
/// introduced..last_affected (inclusive); "0" is "from the start".
fn spans(range: &Range) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut start: Option<Option<String>> = None;
    for event in &range.events {
        if let Some(version) = event.get("introduced") {
            if let Some(open) = start.take() {
                spans.push(span(open, None, false));
            }
            start = Some((version != "0").then(|| version.clone()));
        } else if let Some(version) = event.get("fixed") {
            spans.push(span(start.take().flatten(), Some(version.clone()), false));
        } else if let Some(version) = event.get("last_affected") {
            spans.push(span(start.take().flatten(), Some(version.clone()), true));
        }
    }
    if let Some(open) = start {
        spans.push(span(open, None, false));
    }
    spans
}

fn span(start: Option<String>, end: Option<String>, end_inclusive: bool) -> Span {
    Span {
        affected: true,
        start,
        start_inclusive: true,
        end,
        end_inclusive,
        module_builds: false,
    }
}

/// One OSV record: its entries, none when it is withdrawn or names no
/// supported distribution.
struct Parsed {
    id: String,
    modified: String,
    published: String,
    entries: Vec<Entry>,
}

fn parse_record(json: &[u8]) -> Result<Parsed> {
    let record: Record = serde_json::from_slice(json).context("Invalid OSV record")?;
    let mut cves: Vec<String> = record
        .aliases
        .iter()
        .chain(&record.upstream)
        .chain(&record.related)
        .flatten()
        .filter(|id| id.starts_with("CVE-"))
        .cloned()
        .collect();
    for prefix in ["DEBIAN-", "UBUNTU-"] {
        if let Some(cve) = record.id.strip_prefix(prefix) {
            cves.push(cve.to_string());
        }
    }
    cves.sort();
    cves.dedup();
    let mut entries = Vec::new();
    if record.withdrawn.is_none() {
        for affected in record.affected.iter().filter(|entry| !entry.unimportant()) {
            let Some((product, _, stream)) =
                product(&affected.package.ecosystem, &affected.package.name)
            else {
                continue;
            };
            let spans: Vec<Span> = affected
                .ranges
                .iter()
                .filter(|range| range.kind == "ECOSYSTEM")
                .flat_map(spans)
                .collect();
            if spans.is_empty() {
                continue;
            }
            let line = match scheme(&product) {
                VersionScheme::Rpm => module_line(record.summary.as_deref(), &spans),
                _ => None,
            };
            for cve in &cves {
                entries.push(Entry {
                    cve: cve.clone(),
                    product: product.clone(),
                    spans: spans.clone(),
                    stream,
                    line: line.clone(),
                });
            }
        }
    }
    Ok(Parsed {
        id: record.id,
        modified: record.modified,
        published: record.published,
        entries,
    })
}

fn apply(index: &mut Index, record: Parsed) {
    if record.entries.is_empty() {
        index.records.remove(&record.id);
        index.published.remove(&record.id);
    } else {
        index.published.insert(record.id.clone(), record.published);
        index.records.insert(record.id, record.entries);
    }
}

/// Distribution and release of a Linux product key ("deb:ubuntu:26.04:openssl").
pub fn release_of(product: &str) -> Option<(&str, &str)> {
    let mut parts = product.splitn(4, ':');
    let (_, distro, release) = (parts.next()?, parts.next()?, parts.next()?);
    Some((distro, release))
}

/// Releases with a record published since `since`. A distribution lists
/// only the releases it still supports in new advisories, while old records
/// keep being modified for every release they name, so publication rather
/// than modification tells which releases are alive.
pub fn active_releases(indexes: &[&Index], since: DateTime<Utc>) -> BTreeSet<(String, String)> {
    let mut active = BTreeSet::new();
    for index in indexes {
        for (id, entries) in &index.records {
            let recent = index
                .published
                .get(id)
                .and_then(|published| DateTime::parse_from_rfc3339(published).ok())
                .is_some_and(|published| published >= since);
            if recent {
                active.extend(entries.iter().filter_map(|entry| {
                    release_of(&entry.product)
                        .map(|(distro, release)| (distro.to_string(), release.to_string()))
                }));
            }
        }
    }
    active
}

/// Reads every wanted record of an all.zip archive.
pub fn read_archive(path: &Path, source: &Source) -> Result<Index> {
    let file =
        std::fs::File::open(path).with_context(|| format!("Cannot open {}", path.display()))?;
    let mut archive = zip::ZipArchive::new(file).context("Invalid OSV archive")?;
    let mut index = Index::default();
    let mut newest = String::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let name = file.name().trim_end_matches(".json").to_string();
        if !source.wants(&name) {
            continue;
        }
        let mut json = Vec::new();
        file.read_to_end(&mut json)?;
        let record = parse_record(&json).with_context(|| format!("OSV {name}"))?;
        newest = newest.max(record.modified.clone());
        apply(&mut index, record);
    }
    index.modified = (!newest.is_empty()).then_some(newest);
    Ok(index)
}

/// IDs changed after `since`, newest first; None when there are too many.
fn changed_since(csv: &str, since: &str, source: &Source) -> Option<Vec<(String, String)>> {
    let mut changed = Vec::new();
    for line in csv.lines() {
        let Some((modified, id)) = line.split_once(',') else {
            continue;
        };
        if modified <= since {
            break;
        }
        if source.wants(id) {
            changed.push((modified.to_string(), id.to_string()));
            if changed.len() > MAX_INCREMENTAL {
                return None;
            }
        }
    }
    Some(changed)
}

fn index_path(state: &Path, source: &Source) -> PathBuf {
    state.join(format!("osv-{}.json.gz", source.slug()))
}

/// Brings one ecosystem's index up to date and saves it.
pub async fn update(
    client: &reqwest::Client,
    cache: &Path,
    state: &Path,
    source: &Source,
    full: bool,
    offline: bool,
) -> Result<Index> {
    let path = index_path(state, source);
    let mut index: Index = if full {
        Index::default()
    } else {
        crate::read_gzip_json(&path)?
    };
    let directory = cache.join("osv");
    std::fs::create_dir_all(&directory)?;
    let archive = directory.join(format!("{}.zip", source.slug()));
    let incremental = match (&index.modified, offline) {
        (_, true) | (None, false) => None,
        (Some(since), false) => {
            let csv = crate::sources::cached(
                client,
                &source.url("modified_id.csv"),
                &directory.join(format!("{}-modified_id.csv", source.slug())),
                false,
            )
            .await?;
            changed_since(&String::from_utf8_lossy(&csv), since, source)
                .map(|changed| (changed, csv))
        }
    };
    match incremental {
        Some((changed, csv)) => {
            for (_, id) in changed.iter().rev() {
                match crate::sources::get(client, &source.url(&format!("{id}.json")), true).await {
                    Ok(json) => {
                        let record = parse_record(&json).with_context(|| format!("OSV {id}"))?;
                        apply(&mut index, record);
                    }
                    Err(error) => eprintln!("warning: OSV {id}: {error}"),
                }
            }
            if let Some((newest, _)) = String::from_utf8_lossy(&csv)
                .lines()
                .next()
                .and_then(|line| line.split_once(','))
            {
                index.modified = Some(newest.to_string());
            }
            eprintln!(
                "OSV {}: {} changed records",
                source.directory,
                changed.len()
            );
        }
        None => {
            if !offline || !archive.exists() {
                crate::sources::download(client, &source.url("all.zip"), &archive, offline).await?;
            }
            let previous = index.modified.take();
            index = read_archive(&archive, source)?;
            if offline {
                index.modified = previous.or(index.modified);
            }
            eprintln!(
                "OSV {}: {} records from all.zip",
                source.directory,
                index.records.len()
            );
        }
    }
    crate::write_gzip_json(&path, &index)?;
    Ok(index)
}

/// What the records of one Red Hat stream say about a (CVE, product).
#[derive(Default)]
struct Fixes {
    /// Spans of errata that are not for one module line.
    spans: Vec<Span>,
    /// First fix per module line.
    lines: BTreeMap<String, String>,
}

impl Fixes {
    fn add(&mut self, entry: &Entry, scheme: VersionScheme) {
        let lower = |known: &str, new: &str| scheme.compare(new, known) == Ordering::Less;
        if let (Some(line), Some(fixed)) = (
            &entry.line,
            entry.spans.first().and_then(|s| s.end.as_ref()),
        ) {
            match self.lines.get_mut(line) {
                Some(known) if lower(known, fixed) => *known = fixed.clone(),
                Some(_) => {}
                None => {
                    self.lines.insert(line.clone(), fixed.clone());
                }
            }
            return;
        }
        let below = |spans: &[Span]| {
            spans.len() == 1 && spans[0].start.is_none() && !spans[0].end_inclusive
        };
        if below(&self.spans) && below(&entry.spans) {
            let (known, new) = (&self.spans[0].end, &entry.spans[0].end);
            if let (Some(known), Some(new)) = (known, new) {
                if lower(known, new) {
                    self.spans = entry.spans.clone();
                }
            }
        } else {
            for span in &entry.spans {
                if !self.spans.contains(span) {
                    self.spans.push(span.clone());
                }
            }
        }
    }

    /// Each module line is affected from its first version up to its fix
    /// and fixed from there to the next line, whatever other errata say
    /// about versions around it. Both spans hold module builds only: the
    /// release's own package of the same name ("perl-Data-Dumper 2.167" of
    /// the default perl 5.26) is not part of the stream the erratum fixed.
    fn spans(self) -> Vec<Span> {
        let mut spans = self.spans;
        for (line, fixed) in self.lines {
            let epoch = rpm_upstream(&fixed).0.to_string();
            spans.push(Span {
                affected: true,
                start: Some(format!("{epoch}{line}")),
                start_inclusive: true,
                end: Some(fixed.clone()),
                end_inclusive: false,
                module_builds: true,
            });
            if let Some(next) = next_line(&line) {
                spans.push(Span {
                    affected: false,
                    start: Some(fixed),
                    start_inclusive: true,
                    end: Some(format!("{epoch}{next}")),
                    end_inclusive: false,
                    module_builds: true,
                });
            }
        }
        spans
    }
}

/// Affected versions per (CVE, product) across records. Red Hat lists a CVE
/// again in later errata and per minor stream; the latest stream counts,
/// and within it the first fix ("below X") does. A module is fixed once per
/// stream ("postgresql:15", "postgresql:16"): each is a line of its own, so
/// that the fix of one does not stand for the other.
pub fn merge(indexes: &[&Index]) -> BTreeMap<(String, String), Vec<Span>> {
    let mut best: BTreeMap<(String, String), (Option<u32>, Fixes)> = BTreeMap::new();
    for entry in indexes
        .iter()
        .flat_map(|index| index.records.values())
        .flatten()
    {
        let scheme = scheme(&entry.product);
        let (stream, fixes) = best
            .entry((entry.cve.clone(), entry.product.clone()))
            .or_insert_with(|| (entry.stream, Fixes::default()));
        match entry.stream.cmp(stream) {
            Ordering::Greater => {
                *stream = entry.stream;
                *fixes = Fixes::default();
                fixes.add(entry, scheme);
            }
            Ordering::Less => {}
            Ordering::Equal => fixes.add(entry, scheme),
        }
    }
    best.into_iter()
        .map(|(key, (_, fixes))| (key, fixes.spans()))
        .collect()
}

/// Red Hat errata older than this that Rocky Linux published no advisory
/// for still stand for Rocky: it rebuilds every update within days.
pub const ROCKY_FILL_IN_DAYS: i64 = 30;

/// Red Hat's fixes for Rocky Linux packages its own records leave out.
///
/// Rocky rebuilds Red Hat's packages with the same versions, but its OSV
/// records often name only the source package ("glibc" where Red Hat lists
/// glibc-common, glibc-devel... 215 packages), and it never issued some
/// errata at all. A package missing from Rocky's records is matched with
/// Red Hat's fix when Rocky published the same erratum, or when the erratum
/// is older than `since` (Rocky has shipped the update by then; a newer one
/// may still be in its build queue, and a device cannot install it yet).
/// Module packages are left out: their release carries a build number of
/// its own ("+1734+" at Rocky, "+21317+" at Red Hat) and is not comparable.
/// Adds them to `linux` (from `merge`), where Rocky's own fix of a
/// (CVE, package) always stays; returns how many were added.
pub fn rocky_fill_in(
    linux: &mut BTreeMap<(String, String), Vec<Span>>,
    rhel: &Index,
    rocky: &Index,
    since: DateTime<Utc>,
) -> usize {
    let published: BTreeSet<&str> = rocky
        .records
        .keys()
        .filter_map(|id| id.strip_prefix("RLSA-"))
        .collect();
    let releases: BTreeSet<&str> = rocky
        .records
        .values()
        .flatten()
        .filter_map(|entry| release_of(&entry.product).map(|(_, release)| release))
        .collect();
    let mut index = Index::default();
    for (id, entries) in &rhel.records {
        let Some(number) = id.strip_prefix("RHSA-") else {
            continue;
        };
        let old = rhel
            .published
            .get(id)
            .and_then(|published| DateTime::parse_from_rfc3339(published).ok())
            .is_some_and(|published| published < since);
        if !published.contains(number) && !old {
            continue;
        }
        let entries: Vec<Entry> = entries
            .iter()
            .filter(|entry| {
                !entry.spans.iter().any(|span| {
                    [&span.start, &span.end]
                        .into_iter()
                        .flatten()
                        .any(|version| feed::is_module_build(version))
                })
            })
            .filter_map(|entry| {
                let (_, rest) = entry.product.strip_prefix("rpm:rhel:")?.split_once(':')?;
                let (_, release) = release_of(&entry.product)?;
                releases.contains(release).then(|| Entry {
                    product: format!("rpm:rocky:{release}:{rest}"),
                    ..entry.clone()
                })
            })
            .collect();
        if !entries.is_empty() {
            index.records.insert(id.clone(), entries);
        }
    }
    let mut added = 0;
    for (key, spans) in merge(&[&index]) {
        if let std::collections::btree_map::Entry::Vacant(vacant) = linux.entry(key) {
            vacant.insert(spans);
            added += 1;
        }
    }
    added
}

/// Source packages of Debian's signed kernel images. An installed
/// "linux-image-6.1.0-37-amd64" is built from "linux-signed-amd64" with the
/// version of the "linux" source that Debian's tracker lists.
fn signed_kernel_sources(package: &str) -> Vec<String> {
    let suffix = match package.strip_prefix("linux") {
        Some("") => "",
        // "linux-6.1", the newer kernel of an older release.
        Some(rest)
            if rest.starts_with('-') && rest[1..].starts_with(|c: char| c.is_ascii_digit()) =>
        {
            rest
        }
        _ => return Vec::new(),
    };
    ["amd64", "arm64", "i386"]
        .iter()
        .map(|arch| format!("linux-signed{suffix}-{arch}"))
        .collect()
}

/// Feed product for a Linux product key.
pub fn feed_product(key: &str) -> Option<Product> {
    let (kind, rest) = key.split_once(':')?;
    let (distro, rest) = rest.split_once(':')?;
    let (release, package) = rest.split_once(':')?;
    let ecosystem = match (kind, distro) {
        ("deb", "debian") => format!("Debian:{release}"),
        ("deb", "ubuntu") => format!("Ubuntu:{release}:LTS"),
        ("rpm", "rhel") => format!("Red Hat:enterprise_linux:{release}"),
        ("rpm", "almalinux") => format!("AlmaLinux:{release}"),
        ("rpm", "rocky") => format!("Rocky Linux:{release}"),
        _ => return None,
    };
    let (product_key, matcher, _) = product(&ecosystem, package)?;
    let mut matchers = vec![matcher];
    if distro == "debian" {
        matchers.extend(signed_kernel_sources(package).into_iter().map(|source| {
            Matcher::DebPackage {
                distro: distro.into(),
                release: release.into(),
                source,
            }
        }));
    }
    Some(Product {
        key: product_key,
        name: format!("{package} ({})", feed::release_name(distro, release)),
        matchers,
        confidence: Confidence::Curated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_become_entries_for_every_release() {
        let debian = serde_json::json!({
            "id": "DEBIAN-CVE-2024-6387", "modified": "2026-01-01T00:00:00Z",
            "upstream": ["CVE-2024-6387"],
            "affected": [
                {"package": {"name": "openssh", "ecosystem": "Debian:12"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}]}]},
                {"package": {"name": "openssh", "ecosystem": "Debian:14"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}
            ]
        });
        let Parsed { id, entries, .. } = parse_record(debian.to_string().as_bytes()).unwrap();
        assert_eq!(id, "DEBIAN-CVE-2024-6387");
        // A release no list names yet (Debian 14) is kept too.
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].cve, "CVE-2024-6387");
        assert_eq!(entries[0].product, "deb:debian:12:openssh");
        assert_eq!(entries[1].product, "deb:debian:14:openssh");
        let entry = crate::feed::Affected {
            cve: entries[0].cve.clone(),
            product: entries[0].product.clone(),
            spans: entries[0].spans.clone(),
            default_affected: false,
            fixed: None,
            fix_url: None,
            scheme: scheme(&entries[0].product),
        };
        assert_eq!(entry.affects("1:9.2p1-2+deb12u2"), Some(true));
        assert_eq!(entry.affects("1:9.2p1-2+deb12u3"), Some(false));

        let ubuntu = serde_json::json!({
            "id": "UBUNTU-CVE-2024-6387", "upstream": ["CVE-2024-6387"],
            "affected": [
                {"package": {"name": "openssh", "ecosystem": "Ubuntu:24.04:LTS"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.6p1-3ubuntu13.3"}]}]},
                {"package": {"name": "openssh", "ecosystem": "Ubuntu:25.10"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:10.0p1-5ubuntu5.1"}]}]},
                {"package": {"name": "openssh", "ecosystem": "Ubuntu:Pro:16.04:LTS"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
                {"package": {"name": "openssh", "ecosystem": "Ubuntu:Pro:FIPS:22.04:LTS"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}
            ]
        });
        let entries = parse_record(ubuntu.to_string().as_bytes()).unwrap().entries;
        let products: Vec<&str> = entries.iter().map(|e| e.product.as_str()).collect();
        assert_eq!(
            products,
            ["deb:ubuntu:24.04:openssh", "deb:ubuntu:25.10:openssh"]
        );

        let redhat = serde_json::json!({
            "id": "RHSA-2024:0001", "upstream": ["CVE-2023-1", "CVE-2023-2"],
            "affected": [
                {"package": {"name": "thunderbird", "ecosystem": "Red Hat:enterprise_linux:9::appstream"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0:115.6.0-1.el9_3"}]}]},
                {"package": {"name": "thunderbird-debuginfo", "ecosystem": "Red Hat:enterprise_linux:9::appstream"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0:115.6.0-1.el9_3"}]}]},
                {"package": {"name": "thunderbird", "ecosystem": "Red Hat:rhel_eus:9.4::appstream"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0:115.6.0-1.el9_4"}]}]}
            ]
        });
        let entries = parse_record(redhat.to_string().as_bytes()).unwrap().entries;
        let keys: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e.cve.as_str(), e.product.as_str()))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("CVE-2023-1", "rpm:rhel:9:thunderbird"),
                ("CVE-2023-2", "rpm:rhel:9:thunderbird")
            ]
        );

        let alma = serde_json::json!({
            "id": "ALSA-2024:0001", "related": ["CVE-2023-1"],
            "affected": [{"package": {"name": "thunderbird", "ecosystem": "AlmaLinux:9"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "115.6.0-1.el9_3.alma"}]}]}]
        });
        let entries = parse_record(alma.to_string().as_bytes()).unwrap().entries;
        assert_eq!(entries[0].product, "rpm:almalinux:9:thunderbird");

        let withdrawn = serde_json::json!({"id": "RHSA-1", "withdrawn": "2024-01-01T00:00:00Z",
            "upstream": ["CVE-1"], "affected": redhat["affected"]});
        assert!(parse_record(withdrawn.to_string().as_bytes())
            .unwrap()
            .entries
            .is_empty());
    }

    #[test]
    fn releases_with_recent_advisories_are_active() {
        let entry = |product: &str| Entry {
            cve: "CVE-1".into(),
            product: product.into(),
            spans: vec![span(None, Some("1.0".into()), false)],
            stream: None,
            line: None,
        };
        let mut index = Index::default();
        // An old record still names the ended release next to a live one...
        for (id, published, products) in [
            (
                "UBUNTU-CVE-2021-1",
                "2021-02-18T00:00:00Z",
                vec!["deb:ubuntu:16.04:openssl", "deb:ubuntu:24.04:openssl"],
            ),
            // ...but only supported releases appear in new ones.
            (
                "UBUNTU-CVE-2026-1",
                "2026-10-14T12:30:00.5Z",
                vec!["deb:ubuntu:24.04:curl", "deb:ubuntu:26.04:curl"],
            ),
        ] {
            apply(
                &mut index,
                Parsed {
                    id: id.into(),
                    modified: "2026-10-31T00:00:00Z".into(),
                    published: published.into(),
                    entries: products.into_iter().map(entry).collect(),
                },
            );
        }
        let since = DateTime::parse_from_rfc3339("2025-11-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let active: Vec<(String, String)> = active_releases(&[&index], since).into_iter().collect();
        assert_eq!(
            active,
            [
                ("ubuntu".to_string(), "24.04".to_string()),
                ("ubuntu".to_string(), "26.04".to_string())
            ]
        );
        // A withdrawn record leaves the index with its publication time.
        apply(
            &mut index,
            Parsed {
                id: "UBUNTU-CVE-2026-1".into(),
                modified: String::new(),
                published: String::new(),
                entries: Vec::new(),
            },
        );
        assert!(!index.published.contains_key("UBUNTU-CVE-2026-1"));
        assert!(active_releases(&[&index], since).is_empty());
    }

    #[test]
    fn events_become_spans() {
        let range: Range =
            serde_json::from_value(serde_json::json!({"type": "ECOSYSTEM", "events": [
            {"introduced": "0"}, {"fixed": "1.0-2"},
            {"introduced": "2.0-1"}, {"last_affected": "2.0-5"},
            {"introduced": "3.0-1"}]}))
            .unwrap();
        let spans = spans(&range);
        assert_eq!(spans.len(), 3);
        assert_eq!(
            (spans[0].start.as_deref(), spans[0].end.as_deref()),
            (None, Some("1.0-2"))
        );
        assert!(spans[1].end_inclusive);
        assert_eq!(spans[2].end, None);
    }

    #[test]
    fn later_streams_and_first_fixes_win() {
        let entry = |product: &str, fixed: &str, stream: Option<u32>| Entry {
            cve: "CVE-1".into(),
            product: product.into(),
            spans: vec![span(None, Some(fixed.into()), false)],
            stream,
            line: None,
        };
        let mut a = Index::default();
        a.records.insert(
            "RHSA-1".into(),
            vec![
                entry("rpm:rhel:9:pkg", "0:1.0-2.el9", Some(0)),
                entry("rpm:rhel:10:pkg", "0:1.0-2.el10_0", Some(0)),
            ],
        );
        let mut b = Index::default();
        b.records.insert(
            "RHSA-2".into(),
            vec![
                entry("rpm:rhel:9:pkg", "0:1.0-5.el9", Some(0)),
                entry("rpm:rhel:10:pkg", "0:1.0-4.el10_2", Some(2)),
            ],
        );
        let merged = merge(&[&a, &b]);
        let end = |product: &str| {
            merged[&("CVE-1".to_string(), product.to_string())][0]
                .end
                .clone()
                .unwrap()
        };
        assert_eq!(end("rpm:rhel:9:pkg"), "0:1.0-2.el9");
        assert_eq!(end("rpm:rhel:10:pkg"), "0:1.0-4.el10_2");
    }

    fn affects(spans: &[Span], version: &str) -> Option<bool> {
        crate::feed::Affected {
            cve: "CVE-1".into(),
            product: "rpm:rhel:9:pkg".into(),
            spans: spans.to_vec(),
            default_affected: false,
            fixed: None,
            fix_url: None,
            scheme: VersionScheme::Rpm,
        }
        .affects(version)
    }

    #[test]
    fn each_module_stream_is_fixed_on_its_own() {
        let erratum = |id: &str, summary: &str, packages: &[(&str, &str)]| {
            let affected: Vec<serde_json::Value> = packages
                .iter()
                .map(|(name, fixed)| {
                    serde_json::json!({
                        "package": {"name": name, "ecosystem": "Red Hat:enterprise_linux:9::appstream"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]})
                })
                .collect();
            let record = serde_json::json!({"id": id, "summary": summary,
                "upstream": ["CVE-1"], "affected": affected});
            parse_record(record.to_string().as_bytes()).unwrap()
        };
        let mut index = Index::default();
        for record in [
            erratum(
                "RHSA-1",
                "Red Hat Security Advisory: nodejs:22 security update",
                &[
                    ("nodejs", "1:22.23.4-2.module+el9.8.0+25286+62e50b69"),
                    ("npm", "1:10.9.4-1.22.23.4.2.module+el9.8.0+25286+62e50b69"),
                ],
            ),
            erratum(
                "RHSA-2",
                "Red Hat Security Advisory: nodejs:24 security, bug fix, and enhancement update",
                &[
                    ("nodejs", "1:24.21.0-1.module+el9.8.0+24924+cd677006"),
                    ("npm", "1:11.6.2-1.24.21.0.1.module+el9.8.0+24924+cd677006"),
                ],
            ),
            // The release's own package and a module of another product.
            erratum(
                "RHSA-3",
                "Red Hat Security Advisory: postgresql security update",
                &[("postgresql", "0:13.23-3.el9_8")],
            ),
            erratum(
                "RHSA-4",
                "Red Hat Security Advisory: postgresql:16 security update",
                &[("postgresql", "0:16.14-1.module+el9.8.0+24360+ff98e86a")],
            ),
            // A module with a single, unnumbered stream is fixed as a whole.
            erratum(
                "RHSA-5",
                "Red Hat Security Advisory: virt:rhel security update",
                &[("qemu-kvm", "15:6.2.0-53.module+el8.10.0+22375+ea5e8167.2")],
            ),
        ] {
            apply(&mut index, record);
        }
        let merged = merge(&[&index]);
        let spans =
            |package: &str| &merged[&("CVE-1".to_string(), format!("rpm:rhel:9:{package}"))];
        for (package, version, expected) in [
            // An old build of either stream is affected, the fixed ones not:
            // the fix of "nodejs:22" says nothing about "nodejs:24".
            ("nodejs", "1:22.23.1-1.module+el9.8.0+24457+996af7aa", true),
            ("nodejs", "1:22.23.4-2.module+el9.8.0+25286+62e50b69", false),
            ("nodejs", "1:22.23.5-1.module+el9.9.0+25405+f3e7a8c4", false),
            ("nodejs", "1:24.18.0-1.module+el9.8.0+24456+b244c3b4", true),
            ("nodejs", "1:24.21.0-1.module+el9.8.0+24924+cd677006", false),
            // A stream no erratum names is not judged.
            ("nodejs", "1:20.20.2-1.module+el9.7.0+24193+41b7b572", false),
            // npm is numbered on its own: version 10 belongs to "nodejs:22".
            (
                "npm",
                "1:10.9.3-1.22.23.1.1.module+el9.8.0+24457+996af7aa",
                true,
            ),
            (
                "npm",
                "1:10.9.4-1.22.23.4.2.module+el9.8.0+25286+62e50b69",
                false,
            ),
            (
                "npm",
                "1:11.5.0-1.24.18.0.1.module+el9.8.0+24456+b244c3b4",
                true,
            ),
            (
                "npm",
                "1:11.6.2-1.24.21.0.1.module+el9.8.0+24924+cd677006",
                false,
            ),
            ("postgresql", "0:13.22-1.el9_6", true),
            ("postgresql", "0:13.23-11.el9_9", false),
            (
                "postgresql",
                "0:16.10-1.module+el9.6.0+23426+5c9b9d5b",
                true,
            ),
            (
                "postgresql",
                "0:16.14-1.module+el9.8.0+24360+ff98e86a",
                false,
            ),
            (
                "postgresql",
                "0:15.20-1.module+el9.9.0+25460+84732953",
                false,
            ),
            (
                "qemu-kvm",
                "15:6.2.0-40.module+el8.9.0+20867+9a6a0901.2",
                true,
            ),
            (
                "qemu-kvm",
                "15:6.2.0-53.module+el8.10.0+22375+ea5e8167.2",
                false,
            ),
        ] {
            assert_eq!(
                affects(spans(package), version),
                Some(expected),
                "{package} {version}"
            );
        }
        // AlmaLinux writes ".module_el9" and no epoch 0.
        let alma = serde_json::json!({"id": "ALSA-1", "summary": "Important: postgresql:16 security update",
            "related": ["CVE-1"], "affected": [{
                "package": {"name": "postgresql", "ecosystem": "AlmaLinux:9"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                    {"fixed": "16.14-1.module_el9.8.0+266+1e661e97"}]}]}]});
        let entries = parse_record(alma.to_string().as_bytes()).unwrap().entries;
        assert_eq!(entries[0].line.as_deref(), Some("16"));
        assert_eq!(
            module_stream("Important: httpd:2.4/mod_http2 security update"),
            Some("2.4")
        );
        assert_eq!(
            module_stream("Red Hat Security Advisory: idm:DL1 security update"),
            None
        );
        assert_eq!(next_line("10.11").as_deref(), Some("10.12"));
    }

    #[test]
    fn module_fixes_leave_the_releases_own_package_alone() {
        let record = serde_json::json!({"id": "RHSA-1",
            "summary": "Important: perl:5.32 security update", "upstream": ["CVE-1"],
            "affected": [
                {"package": {"name": "perl-interpreter", "ecosystem": "Red Hat:enterprise_linux:8::appstream"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                    {"fixed": "4:5.32.1-472.module+el8.10.0+22543+08e2c3cb"}]}]},
                {"package": {"name": "perl-Text-ParseWords", "ecosystem": "Red Hat:enterprise_linux:8::appstream"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                    {"fixed": "0:3.30-396.module+el8.6.0+878+f93dfff7"}]}]}]});
        let mut index = Index::default();
        apply(
            &mut index,
            parse_record(record.to_string().as_bytes()).unwrap(),
        );
        let merged = merge(&[&index]);
        let spans =
            |package: &str| &merged[&("CVE-1".to_string(), format!("rpm:rhel:8:{package}"))];
        for (package, version, expected) in [
            // The default perl 5.26 builds are not the "perl:5.32" stream,
            // even with the same version and an older release.
            ("perl-Text-ParseWords", "0:3.30-395.el8", false),
            ("perl-interpreter", "4:5.26.3-422.el8", false),
            // Builds of the stream are judged as before.
            (
                "perl-Text-ParseWords",
                "0:3.30-395.module+el8.3.0+620+0e70a3a2",
                true,
            ),
            (
                "perl-Text-ParseWords",
                "0:3.30-396.module+el8.6.0+878+f93dfff7",
                false,
            ),
            (
                "perl-interpreter",
                "4:5.32.1-471.module+el8.10.0+20000+1a2b3c4d",
                true,
            ),
        ] {
            assert_eq!(
                affects(spans(package), version),
                Some(expected),
                "{package} {version}"
            );
        }
        assert!(spans("perl-Text-ParseWords")
            .iter()
            .all(|span| span.module_builds));
        assert!(crate::feed::is_module_build(
            "16.14-1.module_el9.8.0+266+1e661e97"
        ));
        assert!(!crate::feed::is_module_build("0:3.30-395.el8"));
    }

    #[test]
    fn rocky_takes_red_hats_fixes_for_packages_its_records_leave_out() {
        let record = |id: &str, published: &str, ecosystem: &str, packages: &[(&str, &str)]| {
            let affected: Vec<serde_json::Value> = packages
                .iter()
                .map(|(name, fixed)| {
                    serde_json::json!({"package": {"name": name, "ecosystem": ecosystem},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]})
                })
                .collect();
            let cve = format!("CVE-{}", id.split_once('-').unwrap().1.replace(':', "-"));
            let json = serde_json::json!({"id": id, "published": published,
                "summary": "Important: security update", "upstream": [cve], "affected": affected});
            parse_record(json.to_string().as_bytes()).unwrap()
        };
        let red_hat = "Red Hat:enterprise_linux:9::baseos";
        let mut rhel = Index::default();
        let mut rocky = Index::default();
        for parsed in [
            // Rocky published it, naming the source package only.
            record(
                "RHSA-2026:1",
                "2026-12-10T00:00:00Z",
                red_hat,
                &[
                    ("glibc", "0:2.34-274.el9_8"),
                    ("glibc-common", "0:2.34-274.el9_8"),
                ],
            ),
            // Too new: Rocky may still be building it.
            record(
                "RHSA-2026:2",
                "2026-12-15T00:00:00Z",
                red_hat,
                &[("kernel-core", "0:5.14.0-742.el9")],
            ),
            // Old: Rocky shipped the update without an erratum.
            record(
                "RHSA-2024:3",
                "2024-03-26T00:00:00Z",
                red_hat,
                &[("expat", "0:2.5.0-1.el9_3.1")],
            ),
            // Module builds carry build numbers of their own.
            record(
                "RHSA-2024:4",
                "2024-03-26T00:00:00Z",
                "Red Hat:enterprise_linux:9::appstream",
                &[("postgresql", "0:15.6-1.module+el9.3.0+21287+d0eecfe6")],
            ),
            // A release Rocky does not have.
            record(
                "RHSA-2024:5",
                "2024-03-26T00:00:00Z",
                "Red Hat:enterprise_linux:7::server",
                &[("expat", "0:2.1.0-15.el7_9")],
            ),
        ] {
            apply(&mut rhel, parsed);
        }
        apply(
            &mut rocky,
            record(
                "RLSA-2026:1",
                "2026-12-11T00:00:00Z",
                "Rocky Linux:9",
                &[("glibc", "0:2.34-274.el9_8.rocky")],
            ),
        );
        let mut linux = merge(&[&rhel, &rocky]);
        let since = DateTime::parse_from_rfc3339("2026-11-17T00:00:00Z")
            .unwrap()
            .to_utc();
        assert_eq!(rocky_fill_in(&mut linux, &rhel, &rocky, since), 2);
        let fix = |cve: &str, product: &str| {
            linux
                .get(&(cve.to_string(), product.to_string()))
                .map(|spans| spans[0].end.clone().unwrap())
        };
        // Rocky's own fix stays; the subpackage it left out is added.
        assert_eq!(
            fix("CVE-2026-1", "rpm:rocky:9:glibc").as_deref(),
            Some("0:2.34-274.el9_8.rocky")
        );
        assert_eq!(
            fix("CVE-2026-1", "rpm:rocky:9:glibc-common").as_deref(),
            Some("0:2.34-274.el9_8")
        );
        assert_eq!(
            fix("CVE-2024-3", "rpm:rocky:9:expat").as_deref(),
            Some("0:2.5.0-1.el9_3.1")
        );
        assert_eq!(fix("CVE-2026-2", "rpm:rocky:9:kernel-core"), None);
        assert_eq!(fix("CVE-2024-4", "rpm:rocky:9:postgresql"), None);
        assert_eq!(fix("CVE-2024-5", "rpm:rocky:7:expat"), None);
        // Red Hat's own products are untouched.
        assert_eq!(
            fix("CVE-2026-2", "rpm:rhel:9:kernel-core").as_deref(),
            Some("0:5.14.0-742.el9")
        );
    }

    #[test]
    fn debian_unimportant_flaws_are_not_listed() {
        // Debian: "Only affects OpenSSH when used with musl libc, Debian
        // built binary packages are not affected".
        let record = serde_json::json!({
            "id": "DEBIAN-CVE-2026-1", "upstream": ["CVE-2026-1"],
            "affected": [
                {"package": {"name": "openssh", "ecosystem": "Debian:12"},
                 "ecosystem_specific": {"urgency": "unimportant"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
                {"package": {"name": "openssh", "ecosystem": "Debian:13"},
                 "ecosystem_specific": {"urgency": "unimportant"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:10.6p2-1"}]}]},
                {"package": {"name": "dropbear", "ecosystem": "Debian:12"},
                 "ecosystem_specific": {"urgency": "not yet assigned"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
                {"package": {"name": "old", "ecosystem": "Debian:12"},
                 "ecosystem_specific": {"urgency": "end-of-life"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}
            ]
        });
        let entries = parse_record(record.to_string().as_bytes()).unwrap().entries;
        let products: Vec<&str> = entries.iter().map(|e| e.product.as_str()).collect();
        assert_eq!(products, ["deb:debian:12:dropbear", "deb:debian:12:old"]);
    }

    #[test]
    fn debian_kernels_match_their_signed_packages() {
        let sources = |key: &str| -> Vec<String> {
            feed_product(key)
                .unwrap()
                .matchers
                .iter()
                .map(|matcher| match matcher {
                    Matcher::DebPackage { source, .. } => source.clone(),
                    other => panic!("{other:?}"),
                })
                .collect()
        };
        assert_eq!(
            sources("deb:debian:12:linux"),
            [
                "linux",
                "linux-signed-amd64",
                "linux-signed-arm64",
                "linux-signed-i386"
            ]
        );
        assert_eq!(
            sources("deb:debian:11:linux-6.1"),
            [
                "linux-6.1",
                "linux-signed-6.1-amd64",
                "linux-signed-6.1-arm64",
                "linux-signed-6.1-i386"
            ]
        );
        // Ubuntu's kernel packages name "linux" themselves.
        assert_eq!(sources("deb:ubuntu:24.04:linux"), ["linux"]);
        assert_eq!(sources("deb:debian:12:linux-firmware"), ["linux-firmware"]);
        assert_eq!(sources("deb:debian:12:linuxptp"), ["linuxptp"]);
    }

    #[test]
    fn modified_lists_are_read_until_the_last_run() {
        let csv = "2026-10-29T02:00:00Z,RHSA-3\n2026-10-29T01:00:00Z,RHBA-9\n2026-10-28T00:00:00Z,RHSA-2\n2026-10-27T00:00:00Z,RHSA-1\n";
        let changed = changed_since(csv, "2026-10-28T00:00:00Z", &SOURCES[2]).unwrap();
        assert_eq!(
            changed,
            vec![("2026-10-29T02:00:00Z".to_string(), "RHSA-3".to_string())]
        );
    }

    #[test]
    fn linux_product_keys_round_trip() {
        let product = feed_product("deb:ubuntu:24.04:openssh").unwrap();
        assert_eq!(product.name, "openssh (Ubuntu 24.04)");
        assert!(matches!(
            &product.matchers[0],
            Matcher::DebPackage { distro, release, source }
                if distro == "ubuntu" && release == "24.04" && source == "openssh"
        ));
        assert!(feed_product("rpm:rocky:9:kernel").is_some());
        assert!(feed_product("deb:ubuntu:25.10:openssh").is_some());
        assert!(feed_product("rpm:fedora:40:kernel").is_none());
    }
}
