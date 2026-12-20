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
/// Bump when records are read differently: an index saved by an earlier
/// build holds what that build made of them and is read again from all.zip.
const INDEX_REVISION: u32 = 1;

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
    /// Module stream whose versions the package follows ("16" for
    /// postgresql 16.14 of "postgresql:16"): the fix is for that line only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    /// The module stream of that erratum ("ruby:3.3"). Packages numbered
    /// on their own share a line across streams: rubygem-rexml 3.4.4 is on
    /// line "3" in "ruby:3.3" and in "ruby:4.0".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Index {
    /// `INDEX_REVISION` of the build that read the records.
    #[serde(default)]
    pub revision: u32,
    /// Newest modified_id.csv timestamp applied.
    pub modified: Option<String>,
    pub records: BTreeMap<String, Vec<Entry>>,
    /// Publication time of each record in `records`.
    #[serde(default)]
    pub published: BTreeMap<String, String>,
    /// Changed records whose download failed: fetched again by the next
    /// run, which no longer finds them in the changes since `modified`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retry: BTreeSet<String>,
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

/// Feed product key and matcher for an OSV package, or None for Pro, FIPS,
/// EUS and debug packages.
pub fn product(ecosystem: &str, package: &str) -> Option<(String, Matcher)> {
    let parts: Vec<&str> = ecosystem.split(':').collect();
    let deb = |distro: &str, release: &str| {
        (
            format!("deb:{distro}:{release}:{package}"),
            Matcher::DebPackage {
                distro: distro.into(),
                release: release.into(),
                source: package.into(),
            },
        )
    };
    let rpm = |distro: &str, release: &str| {
        (
            format!("rpm:{distro}:{release}:{package}"),
            Matcher::RpmPackage {
                distro: distro.into(),
                release: release.into(),
                name: package.into(),
            },
        )
    };
    if package.ends_with("-debuginfo") || package.ends_with("-debugsource") {
        return None;
    }
    match parts.as_slice() {
        ["Debian", release] if is_release(release) => Some(deb("debian", release)),
        // "Ubuntu:24.04:LTS", "Ubuntu:25.10"; for Pro see `ubuntu_pro_release`.
        ["Ubuntu", release] | ["Ubuntu", release, "LTS"] if is_release(release) => {
            Some(deb("ubuntu", release))
        }
        // "Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:10.2":
        // the minor releases of a major one are read together, see `Fixes`.
        ["Red Hat", "enterprise_linux", version, ..] => {
            let major = version.split_once('.').map_or(*version, |(major, _)| major);
            is_release(major).then(|| rpm("rhel", major))
        }
        ["AlmaLinux", release] if is_release(release) => Some(rpm("almalinux", release)),
        ["Rocky Linux", release] if is_release(release) => Some(rpm("rocky", release)),
        _ => None,
    }
}

/// The release of "Ubuntu:Pro:22.04:LTS". Ubuntu lists a package of a
/// release once: under "Ubuntu:22.04:LTS", or here when its updates come
/// through Ubuntu Pro (every package of a release past standard support,
/// "universe" packages such as wireshark before that). A device without
/// Pro has the package all the same, and is vulnerable until it installs
/// the Pro build. FIPS, Realtime and BlueField streams ("Ubuntu:Pro:FIPS:
/// 22.04:LTS") hold other builds of a package and are not read.
fn ubuntu_pro_release(ecosystem: &str) -> Option<&str> {
    match ecosystem.split(':').collect::<Vec<_>>().as_slice() {
        ["Ubuntu", "Pro", release, "LTS"] if is_release(release) => Some(release),
        _ => None,
    }
}

/// The module and stream of a module erratum, when the stream is numeric:
/// ("postgresql", "16") for "Red Hat Security Advisory: postgresql:16
/// security update" or "Important: postgresql:16 security update",
/// ("httpd", "2.4") for "httpd:2.4/mod_http2".
fn module_stream(summary: &str) -> Option<(&str, &str)> {
    let (module, stream) = summary
        .split_whitespace()
        .find(|word| word.contains(':') && !word.ends_with(':'))?
        .split_once(':')?;
    let end = stream
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(stream.len());
    let stream = stream[..end].trim_end_matches('.');
    stream
        .starts_with(|c: char| c.is_ascii_digit())
        .then_some((module, stream))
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
/// are the only one of their module and have no line. Returns the line and
/// the module stream ("nodejs:24").
fn module_line(summary: Option<&str>, spans: &[Span]) -> Option<(String, String)> {
    let [span] = spans else {
        return None;
    };
    let fixed = span.end.as_deref().filter(|_| span.start.is_none())?;
    if !fixed.contains(".module") {
        return None;
    }
    let (module, stream) = module_stream(summary?)?;
    let named = format!("{module}:{stream}");
    let (_, upstream) = rpm_upstream(fixed);
    let follows = upstream
        .strip_prefix(stream)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'));
    if follows {
        return Some((stream.to_string(), named));
    }
    let major: String = upstream.chars().take_while(char::is_ascii_digit).collect();
    (!major.is_empty()).then_some((major, named))
}

/// The stream after "16" is "17", after "10.11" is "10.12".
fn next_line(line: &str) -> Option<String> {
    let (head, last) = match line.rsplit_once('.') {
        Some((head, last)) => (Some(head), last),
        None => (None, line),
    };
    let next = last.parse::<u64>().ok()?.checked_add(1)?;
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

/// The product key of a record's package. `listed` holds the keys the
/// record names without Ubuntu Pro: such a package is not read from the Pro
/// ecosystem too.
fn product_key(package: &Package, listed: &BTreeSet<String>) -> Option<String> {
    if let Some((product, _)) = product(&package.ecosystem, &package.name) {
        return Some(product);
    }
    let release = ubuntu_pro_release(&package.ecosystem)?;
    let (product, _) = product(&format!("Ubuntu:{release}:LTS"), &package.name)?;
    (!listed.contains(&product)).then_some(product)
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
    let listed: BTreeSet<String> = record
        .affected
        .iter()
        .filter_map(|entry| product(&entry.package.ecosystem, &entry.package.name))
        .map(|(product, _)| product)
        .collect();
    let mut entries = Vec::new();
    if record.withdrawn.is_none() {
        for affected in record.affected.iter().filter(|entry| !entry.unimportant()) {
            let Some(product) = product_key(&affected.package, &listed) else {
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
            let (line, module) = match scheme(&product) {
                VersionScheme::Rpm => module_line(record.summary.as_deref(), &spans).unzip(),
                _ => (None, None),
            };
            for cve in &cves {
                entries.push(Entry {
                    cve: cve.clone(),
                    product: product.clone(),
                    spans: spans.clone(),
                    line: line.clone(),
                    module: module.clone(),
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
        if later(&record.modified, &newest) {
            newest.clone_from(&record.modified);
        }
        apply(&mut index, record);
    }
    index.revision = INDEX_REVISION;
    index.modified = (!newest.is_empty()).then_some(newest);
    Ok(index)
}

/// Whether a timestamp is after another. OSV writes them with and without
/// a fraction ("12:30:00Z", "12:30:00.5Z"), which do not sort as text.
fn later(time: &str, other: &str) -> bool {
    match (
        DateTime::parse_from_rfc3339(time),
        DateTime::parse_from_rfc3339(other),
    ) {
        (Ok(time), Ok(other)) => time > other,
        _ => time > other,
    }
}

/// IDs changed after `since`, newest first; None when there are too many.
fn changed_since(csv: &str, since: &str, source: &Source) -> Option<Vec<(String, String)>> {
    let mut changed = Vec::new();
    for line in csv.lines() {
        let Some((modified, id)) = line.split_once(',') else {
            continue;
        };
        if !later(modified, since) {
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

/// What the download of one changed record gave.
enum Fetched {
    Record(Vec<u8>),
    /// OSV no longer has the record.
    Removed,
    Failed(anyhow::Error),
}

async fn fetch(client: &reqwest::Client, source: &Source, id: &str) -> Fetched {
    match crate::sources::get(client, &source.url(&format!("{id}.json")), true).await {
        Ok(json) => Fetched::Record(json),
        Err(error) => {
            let status = error
                .downcast_ref::<reqwest::Error>()
                .and_then(reqwest::Error::status);
            if status == Some(reqwest::StatusCode::NOT_FOUND) {
                Fetched::Removed
            } else {
                Fetched::Failed(error)
            }
        }
    }
}

/// Applies a changed record to the index. One that could not be read stays
/// as it was and is noted for the next run: `modified` moves past it.
fn settle(index: &mut Index, id: &str, fetched: Fetched) -> Result<()> {
    index.retry.remove(id);
    match fetched {
        Fetched::Record(json) => {
            let record = parse_record(&json).with_context(|| format!("OSV {id}"))?;
            apply(index, record);
        }
        Fetched::Removed => {
            index.records.remove(id);
            index.published.remove(id);
        }
        Fetched::Failed(error) => {
            eprintln!("warning: OSV {id}: {error}; trying again in the next run");
            index.retry.insert(id.to_string());
        }
    }
    Ok(())
}

/// Fewer unread records than this are single failures, tried again by the
/// next run.
const MIN_UNREAD: usize = 20;

/// Whether so many of the records to fetch failed that the source itself
/// is out of reach: going on would publish the old entries as current, run
/// after run, with a warning only.
fn mostly_unread(wanted: usize, unread: usize) -> bool {
    unread >= MIN_UNREAD && unread * 2 > wanted
}

/// The records to fetch: those changed, oldest first, and those an earlier
/// run failed to read.
fn pending(changed: &[(String, String)], retry: &BTreeSet<String>) -> Vec<String> {
    let mut ids: Vec<String> = changed.iter().rev().map(|(_, id)| id.clone()).collect();
    let again: Vec<String> = retry
        .iter()
        .filter(|id| !ids.contains(id))
        .cloned()
        .collect();
    ids.extend(again);
    ids
}

/// The records changed since the index was brought up to date, with the
/// newest timestamp of the list; None when all.zip is read instead: on the
/// first run, offline, or when too much changed.
async fn changes(
    client: &reqwest::Client,
    directory: &Path,
    source: &Source,
    index: &Index,
    offline: bool,
) -> Result<Option<(Vec<(String, String)>, Option<String>)>> {
    let Some(since) = index.modified.as_deref().filter(|_| !offline) else {
        return Ok(None);
    };
    let csv = crate::sources::cached(
        client,
        &source.url("modified_id.csv"),
        &directory.join(format!("{}-modified_id.csv", source.slug())),
        false,
    )
    .await?;
    let csv = String::from_utf8_lossy(&csv);
    let newest = csv
        .lines()
        .next()
        .and_then(|line| line.split_once(','))
        .map(|(newest, _)| newest.to_string());
    Ok(changed_since(&csv, since, source)
        .filter(|changed| changed.len() + index.retry.len() <= MAX_INCREMENTAL)
        .map(|changed| (changed, newest)))
}

/// Reads the ecosystem's all.zip, downloaded unless offline with a copy.
async fn reread(
    client: &reqwest::Client,
    directory: &Path,
    source: &Source,
    offline: bool,
) -> Result<Index> {
    let archive = directory.join(format!("{}.zip", source.slug()));
    if !offline || !archive.exists() {
        crate::sources::download(client, &source.url("all.zip"), &archive, offline).await?;
    }
    read_archive(&archive, source)
}

/// Brings one ecosystem's index up to date and saves it. An index that
/// lost more of its records than `crate::shrunk` allows is taken as a
/// broken download and refused, unless `allow_shrink` says it is expected.
pub async fn update(
    client: &reqwest::Client,
    cache: &Path,
    state: &Path,
    source: &Source,
    full: bool,
    offline: bool,
    allow_shrink: bool,
) -> Result<Index> {
    let path = index_path(state, source);
    let saved: Index = crate::read_gzip_json(&path)?;
    let before = saved.records.len();
    let mut index = if full || saved.revision != INDEX_REVISION {
        Index::default()
    } else {
        saved
    };
    let directory = cache.join("osv");
    std::fs::create_dir_all(&directory)?;
    match changes(client, &directory, source, &index, offline).await? {
        Some((changed, newest)) => {
            let ids = pending(&changed, &index.retry);
            for id in &ids {
                let fetched = fetch(client, source, id).await;
                settle(&mut index, id, fetched)?;
            }
            // Every id still noted failed in this run.
            if mostly_unread(ids.len(), index.retry.len()) {
                anyhow::bail!(
                    "OSV {}: {} of {} changed records could not be read; nothing is published",
                    source.directory,
                    index.retry.len(),
                    ids.len()
                );
            }
            index.modified = newest.or(index.modified.take());
            eprintln!(
                "OSV {}: {} changed records, {} to read again",
                source.directory,
                changed.len(),
                index.retry.len()
            );
        }
        None => {
            let previous = index.modified.take();
            index = reread(client, &directory, source, offline).await?;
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
    let lost = before.saturating_sub(index.records.len());
    if !allow_shrink && crate::shrunk(before, lost) {
        anyhow::bail!(
            "OSV {}: {lost} of {before} records are gone; nothing is published. \
             Run with --allow-shrink if the source really dropped them.",
            source.directory
        );
    }
    crate::write_gzip_json(&path, &index)?;
    Ok(index)
}

/// "epoch:version-release" in three parts, the epoch as written ("0:" or "").
fn rpm_parts(version: &str) -> (&str, &str, &str) {
    let (epoch, upstream) = rpm_upstream(version);
    let release = version[epoch.len() + upstream.len()..].trim_start_matches('-');
    (epoch, upstream, release)
}

/// Runs of digits or of letters, as RPM compares them, with their offsets.
fn tokens(part: &str) -> Vec<(usize, &str)> {
    let bytes = part.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let digit = bytes[at].is_ascii_digit();
        if !digit && !bytes[at].is_ascii_alphabetic() {
            at += 1;
            continue;
        }
        let end = bytes[at..]
            .iter()
            .position(|byte| byte.is_ascii_digit() != digit || !byte.is_ascii_alphanumeric())
            .map_or(bytes.len(), |length| at + length);
        tokens.push((at, &part[at..end]));
        at = end;
    }
    tokens
}

/// How a version or release continues into that of the next fix.
enum Parting {
    Same,
    /// The next one is this one with more behind it ("10.el9", "10.el9_8").
    Longer,
    /// A number is higher in the next one: its offset and value here.
    Number(usize, u64),
    Other,
}

fn parting(part: &str, next: &str) -> Parting {
    let (tokens, next) = (tokens(part), tokens(next));
    for (index, (offset, token)) in tokens.iter().enumerate() {
        let Some((_, other)) = next.get(index) else {
            return Parting::Other;
        };
        match (token.parse::<u64>(), other.parse::<u64>()) {
            (Ok(number), Ok(higher)) if number < higher => {
                return Parting::Number(*offset, number);
            }
            (Ok(number), Ok(same)) if number == same => {}
            _ if token == other => {}
            _ => return Parting::Other,
        }
    }
    if tokens.len() == next.len() {
        Parting::Same
    } else {
        Parting::Longer
    }
}

/// Where the builds that the fix `next` speaks for begin, given the fix
/// before it, and whether that version is one of them.
///
/// Red Hat fixes a flaw once per minor release: kernel 5.14.0-687.55.1.el9_8
/// for 9.8 and 5.14.0-741.24.1.el9_9 for 9.9, whose kernels before that one
/// are vulnerable although they are newer than the first fix. The builds of
/// the earlier line share its numbers up to the one that is higher in the
/// next fix ("687"): anything above them ("5.14.0-688") is taken to need
/// the next fix. A fix that cannot be told apart that way speaks for itself
/// only, and every build above it needs the next one.
fn line_start(previous: &str, next: &str) -> (String, bool) {
    let exact = || (previous.to_string(), false);
    let special = |version: &str| version.contains(['~', '^']);
    if special(previous) || special(next) {
        return exact();
    }
    let (epoch, version, release) = rpm_parts(previous);
    let (next_epoch, next_version, next_release) = rpm_parts(next);
    let number = |epoch: &str| epoch.trim_end_matches(':').parse::<u64>().unwrap_or(0);
    if number(epoch) != number(next_epoch) {
        return (format!("{}:0", number(epoch).saturating_add(1)), true);
    }
    match parting(version, next_version) {
        Parting::Number(offset, number) => {
            return (format!("{epoch}{}{}", &version[..offset], number + 1), true);
        }
        // Without a release the version stands for every release of it.
        Parting::Longer => return (format!("{epoch}{version}"), false),
        Parting::Other => return exact(),
        Parting::Same => {}
    }
    match parting(release, next_release) {
        Parting::Number(offset, number) => (
            format!("{epoch}{version}-{}{}", &release[..offset], number + 1),
            true,
        ),
        _ => exact(),
    }
}

/// Affected spans for the fixes of one package in ascending order: below
/// the first one (from `start`), and for each later one from `line_start`.
fn affected_spans(
    start: Option<String>,
    fixes: &[String],
    scheme: VersionScheme,
    module_builds: bool,
) -> Vec<Span> {
    let mut spans: Vec<Span> = Vec::new();
    for (index, fixed) in fixes.iter().enumerate() {
        let (start, start_inclusive) = match index.checked_sub(1) {
            None => (start.clone(), true),
            Some(previous) => {
                let (start, inclusive) = line_start(&fixes[previous], fixed);
                // Nothing lies between "1.0-3" and "1.0-3.el9".
                let empty = match scheme.compare(&start, fixed) {
                    Ordering::Less => false,
                    Ordering::Equal => start.contains('-'),
                    Ordering::Greater => true,
                };
                if empty {
                    continue;
                }
                (Some(start), inclusive)
            }
        };
        spans.push(Span {
            affected: true,
            start,
            start_inclusive,
            end: Some(fixed.clone()),
            end_inclusive: false,
            module_builds,
        });
    }
    spans
}

/// "16.14-1.module" of "16.14-1.module+el9.8.0+24360+ff98e86a": a module
/// build without what a distribution that rebuilds it writes differently.
/// That is the build number and context ("+1734+..." at Rocky Linux,
/// "_el9.8.0+266+..." at AlmaLinux) and the release it was built for too:
/// a module build keeps the packages that did not change, so that Rocky
/// still ships jcl-over-slf4j 1.7.36-9.module+el9.7.0 where Red Hat's
/// erratum names 1.7.36-9.module+el9.8.0. Every build of the version and
/// release compares above the prefix.
fn module_prefix(version: &str) -> &str {
    const TAG: &str = ".module";
    match version.find(TAG) {
        Some(at) => &version[..at + TAG.len()],
        None => version,
    }
}

/// The version after every build that continues `prefix`: its last number
/// one higher ("16.14-2" after "16.14-1.module").
fn after_prefix(prefix: &str) -> Option<String> {
    let (offset, token) = tokens(prefix)
        .into_iter()
        .rev()
        .find(|(_, token)| token.starts_with(|c: char| c.is_ascii_digit()))?;
    let next = token.parse::<u64>().ok()?.checked_add(1)?;
    Some(format!("{}{next}", &prefix[..offset]))
}

/// Builds that the errata of a module stream name for a package, by stream
/// ("ruby:3.3").
type StreamBuilds = BTreeMap<String, Vec<String>>;
/// `StreamBuilds` by product.
type Builds = BTreeMap<String, StreamBuilds>;

/// The span that takes a module build known to be of another stream out of
/// the affected spans it lies in, if it lies in any: that build alone, or,
/// for one that came without its build number (`module_prefix`, taken from
/// Red Hat for a rebuild), every build that continues it.
fn left_out(build: &str, spans: &[Span], scheme: VersionScheme) -> Option<Span> {
    let lies_in = |affected: bool| {
        spans
            .iter()
            .any(|span| span.affected == affected && span.contains(scheme, build))
    };
    if !lies_in(true) || lies_in(false) {
        return None;
    }
    let numbered = module_prefix(build) != build;
    let end = if numbered {
        build.to_string()
    } else {
        after_prefix(build)?
    };
    Some(Span {
        affected: false,
        start: Some(build.to_string()),
        start_inclusive: true,
        end: Some(end),
        end_inclusive: numbered,
        module_builds: true,
    })
}

/// What the records say about a (CVE, product).
#[derive(Default)]
struct Fixes {
    /// Fixed versions of errata for the package as a whole ("below X").
    /// RPM: one per minor release that fixed it, see `line_start`; Debian
    /// and Ubuntu: the first one.
    fixed: Vec<String>,
    /// Spans of any other shape.
    spans: Vec<Span>,
    /// First fix per module line and stream.
    lines: BTreeMap<String, BTreeMap<String, String>>,
}

impl Fixes {
    fn add(&mut self, entry: &Entry, scheme: VersionScheme) {
        let fixed = match entry.spans.as_slice() {
            [span] if span.start.is_none() && !span.end_inclusive => span.end.as_ref(),
            _ => None,
        };
        match (fixed, &entry.line, &entry.module) {
            (Some(fixed), Some(line), Some(module)) => {
                let known = self
                    .lines
                    .entry(line.clone())
                    .or_default()
                    .entry(module.clone())
                    .or_insert_with(|| fixed.clone());
                if scheme.compare(fixed, known) == Ordering::Less {
                    *known = fixed.clone();
                }
            }
            (Some(fixed), ..) => {
                self.add_fixed(fixed, scheme);
            }
            (None, ..) => self.add_spans(&entry.spans),
        }
    }

    /// Reports whether the fix was not known.
    fn add_fixed(&mut self, fixed: &str, scheme: VersionScheme) -> bool {
        let position = |known: &String| scheme.compare(fixed, known);
        if scheme == VersionScheme::Rpm {
            let new = !self.fixed.iter().any(|known| position(known).is_eq());
            if new {
                self.fixed.push(fixed.to_string());
            }
            return new;
        }
        match self.fixed.first_mut() {
            Some(known) if position(known).is_lt() => *known = fixed.to_string(),
            Some(_) => return false,
            None => self.fixed.push(fixed.to_string()),
        }
        true
    }

    fn add_spans(&mut self, spans: &[Span]) {
        for span in spans {
            if !self.spans.contains(span) {
                self.spans.push(span.clone());
            }
        }
    }

    /// Takes from Red Hat's fixes what the distribution's own records do
    /// not say, and reports whether there was anything. A fix for the
    /// package as a whole is one more minor release fixed; a module fix
    /// stands in for a stream the distribution names no fix for. Module
    /// builds here are without their build number (`module_prefix`): they
    /// do not replace or join a build the distribution names itself.
    fn fill(&mut self, other: Fixes, scheme: VersionScheme) -> bool {
        let bare = self.fixed.is_empty() && self.spans.is_empty();
        let mut added = false;
        for fixed in &other.fixed {
            if bare || !feed::is_module_build(fixed) {
                added |= self.add_fixed(fixed, scheme);
            }
        }
        if bare && !other.spans.is_empty() {
            self.add_spans(&other.spans);
            added = true;
        }
        for (line, streams) in other.lines {
            let known = self.lines.entry(line).or_default();
            for (stream, fixed) in streams {
                if let std::collections::btree_map::Entry::Vacant(vacant) = known.entry(stream) {
                    vacant.insert(fixed);
                    added = true;
                }
            }
        }
        added
    }

    /// The spans of the fixes. `known` holds the module builds of the
    /// package: those of a stream that no erratum fixed for this CVE are
    /// not judged by the fixes of others, be it another stream on their
    /// line (the npm 10.8 of "nodejs:20" and the fix of the npm 10.9 of
    /// "nodejs:22") or the release's own package (nginx 1:1.24 of
    /// "nginx:1.24" and the fix 2:1.20.1-22 of the release's nginx).
    fn spans(mut self, scheme: VersionScheme, known: Option<&StreamBuilds>) -> Vec<Span> {
        let mut spans = self.spans;
        self.fixed.sort_by(|a, b| scheme.compare(a, b));
        spans.extend(affected_spans(None, &self.fixed, scheme, false));
        for (line, streams) in &self.lines {
            spans.extend(line_spans(line, streams, known, scheme));
        }
        let fixed: BTreeSet<&String> = self.lines.values().flat_map(BTreeMap::keys).collect();
        let others = known
            .into_iter()
            .flatten()
            .filter(|(stream, _)| !fixed.contains(stream))
            .flat_map(|(_, builds)| builds);
        for build in others {
            if let Some(span) = left_out(build, &spans, scheme) {
                spans.push(span);
            }
        }
        spans
    }
}

/// Each module line is affected from its first version up to its fix and
/// fixed from there to the next line, whatever other errata say about
/// versions around it. All spans hold module builds only: the release's own
/// package of the same name ("perl-Data-Dumper 2.167" of the default perl
/// 5.26) is not part of the stream the erratum fixed.
///
/// Streams that share the line ("ruby:3.3" and "ruby:4.0" both carry
/// rubygem-rexml 3.4.4) are fixed in builds of their own: the builds of one
/// are told from the other's as minor releases are (`line_start`), so that
/// the lower fix does not hide the builds of the other stream below its
/// fix. A later build of the stream with the lower fix lies in that range
/// too; it is known, and left out, once an erratum of the stream names it
/// (`known`, by stream).
fn line_spans(
    line: &str,
    streams: &BTreeMap<String, String>,
    known: Option<&StreamBuilds>,
    scheme: VersionScheme,
) -> Vec<Span> {
    let mut fixes: Vec<String> = streams.values().cloned().collect();
    fixes.sort_by(|a, b| scheme.compare(a, b));
    fixes.dedup_by(|a, b| scheme.compare(a, b).is_eq());
    let Some(last) = fixes.last() else {
        return Vec::new();
    };
    let epoch = rpm_upstream(last).0;
    let affected = affected_spans(Some(format!("{epoch}{line}")), &fixes, scheme, true);
    let unaffected = |start: &str, end: String, end_inclusive: bool| Span {
        affected: false,
        start: Some(start.to_string()),
        start_inclusive: true,
        end: Some(end),
        end_inclusive,
        module_builds: true,
    };
    let mut spans = affected;
    // Between the fix of one stream and the builds of the next.
    let gaps: Vec<Span> = spans
        .windows(2)
        .filter_map(|pair| {
            let (start, end) = (pair[0].end.as_ref()?, pair[1].start.clone()?);
            Some(unaffected(start, end, !pair[1].start_inclusive))
        })
        .collect();
    spans.extend(gaps);
    if let Some(next) = next_line(line) {
        spans.push(unaffected(last, format!("{epoch}{next}"), false));
    }
    // Later builds of the streams fixed below the last fix.
    for (stream, first) in streams {
        let later = known
            .and_then(|known| known.get(stream))
            .into_iter()
            .flatten()
            .filter(|build| scheme.compare(build, first).is_gt());
        for build in later {
            if let Some(span) = left_out(build, &spans, scheme) {
                spans.push(span);
            }
        }
    }
    spans
}

/// Affected versions per (CVE, product) across records, before they become
/// spans. Red Hat lists a CVE again in later errata, once per minor release
/// that fixed it: every fix counts for the builds of its release
/// (`line_start`). A module is fixed once per stream ("postgresql:15",
/// "postgresql:16"): each is a line of its own, so that the fix of one
/// does not stand for the other.
#[derive(Default)]
pub struct Merged {
    fixes: BTreeMap<(String, String), Fixes>,
    builds: Builds,
}

impl Merged {
    pub fn new(indexes: &[&Index]) -> Self {
        let mut merged = Self::default();
        for entry in indexes
            .iter()
            .flat_map(|index| index.records.values())
            .flatten()
        {
            merged.add(entry);
        }
        merged
    }

    /// Remembers a build that an erratum of a module stream names.
    fn note_build(&mut self, product: &str, stream: &str, build: &str) {
        let builds = self
            .builds
            .entry(product.to_string())
            .or_default()
            .entry(stream.to_string())
            .or_default();
        if !builds.iter().any(|known| known == build) {
            builds.push(build.to_string());
        }
    }

    fn add(&mut self, entry: &Entry) {
        if let (Some(module), [span]) = (&entry.module, &entry.spans[..]) {
            if let Some(fixed) = &span.end {
                self.note_build(&entry.product, module, fixed);
            }
        }
        self.fixes
            .entry((entry.cve.clone(), entry.product.clone()))
            .or_default()
            .add(entry, scheme(&entry.product));
    }

    /// Red Hat's fixes for what the records of a distribution rebuilt from
    /// it leave out.
    ///
    /// Rocky Linux and AlmaLinux rebuild Red Hat's packages with the same
    /// versions, but their OSV records often name only the source package
    /// ("glibc" where Red Hat lists glibc-common, glibc-devel... 215
    /// packages), and some errata were never issued at all (AlmaLinux has
    /// no record of the RHEL 9.5 kernel errata). Red Hat's fix is taken
    /// when the distribution published the same erratum, or when the
    /// erratum is older than `since` (the update has shipped by then; a
    /// newer one may still be in the build queue, and a device cannot
    /// install it yet).
    ///
    /// Module packages carry a build number of the distribution's own
    /// ("+1734+" at Rocky, "+21317+" at Red Hat): their fix is taken as
    /// the version and release alone (`module_prefix`), so that every
    /// build of the fixed version and release is fixed. A fix that Red
    /// Hat made without raising either (a rebuild, or a number behind the
    /// build's context as in "-53.module+el8.10.0+22375+ea5e8167.2") is
    /// not seen that way.
    ///
    /// What the distribution's own records say about a (CVE, package)
    /// stays; returns how many of them gained a fix.
    pub fn fill_in(
        &mut self,
        rhel: &Index,
        own: &Index,
        derivative: &Derivative,
        since: DateTime<Utc>,
    ) -> usize {
        let published: BTreeSet<&str> = own
            .records
            .keys()
            .filter_map(|id| id.strip_prefix(derivative.prefix))
            .collect();
        let releases: BTreeSet<&str> = own
            .records
            .values()
            .flatten()
            .filter_map(|entry| release_of(&entry.product).map(|(_, release)| release))
            .collect();
        let mut theirs = Merged::default();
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
            for entry in entries {
                if let Some(entry) = derivative.entry(entry, &releases) {
                    theirs.add(&entry);
                }
            }
        }
        for (product, streams) in &theirs.builds {
            for (stream, build) in streams
                .iter()
                .flat_map(|(stream, builds)| builds.iter().map(move |build| (stream, build)))
            {
                self.note_build(product, stream, build);
            }
        }
        let mut added = 0;
        for (key, fixes) in theirs.fixes {
            let scheme = scheme(&key.1);
            added += usize::from(self.fixes.entry(key).or_default().fill(fixes, scheme));
        }
        added
    }

    pub fn into_spans(self) -> BTreeMap<(String, String), Vec<Span>> {
        let builds = self.builds;
        self.fixes
            .into_iter()
            .map(|(key, fixes)| {
                let spans = fixes.spans(scheme(&key.1), builds.get(&key.1));
                (key, spans)
            })
            .collect()
    }
}

/// Affected versions per (CVE, product) across records.
#[cfg(test)]
fn merge(indexes: &[&Index]) -> BTreeMap<(String, String), Vec<Span>> {
    Merged::new(indexes).into_spans()
}

/// Red Hat errata older than this that a distribution rebuilt from RHEL
/// published no advisory for still stand for it: it rebuilds every update
/// within days.
pub const FILL_IN_DAYS: i64 = 30;

/// A distribution rebuilt from Red Hat Enterprise Linux.
pub struct Derivative {
    /// Its OSV directory, as in `SOURCES`.
    pub directory: &'static str,
    distro: &'static str,
    /// Its errata carry Red Hat's numbers: "RLSA-2026:1" is "RHSA-2026:1".
    prefix: &'static str,
}

pub const DERIVATIVES: &[Derivative] = &[
    Derivative {
        directory: "AlmaLinux",
        distro: "almalinux",
        prefix: "ALSA-",
    },
    Derivative {
        directory: "Rocky Linux",
        distro: "rocky",
        prefix: "RLSA-",
    },
];

impl Derivative {
    /// A Red Hat entry as one of this distribution, for the releases it has.
    fn entry(&self, entry: &Entry, releases: &BTreeSet<&str>) -> Option<Entry> {
        let (release, package) = entry.product.strip_prefix("rpm:rhel:")?.split_once(':')?;
        let rebuilt = |version: &Option<String>| {
            version
                .as_deref()
                .map(|version| module_prefix(version).to_string())
        };
        releases.contains(release).then(|| Entry {
            product: format!("rpm:{}:{release}:{package}", self.distro),
            spans: entry
                .spans
                .iter()
                .map(|span| Span {
                    start: rebuilt(&span.start),
                    end: rebuilt(&span.end),
                    ..span.clone()
                })
                .collect(),
            ..entry.clone()
        })
    }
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
    let (product_key, matcher) = product(&ecosystem, package)?;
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
        // The release past standard support is read from Ubuntu Pro.
        assert_eq!(
            products,
            [
                "deb:ubuntu:24.04:openssh",
                "deb:ubuntu:25.10:openssh",
                "deb:ubuntu:16.04:openssh"
            ]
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
            line: None,
            module: None,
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
    fn ubuntu_pro_packages_are_read_where_the_release_lists_none() {
        let package = |name: &str, ecosystem: &str, fixed: Option<&str>| {
            let mut events = vec![serde_json::json!({"introduced": "0"})];
            events.extend(fixed.map(|fixed| serde_json::json!({"fixed": fixed})));
            serde_json::json!({"package": {"name": name, "ecosystem": ecosystem},
                "ranges": [{"type": "ECOSYSTEM", "events": events}]})
        };
        let record = serde_json::json!({"id": "UBUNTU-CVE-2022-3190", "affected": [
            // "universe": fixed for Ubuntu Pro only, not fixed in 24.04.
            package("wireshark", "Ubuntu:Pro:22.04:LTS", Some("3.6.2-2ubuntu0.1~esm1")),
            package("wireshark", "Ubuntu:24.04:LTS", None),
            // Listed for the release itself: its Pro entry says nothing new.
            package("openssl", "Ubuntu:22.04:LTS", Some("3.0.2-0ubuntu1.20")),
            package("openssl", "Ubuntu:Pro:22.04:LTS", Some("3.0.2-0ubuntu1.20+esm1")),
            // Other builds of the package, for subscribers only.
            package("openssl", "Ubuntu:Pro:FIPS:22.04:LTS", Some("3.0.2-0ubuntu1.20+Fips1")),
            package("openssl", "Ubuntu:Pro:FIPS-updates:22.04:LTS", None),
            package("openssl", "Ubuntu:Pro:FIPS-preview:22.04:LTS", None),
            package("linux-realtime", "Ubuntu:Pro:Realtime:22.04:LTS", None),
            package("linux-bluefield", "Ubuntu:Nvidia-BlueField:22.04:LTS", None),
        ]});
        let entries = parse_record(record.to_string().as_bytes()).unwrap().entries;
        let fixes: Vec<(&str, Option<&str>)> = entries
            .iter()
            .map(|entry| (entry.product.as_str(), entry.spans[0].end.as_deref()))
            .collect();
        assert_eq!(
            fixes,
            [
                ("deb:ubuntu:22.04:wireshark", Some("3.6.2-2ubuntu0.1~esm1")),
                ("deb:ubuntu:24.04:wireshark", None),
                ("deb:ubuntu:22.04:openssl", Some("3.0.2-0ubuntu1.20")),
            ]
        );
        // A device without Pro has the release's build and is vulnerable;
        // one with the Pro build is not.
        let wireshark = crate::feed::Affected {
            cve: entries[0].cve.clone(),
            product: entries[0].product.clone(),
            spans: entries[0].spans.clone(),
            default_affected: false,
            fixed: None,
            fix_url: None,
            scheme: VersionScheme::Dpkg,
        };
        assert_eq!(wireshark.affects("3.6.2-2"), Some(true));
        assert_eq!(wireshark.affects("3.6.2-2ubuntu0.1~esm1"), Some(false));
    }

    /// Entries of Red Hat errata that each fix `package` in one version.
    fn errata(product: &str, fixes: &[&str]) -> Index {
        let mut index = Index::default();
        for (number, fixed) in fixes.iter().enumerate() {
            index.records.insert(
                format!("RHSA-{number}"),
                vec![Entry {
                    cve: "CVE-1".into(),
                    product: product.into(),
                    spans: vec![span(None, Some(fixed.to_string()), false)],
                    line: None,
                    module: None,
                }],
            );
        }
        index
    }

    #[test]
    fn every_minor_release_is_fixed_on_its_own() {
        let product = "rpm:rhel:9:kernel-core";
        let index = errata(
            product,
            &["0:5.14.0-741.24.1.el9_9", "0:5.14.0-687.55.1.el9_8"],
        );
        let spans = &merge(&[&index])[&("CVE-1".to_string(), product.to_string())];
        for (version, expected) in [
            ("0:5.14.0-611.5.1.el9_7", true),
            ("0:5.14.0-687.54.1.el9_8", true),
            // Fixed in 9.8, and in what 9.8 got later.
            ("0:5.14.0-687.55.1.el9_8", false),
            ("0:5.14.0-687.60.1.el9_8", false),
            // The kernels of 9.9 before its own fix are newer than the fix
            // of 9.8 and vulnerable.
            ("0:5.14.0-741.el9", true),
            ("0:5.14.0-741.20.1.el9_9", true),
            ("0:5.14.0-741.24.1.el9_9", false),
            ("0:5.14.0-800.el9", false),
        ] {
            assert_eq!(affects(spans, version), Some(expected), "{version}");
        }
        // RHEL 10 names the minor release in the ecosystem; it is read alike.
        let record = |id: &str, ecosystem: &str, fixed: &str| {
            let json = serde_json::json!({"id": id, "upstream": ["CVE-1"], "affected": [{
                "package": {"name": "kernel-core", "ecosystem": ecosystem},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]});
            parse_record(json.to_string().as_bytes()).unwrap()
        };
        let mut index = Index::default();
        for parsed in [
            record(
                "RHSA-1",
                "Red Hat:enterprise_linux:10.0",
                "0:6.12.0-55.25.1.el10_0",
            ),
            record(
                "RHSA-2",
                "Red Hat:enterprise_linux:10.1",
                "0:6.12.0-124.8.1.el10_1",
            ),
        ] {
            apply(&mut index, parsed);
        }
        let spans =
            &merge(&[&index])[&("CVE-1".to_string(), "rpm:rhel:10:kernel-core".to_string())];
        for (version, expected) in [
            ("0:6.12.0-55.24.1.el10_0", true),
            ("0:6.12.0-55.30.1.el10_0", false),
            ("0:6.12.0-124.el10", true),
            ("0:6.12.0-124.8.1.el10_1", false),
        ] {
            assert_eq!(affects(spans, version), Some(expected), "{version}");
        }
        // Debian and Ubuntu list a CVE once; of two records the first fix counts.
        let index = errata("deb:debian:12:pkg", &["1.0-5", "1.0-2"]);
        let spans = &merge(&[&index])[&("CVE-1".to_string(), "deb:debian:12:pkg".to_string())];
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].end.as_deref(), Some("1.0-2"));
    }

    #[test]
    fn a_later_fix_starts_above_the_builds_of_the_one_before() {
        for (previous, next, start, inclusive) in [
            // Another kernel line.
            (
                "0:5.14.0-687.55.1.el9_8",
                "0:5.14.0-741.24.1.el9_9",
                "0:5.14.0-688",
                true,
            ),
            // A rebase: every 1.9.5 build is of the earlier release.
            ("0:1.9.5p2-15.el9_7", "0:1.9.17p2-3.el9_8", "0:1.9.6", true),
            ("0:3.10.0-327.36.2.el7", "0:4.5.0-15.2.1.el7", "0:4", true),
            // The same build number in the next minor release.
            (
                "0:1.43.0-5.el9_2.1",
                "0:1.43.0-5.el9_3.1",
                "0:1.43.0-5.el9_3",
                true,
            ),
            (
                "0:7.76.1-23.el9_2.4",
                "0:7.76.1-26.el9_3.2",
                "0:7.76.1-24",
                true,
            ),
            // A second fix in the same release.
            (
                "0:5.14.0-687.5.3.el9_8",
                "0:5.14.0-687.10.1.el9_8",
                "0:5.14.0-687.6",
                true,
            ),
            ("6:5.4.0-13.el10_0", "7:5.6.0-5.el10_1", "7:0", true),
            // AlmaLinux writes no epoch 0.
            (
                "5.14.0-687.55.1.el9_8",
                "5.14.0-741.24.1.el9_9",
                "5.14.0-688",
                true,
            ),
            // Not told apart: only the fixed build itself is left out.
            (
                "0:1.21.1-10.el9",
                "0:1.21.1-10.el9_8",
                "0:1.21.1-10.el9",
                false,
            ),
            (
                "0:3.10.0-229.1.2.ael7b",
                "0:3.10.0-229.1.2.el7",
                "0:3.10.0-229.1.2.ael7b",
                false,
            ),
            ("0:1.0~rc1-1.el9", "0:1.0-1.el9", "0:1.0~rc1-1.el9", false),
            // Every release of a version that the next one extends.
            ("0:1.9-4.el9", "0:1.9.1-1.el9", "0:1.9", false),
        ] {
            assert_eq!(
                line_start(previous, next),
                (start.to_string(), inclusive),
                "{previous} {next}"
            );
        }
        let product = "rpm:rhel:9:pkg";
        let spans = |fixes: &[&str]| {
            merge(&[&errata(product, fixes)])[&("CVE-1".to_string(), product.to_string())].clone()
        };
        // Spans that no build can be in are not written.
        assert_eq!(spans(&["0:1.0-2.el9", "0:1.0-3.el9"]).len(), 2);
        assert_eq!(spans(&["0:1.0-2.el9_1", "0:1.0-2.el9_2"]).len(), 1);
        // The same fix with and without an epoch is one fix.
        assert_eq!(spans(&["0:1.0-2.el9", "1.0-2.el9"]).len(), 1);
        let rebased = spans(&["0:1.9-4.el9", "0:1.9.1-3.el9"]);
        assert_eq!(affects(&rebased, "0:1.9-9.el9"), Some(false));
        assert_eq!(affects(&rebased, "0:1.9.1-1.el9"), Some(true));
        assert_eq!(affects(&rebased, "0:1.9.1-3.el9"), Some(false));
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
            Some(("httpd", "2.4"))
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

    /// An erratum fixing CVE-<its number> in `packages`.
    fn erratum(
        id: &str,
        published: &str,
        summary: &str,
        ecosystem: &str,
        packages: &[(&str, &str)],
    ) -> Parsed {
        let affected: Vec<serde_json::Value> = packages
            .iter()
            .map(|(name, fixed)| {
                serde_json::json!({"package": {"name": name, "ecosystem": ecosystem},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]})
            })
            .collect();
        let cve = format!("CVE-{}", id.split_once('-').unwrap().1.replace(':', "-"));
        let json = serde_json::json!({"id": id, "published": published,
            "summary": summary, "upstream": [cve], "affected": affected});
        parse_record(json.to_string().as_bytes()).unwrap()
    }

    fn index_of(records: Vec<Parsed>) -> Index {
        let mut index = Index::default();
        for record in records {
            apply(&mut index, record);
        }
        index
    }

    const OLD: &str = "2024-03-26T00:00:00Z";
    const BASEOS: &str = "Red Hat:enterprise_linux:9::baseos";
    const APPSTREAM: &str = "Red Hat:enterprise_linux:9::appstream";

    fn fill_in_since() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-17T00:00:00Z")
            .unwrap()
            .to_utc()
    }

    #[test]
    fn rebuilds_take_red_hats_fixes_for_packages_their_records_leave_out() {
        let update = "Important: security update";
        let rhel = index_of(vec![
            // Rocky published it, naming the source package only.
            erratum(
                "RHSA-2026:1",
                "2026-12-10T00:00:00Z",
                update,
                BASEOS,
                &[
                    ("glibc", "0:2.34-274.el9_8"),
                    ("glibc-common", "0:2.34-274.el9_8"),
                ],
            ),
            // Too new: the rebuild may still be in the queue.
            erratum(
                "RHSA-2026:2",
                "2026-12-15T00:00:00Z",
                update,
                BASEOS,
                &[("kernel-core", "0:5.14.0-742.el9")],
            ),
            // Old: shipped without an erratum.
            erratum(
                "RHSA-2024:3",
                OLD,
                update,
                BASEOS,
                &[("expat", "0:2.5.0-1.el9_3.1")],
            ),
            // A release the rebuilds do not have.
            erratum(
                "RHSA-2024:5",
                OLD,
                update,
                "Red Hat:enterprise_linux:7::server",
                &[("expat", "0:2.1.0-15.el7_9")],
            ),
        ]);
        let rocky = index_of(vec![erratum(
            "RLSA-2026:1",
            "2026-12-11T00:00:00Z",
            update,
            "Rocky Linux:9",
            &[("glibc", "0:2.34-274.el9_8.rocky")],
        )]);
        // AlmaLinux has neither erratum.
        let alma = index_of(vec![erratum(
            "ALSA-2023:9",
            OLD,
            update,
            "AlmaLinux:9",
            &[("zlib", "1.2.11-40.el9")],
        )]);
        let mut merged = Merged::new(&[&rhel, &alma, &rocky]);
        let filled: Vec<usize> = DERIVATIVES
            .iter()
            .zip([&alma, &rocky])
            .map(|(derivative, own)| merged.fill_in(&rhel, own, derivative, fill_in_since()))
            .collect();
        // AlmaLinux: expat; Rocky: expat, glibc-common and one more fix of glibc.
        assert_eq!(filled, [1, 3]);
        let linux = merged.into_spans();
        let fixes = |cve: &str, product: &str| -> Vec<String> {
            linux
                .get(&(cve.to_string(), product.to_string()))
                .into_iter()
                .flatten()
                .filter_map(|span| span.end.clone())
                .collect()
        };
        // Rocky's own fix stays; the subpackage it left out is added.
        assert!(fixes("CVE-2026-1", "rpm:rocky:9:glibc")
            .contains(&"0:2.34-274.el9_8.rocky".to_string()));
        let glibc = &linux[&("CVE-2026-1".to_string(), "rpm:rocky:9:glibc".to_string())];
        assert_eq!(affects(glibc, "0:2.34-270.el9_8"), Some(true));
        assert_eq!(affects(glibc, "0:2.34-274.el9_8.rocky"), Some(false));
        assert_eq!(
            fixes("CVE-2026-1", "rpm:rocky:9:glibc-common"),
            ["0:2.34-274.el9_8"]
        );
        for distro in ["rocky", "almalinux"] {
            assert_eq!(
                fixes("CVE-2024-3", &format!("rpm:{distro}:9:expat")),
                ["0:2.5.0-1.el9_3.1"]
            );
            assert!(fixes("CVE-2026-2", &format!("rpm:{distro}:9:kernel-core")).is_empty());
            assert!(fixes("CVE-2024-5", &format!("rpm:{distro}:7:expat")).is_empty());
        }
        // Not AlmaLinux's erratum and not old: nothing is taken.
        assert!(fixes("CVE-2026-1", "rpm:almalinux:9:glibc-common").is_empty());
        // Red Hat's own products are untouched.
        assert_eq!(
            fixes("CVE-2026-2", "rpm:rhel:9:kernel-core"),
            ["0:5.14.0-742.el9"]
        );
    }

    #[test]
    fn rebuilds_take_the_fixes_of_minor_releases_they_did_not_list() {
        let update = "Important: kernel security update";
        let rhel = index_of(vec![
            erratum(
                "RHSA-2026:7",
                OLD,
                update,
                BASEOS,
                &[("kernel-core", "0:5.14.0-687.55.1.el9_8")],
            ),
            erratum(
                "RHSA-2026:8",
                OLD,
                update,
                BASEOS,
                &[("kernel-core", "0:5.14.0-741.24.1.el9_9")],
            ),
        ]);
        let mut rhel_same_cve = Index::default();
        for entries in rhel.records.values() {
            let entries = entries
                .iter()
                .map(|entry| Entry {
                    cve: "CVE-1".into(),
                    ..entry.clone()
                })
                .collect();
            let id = format!("RHSA-2026:{}", rhel_same_cve.records.len() + 7);
            rhel_same_cve.published.insert(id.clone(), OLD.into());
            rhel_same_cve.records.insert(id, entries);
        }
        // Rocky listed the fix of 9.9 only, AlmaLinux that of 9.8 only.
        let own = |id: &str, ecosystem: &str, fixed: &str| {
            let mut parsed = erratum(id, OLD, update, ecosystem, &[("kernel-core", fixed)]);
            parsed.entries[0].cve = "CVE-1".into();
            index_of(vec![parsed])
        };
        let rocky = own("RLSA-2026:8", "Rocky Linux:9", "0:5.14.0-741.24.1.el9_9");
        let alma = own("ALSA-2026:7", "AlmaLinux:9", "5.14.0-687.55.1.el9_8");
        let mut merged = Merged::new(&[&alma, &rocky]);
        for (derivative, own) in DERIVATIVES.iter().zip([&alma, &rocky]) {
            assert_eq!(
                merged.fill_in(&rhel_same_cve, own, derivative, fill_in_since()),
                1
            );
        }
        let linux = merged.into_spans();
        for distro in ["rocky", "almalinux"] {
            let spans = &linux[&("CVE-1".to_string(), format!("rpm:{distro}:9:kernel-core"))];
            for (version, expected) in [
                ("0:5.14.0-687.54.1.el9_8", true),
                ("0:5.14.0-687.55.1.el9_8", false),
                ("0:5.14.0-741.20.1.el9_9", true),
                ("0:5.14.0-741.24.1.el9_9", false),
            ] {
                assert_eq!(
                    affects(spans, version),
                    Some(expected),
                    "{distro} {version}"
                );
            }
        }
    }

    #[test]
    fn rebuilds_take_module_fixes_without_the_build_number() {
        assert_eq!(
            module_prefix("0:16.14-1.module+el9.8.0+24360+ff98e86a"),
            "0:16.14-1.module"
        );
        assert_eq!(
            module_prefix("16.14-1.module_el9.8.0+266+1e661e97"),
            "16.14-1.module"
        );
        assert_eq!(
            module_prefix("15:6.2.0-53.module+el8.10.0+22375+ea5e8167.2"),
            "15:6.2.0-53.module"
        );
        assert_eq!(
            module_prefix("0:17-3.module+el8+2873+aa7dfd9a"),
            "0:17-3.module"
        );
        assert_eq!(module_prefix("0:13.23-3.el9_8"), "0:13.23-3.el9_8");
        assert_eq!(
            after_prefix("0:16.14-1.module").as_deref(),
            Some("0:16.14-2")
        );

        let rhel = index_of(vec![
            erratum(
                "RHSA-2024:4",
                OLD,
                "Red Hat Security Advisory: postgresql:15 security update",
                APPSTREAM,
                &[("postgresql", "0:15.6-1.module+el9.3.0+21287+d0eecfe6")],
            ),
            erratum(
                "RHSA-2024:6",
                OLD,
                "Red Hat Security Advisory: postgresql:16 security update",
                APPSTREAM,
                &[("postgresql", "0:16.2-1.module+el9.3.0+21288+aa11bb22")],
            ),
            // A module without numbered streams.
            erratum(
                "RHSA-2024:7",
                OLD,
                "Red Hat Security Advisory: container-tools:rhel8 security update",
                "Red Hat:enterprise_linux:8::appstream",
                &[("podman", "3:4.6.1-8.module+el8.9.0+21243+a586538b")],
            ),
        ]);
        // Rocky published the postgresql:16 erratum itself and has a release 8.
        let mut six = erratum(
            "RLSA-2024:6",
            OLD,
            "Important: postgresql:16 security update",
            "Rocky Linux:9",
            &[("postgresql", "0:16.2-1.module+el9.3.0+90594+2a5a50bb")],
        );
        six.entries[0].cve = "CVE-2024-6".into();
        let rocky = index_of(vec![
            six,
            erratum(
                "RLSA-2023:1",
                OLD,
                "Moderate: update",
                "Rocky Linux:8",
                &[("zlib", "0:1.2.11-25.el8")],
            ),
        ]);
        let alma = index_of(vec![erratum(
            "ALSA-2023:9",
            OLD,
            "Moderate: update",
            "AlmaLinux:9",
            &[("zlib", "1.2.11-40.el9")],
        )]);
        let mut merged = Merged::new(&[&rhel, &alma, &rocky]);
        for (derivative, own) in DERIVATIVES.iter().zip([&alma, &rocky]) {
            merged.fill_in(&rhel, own, derivative, fill_in_since());
        }
        let linux = merged.into_spans();
        let spans = |cve: &str, product: &str| &linux[&(cve.to_string(), product.to_string())];
        for (product, version, expected) in [
            // The rebuild of the fixed version is fixed, whatever its number.
            (
                "rpm:rocky:9:postgresql",
                "0:15.6-1.module+el9.3.0+19268+3e3e1d2c",
                false,
            ),
            // So is one that the distribution built for an earlier release
            // and kept: the version and release are those of the fix.
            (
                "rpm:rocky:9:postgresql",
                "0:15.6-1.module+el9.2.0+15061+5b5b5b5b",
                false,
            ),
            (
                "rpm:rocky:9:postgresql",
                "0:15.5-1.module+el9.3.0+19100+0a0a0a0a",
                true,
            ),
            (
                "rpm:rocky:9:postgresql",
                "0:15.8-1.module+el9.5.0+28000+9c9c9c9c",
                false,
            ),
            (
                "rpm:almalinux:9:postgresql",
                "15.6-1.module_el9.3.0+52+2a5b8cc5",
                false,
            ),
            (
                "rpm:almalinux:9:postgresql",
                "0:15.6-1.module_el9.3.0+52+2a5b8cc5",
                false,
            ),
            (
                "rpm:almalinux:9:postgresql",
                "15.5-1.module_el9.3.0+40+1f1f1f1f",
                true,
            ),
            // Not the release's own package, nor another stream.
            ("rpm:rocky:9:postgresql", "0:13.11-1.el9_2", false),
            (
                "rpm:rocky:9:postgresql",
                "0:16.1-1.module+el9.3.0+18000+7d7d7d7d",
                false,
            ),
        ] {
            assert_eq!(
                affects(spans("CVE-2024-4", product), version),
                Some(expected),
                "{product} {version}"
            );
        }
        // Rocky's own fix of the stream stays as it wrote it.
        let own = spans("CVE-2024-6", "rpm:rocky:9:postgresql");
        assert_eq!(
            own[0].end.as_deref(),
            Some("0:16.2-1.module+el9.3.0+90594+2a5a50bb")
        );
        assert_eq!(own.len(), 2);
        let podman = spans("CVE-2024-7", "rpm:rocky:8:podman");
        assert_eq!(
            affects(podman, "3:4.6.1-8.module+el8.9.0+1445+07728297"),
            Some(false)
        );
        assert_eq!(
            affects(podman, "3:4.6.1-7.module+el8.9.0+1400+01234567"),
            Some(true)
        );
        assert!(!linux.contains_key(&(
            "CVE-2024-7".to_string(),
            "rpm:almalinux:8:podman".to_string()
        )));
    }

    #[test]
    fn module_streams_sharing_a_line_are_fixed_on_their_own() {
        let ruby = |id: &str, stream: &str, rexml: &str| {
            let mut parsed = erratum(
                id,
                OLD,
                &format!("Red Hat Security Advisory: ruby:{stream} security update"),
                APPSTREAM,
                &[("rubygem-rexml", rexml)],
            );
            parsed.entries[0].cve = "CVE-1".into();
            parsed
        };
        let mut later = erratum(
            "RHSA-2026:9",
            OLD,
            "Red Hat Security Advisory: ruby:3.3 security update",
            APPSTREAM,
            &[("rubygem-rexml", "0:3.4.4-10.module+el9.9.0+25100+0123abcd")],
        );
        later.entries[0].cve = "CVE-2".into();
        let index = index_of(vec![
            ruby(
                "RHSA-2026:1",
                "3.3",
                "0:3.4.4-9.module+el9.8.0+24851+57cc0ffc",
            ),
            ruby(
                "RHSA-2026:2",
                "4.0",
                "0:3.4.4-35.module+el9.8.0+24852+4534d062",
            ),
            // A later build of "ruby:3.3", named by an erratum for another CVE.
            later,
            {
                let mut parsed = ruby(
                    "RHSA-2026:3",
                    "4.0",
                    "0:3.4.4-37.module+el9.9.0+25300+dddddddd",
                );
                parsed.entries[0].cve = "CVE-3".into();
                parsed
            },
        ]);
        let merged = merge(&[&index]);
        let spans = &merged[&("CVE-1".to_string(), "rpm:rhel:9:rubygem-rexml".to_string())];
        for (version, expected) in [
            ("0:3.4.4-8.module+el9.7.0+23999+aaaaaaaa", true),
            ("0:3.4.4-9.module+el9.8.0+24851+57cc0ffc", false),
            // "ruby:4.0" before its fix: newer than the fix of "ruby:3.3".
            ("0:3.4.4-34.module+el9.8.0+24564+e55418dc", true),
            ("0:3.4.4-35.module+el9.8.0+24852+4534d062", false),
            ("0:3.4.4-36.module+el9.9.0+25200+bbbbbbbb", false),
            // The later build of "ruby:3.3" is known to be of that stream.
            ("0:3.4.4-10.module+el9.9.0+25100+0123abcd", false),
            // One that no erratum names is not: it is taken for "ruby:4.0".
            ("0:3.4.4-11.module+el9.9.0+25300+cccccccc", true),
            // The release's own package is not judged.
            ("0:3.4.4-9.el9", false),
        ] {
            assert_eq!(affects(spans, version), Some(expected), "{version}");
        }
        assert!(spans.iter().all(|span| span.module_builds));
        // CVE-3 is fixed in "ruby:4.0" only: the builds of "ruby:3.3" that
        // its errata name are not judged by that fix.
        let only = &merged[&("CVE-3".to_string(), "rpm:rhel:9:rubygem-rexml".to_string())];
        for (version, expected) in [
            ("0:3.4.4-9.module+el9.8.0+24851+57cc0ffc", false),
            ("0:3.4.4-10.module+el9.9.0+25100+0123abcd", false),
            // Not a build that Red Hat made.
            ("0:3.4.4-10.module+el9.9.0+40504+96efb9a9", true),
            ("0:3.4.4-34.module+el9.8.0+24564+e55418dc", true),
            ("0:3.4.4-37.module+el9.9.0+25300+dddddddd", false),
        ] {
            assert_eq!(affects(only, version), Some(expected), "{version}");
        }
        // A distribution that rebuilds them numbers its builds itself.
        let rocky = index_of(vec![erratum(
            "RLSA-2023:1",
            OLD,
            "Moderate: update",
            "Rocky Linux:9",
            &[("zlib", "0:1.2.11-40.el9")],
        )]);
        let mut rebuilt = Merged::new(&[&index, &rocky]);
        rebuilt.fill_in(&index, &rocky, &DERIVATIVES[1], fill_in_since());
        let rebuilt = rebuilt.into_spans();
        let only = &rebuilt[&("CVE-3".to_string(), "rpm:rocky:9:rubygem-rexml".to_string())];
        for (version, expected) in [
            ("0:3.4.4-10.module+el9.9.0+40504+96efb9a9", false),
            ("0:3.4.4-34.module+el9.8.0+1811+e55418dc", true),
            ("0:3.4.4-37.module+el9.9.0+1902+dddddddd", false),
        ] {
            assert_eq!(affects(only, version), Some(expected), "rocky {version}");
        }
        // A line whose streams are all fixed at once is written as before.
        let index = index_of(vec![ruby(
            "RHSA-2026:1",
            "3.3",
            "0:3.4.4-9.module+el9.8.0+24851+57cc0ffc",
        )]);
        let single =
            &merge(&[&index])[&("CVE-1".to_string(), "rpm:rhel:9:rubygem-rexml".to_string())];
        assert_eq!(single.len(), 2);
    }

    #[test]
    fn fixes_of_others_do_not_judge_the_known_builds_of_a_stream() {
        let with_cve = |mut parsed: Parsed, cve: &str| {
            parsed.entries[0].cve = cve.into();
            parsed
        };
        let stream = |id: &str, module: &str, package: &str, fixed: &str| {
            erratum(
                id,
                OLD,
                &format!("Red Hat Security Advisory: {module} security update"),
                APPSTREAM,
                &[(package, fixed)],
            )
        };
        let index = index_of(vec![
            // The release's own nginx carries a higher epoch than the modules.
            with_cve(
                erratum(
                    "RHSA-2026:1",
                    OLD,
                    "Important: nginx security update",
                    APPSTREAM,
                    &[("nginx", "2:1.20.1-22.el9_6.2")],
                ),
                "CVE-1",
            ),
            stream(
                "RHSA-2026:2",
                "nginx:1.24",
                "nginx",
                "1:1.24.0-9.module+el9.9.0+25361+10e8035d.4",
            ),
            // bigdecimal 3.1.1 happens to follow "ruby:3.1"; that of
            // "ruby:3.3" is on the line of its own major version.
            stream(
                "RHSA-2026:3",
                "ruby:3.1",
                "rubygem-bigdecimal",
                "0:3.1.1-146.module+el9.5.0+23003+a4c328ce",
            ),
            with_cve(
                stream(
                    "RHSA-2026:4",
                    "ruby:3.3",
                    "rubygem-bigdecimal",
                    "0:3.1.5-5.module+el9.7.0+23651+15dc1615",
                ),
                "CVE-1",
            ),
        ]);
        let merged = merge(&[&index]);
        let spans =
            |package: &str| &merged[&("CVE-1".to_string(), format!("rpm:rhel:9:{package}"))];
        for (package, version, expected) in [
            ("nginx", "2:1.20.1-20.el9", true),
            ("nginx", "2:1.20.1-22.el9_6.2", false),
            ("nginx", "1:1.24.0-9.module+el9.9.0+25361+10e8035d.4", false),
            // Not a build Red Hat named: it is judged as before.
            ("nginx", "1:1.24.0-9.module+el9.9.0+40511+0a1b2c3d.4", true),
            (
                "rubygem-bigdecimal",
                "0:3.1.1-146.module+el9.5.0+23003+a4c328ce",
                false,
            ),
            (
                "rubygem-bigdecimal",
                "0:3.1.5-4.module+el9.7.0+23500+eeeeeeee",
                true,
            ),
            (
                "rubygem-bigdecimal",
                "0:3.1.5-5.module+el9.7.0+23651+15dc1615",
                false,
            ),
        ] {
            assert_eq!(
                affects(spans(package), version),
                Some(expected),
                "{package} {version}"
            );
        }
    }

    #[test]
    fn a_source_that_mostly_fails_stops_the_run() {
        // Single failures wait for the next run.
        assert!(!mostly_unread(3, 3));
        assert!(!mostly_unread(400, 19));
        assert!(!mostly_unread(400, 150));
        // The bucket is out of reach.
        assert!(mostly_unread(40, 40));
        assert!(mostly_unread(400, 201));
    }

    #[test]
    fn records_that_fail_to_download_are_read_by_the_next_run() {
        let record = |fixed: &str| {
            serde_json::json!({"id": "RHSA-1", "upstream": ["CVE-1"], "affected": [{
                "package": {"name": "curl", "ecosystem": BASEOS},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]})
            .to_string()
            .into_bytes()
        };
        let mut index = Index::default();
        settle(&mut index, "RHSA-1", Fetched::Record(record("0:1.0-1.el9"))).unwrap();
        // A failure keeps what was known and asks for the record again.
        settle(
            &mut index,
            "RHSA-1",
            Fetched::Failed(anyhow::anyhow!("timeout")),
        )
        .unwrap();
        settle(
            &mut index,
            "RHSA-2",
            Fetched::Failed(anyhow::anyhow!("timeout")),
        )
        .unwrap();
        assert!(index.records.contains_key("RHSA-1"));
        assert_eq!(index.retry.iter().collect::<Vec<_>>(), ["RHSA-1", "RHSA-2"]);
        let changed = vec![
            ("2026-10-29T02:00:00Z".to_string(), "RHSA-3".to_string()),
            ("2026-10-29T01:00:00Z".to_string(), "RHSA-2".to_string()),
        ];
        assert_eq!(
            pending(&changed, &index.retry),
            ["RHSA-2", "RHSA-3", "RHSA-1"]
        );
        // The list survives the saved index.
        let saved: Index = serde_json::from_slice(&serde_json::to_vec(&index).unwrap()).unwrap();
        assert_eq!(saved.retry, index.retry);
        settle(&mut index, "RHSA-1", Fetched::Record(record("0:1.0-2.el9"))).unwrap();
        assert_eq!(index.retry.iter().collect::<Vec<_>>(), ["RHSA-2"]);
        assert_eq!(
            index.records["RHSA-1"][0].spans[0].end.as_deref(),
            Some("0:1.0-2.el9")
        );
        // A record that OSV removed leaves the index.
        settle(&mut index, "RHSA-1", Fetched::Removed).unwrap();
        settle(&mut index, "RHSA-2", Fetched::Removed).unwrap();
        assert!(index.records.is_empty() && index.retry.is_empty());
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
        // Timestamps with a fraction are later than the second they are in.
        assert!(later("2026-10-28T00:00:00.5Z", "2026-10-28T00:00:00Z"));
        assert!(!later("2026-10-28T00:00:00Z", "2026-10-28T00:00:00.5Z"));
        assert!(later("2026-10-28T00:00:00Z", ""));
        let csv = "2026-10-28T00:00:00.5Z,RHSA-2\n2026-10-28T00:00:00Z,RHSA-1\n";
        let changed = changed_since(csv, "2026-10-28T00:00:00Z", &SOURCES[2]).unwrap();
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].1, "RHSA-2");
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
