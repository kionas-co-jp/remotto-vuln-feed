//! Downloads shared by all sources, and CISA KEV, FIRST EPSS and MSRC CVRF.
//! Each download is cached so a failed fetch falls back to the previous copy,
//! with a warning, for as long as the source allows; then the build stops.
use crate::catalog::{Catalog, MsrcBuilds};
use crate::feed::{Affected, Kev, Span, VersionScheme};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap},
    io::Read,
    path::{Path, PathBuf},
};

pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
pub const MSRC_UPDATES_URL: &str = "https://api.msrc.microsoft.com/cvrf/v3.0/updates";

/// How long a cached copy may stand in for a download that keeps failing.
/// Past it the build stops rather than publish from old data unnoticed.
/// The default suits NVD's modified feed, which covers eight days.
pub const MAX_FALLBACK_DAYS: i64 = 7;
/// KEV and EPSS decide the two highest priorities and change daily.
pub const KEV_FALLBACK_DAYS: i64 = 3;
pub const EPSS_FALLBACK_DAYS: i64 = 3;
/// Edge is fixed weekly and out-of-band Windows fixes cannot wait.
pub const MSRC_FALLBACK_DAYS: i64 = 3;
/// Releases older than this hold fixes of years ago (Edge and Office builds
/// endpoints left long behind): one that cannot be downloaded is used as
/// cached, or left out, with a warning, and does not stop the build.
const MSRC_CURRENT_MONTHS: u32 = 12;
/// FIRST publishes EPSS scores daily, CISA adds to KEV several times a
/// month: older files are reported, since the download itself succeeded.
const EPSS_REPORTED_DAYS: i64 = 3;
const KEV_REPORTED_DAYS: i64 = 30;

pub fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(30))
        .timeout(std::time::Duration::from_secs(600))
        // Lets data providers see who is downloading and how to reach us.
        .user_agent(concat!(
            "remotto-vuln-feed/",
            env!("CARGO_PKG_VERSION"),
            " (+https://github.com/kionas-co-jp/remotto-vuln-feed)"
        ))
        .build()?)
}

/// HTTP validators of a cached download, so that an unchanged file is not
/// sent again: the server answers a conditional request with 304.
#[derive(Default, Serialize, Deserialize)]
struct Validators {
    etag: Option<String>,
    last_modified: Option<String>,
    /// When the server last sent the file or confirmed it unchanged.
    #[serde(default)]
    checked: Option<DateTime<Utc>>,
}

fn read_validators(cache: &Path) -> Validators {
    std::fs::read(validators_path(cache))
        .ok()
        .filter(|_| cache.exists())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn write_validators(validators: &Validators, cache: &Path) -> Result<()> {
    std::fs::write(validators_path(cache), serde_json::to_vec(validators)?)?;
    Ok(())
}

/// When the cached copy was last known to be what the server has: the last
/// answered request or, for copies of older versions, the file's time.
fn confirmed(cache: &Path) -> Option<DateTime<Utc>> {
    read_validators(cache).checked.or_else(|| {
        let modified = std::fs::metadata(cache).ok()?.modified().ok()?;
        Some(DateTime::<Utc>::from(modified))
    })
}

/// Reports a failed download that the cached copy stands in for, or fails
/// when there is none or it is older than `max_age`.
fn fall_back(url: &str, error: &anyhow::Error, cache: &Path, max_age: Duration) -> Result<()> {
    let Some(confirmed) = confirmed(cache) else {
        bail!("{url}: {error:#}; no cached copy at {}", cache.display());
    };
    let (date, days) = (confirmed.format("%Y-%m-%d"), max_age.num_days());
    if Utc::now() - confirmed > max_age {
        bail!("{url}: {error:#}; the cached copy of {date} is older than the {days} days allowed");
    }
    eprintln!(
        "warning: {url}: {error:#}; using the cached copy of {date} (allowed for {days} days)"
    );
    Ok(())
}

fn validators_path(cache: &Path) -> PathBuf {
    let mut name = cache.as_os_str().to_owned();
    name.push(".http");
    PathBuf::from(name)
}

/// A conditional GET against the cached copy; None when it is current.
async fn fetch(
    client: &reqwest::Client,
    url: &str,
    cache: &Path,
) -> Result<Option<reqwest::Response>> {
    use reqwest::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH};
    let mut request = client.get(url);
    let known = read_validators(cache);
    if let Some(etag) = &known.etag {
        request = request.header(IF_NONE_MATCH, etag);
    }
    if let Some(modified) = &known.last_modified {
        request = request.header(IF_MODIFIED_SINCE, modified);
    }
    let response = request.send().await?;
    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        let confirmed = Validators {
            checked: Some(Utc::now()),
            ..known
        };
        write_validators(&confirmed, cache)?;
        return Ok(None);
    }
    Ok(Some(response.error_for_status()?))
}

/// Remembers the validators of a response once its body is in `cache`.
fn save_validators(headers: &reqwest::header::HeaderMap, cache: &Path) -> Result<()> {
    use reqwest::header::{ETAG, LAST_MODIFIED};
    let value = |name| {
        headers
            .get(name)
            .and_then(|value: &reqwest::header::HeaderValue| value.to_str().ok())
            .map(String::from)
    };
    let validators = Validators {
        etag: value(ETAG),
        last_modified: value(LAST_MODIFIED),
        checked: Some(Utc::now()),
    };
    write_validators(&validators, cache)
}

pub async fn get(client: &reqwest::Client, url: &str, accept_json: bool) -> Result<Vec<u8>> {
    let mut request = client.get(url);
    if accept_json {
        request = request.header(reqwest::header::ACCEPT, "application/json");
    }
    let response = request.send().await?.error_for_status()?;
    Ok(response.bytes().await?.to_vec())
}

/// Downloads `url` into `cache` when it changed, or reuses the cached copy
/// when it did not, when offline or, for `MAX_FALLBACK_DAYS`, when the
/// download fails.
pub async fn cached(
    client: &reqwest::Client,
    url: &str,
    cache: &Path,
    offline: bool,
) -> Result<Vec<u8>> {
    Ok(cached_checked(client, url, cache, offline).await?.0)
}

/// `cached`, and whether the copy is known to be current: false when
/// offline or when the download failed and an older copy stands in.
pub async fn cached_checked(
    client: &reqwest::Client,
    url: &str,
    cache: &Path,
    offline: bool,
) -> Result<(Vec<u8>, bool)> {
    let max_age = Duration::days(MAX_FALLBACK_DAYS);
    cached_within(client, url, cache, offline, max_age).await
}

/// `cached_checked` for a source that tolerates a failing download for
/// `max_age` only.
pub async fn cached_within(
    client: &reqwest::Client,
    url: &str,
    cache: &Path,
    offline: bool,
    max_age: Duration,
) -> Result<(Vec<u8>, bool)> {
    let mut current = false;
    if !offline {
        let result: Result<Option<Vec<u8>>> = async {
            let Some(response) = fetch(client, url, cache).await? else {
                return Ok(None);
            };
            let headers = response.headers().clone();
            let bytes = response.bytes().await?.to_vec();
            std::fs::write(cache, &bytes)
                .with_context(|| format!("Cannot write {}", cache.display()))?;
            save_validators(&headers, cache)?;
            Ok(Some(bytes))
        }
        .await;
        match result {
            Ok(Some(bytes)) => return Ok((bytes, true)),
            Ok(None) => current = true,
            Err(error) => fall_back(url, &error, cache, max_age)?,
        }
    }
    let bytes = std::fs::read(cache)
        .with_context(|| format!("No cached copy of {url} at {}", cache.display()))?;
    Ok((bytes, current))
}

/// Streams a large download into `path` (replaced only when complete) when
/// it changed, or keeps the existing copy when it did not, when offline or
/// when the download fails.
pub async fn download(
    client: &reqwest::Client,
    url: &str,
    path: &Path,
    offline: bool,
) -> Result<()> {
    if !offline {
        let partial = path.with_extension("partial");
        let result: Result<()> = async {
            let Some(mut response) = fetch(client, url, path).await? else {
                return Ok(());
            };
            let headers = response.headers().clone();
            let mut file = std::fs::File::create(&partial)?;
            while let Some(chunk) = response.chunk().await? {
                std::io::Write::write_all(&mut file, &chunk)?;
            }
            file.sync_all()?;
            std::fs::rename(&partial, path)?;
            save_validators(&headers, path)?;
            Ok(())
        }
        .await;
        match result {
            Ok(()) => return Ok(()),
            Err(error) => fall_back(url, &error, path, Duration::days(MAX_FALLBACK_DAYS))?,
        }
    }
    if path.exists() {
        Ok(())
    } else {
        bail!("No cached copy of {url} at {}", path.display())
    }
}

pub fn parse_kev(bytes: &[u8]) -> Result<HashMap<String, Kev>> {
    let document: Value = serde_json::from_slice(bytes).context("Invalid KEV catalog")?;
    let mut kev = HashMap::new();
    for entry in document
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .context("Invalid KEV catalog")?
    {
        let date = |key: &str| {
            entry
                .get(key)
                .and_then(Value::as_str)
                .and_then(|value| NaiveDate::parse_from_str(value, "%Y-%m-%d").ok())
        };
        let (Some(id), Some(added)) = (
            entry.get("cveID").and_then(Value::as_str),
            date("dateAdded"),
        ) else {
            continue;
        };
        kev.insert(
            id.to_string(),
            Kev {
                added,
                due: date("dueDate"),
                ransomware: entry
                    .get("knownRansomwareCampaignUse")
                    .and_then(Value::as_str)
                    .is_some_and(|value| value.eq_ignore_ascii_case("known")),
            },
        );
    }
    if kev.is_empty() {
        bail!("The KEV catalog is empty");
    }
    Ok(kev)
}

/// Reports a source file that says it is older than `days`: the download
/// worked, so only its publisher can be behind.
fn report_dated(what: &str, date: Option<NaiveDate>, days: i64) {
    let today = Utc::now().date_naive();
    if let Some(date) = date.filter(|date| (today - *date).num_days() > days) {
        eprintln!("warning: {what} is dated {date}, more than {days} days ago");
    }
}

/// The catalog's "dateReleased".
fn kev_date(bytes: &[u8]) -> Option<NaiveDate> {
    let document: Value = serde_json::from_slice(bytes).ok()?;
    let released = document.get("dateReleased")?.as_str()?;
    NaiveDate::parse_from_str(released.get(..10)?, "%Y-%m-%d").ok()
}

pub async fn kev(
    client: &reqwest::Client,
    cache: &Path,
    offline: bool,
) -> Result<HashMap<String, Kev>> {
    let max_age = Duration::days(KEV_FALLBACK_DAYS);
    let (bytes, _) =
        cached_within(client, KEV_URL, &cache.join("kev.json"), offline, max_age).await?;
    if !offline {
        report_dated("the KEV catalog", kev_date(&bytes), KEV_REPORTED_DAYS);
    }
    parse_kev(&bytes)
}

pub fn parse_epss(gzip: &[u8]) -> Result<HashMap<String, f32>> {
    let mut text = String::new();
    flate2::read::GzDecoder::new(gzip)
        .read_to_string(&mut text)
        .context("Invalid EPSS file")?;
    let mut reader = csv::ReaderBuilder::new()
        .comment(Some(b'#'))
        .from_reader(text.as_bytes());
    let mut scores = HashMap::new();
    for row in reader.records() {
        let row = row.context("Invalid EPSS file")?;
        if let (Some(id), Some(score)) =
            (row.get(0), row.get(1).and_then(|score| score.parse().ok()))
        {
            scores.insert(id.to_string(), score);
        }
    }
    if scores.is_empty() {
        bail!("The EPSS file is empty");
    }
    Ok(scores)
}

/// The "score_date" of the file's leading comment
/// ("#model_version:v2026.06.15,score_date:2026-10-27T12:55:00Z").
fn epss_date(gzip: &[u8]) -> Option<NaiveDate> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(flate2::read::GzDecoder::new(gzip))
        .read_line(&mut line)
        .ok()?;
    let date = line.split_once("score_date:")?.1;
    NaiveDate::parse_from_str(date.get(..10)?, "%Y-%m-%d").ok()
}

pub async fn epss(
    client: &reqwest::Client,
    cache: &Path,
    offline: bool,
) -> Result<HashMap<String, f32>> {
    let max_age = Duration::days(EPSS_FALLBACK_DAYS);
    let (gzip, _) = cached_within(
        client,
        EPSS_URL,
        &cache.join("epss.csv.gz"),
        offline,
        max_age,
    )
    .await?;
    if !offline {
        report_dated("the EPSS file", epss_date(&gzip), EPSS_REPORTED_DAYS);
    }
    parse_epss(&gzip)
}

/// The day MSRC first published a release of its update list. Its ID tells
/// the month of releases without a date ("2025-Oct"), but IDs are not
/// uniform: "Dec-2026" holds early updates and one month is "2018-FEB".
fn released(update: &Value) -> Option<NaiveDate> {
    let text = |key: &str| update.get(key).and_then(Value::as_str);
    text("InitialReleaseDate")
        .and_then(|date| NaiveDate::parse_from_str(date.get(..10)?, "%Y-%m-%d").ok())
        .or_else(|| NaiveDate::parse_from_str(&format!("{}-01", text("ID")?), "%Y-%b-%d").ok())
}

/// Whether MSRC published a release within the last `months`.
fn recent(update: &Value, months: u32) -> bool {
    let Some(date) = released(update) else {
        return false;
    };
    let today = Utc::now().date_naive();
    let age = (today.year() - date.year()) * 12 + today.month() as i32 - date.month() as i32;
    (0..months as i32).contains(&age)
}

/// What MSRC says about catalog products with `msrc` names.
#[derive(Debug, Default, PartialEq)]
pub struct Msrc {
    /// Fixed builds; Edge, for one, ships Chromium fixes under its own
    /// build numbers. Entries of Windows releases (`is_hotpatch`) hold the
    /// hotpatch builds that fix a CVE and nothing else: `merge` adds them
    /// to the range its CVE record gives.
    pub affected: Vec<Affected>,
    /// CVEs of products whose fixed builds the Microsoft 365 Apps release
    /// notes list (`office_channels`), with the day MSRC published each.
    pub office: Vec<OfficeCve>,
}

/// A CVE MSRC lists for a product with `office_channels`.
#[derive(Debug, Clone, PartialEq)]
pub struct OfficeCve {
    pub cve: String,
    pub product: String,
    pub published: NaiveDate,
    /// The fixed build, when MSRC names one ("16.0.14334.21048" for Office
    /// LTSC) and does not link to the release notes.
    pub fixed: Option<String>,
}

impl Msrc {
    /// Adds a later document: its entries replace earlier ones of the same
    /// CVE and product, and a CVE keeps its first publication day.
    fn extend(&mut self, other: Msrc) {
        for entry in other.affected {
            self.affected
                .retain(|known| !(known.cve == entry.cve && known.product == entry.product));
            self.affected.push(entry);
        }
        for entry in other.office {
            match self
                .office
                .iter_mut()
                .find(|known| known.cve == entry.cve && known.product == entry.product)
            {
                Some(known) => {
                    known.published = known.published.min(entry.published);
                    if entry.fixed.is_some() {
                        known.fixed = entry.fixed;
                    }
                }
                None => self.office.push(entry),
            }
        }
    }
}

/// Versions below the fixed build of each release line: MSRC lists one
/// build per line still serviced (Edge 156.0.4314.98 for Extended Stable
/// next to 157.0.4341.42).
fn fixed_spans(mut fixes: Vec<String>) -> Vec<Span> {
    fixes.sort_by(|a, b| crate::feed::compare_versions(a, b));
    fixes.dedup();
    let mut spans: Vec<Span> = fixes
        .into_iter()
        .map(|fixed| Span {
            affected: true,
            start: None,
            start_inclusive: true,
            end: Some(fixed),
            end_inclusive: false,
            module_builds: false,
        })
        .collect();
    crate::cvelist::branch_ranges(&mut spans);
    // Two builds of one line (a re-release) are one range, below the later.
    let last_open = spans.iter().rposition(|span| span.start.is_none());
    let mut index = 0;
    spans.retain(|span| {
        index += 1;
        span.start.is_some() || Some(index - 1) == last_open
    });
    spans
}

/// Key prefix of the Windows releases derived from Microsoft's CVE records
/// (`crate::cvelist`): "windows-client-26100", "windows-server-26100".
const WINDOWS_PREFIX: &str = "windows-";

/// The Windows release and reported build ("26100.10185") of an MSRC
/// product name and fixed build ("Windows 11 Version 24H2 for x64-based
/// Systems", "10.0.26100.10185"), keyed as its CVE records are.
fn windows_build(product: &str, fixed: &str) -> Option<(String, String)> {
    let lower = product.trim().to_ascii_lowercase();
    let server = lower.starts_with("windows server");
    if !(server || lower.starts_with("windows 10") || lower.starts_with("windows 11")) {
        return None;
    }
    let reported = fixed.trim().strip_prefix("10.0.")?;
    let (build, revision) = reported.split_once('.')?;
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !numeric(build) || !numeric(revision) {
        return None;
    }
    let edition = if server { "server" } else { "client" };
    Some((
        format!("{WINDOWS_PREFIX}{edition}-{build}"),
        reported.to_string(),
    ))
}

/// A Windows release's hotpatch builds that fix a CVE. A hotpatch build is
/// lower than the regular update's of the same month (26100.10185 against
/// 26100.10248), the only one the CVE record names, so a hotpatched device
/// would stay affected by everything its last update fixed. Only the very
/// builds count: a preview of the month before can lie between the two.
fn hotpatched(mut builds: Vec<String>, cve: &str, product: &str) -> Affected {
    builds.sort_by(|a, b| crate::feed::compare_versions(a, b));
    builds.dedup();
    Affected {
        cve: cve.to_string(),
        product: product.to_string(),
        spans: builds
            .into_iter()
            .map(|build| Span {
                affected: false,
                start: Some(build.clone()),
                start_inclusive: true,
                end: Some(build),
                end_inclusive: true,
                module_builds: false,
            })
            .collect(),
        default_affected: false,
        fixed: None,
        fix_url: None,
        scheme: VersionScheme::Generic,
    }
}

/// Whether an entry of `Msrc::affected` only lists hotpatch builds.
fn is_hotpatch(entry: &Affected) -> bool {
    entry.product.starts_with(WINDOWS_PREFIX)
}

/// Adds what MSRC says to a channel's entries by (CVE, product): its fixed
/// builds replace the ranges of the CVE record, being more precise, while
/// hotpatch builds are added to the range the record gives for the Windows
/// release, and only when it gives one.
///
/// Hotpatches build on one another, so a release's later hotpatch build
/// holds the fix as well. Only one below the regular update needs saying:
/// an update outside the schedule in the same month (26100.10187 after
/// 26100.10185, regular update 26100.10248).
pub fn merge(entries: &mut BTreeMap<(String, String), Affected>, microsoft: &[Affected]) {
    let mut hotpatches: BTreeMap<&str, Vec<&Span>> = BTreeMap::new();
    for entry in microsoft.iter().filter(|entry| is_hotpatch(entry)) {
        hotpatches
            .entry(entry.product.as_str())
            .or_default()
            .extend(&entry.spans);
    }
    for entry in microsoft {
        let key = (entry.cve.clone(), entry.product.clone());
        if !is_hotpatch(entry) {
            entries.insert(key, entry.clone());
            continue;
        }
        let (Some(known), Some(first)) = (entries.get_mut(&key), entry.spans.first()) else {
            continue;
        };
        let later = hotpatches[entry.product.as_str()].iter().filter(|span| {
            let (Some(build), Some(from)) = (&span.start, &first.start) else {
                return false;
            };
            crate::feed::compare_versions(build, from) == Ordering::Greater
        });
        for span in entry.spans.iter().chain(later.copied()) {
            let build = span.start.as_deref().unwrap_or_default();
            if known.affects(build) == Some(true) {
                known.spans.push(span.clone());
            }
        }
    }
}

fn below(fixes: Vec<String>, cve: &str, product: &str) -> Affected {
    let spans = fixed_spans(fixes);
    Affected {
        cve: cve.to_string(),
        product: product.to_string(),
        fixed: crate::cvelist::fixed_text(&spans),
        spans,
        default_affected: false,
        fix_url: None,
        scheme: VersionScheme::Generic,
    }
}

/// Office for Mac: MSRC names builds ("16.114.26101123") where endpoints
/// report the version ("16.114", or "16.114.2" for a later update of that
/// month, whose number MSRC does not give). The first build MSRC names of a
/// version is that version; a later build of it counts as fixed by the next
/// version, so every update of the month stays affected until then.
fn office_mac_versions(affected: &mut [Affected], catalog: &Catalog) {
    let products: Vec<&str> = catalog
        .products
        .iter()
        .filter(|entry| entry.msrc_builds == MsrcBuilds::OfficeMac)
        .map(|entry| entry.key.as_str())
        .collect();
    let parts = |build: &str| -> Option<(u64, u64, u64)> {
        let mut numbers = build.split('.').map(|part| part.parse::<u64>().ok());
        Some((numbers.next()??, numbers.next()??, numbers.next()??))
    };
    let ends = |entry: &Affected| -> Vec<(u64, u64, u64)> {
        entry
            .spans
            .iter()
            .filter_map(|span| parts(span.end.as_deref()?))
            .collect()
    };
    let mut first: HashMap<(&str, u64, u64), u64> = HashMap::new();
    for entry in affected.iter() {
        let Some(product) = products.iter().find(|key| **key == entry.product) else {
            continue;
        };
        for (major, minor, build) in ends(entry) {
            let known = first.entry((product, major, minor)).or_insert(build);
            *known = (*known).min(build);
        }
    }
    let first: HashMap<(String, u64, u64), u64> = first
        .into_iter()
        .map(|((product, major, minor), build)| ((product.to_string(), major, minor), build))
        .collect();
    for entry in affected
        .iter_mut()
        .filter(|entry| products.contains(&entry.product.as_str()))
    {
        let versions: Vec<String> = ends(entry)
            .into_iter()
            .map(|(major, minor, build)| {
                if first.get(&(entry.product.clone(), major, minor)) == Some(&build) {
                    format!("{major}.{minor}")
                } else {
                    format!("{major}.{}", minor + 1)
                }
            })
            .collect();
        if !versions.is_empty() {
            *entry = below(versions, &entry.cve, &entry.product);
        }
    }
}

pub fn parse_msrc(document: &Value, catalog: &Catalog) -> Msrc {
    let names: HashMap<&str, &str> = document
        .pointer("/ProductTree/FullProductName")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|product| {
            Some((
                product.get("ProductID")?.as_str()?,
                product.get("Value")?.as_str()?,
            ))
        })
        .collect();
    let products = |id: &str| -> Vec<&crate::catalog::Entry> {
        let Some(name) = names.get(id) else {
            return Vec::new();
        };
        catalog
            .products
            .iter()
            .filter(|entry| {
                entry
                    .msrc
                    .iter()
                    .any(|wanted| wanted.eq_ignore_ascii_case(name.trim()))
            })
            .collect()
    };
    let mut msrc = Msrc::default();
    for vulnerability in document
        .get("Vulnerability")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(cve) = vulnerability
            .get("CVE")
            .and_then(Value::as_str)
            .filter(|cve| cve.starts_with("CVE-"))
        else {
            continue;
        };
        let published = vulnerability
            .get("RevisionHistory")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|revision| revision.get("Date")?.as_str()?.get(..10))
            .filter_map(|date| NaiveDate::parse_from_str(date, "%Y-%m-%d").ok())
            .min();
        // Fixed builds per product, in the document's order.
        let mut fixes: Vec<(String, Vec<String>)> = Vec::new();
        let mut hotpatches: Vec<(String, Vec<String>)> = Vec::new();
        let add = |list: &mut Vec<(String, Vec<String>)>, product: String, build: &str| match list
            .iter_mut()
            .find(|(key, _)| *key == product)
        {
            Some((_, builds)) => builds.push(build.to_string()),
            None => list.push((product, vec![build.to_string()])),
        };
        for remediation in vulnerability
            .get("Remediations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let fixed = remediation
                .get("FixedBuild")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|fixed| fixed.chars().next().is_some_and(|c| c.is_ascii_digit()));
            let hotpatch = remediation
                .get("SubType")
                .and_then(Value::as_str)
                .is_some_and(|kind| kind.to_ascii_lowercase().contains("hotpatch"));
            for id in remediation
                .get("ProductID")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if hotpatch {
                    let release = names
                        .get(id)
                        .zip(fixed)
                        .and_then(|(name, fixed)| windows_build(name, fixed));
                    if let Some((product, build)) = release {
                        add(&mut hotpatches, product, &build);
                    }
                    continue;
                }
                for product in products(id) {
                    if !product.office_channels.is_empty() {
                        // Builds differ by update channel: the release
                        // notes name them (MSRC mostly links there).
                        let known = msrc
                            .office
                            .iter_mut()
                            .find(|entry| entry.cve == cve && entry.product == product.key);
                        match (known, published) {
                            // The 32-bit and 64-bit editions share a build.
                            (Some(known), _) => {
                                if let Some(fixed) = fixed {
                                    let later = known.fixed.as_deref().is_none_or(|known| {
                                        crate::feed::compare_versions(known, fixed).is_lt()
                                    });
                                    if later {
                                        known.fixed = Some(fixed.to_string());
                                    }
                                }
                            }
                            (None, Some(published)) => msrc.office.push(OfficeCve {
                                cve: cve.to_string(),
                                product: product.key.clone(),
                                published,
                                fixed: fixed.map(String::from),
                            }),
                            (None, None) => {}
                        }
                        continue;
                    }
                    let Some(fixed) = fixed else {
                        continue;
                    };
                    add(&mut fixes, product.key.clone(), fixed);
                }
            }
        }
        for (product, builds) in fixes {
            msrc.affected.push(below(builds, cve, &product));
        }
        for (product, builds) in hotpatches {
            msrc.affected.push(hotpatched(builds, cve, &product));
        }
    }
    msrc
}

/// One MSRC release; an error page must not replace the cached copy.
async fn msrc_document(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let bytes = get(client, url, true).await?;
    serde_json::from_slice::<Value>(&bytes).context("not a CVRF document")?;
    Ok(bytes)
}

/// Downloads changed monthly CVRF documents only; unchanged months are read
/// from the cache keyed by MSRC's CurrentReleaseDate. A revision that
/// cannot be downloaded is left to the next run, with a warning, until it
/// has been out for `MSRC_FALLBACK_DAYS`: then the build stops, whether an
/// older copy of the month exists or none. Releases older than
/// `MSRC_CURRENT_MONTHS` never stop it.
pub async fn msrc(
    client: &reqwest::Client,
    cache: &Path,
    months: u32,
    catalog: &Catalog,
    offline: bool,
) -> Result<Msrc> {
    let directory = cache.join("msrc");
    std::fs::create_dir_all(&directory)?;
    let max_age = Duration::days(MSRC_FALLBACK_DAYS);
    let list = directory.join("updates.json");
    let (list, _) = cached_within(client, MSRC_UPDATES_URL, &list, offline, max_age).await?;
    let updates: Value = serde_json::from_slice(&list).context("Invalid MSRC update list")?;
    let index_path = directory.join("index.json");
    let mut index: BTreeMap<String, String> = std::fs::read(&index_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    // In the order of publication, whatever the list's: a later revision
    // of the same CVE in another month replaces the earlier one.
    let mut releases: Vec<&Value> = updates
        .get("value")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|update| recent(update, months))
        .collect();
    releases.sort_by_key(|update| released(update));
    if releases.is_empty() {
        bail!("The MSRC update list names no release of the last {months} months");
    }
    let mut msrc = Msrc::default();
    for update in releases {
        let text = |key: &str| update.get(key).and_then(Value::as_str);
        let id = text("ID").unwrap_or("");
        let (Some(url), Some(revision)) = (text("CvrfUrl"), text("CurrentReleaseDate")) else {
            eprintln!("warning: MSRC {id}: no document address or release date; left out");
            continue;
        };
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            eprintln!("warning: MSRC release {id:?} has an unexpected name; left out");
            continue;
        }
        let path = directory.join(format!("{id}.json"));
        let fresh = index.get(id).is_some_and(|known| known == revision) && path.exists();
        if !fresh && !offline {
            let mut downloaded = msrc_document(client, url).await;
            if downloaded.is_err() {
                // Once more: a release that stays missing stops the build.
                downloaded = msrc_document(client, url).await;
            }
            match downloaded {
                Ok(bytes) => {
                    std::fs::write(&path, bytes)?;
                    index.insert(id.to_string(), revision.to_string());
                    std::fs::write(&index_path, serde_json::to_vec_pretty(&index)?)?;
                }
                Err(error) => {
                    let overdue = DateTime::parse_from_rfc3339(revision)
                        .map_or(true, |out| Utc::now() - out.with_timezone(&Utc) > max_age);
                    if overdue && recent(update, MSRC_CURRENT_MONTHS) {
                        bail!(
                            "MSRC {id}: {error:#}; its revision of {revision} has been out for \
                             more than {MSRC_FALLBACK_DAYS} days"
                        );
                    }
                    let instead = if path.exists() {
                        "using the cached copy"
                    } else {
                        "left out until it can be downloaded"
                    };
                    eprintln!("warning: MSRC {id}: {error:#}; {instead}");
                }
            }
        }
        let Ok(bytes) = std::fs::read(&path) else {
            if offline {
                eprintln!("warning: MSRC {id}: no cached copy; left out");
            }
            continue;
        };
        let document: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("Invalid MSRC document {id}"))?;
        msrc.extend(parse_msrc(&document, catalog));
    }
    office_mac_versions(&mut msrc.affected, catalog);
    Ok(msrc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn kev_and_epss_files_are_parsed() {
        let kev = parse_kev(br#"{"vulnerabilities":[{"cveID":"CVE-2025-1","dateAdded":"2025-01-02","dueDate":"2025-01-23","knownRansomwareCampaignUse":"Known"},{"cveID":"CVE-2025-2","dateAdded":"bad"}]}"#).unwrap();
        assert_eq!(kev.len(), 1);
        assert!(kev["CVE-2025-1"].ransomware);
        assert!(kev["CVE-2025-1"].due.is_some());

        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(b"#model_version:v2026.06.15,score_date:2026-10-27\ncve,epss,percentile\nCVE-2025-1,0.04753,0.91\nCVE-2025-2,0.9,0.99\n").unwrap();
        let epss = parse_epss(&gzip.finish().unwrap()).unwrap();
        assert_eq!(epss.len(), 2);
        assert!((epss["CVE-2025-1"] - 0.04753).abs() < 1e-6);
    }

    #[test]
    fn msrc_fixed_builds_map_to_catalog_products() {
        let catalog =
            Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml")).unwrap();
        let document = serde_json::json!({
            "ProductTree": {"FullProductName": [
                {"ProductID": "11655", "Value": "Microsoft Edge (Chromium-based)"},
                {"ProductID": "12390", "Value": "Windows 11 Version 24H2 for x64-based Systems"}]},
            "Vulnerability": [{"CVE": "CVE-2025-11756", "Remediations": [
                {"Type": 2, "ProductID": ["11655"], "FixedBuild": "141.0.3537.71"},
                {"Type": 2, "ProductID": ["12390"], "FixedBuild": "10.0.26100.6899"},
                {"Type": 3, "ProductID": ["11655"], "URL": "https://example.com"}]}]
        });
        let affected = parse_msrc(&document, &catalog).affected;
        assert_eq!(affected.len(), 1);
        assert_eq!(affected[0].product, "microsoft-edge");
        assert_eq!(affected[0].affects("141.0.3537.57"), Some(true));
        assert_eq!(affected[0].affects("141.0.3537.71"), Some(false));
    }

    #[test]
    fn msrc_lists_one_fixed_build_per_release_line() {
        let catalog =
            Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml")).unwrap();
        // Two product IDs carry the same name: the stable build and the one
        // before it; Extended Stable is a name of its own.
        let document = serde_json::json!({
            "ProductTree": {"FullProductName": [
                {"ProductID": "1", "Value": "Microsoft Edge (Chromium-based)"},
                {"ProductID": "2", "Value": "Microsoft Edge (Chromium-based)"},
                {"ProductID": "3", "Value": "Microsoft Edge (Chromium-based) Extended Stable"}]},
            "Vulnerability": [
                {"CVE": "CVE-2026-1", "Remediations": [
                    {"ProductID": ["1"], "FixedBuild": "157.0.4341.42"},
                    {"ProductID": ["2"], "FixedBuild": "156.0.4314.98"}]},
                {"CVE": "CVE-2026-2", "Remediations": [
                    {"ProductID": ["1"], "FixedBuild": "157.0.4341.42"},
                    {"ProductID": ["3"], "FixedBuild": "156.0.4314.98"}]},
                {"CVE": "CVE-2026-3", "Remediations": [
                    {"ProductID": ["1"], "FixedBuild": "154.0.4258.37"},
                    {"ProductID": ["2"], "FixedBuild": "154.0.4258.38"}]}]
        });
        let mut affected = parse_msrc(&document, &catalog).affected;
        affected.sort_by(|a, b| a.cve.cmp(&b.cve));
        // A build released again within its line is one range.
        let again = affected.pop().unwrap();
        assert_eq!(again.spans.len(), 1);
        assert_eq!(again.affects("154.0.4258.37"), Some(true));
        assert_eq!(again.affects("154.0.4258.38"), Some(false));
        assert_eq!(again.fixed.as_deref(), Some("154.0.4258.38"));
        assert_eq!(affected.len(), 2);
        for entry in &affected {
            assert_eq!(entry.product, "microsoft-edge");
            for (version, expected) in [
                ("156.0.4314.58", true),
                ("156.0.4314.98", false),
                ("156.0.4314.120", false),
                ("157.0.4341.30", true),
                ("157.0.4341.42", false),
                ("155.0.4283.48", true),
            ] {
                assert_eq!(entry.affects(version), Some(expected), "{version}");
            }
            assert_eq!(entry.fixed.as_deref(), Some("157.0.4341.42, 156.0.4314.98"));
        }
    }

    #[test]
    fn office_cves_are_dated_and_mac_builds_become_versions() {
        let catalog =
            Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml")).unwrap();
        let document = serde_json::json!({
            "ProductTree": {"FullProductName": [
                {"ProductID": "1", "Value": "Microsoft 365 Apps for Enterprise for 64-bit Systems"},
                {"ProductID": "2", "Value": "Microsoft Office LTSC 2024 for 64-bit editions"},
                {"ProductID": "3", "Value": "Microsoft Office LTSC for Mac 2024"}]},
            "Vulnerability": [
                {"CVE": "CVE-2026-1",
                 "RevisionHistory": [{"Date": "2026-10-20T08:00:00"}, {"Date": "2026-10-15T07:00:00"}],
                 "Remediations": [
                    {"ProductID": ["1"], "FixedBuild": "https://aka.ms/OfficeSecurityReleases"},
                    {"ProductID": ["2"], "FixedBuild": "16.0.17932.21056"},
                    {"ProductID": ["3"], "FixedBuild": "16.114.26101123"}]},
                {"CVE": "CVE-2026-2",
                 "RevisionHistory": [{"Date": "2026-10-28T07:00:00"}],
                 "Remediations": [{"ProductID": ["3"], "FixedBuild": "16.114.26102719"}]}]
        });
        let mut msrc = parse_msrc(&document, &catalog);
        let day = NaiveDate::from_ymd_opt(2026, 10, 15).unwrap();
        // Channel builds come from the release notes: the day counts, and
        // the build MSRC names for an edition.
        assert_eq!(
            msrc.office,
            vec![
                OfficeCve {
                    cve: "CVE-2026-1".into(),
                    product: "microsoft-365-apps".into(),
                    published: day,
                    fixed: None
                },
                OfficeCve {
                    cve: "CVE-2026-1".into(),
                    product: "microsoft-office-ltsc-2024".into(),
                    published: day,
                    fixed: Some("16.0.17932.21056".into())
                },
            ]
        );
        office_mac_versions(&mut msrc.affected, &catalog);
        assert_eq!(msrc.affected.len(), 2);
        let (first, later) = (&msrc.affected[0], &msrc.affected[1]);
        assert_eq!(first.product, "microsoft-office-mac");
        // The month's first build is the version endpoints report.
        assert_eq!(first.fixed.as_deref(), Some("16.114"));
        assert_eq!(first.affects("16.113.3"), Some(true));
        assert_eq!(first.affects("16.114"), Some(false));
        // A later build of the month: fixed for certain by the next version.
        assert_eq!(later.fixed.as_deref(), Some("16.115"));
        assert_eq!(later.affects("16.114"), Some(true));
        assert_eq!(later.affects("16.114.1"), Some(true));
        assert_eq!(later.affects("16.115"), Some(false));
    }

    #[test]
    fn only_recent_msrc_releases_are_fetched_by_their_date() {
        let now = Utc::now().date_naive();
        let update = |id: &str, date: Option<String>| match date {
            Some(date) => serde_json::json!({"ID": id, "InitialReleaseDate": date}),
            None => serde_json::json!({"ID": id}),
        };
        let today = Some(now.format("%Y-%m-%dT08:00:00Z").to_string());
        assert!(recent(&update(&now.format("%Y-%b").to_string(), None), 1));
        assert!(!recent(&update("1999-Sep", None), 24));
        assert!(!recent(&update("Mariner", None), 24));
        // IDs are not uniform: the date decides where there is one.
        assert!(recent(&update("Dec-2026", today.clone()), 1));
        assert!(recent(&update("2018-FEB", today), 1));
        let old = Some("2018-02-13T08:00:00Z".to_string());
        assert!(!recent(&update(&now.format("%Y-%b").to_string(), old), 24));
        assert_eq!(
            released(&update("2026-Dec", None)),
            NaiveDate::from_ymd_opt(2026, 12, 1)
        );
    }

    #[test]
    fn hotpatch_builds_are_exact_fixed_builds_of_windows_releases() {
        let catalog =
            Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml")).unwrap();
        let fix = |kind: &str, ids: &[&str], build: &str| serde_json::json!({"Type": 2, "SubType": kind, "ProductID": ids, "FixedBuild": build});
        let document = serde_json::json!({
            "ProductTree": {"FullProductName": [
                {"ProductID": "1", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
                {"ProductID": "2", "Value": "Windows 11 Version 24H2 for ARM64-based Systems"},
                {"ProductID": "3", "Value": "Windows Server 2025 (Server Core installation)"},
                {"ProductID": "4", "Value": "Windows 10 Version 22H2 for x64-based Systems"},
                {"ProductID": "5", "Value": "Microsoft Edge (Chromium-based)"}]},
            "Vulnerability": [
                {"CVE": "CVE-2026-1", "Remediations": [
                    fix("Security Update", &["1", "2"], "10.0.26100.10248"),
                    fix("Security Hotpatch Update", &["1", "2"], "10.0.26100.10185"),
                    fix("Security Hotpatch Update", &["1"], "10.0.26100.10187"),
                    fix("Security Update", &["3"], "10.0.26100.34029"),
                    fix("Security Hotpatch Update", &["3"], "10.0.26100.33917"),
                    fix("Security Update", &["4"], "10.0.19045.7000"),
                    fix("Security Hotpatch Update", &["5"], "157.0.4341.42"),
                    {"Type": 3, "SubType": "5135659", "ProductID": ["1"], "URL": "https://example.com"}]},
                // No hotpatch: the regular update alone says nothing new.
                {"CVE": "CVE-2026-2", "Remediations": [
                    fix("Security Update", &["1"], "10.0.26100.10248")]}]
        });
        let affected = parse_msrc(&document, &catalog).affected;
        let builds = |product: &str| -> Vec<&str> {
            let entry = affected.iter().find(|e| e.product == product).unwrap();
            assert_eq!(entry.cve, "CVE-2026-1");
            assert!(is_hotpatch(entry));
            entry
                .spans
                .iter()
                .map(|span| {
                    assert!(!span.affected && span.end_inclusive && span.start == span.end);
                    span.start.as_deref().unwrap()
                })
                .collect()
        };
        assert_eq!(affected.len(), 2);
        assert_eq!(
            builds("windows-client-26100"),
            ["26100.10185", "26100.10187"]
        );
        assert_eq!(builds("windows-server-26100"), ["26100.33917"]);
        assert_eq!(
            windows_build("Windows Server 2012 R2", "6.3.9600.23470"),
            None
        );
        assert_eq!(windows_build("Microsoft Edge", "10.0.26100.1"), None);
    }

    #[test]
    fn hotpatch_builds_join_the_range_of_the_cve_record() {
        let range = |cve: &str, product: &str, fixed: &str| Affected {
            fixed: Some(fixed.into()),
            ..below(vec![fixed.into()], cve, product)
        };
        let key = |cve: &str, product: &str| (cve.to_string(), product.to_string());
        let mut entries: BTreeMap<(String, String), Affected> = BTreeMap::new();
        for entry in [
            range("CVE-2026-1", "windows-client-26100", "26100.10248"),
            range("CVE-2026-1", "microsoft-edge", "157.0.4341.30"),
        ] {
            entries.insert(key(&entry.cve, &entry.product), entry);
        }
        let microsoft = [
            hotpatched(
                vec!["26100.10185".into()],
                "CVE-2026-1",
                "windows-client-26100",
            ),
            // The CVE record names no range for this release: nothing to add to.
            hotpatched(
                vec!["26100.33917".into()],
                "CVE-2026-1",
                "windows-server-26100",
            ),
            range("CVE-2026-1", "microsoft-edge", "157.0.4341.42"),
            range("CVE-2026-2", "microsoft-edge", "157.0.4341.42"),
        ];
        merge(&mut entries, &microsoft);
        merge(&mut entries, &microsoft);
        assert_eq!(entries.len(), 3);
        let windows = &entries[&key("CVE-2026-1", "windows-client-26100")];
        assert_eq!(windows.spans.len(), 2);
        assert_eq!(windows.fixed.as_deref(), Some("26100.10248"));
        for (build, affected) in [
            ("26100.9974", true),
            // Exactly the hotpatch build; the preview between the two is not fixed.
            ("26100.10185", false),
            ("26100.10186", true),
            ("26100.10229", true),
            ("26100.10248", false),
        ] {
            assert_eq!(windows.affects(build), Some(affected), "{build}");
        }
        // MSRC's builds of catalog products replace the record's.
        let edge = &entries[&key("CVE-2026-1", "microsoft-edge")];
        assert_eq!(edge.affects("157.0.4341.30"), Some(true));
        assert!(entries.contains_key(&key("CVE-2026-2", "microsoft-edge")));
    }

    #[test]
    fn a_later_hotpatch_of_the_month_keeps_the_earlier_fixes() {
        let key = |cve: &str| (cve.to_string(), "windows-client-26100".to_string());
        let mut entries: BTreeMap<(String, String), Affected> = BTreeMap::new();
        for (cve, fixed) in [
            ("CVE-2026-1", "26100.9974"),
            ("CVE-2026-2", "26100.10248"),
            ("CVE-2026-3", "26100.10251"),
        ] {
            let range = Affected {
                fixed: Some(fixed.into()),
                ..below(vec![fixed.into()], cve, "windows-client-26100")
            };
            entries.insert(key(cve), range);
        }
        let hotpatch =
            |cve: &str, build: &str| hotpatched(vec![build.into()], cve, "windows-client-26100");
        let microsoft = [
            hotpatch("CVE-2026-1", "26100.9911"),
            hotpatch("CVE-2026-2", "26100.10185"),
            // An update outside the schedule, issued after the month's hotpatch.
            hotpatch("CVE-2026-3", "26100.10187"),
        ];
        merge(&mut entries, &microsoft);
        merge(&mut entries, &microsoft);
        // The later hotpatch holds what the month's first one fixed.
        let month = &entries[&key("CVE-2026-2")];
        assert_eq!(month.affects("26100.10185"), Some(false));
        assert_eq!(month.affects("26100.10187"), Some(false));
        assert_eq!(month.affects("26100.10186"), Some(true));
        assert_eq!(month.spans.len(), 3);
        // The earlier one does not hold the later fix.
        let later = &entries[&key("CVE-2026-3")];
        assert_eq!(later.affects("26100.10185"), Some(true));
        assert_eq!(later.affects("26100.10187"), Some(false));
        assert_eq!(later.spans.len(), 2);
        // Builds past the regular update are outside the range already.
        assert_eq!(entries[&key("CVE-2026-1")].spans.len(), 2);
    }

    #[test]
    fn source_files_tell_their_own_date() {
        assert_eq!(
            kev_date(br#"{"dateReleased":"2026-12-18T17:02:11.5562Z","vulnerabilities":[]}"#),
            NaiveDate::from_ymd_opt(2026, 12, 18)
        );
        assert_eq!(kev_date(br#"{"vulnerabilities":[]}"#), None);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(b"#model_version:v2026.06.15,score_date:2026-10-27T12:55:00Z\ncve,epss\n")
            .unwrap();
        assert_eq!(
            epss_date(&gzip.finish().unwrap()),
            NaiveDate::from_ymd_opt(2026, 10, 27)
        );
        assert_eq!(epss_date(b"not gzip"), None);
    }

    /// Serves `responses` in order on a local port, recording the requests.
    fn serve(responses: Vec<&'static str>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/feed", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0u8; 4096];
                let read = std::io::Read::read(&mut stream, &mut buffer).unwrap();
                requests.push(String::from_utf8_lossy(&buffer[..read]).to_lowercase());
                std::io::Write::write_all(&mut stream, response.as_bytes()).unwrap();
            }
            requests
        });
        (url, handle)
    }

    #[tokio::test]
    async fn unchanged_downloads_are_not_sent_again() {
        let (url, server) = serve(vec![
            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 3\r\nConnection: close\r\n\r\none",
            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
        ]);
        let directory =
            std::env::temp_dir().join(format!("vuln-feed-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let cache = directory.join("feed.json");
        let client = client().unwrap();
        assert_eq!(cached(&client, &url, &cache, false).await.unwrap(), b"one");
        // The second request is conditional; the 304 keeps the cached copy.
        assert_eq!(cached(&client, &url, &cache, false).await.unwrap(), b"one");
        let requests = server.join().unwrap();
        assert!(!requests[0].contains("if-none-match"));
        assert!(requests[1].contains("if-none-match: \"v1\""));
        assert!(requests[0].contains("user-agent: remotto-vuln-feed/"));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn a_failed_download_falls_back_to_a_recent_copy_only() {
        let (url, server) = serve(vec![
            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 3\r\nConnection: close\r\n\r\none",
            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
        ]);
        let directory =
            std::env::temp_dir().join(format!("vuln-feed-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let cache = directory.join("feed.json");
        let client = client().unwrap();
        let week = Duration::days(7);
        let confirm = |days: i64| {
            let aged = Validators {
                checked: Some(Utc::now() - Duration::days(days)),
                ..read_validators(&cache)
            };
            write_validators(&aged, &cache).unwrap();
        };
        // Nothing cached and nothing to fall back on.
        let missing = directory.join("missing.json");
        let dead = "http://127.0.0.1:1/feed";
        assert!(cached_within(&client, dead, &missing, false, week)
            .await
            .is_err());
        let fetched = cached_within(&client, &url, &cache, false, week).await;
        assert_eq!(fetched.unwrap(), (b"one".to_vec(), true));
        // An answer, changed or not, confirms the copy.
        confirm(30);
        let unchanged = cached_within(&client, &url, &cache, false, week).await;
        assert_eq!(unchanged.unwrap(), (b"one".to_vec(), true));
        assert!(Utc::now() - confirmed(&cache).unwrap() < Duration::minutes(1));
        server.join().unwrap();
        // The server is gone: the copy stands in, and is not called current.
        confirm(6);
        let stale = cached_within(&client, dead, &cache, false, week).await;
        assert_eq!(stale.unwrap(), (b"one".to_vec(), false));
        confirm(8);
        let error = cached_within(&client, dead, &cache, false, week)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("older than the 7 days allowed"), "{error}");
        // Offline runs asked for the cached copy, whatever its age.
        let offline = cached_within(&client, dead, &cache, true, week).await;
        assert_eq!(offline.unwrap(), (b"one".to_vec(), false));
        // A copy from before confirmations were recorded counts from its file time.
        std::fs::remove_file(validators_path(&cache)).unwrap();
        assert!(Utc::now() - confirmed(&cache).unwrap() < Duration::minutes(1));
        std::fs::remove_dir_all(directory).unwrap();
    }
}
