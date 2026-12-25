//! Builds the signed vulnerability feed that Remotto Server imports.
//!
//! Run four times a day by the GitHub Actions workflow in this repository,
//! never on customer servers. Each run gathers CVE records (cvelistV5), KEV,
//! EPSS, NVD, Microsoft and Linux distribution data, matches them to the
//! products of `catalog.toml` and of the CPE dictionary, and publishes every
//! feed channel whose records changed: a delta against its previous version,
//! a fresh snapshot and the signed manifest. Source indexes are kept between
//! runs, so each run downloads only what changed upstream.
#[allow(dead_code)]
mod feed;

mod catalog;
mod cvelist;
mod esr;
mod nvd;
mod office;
mod osv;
mod sources;
mod translate;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use feed::{Affected, DeltaRef, FileRef, Kind, Manifest, Op, Record, RecordKind};
use rsa::{
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding},
    RsaPrivateKey, RsaPublicKey,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const EMBEDDED_PUBLIC_KEY: &str = include_str!("../vuln_feed_public_key.pem");
/// Bump when records are read differently: the saved indexes hold what an
/// earlier build parsed, and are rebuilt from scratch like after a catalog
/// change.
const PARSER_REVISION: u32 = 3;
const KEY_BITS: usize = 3072;

#[derive(Parser)]
#[command(
    name = "remotto-vuln-feed",
    about = "Builds the signed Remotto vulnerability feed"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a feed signing key pair (keep the private key offline)
    Keygen {
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Build and publish the next feed version
    Build(BuildArgs),
    /// Verify a feed file or manifest and print its header
    Verify {
        file: PathBuf,
        /// Defaults to the key embedded in Remotto Server
        #[arg(long)]
        public_key: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct BuildArgs {
    /// Checkout of https://github.com/CVEProject/cvelistV5
    #[arg(long)]
    cvelist: PathBuf,
    /// Run `git pull --ff-only` in the checkout first
    #[arg(long)]
    pull: bool,
    /// Product catalog (catalog.toml)
    #[arg(long)]
    catalog: PathBuf,
    /// Private working state (index, previous records, source caches)
    #[arg(long)]
    state: PathBuf,
    /// Published directory served at the manifest URL's location
    #[arg(long)]
    out: PathBuf,
    /// PKCS#8 PEM signing key
    #[arg(long)]
    key: PathBuf,
    /// Add Microsoft fix builds from MSRC CVRF and the Microsoft 365 Apps
    /// security release notes
    #[arg(long)]
    msrc: bool,
    /// Skip NVD data and the CPE dictionary (offline tests)
    #[arg(long)]
    no_nvd: bool,
    /// Skip the Linux channels
    #[arg(long)]
    no_linux: bool,
    /// Monthly MSRC releases read: Edge's Chromium fixes come from these alone
    #[arg(long, default_value_t = 48)]
    msrc_months: u32,
    /// Use cached downloads only
    #[arg(long)]
    offline: bool,
    /// Deltas listed in the manifest (120 = 30 days at four builds a day)
    #[arg(long, default_value_t = 120)]
    keep_deltas: usize,
    /// Start a new lineage; servers then download the snapshot
    #[arg(long)]
    new_lineage: bool,
    /// Publish although a source or a channel lost a large share of its
    /// records (see MAX_SHRINK_PERCENT): the loss is real, not a failed
    /// download
    #[arg(long)]
    allow_shrink: bool,
    /// Publish as GitHub Releases tagged PREFIX + version (e.g. "feed-"):
    /// files go flat into --out and the manifest points into the releases
    #[arg(long, value_parser = parse_tag_prefix)]
    release_tag_prefix: Option<String>,
}

fn parse_tag_prefix(value: &str) -> Result<String, String> {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        Ok(value.to_string())
    } else {
        Err("use letters, digits, '-', '_' or '.'".into())
    }
}

/// Where one feed lineage stands.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct ChannelState {
    feed_id: Option<String>,
    version: Option<u64>,
    generated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    deltas: Vec<DeltaRef>,
    #[serde(default)]
    snapshots: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot: Option<FileRef>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FeedState {
    catalog_sha256: Option<String>,
    /// Channels by name.
    #[serde(default)]
    channels: BTreeMap<String, ChannelState>,
    /// Last release number.
    #[serde(default)]
    release: Option<u64>,
    /// Version of the single feed published before channels; release
    /// numbers continue after it so that tags stay unique.
    #[serde(default, skip_serializing)]
    version: Option<u64>,
}

/// Published file names of a channel.
struct Layout<'a> {
    channel: &'a str,
    release: bool,
}

impl Layout<'_> {
    fn manifest(&self) -> String {
        format!("manifest-v2-{}.rvf", self.channel)
    }

    /// A stable name for packaging the installer's bundled data.
    fn stable_snapshot(&self) -> String {
        format!("snapshot-v2-{}.rvf", self.channel)
    }

    fn snapshot(&self, version: u64) -> String {
        if self.release {
            self.stable_snapshot()
        } else {
            format!("v2/{}/snapshots/snapshot-{version}.rvf", self.channel)
        }
    }

    fn delta(&self, base: u64, version: u64) -> String {
        if self.release {
            format!("delta-v2-{}-{base}-{version}.rvf", self.channel)
        } else {
            format!("v2/{}/deltas/{base}-{version}.rvf", self.channel)
        }
    }

    fn published(&self) -> String {
        format!("published-{}.json.gz", self.channel)
    }
}

fn read_gzip_json<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    let Ok(file) = std::fs::File::open(path) else {
        return Ok(T::default());
    };
    let mut text = Vec::new();
    flate2::read::GzDecoder::new(file)
        .read_to_end(&mut text)
        .with_context(|| format!("Cannot read {}", path.display()))?;
    serde_json::from_slice(&text).with_context(|| format!("Invalid {}", path.display()))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, bytes)
        .with_context(|| format!("Cannot write {}", temporary.display()))?;
    std::fs::rename(&temporary, path).with_context(|| format!("Cannot replace {}", path.display()))
}

fn write_gzip_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    serde_json::to_writer(&mut encoder, value)?;
    write_atomic(path, &encoder.finish()?)
}

/// A record's digest: the first 128 bits of the SHA-256 of its JSON.
type Digest = [u8; 16];

/// What a channel published, by record key: each record's digest, which is
/// all a delta needs. Kept as hex in the state; files of earlier builds
/// hold the JSON itself and are read as its digest, one record at a time.
#[derive(Debug, Default, PartialEq)]
struct Published(BTreeMap<String, Digest>);

impl Published {
    fn digest(record: &Record) -> Result<Digest> {
        Ok(Self::digest_json(&serde_json::to_vec(record)?))
    }

    /// Reads a channel's state as it decompresses: inflated, a large
    /// channel's file of an earlier build is close to a gigabyte.
    fn read(path: &Path) -> Result<Self> {
        let Ok(file) = std::fs::File::open(path) else {
            return Ok(Self::default());
        };
        let reader = std::io::BufReader::new(flate2::read::GzDecoder::new(file));
        serde_json::from_reader(reader).with_context(|| format!("Invalid {}", path.display()))
    }

    fn digest_json(json: &[u8]) -> Digest {
        use sha2::Digest as _;
        let full = sha2::Sha256::digest(json);
        let mut digest = Digest::default();
        let length = digest.len();
        digest.copy_from_slice(&full[..length]);
        digest
    }
}

impl Serialize for Published {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, digest) in &self.0 {
            map.serialize_entry(key, &hex::encode(digest))?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Published {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Published;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("published records by key")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Published, A::Error> {
                let mut published = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, String>()? {
                    let mut digest = Digest::default();
                    // Record JSON is an object, never hex digits.
                    if hex::decode_to_slice(&value, &mut digest).is_err() {
                        digest = Published::digest_json(value.as_bytes());
                    }
                    published.insert(key, digest);
                }
                Ok(Published(published))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

fn load_private_key(path: &Path) -> Result<RsaPrivateKey> {
    let pem =
        std::fs::read_to_string(path).with_context(|| format!("Cannot read {}", path.display()))?;
    RsaPrivateKey::from_pkcs8_pem(&pem).context("The signing key must be a PKCS#8 PEM RSA key")
}

fn record_key(kind: RecordKind, id: &str) -> String {
    let prefix = match kind {
        RecordKind::Product => "product",
        RecordKind::Cve => "cve",
        RecordKind::Affected => "affected",
    };
    format!("{prefix}:{id}")
}

fn parse_record_key(key: &str) -> Option<(RecordKind, &str)> {
    let (prefix, id) = key.split_once(':')?;
    let kind = match prefix {
        "product" => RecordKind::Product,
        "cve" => RecordKind::Cve,
        "affected" => RecordKind::Affected,
        _ => return None,
    };
    Some((kind, id))
}

/// Affected entries of a channel by (CVE, product key).
type Entries = BTreeMap<(String, String), Affected>;

/// Where CVE records come from: cvelist, KEV, EPSS and NVD scores.
struct CveSources<'a> {
    index: &'a cvelist::Index,
    extra: &'a BTreeMap<String, cvelist::Parsed>,
    kev: &'a HashMap<String, feed::Kev>,
    epss: &'a HashMap<String, f32>,
    nvd: &'a nvd::Index,
}

impl CveSources<'_> {
    /// The record of `id`; distributions also track CVEs that cvelist does
    /// not publish yet, which get a `placeholder` record.
    fn record(&self, id: &str, placeholder: bool) -> Option<feed::CveRecord> {
        let mut record = match self.index.records.get(id).or_else(|| self.extra.get(id)) {
            Some(parsed) => parsed.record.clone(),
            None if placeholder => feed::CveRecord {
                id: id.to_string(),
                published: None,
                modified: None,
                title: None,
                description: String::new(),
                scores: vec![],
                epss: None,
                kev: None,
                ssvc: None,
                references: vec![],
            },
            None => return None,
        };
        if let Some(entry) = self.kev.get(id) {
            record.kev = Some(entry.clone());
        }
        record.epss = self.epss.get(id).copied().and_then(feed::quantize_epss);
        for score in self
            .nvd
            .records
            .get(id)
            .into_iter()
            .flat_map(|nvd| &nvd.scores)
        {
            if !record.scores.contains(score) {
                record.scores.push(score.clone());
            }
        }
        Some(record)
    }
}

/// Every record of a channel's next version, keyed by kind and id: the
/// affected entries whose CVE is known, their CVE records, the `listed`
/// products and the `optional` ones that some entry refers to.
fn channel_records(
    sources: &CveSources<'_>,
    affected: Entries,
    listed: Vec<feed::Product>,
    optional: Vec<feed::Product>,
    placeholders: bool,
) -> BTreeMap<String, Record> {
    let mut records = BTreeMap::new();
    for ((cve, product), entry) in affected {
        if let std::collections::btree_map::Entry::Vacant(slot) =
            records.entry(record_key(RecordKind::Cve, &cve))
        {
            let Some(record) = sources.record(&cve, placeholders) else {
                continue;
            };
            slot.insert(Record::Cve(record));
        }
        records.insert(
            record_key(RecordKind::Affected, &feed::affected_id(&cve, &product)),
            Record::Affected(entry),
        );
    }
    let used: std::collections::HashSet<String> = records
        .values()
        .filter_map(|record| match record {
            Record::Affected(entry) => Some(entry.product.clone()),
            _ => None,
        })
        .collect();
    for product in listed.into_iter().chain(
        optional
            .into_iter()
            .filter(|product| used.contains(&product.key)),
    ) {
        records.insert(
            record_key(RecordKind::Product, &product.key),
            Record::Product(product),
        );
    }
    records
}

/// Curated affected entries (cvelist, then MSRC and the Microsoft 365 Apps
/// release notes) and the Windows releases they name.
fn curated_affected(
    index: &cvelist::Index,
    microsoft: &[Affected],
) -> (Entries, Vec<feed::Product>) {
    let mut affected: Entries = BTreeMap::new();
    let mut windows = BTreeMap::new();
    for parsed in index.records.values() {
        for entry in parsed.affected.iter().filter(|entry| !is_inferred(entry)) {
            affected.insert((entry.cve.clone(), entry.product.clone()), entry.clone());
        }
        // Later (higher) CVE IDs carry Microsoft's current release names.
        for product in &parsed.windows {
            windows.insert(product.key.clone(), product.clone());
        }
    }
    // Microsoft's own fix builds are more precise for the products it covers;
    // for Windows releases it adds the hotpatch builds.
    sources::merge(&mut affected, microsoft);
    (affected, windows.into_values().collect())
}

/// Entries cvelist records under a CPE name the catalog does not curate.
fn is_inferred(entry: &Affected) -> bool {
    entry.product.starts_with("cpe:")
}

/// The CNA's or CISA's versions for inferred products, which come before
/// NVD's: NVD analyses CVEs weeks later, or not at all.
fn add_inferred_cna(
    affected: &mut Entries,
    index: &cvelist::Index,
    inferred: &std::collections::HashSet<String>,
) {
    for entry in index
        .records
        .values()
        .flat_map(|parsed| &parsed.affected)
        .filter(|entry| is_inferred(entry) && inferred.contains(&entry.product))
    {
        affected
            .entry((entry.cve.clone(), entry.product.clone()))
            .or_insert_with(|| entry.clone());
    }
}

/// The spans of NVD's that are added to an entry a CNA or ADP gave.
///
/// - Every one where the entry names only single versions
///   (`cvelist::points_only`): the version a researcher tested ("7-Zip
///   24.08"), where NVD gives the range ("below 24.09").
/// - Every one for a product whose CNA describes one release track only
///   (`Entry::add_nvd_ranges`): Adobe lists the classic track of Acrobat
///   Reader ("up to 20.005.30514") and NVD the continuous one ("15.007.20033
///   up to 23.006.20320").
///
/// Other entries are the vendor's own ranges and stay as they are. Oracle's
/// notation (`Listing::LatestPerLine`) is not compared with NVD's at all.
fn nvd_additions(
    entry: &Affected,
    curated: Option<&catalog::Entry>,
    spans: &[feed::Span],
) -> Vec<feed::Span> {
    if entry.scheme != feed::VersionScheme::Generic
        || curated.is_some_and(|product| product.versions != catalog::Listing::Ranges)
    {
        return Vec::new();
    }
    let always = curated.is_some_and(|product| product.add_nvd_ranges);
    if always || cvelist::points_only(&entry.spans, entry.default_affected) {
        spans.to_vec()
    } else {
        Vec::new()
    }
}

/// NVD ranges for CVE and product pairs no CNA or ADP described, and for
/// those a CNA described too narrowly (`nvd_additions`): on the curated
/// product claiming the CPE name, else on its inferred product.
fn add_nvd(
    affected: &mut Entries,
    catalog: &catalog::Catalog,
    nvd: &nvd::Index,
    inferred: &std::collections::HashSet<String>,
) {
    // Entries that take every span NVD has for them: those made from NVD's
    // spans, and those NVD widened. A product can have several CPE names
    // (Acrobat Reader's two tracks), and each one's spans count, whichever
    // comes first.
    let mut open = std::collections::HashSet::new();
    for (cve, record) in &nvd.records {
        for (vendor_product, spans) in &record.products {
            let product = match catalog.curated_cpe(vendor_product) {
                Some(entry) => entry.key.clone(),
                None => {
                    let key = translate::product_key(vendor_product);
                    if !inferred.contains(&key) {
                        continue;
                    }
                    key
                }
            };
            // Indexes kept from earlier runs still hold spans without a
            // version and versions with a leading "v"; the product reads the
            // others in its own notation.
            let years = catalog.years(vendor_product);
            let spans: Vec<feed::Span> = spans
                .iter()
                .filter(|span| !nvd::unbounded(span))
                .filter_map(|span| {
                    let bound = |version: &Option<String>| match version {
                        Some(version) => years.bound(&nvd::bare(version)).map(Some),
                        None => Some(None),
                    };
                    Some(feed::Span {
                        start: bound(&span.start)?,
                        end: bound(&span.end)?,
                        ..span.clone()
                    })
                })
                .collect();
            if spans.is_empty() {
                continue;
            }
            let key = (cve.clone(), product.clone());
            match affected.entry(key.clone()) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    open.insert(key);
                    slot.insert(Affected {
                        cve: cve.clone(),
                        product,
                        fixed: cvelist::fixed_text(&spans),
                        spans,
                        default_affected: false,
                        fix_url: None,
                        scheme: feed::VersionScheme::Generic,
                    });
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let entry = slot.get_mut();
                    let additions = if open.contains(&key) {
                        spans
                    } else {
                        nvd_additions(entry, catalog.product(&product), &spans)
                    };
                    let added: Vec<feed::Span> = additions
                        .into_iter()
                        .filter(|span| !entry.spans.contains(span))
                        .collect();
                    if !added.is_empty() {
                        open.insert(key);
                        entry.spans.extend(added);
                        entry.fixed = cvelist::fixed_text(&entry.spans);
                    }
                }
            }
        }
    }
}

/// CVEs published within this many days tell a product's newest release.
const NEWEST_RELEASE_DAYS: i64 = 365;
/// A CVE older than this that still affects the newest release of a curated
/// product is a reading error, not a finding.
const STALE_DAYS: i64 = 730;

/// Removes entries of curated products whose CVE was published years ago
/// and that still affect the product's newest release: the release that
/// fixes this year's vulnerabilities also has those fixes. Such entries come
/// from versions written in a notation the product does not use (a year,
/// another product's numbers) or from ranges nobody closed, and would stay
/// on every endpoint whatever it installs. Returns what was removed, per
/// product. Products without a recent CVE are left alone.
fn drop_stale(
    affected: &mut Entries,
    published: &dyn Fn(&str) -> Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> BTreeMap<String, Vec<String>> {
    let recent = now - chrono::Duration::days(NEWEST_RELEASE_DAYS);
    let stale = now - chrono::Duration::days(STALE_DAYS);
    let dates: HashMap<&str, DateTime<Utc>> = affected
        .keys()
        .map(|(cve, _)| cve.as_str())
        .collect::<HashSet<_>>()
        .into_iter()
        .filter_map(|cve| Some((cve, published(cve)?)))
        .collect();
    // The highest version this year's CVEs name: a fix or a last affected one.
    let mut newest: HashMap<&str, &str> = HashMap::new();
    for ((cve, product), entry) in affected.iter() {
        if is_inferred(entry)
            || entry.scheme != feed::VersionScheme::Generic
            || dates.get(cve.as_str()).is_none_or(|date| *date < recent)
        {
            continue;
        }
        for version in entry.spans.iter().filter_map(|span| {
            if span.affected {
                span.end.as_deref()
            } else {
                span.start.as_deref()
            }
        }) {
            if version.contains('*') {
                continue;
            }
            let known = newest.entry(product.as_str()).or_insert(version);
            if feed::compare_versions(version, known) == std::cmp::Ordering::Greater {
                *known = version;
            }
        }
    }
    let removed: Vec<(String, String)> = affected
        .iter()
        .filter(|((cve, product), entry)| {
            dates.get(cve.as_str()).is_some_and(|date| *date < stale)
                && newest
                    .get(product.as_str())
                    .is_some_and(|version| entry.affects(version) == Some(true))
        })
        .map(|(key, _)| key.clone())
        .collect();
    let mut by_product: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for key in removed {
        affected.remove(&key);
        by_product.entry(key.1).or_default().push(key.0);
    }
    by_product
}

/// A Linux release is published while its distribution still issues
/// advisories for it; it stops a year after the last one.
const ACTIVE_RELEASE_DAYS: i64 = 365;

/// Channels of a Linux product key ("deb:debian:12:openssl"): its release
/// channel and the legacy channel of its distribution.
fn linux_channels(product: &str) -> Option<(String, &'static str)> {
    let (distro, release) = osv::release_of(product)?;
    Some((
        feed::release_channel(distro, release),
        feed::linux_channel(distro)?,
    ))
}

fn order(kind: RecordKind) -> u8 {
    match kind {
        RecordKind::Product => 0,
        RecordKind::Cve => 1,
        RecordKind::Affected => 2,
    }
}

/// A put of a borrowed record, written as `Op::Put` is.
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum PutRef<'a> {
    Put { record: &'a Record },
}

/// A snapshot's body as `feed::encode_ops` writes it: a put of every
/// record, products before the CVE records and the entries that refer to
/// them. Records are encoded where they are: copied into operations, a
/// large channel's would take hundreds of megabytes more.
fn snapshot_body(records: &BTreeMap<String, Record>) -> Result<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let mut kinds = [RecordKind::Product, RecordKind::Cve, RecordKind::Affected];
    kinds.sort_by_key(|kind| order(*kind));
    for kind in kinds {
        for record in records.values().filter(|record| record.kind() == kind) {
            serde_json::to_writer(&mut encoder, &PutRef::Put { record })?;
            encoder.write_all(b"\n")?;
        }
    }
    Ok(encoder.finish()?)
}

/// A signed snapshot or delta of `records` records with this body, as
/// `feed::build_data` makes it.
#[allow(clippy::too_many_arguments)]
fn seal_data(
    key: &RsaPrivateKey,
    kind: Kind,
    channel: &str,
    feed_id: &str,
    base_version: Option<u64>,
    version: u64,
    generated_at: DateTime<Utc>,
    records: usize,
    body: &[u8],
) -> Result<Vec<u8>> {
    let header = feed::Header {
        format: feed::FORMAT,
        kind,
        channel: channel.into(),
        feed_id: feed_id.into(),
        base_version,
        version,
        generated_at,
        records: records as u64,
        body_sha256: feed::sha256_hex(body),
        body_bytes: body.len() as u64,
    };
    Ok(feed::seal(key, &serde_json::to_vec(&header)?, body))
}

/// Puts for new or changed records and deletes for vanished ones.
fn delta_ops(
    previous: &Published,
    current: &Published,
    records: &BTreeMap<String, Record>,
) -> Vec<Op> {
    let mut ops: Vec<Op> = current
        .0
        .iter()
        .filter(|(key, digest)| previous.0.get(*key) != Some(*digest))
        .map(|(key, _)| Op::Put {
            record: records[key].clone(),
        })
        .collect();
    ops.extend(
        previous
            .0
            .keys()
            .filter(|key| !current.0.contains_key(*key))
            .filter_map(|key| {
                let (kind, id) = parse_record_key(key)?;
                Some(Op::Delete {
                    kind,
                    id: id.to_string(),
                })
            }),
    );
    ops.sort_by_key(|op| match op {
        Op::Put { record } => order(record.kind()),
        Op::Delete { kind, .. } => 3 + order(*kind),
    });
    ops
}

/// The largest share of a channel's affected entries, or of a source's
/// records, that one run may take away. Ordinary runs remove well under
/// 0.1% (the largest seen: 0.07%, Ubuntu 24.04), while a source that was
/// read incompletely loses most of what it had.
const MAX_SHRINK_PERCENT: usize = 2;
/// Losses up to this many are not judged: a young release has few entries.
const MIN_SHRINK: usize = 100;

/// The largest share of a channel's affected entries that one run may take
/// away whatever became of their advisories. A distribution that triaged
/// many CVEs at once took 3.6% (Ubuntu 14.04: 390 kernel CVEs) and 2.1%
/// (Ubuntu 26.04: a kernel flavour in 3,400 CVEs). A release read in part
/// loses more: the packages Ubuntu lists under Pro alone are 19% to 75% of
/// the entries of 14.04 to 20.04.
const MAX_GONE_PERCENT: usize = 10;

fn exceeds(before: usize, lost: usize, percent: usize) -> bool {
    lost > MIN_SHRINK && lost * 100 > before * percent
}

/// Whether losing `lost` of `before` entries is more than a run may remove.
pub fn shrunk(before: usize, lost: usize) -> bool {
    exceeds(before, lost, MAX_SHRINK_PERCENT)
}

/// "deb:ubuntu:20.04" of the Linux entry "affected:CVE-1|deb:ubuntu:20.04:curl".
fn linux_release_of(key: &str) -> Option<&str> {
    let (_, product) = key.strip_prefix("affected:")?.split_once('|')?;
    let package = product.match_indices(':').nth(2)?.0;
    matches!(product.split(':').next(), Some("deb" | "rpm")).then(|| &product[..package])
}

/// "CVE-1" of the entry "affected:CVE-1|deb:ubuntu:20.04:curl".
fn affected_cve_of(key: &str) -> Option<&str> {
    Some(key.strip_prefix("affected:")?.split_once('|')?.0)
}

/// "deb:ubuntu" of the release "deb:ubuntu:20.04".
fn distribution_of(release: &str) -> &str {
    release
        .rsplit_once(':')
        .map_or(release, |(distro, _)| distro)
}

/// The CVEs that Debian's and Ubuntu's advisories name, as (CVE,
/// "deb:ubuntu"). They keep one advisory per CVE, listing every release it
/// affects: a CVE with an entry in any release, published or not, is one
/// whose advisory was read (or, rarely, one that another advisory refers
/// to). The RPM distributions publish an erratum per update, so the erratum
/// of one release says nothing of another's.
fn named_cves(linux: &BTreeMap<(String, String), Vec<feed::Span>>) -> BTreeSet<(&str, &str)> {
    let mut named = BTreeSet::new();
    // Inserted one by one: collected, the millions of keys are held at once.
    named.extend(
        linux
            .keys()
            .filter(|(_, product)| product.starts_with("deb:"))
            .filter_map(|(cve, product)| {
                let release = &product[..product.match_indices(':').nth(2)?.0];
                Some((cve.as_str(), distribution_of(release)))
            }),
    );
    named
}

/// What became of the affected entries a channel had.
#[derive(Debug, PartialEq)]
struct Losses {
    before: usize,
    /// Gone with their advisories, as far as the channel can tell.
    unread: usize,
    /// All that are gone from the releases still in the channel.
    gone: usize,
}

impl Losses {
    /// Fails when more is gone than a run may remove.
    fn check(&self, channel: &str) -> Result<()> {
        let Losses {
            before,
            unread,
            gone,
        } = self;
        if shrunk(*before, *unread) {
            bail!(
                "{channel}: {unread} of {before} affected entries are gone; nothing more is \
                 published. Run with --allow-shrink if the sources really dropped them."
            );
        }
        if exceeds(*before, *gone, MAX_GONE_PERCENT) {
            bail!(
                "{channel}: {gone} of {before} affected entries are gone, {unread} of them \
                 with their advisories; nothing more is published. Run with --allow-shrink \
                 if the distribution really dropped them."
            );
        }
        Ok(())
    }
}

/// How many affected entries a channel had and how many of them are gone.
/// Those of a Linux release that left the channel altogether (its
/// distribution stopped issuing advisories for it) are not counted at all.
/// Not counted as unread, since a truncated download drops whole advisories:
/// - those of a CVE the release still has entries for: the advisory was
///   read and no longer names the package, as when Ubuntu marked a kernel
///   flavour "not-affected" in 3,400 CVEs at once;
/// - those of a CVE in `named`: the advisory was read and no longer names
///   the release, as when Ubuntu published 390 kernel CVEs for every
///   release and marked the kernels of 14.04 "not-affected" two days later.
///
/// A release read in part (its packages under another ecosystem name, say)
/// looks the same as those two, which is why `gone` has a limit of its own.
fn lost_entries(
    previous: &Published,
    current: &Published,
    named: &BTreeSet<(&str, &str)>,
) -> Losses {
    let mut releases: BTreeSet<&str> = BTreeSet::new();
    let mut advisories: BTreeSet<(&str, &str)> = BTreeSet::new();
    for key in current.0.keys() {
        let Some(release) = linux_release_of(key) else {
            continue;
        };
        releases.insert(release);
        if let Some(cve) = affected_cve_of(key) {
            advisories.insert((cve, release));
        }
    }
    let mut losses = Losses {
        before: 0,
        unread: 0,
        gone: 0,
    };
    for key in previous.0.keys().filter(|key| key.starts_with("affected:")) {
        losses.before += 1;
        if current.0.contains_key(key) {
            continue;
        }
        let (ended, read) = match (linux_release_of(key), affected_cve_of(key)) {
            (Some(release), Some(cve)) => (
                !releases.contains(release),
                advisories.contains(&(cve, release))
                    || named.contains(&(cve, distribution_of(release))),
            ),
            _ => (false, false),
        };
        if !ended {
            losses.gone += 1;
            losses.unread += usize::from(!read);
        }
    }
    losses
}

fn file_ref(path: &str, bytes: &[u8]) -> FileRef {
    FileRef {
        path: path.to_string(),
        sha256: feed::sha256_hex(bytes),
        bytes: bytes.len() as u64,
    }
}

/// What every channel of one run shares.
struct Run<'a> {
    key: &'a RsaPrivateKey,
    out: &'a Path,
    state: &'a Path,
    /// The release this run creates when anything changed.
    release_tag: Option<String>,
    generated_at: DateTime<Utc>,
    new_lineage: bool,
    keep_deltas: usize,
    allow_shrink: bool,
    /// See `named_cves`.
    named_cves: &'a BTreeSet<(&'a str, &'a str)>,
}

impl Run<'_> {
    fn published(&self, name: &str) -> String {
        match &self.release_tag {
            Some(tag) => format!("../../download/{tag}/{name}"),
            None => name.to_string(),
        }
    }

    fn saved_manifest(&self, layout: &Layout<'_>) -> PathBuf {
        self.state.join("manifests").join(layout.manifest())
    }

    /// Writes the channel's next version when its records changed (or a
    /// new lineage starts) and reports whether it did. The records are
    /// dropped once the snapshot is written.
    fn publish(
        &self,
        layout: &Layout<'_>,
        channel: &mut ChannelState,
        records: BTreeMap<String, Record>,
    ) -> Result<bool> {
        let current = Published(
            records
                .iter()
                .map(|(key, record)| Ok((key.clone(), Published::digest(record)?)))
                .collect::<Result<_>>()?,
        );
        let published_path = self.state.join(layout.published());
        // A published channel whose records are not in the state would get
        // a delta that deletes nothing: servers start over from the snapshot.
        let lost_state = channel.feed_id.is_some() && !published_path.exists();
        if lost_state {
            eprintln!(
                "warning: {} is missing; {} starts a new lineage",
                published_path.display(),
                layout.channel
            );
        }
        let previous = Published::read(&published_path)?;
        if !self.allow_shrink {
            lost_entries(&previous, &current, self.named_cves).check(layout.channel)?;
        }
        let changes = delta_ops(&previous, &current, &records);
        drop(previous);
        let record_count = records.len();
        // Without the saved manifest an unchanged channel cannot be republished.
        let new_lineage = self.new_lineage
            || lost_state
            || channel.feed_id.is_none()
            || (self.release_tag.is_some() && !self.saved_manifest(layout).exists());
        if changes.is_empty() && !new_lineage {
            return Ok(false);
        }
        let version = channel.version.unwrap_or(0) + 1;
        let base = if new_lineage { None } else { channel.version };
        let feed_id = match (&channel.feed_id, new_lineage) {
            (Some(feed_id), false) => feed_id.clone(),
            _ => uuid::Uuid::new_v4().to_string(),
        };

        let snapshot = seal_data(
            self.key,
            Kind::Snapshot,
            layout.channel,
            &feed_id,
            None,
            version,
            self.generated_at,
            records.len(),
            &snapshot_body(&records)?,
        )?;
        drop(records);
        let snapshot_path = layout.snapshot(version);
        write_atomic(&self.out.join(&snapshot_path), &snapshot)?;
        if !layout.release {
            write_atomic(&self.out.join(layout.stable_snapshot()), &snapshot)?;
        }
        if new_lineage {
            channel.deltas.clear();
        }
        if let Some(base) = base {
            let delta = seal_data(
                self.key,
                Kind::Delta,
                layout.channel,
                &feed_id,
                Some(base),
                version,
                self.generated_at,
                changes.len(),
                &feed::encode_ops(&changes),
            )?;
            let path = layout.delta(base, version);
            write_atomic(&self.out.join(&path), &delta)?;
            channel.deltas.push(DeltaRef {
                base_version: base,
                version,
                file: file_ref(&self.published(&path), &delta),
            });
        }
        let expired = channel.deltas.len().saturating_sub(self.keep_deltas);
        for delta in channel.deltas.drain(..expired) {
            if !layout.release {
                let _ = std::fs::remove_file(self.out.join(&delta.file.path));
            }
        }
        let snapshot_ref = file_ref(&self.published(&snapshot_path), &snapshot);
        let manifest = feed::build_manifest(
            self.key,
            &Manifest {
                format: feed::FORMAT,
                kind: Kind::Manifest,
                channel: layout.channel.into(),
                feed_id: feed_id.clone(),
                version,
                generated_at: self.generated_at,
                snapshot: snapshot_ref.clone(),
                deltas: channel.deltas.clone(),
            },
        );
        write_atomic(&self.out.join(layout.manifest()), &manifest)?;
        write_atomic(&self.saved_manifest(layout), &manifest)?;
        if !layout.release {
            // Keep the previous snapshot for servers still reading the old manifest.
            channel.snapshots.push(snapshot_path);
            let stale = channel.snapshots.len().saturating_sub(2);
            for path in channel.snapshots.drain(..stale) {
                let _ = std::fs::remove_file(self.out.join(path));
            }
        }
        write_gzip_json(&published_path, &current)?;
        println!(
            "Published {} version {version}: {} records, {} changes, snapshot {} bytes",
            layout.channel,
            record_count,
            changes.len(),
            snapshot.len()
        );
        channel.feed_id = Some(feed_id);
        channel.version = Some(version);
        channel.generated_at = Some(self.generated_at);
        channel.snapshot = Some(snapshot_ref);
        Ok(true)
    }
}

/// The release tag in a published path "../../download/<tag>/<file>".
fn release_of(path: &str) -> Option<&str> {
    path.strip_prefix("../../download/")?.split('/').next()
}

/// Everything the channels are assembled from, with each source's index up
/// to date in the state directory.
struct Gathered {
    kev: HashMap<String, feed::Kev>,
    epss: HashMap<String, f32>,
    /// Fixed builds from MSRC and the Microsoft 365 Apps release notes.
    microsoft: Vec<Affected>,
    nvd: nvd::Index,
    /// Affected versions of Linux packages per (CVE, product).
    linux: BTreeMap<(String, String), Vec<feed::Span>>,
    /// Linux (distribution, release) pairs still receiving advisories.
    linux_releases: BTreeSet<(String, String)>,
    index: cvelist::Index,
    /// Records of CVEs that only Microsoft's data names.
    extra: BTreeMap<String, cvelist::Parsed>,
    /// CPE "vendor:product" names with affected versions.
    vendor_products: BTreeSet<String>,
    names: translate::Names,
}

fn pull(cvelist: &Path) -> Result<()> {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(cvelist)
        .args(["pull", "--ff-only", "--quiet"])
        .status()
        .context("Cannot run git")?;
    if !status.success() {
        bail!("git pull failed in {}", cvelist.display());
    }
    Ok(())
}

/// Downloads what changed in every source. A catalog change (`full`)
/// reparses CVE records and distribution archives from scratch.
async fn gather(args: &BuildArgs, catalog: &catalog::Catalog, full: bool) -> Result<Gathered> {
    if args.pull {
        pull(&args.cvelist)?;
    }
    let client = sources::client()?;
    let cache = args.state.join("sources");
    std::fs::create_dir_all(&cache)?;
    let kev = sources::kev(&client, &cache, args.offline).await?;
    let epss = sources::epss(&client, &cache, args.offline).await?;
    let mut microsoft = Vec::new();
    if args.msrc {
        let msrc = sources::msrc(&client, &cache, args.msrc_months, catalog, args.offline).await?;
        microsoft = msrc.affected;
        microsoft
            .extend(office::update(&client, &cache, catalog, &msrc.office, args.offline).await?);
    }

    let nvd_path = args.state.join("nvd-index.json.gz");
    let mut nvd: nvd::Index = read_gzip_json(&nvd_path)?;
    if !args.no_nvd {
        nvd::update(&client, &cache, &mut nvd, args.offline).await?;
        write_gzip_json(&nvd_path, &nvd)?;
    }
    let mut linux = BTreeMap::new();
    let mut linux_releases = BTreeSet::new();
    if !args.no_linux {
        let mut indexes = Vec::new();
        for source in osv::SOURCES {
            let index = osv::update(
                &client,
                &cache,
                &args.state,
                source,
                full,
                args.offline,
                args.allow_shrink,
            )
            .await?;
            indexes.push(index);
        }
        let indexes: Vec<&osv::Index> = indexes.iter().collect();
        let mut merged = osv::Merged::new(&indexes);
        let index_of = |directory: &str| {
            osv::SOURCES
                .iter()
                .position(|source| source.directory == directory)
                .map(|position| indexes[position])
        };
        let since = Utc::now() - chrono::Duration::days(osv::FILL_IN_DAYS);
        for derivative in osv::DERIVATIVES {
            if let (Some(rhel), Some(own)) = (index_of("Red Hat"), index_of(derivative.directory)) {
                let filled = merged.fill_in(rhel, own, derivative, since);
                eprintln!(
                    "{}: {filled} package fixes taken from Red Hat errata",
                    derivative.directory
                );
            }
        }
        linux = merged.into_spans();
        linux_releases = osv::active_releases(
            &indexes,
            Utc::now() - chrono::Duration::days(ACTIVE_RELEASE_DAYS),
        );
        eprintln!(
            "Linux releases published: {}",
            linux_releases
                .iter()
                .map(|(distro, release)| feed::release_name(distro, release))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    // CVE records that NVD or a distribution names, beyond the catalog's.
    let mut wanted: HashSet<String> = nvd
        .records
        .iter()
        .filter(|(_, record)| !record.products.is_empty())
        .map(|(id, _)| id.clone())
        .collect();
    wanted.extend(linux.keys().map(|(cve, _)| cve.clone()));
    let index_path = args.state.join("cvelist-index.json.gz");
    let mut index: cvelist::Index = read_gzip_json(&index_path)?;
    let parsed = cvelist::update(&args.cvelist, catalog, &wanted, &mut index, full)?;
    eprintln!(
        "CVE records reparsed: {parsed}{}; kept: {}",
        if full { " (full scan)" } else { "" },
        index.records.len()
    );
    write_gzip_json(&index_path, &index)?;
    let mut extra = BTreeMap::new();
    for entry in &microsoft {
        if !index.records.contains_key(&entry.cve) && !extra.contains_key(&entry.cve) {
            if let Some(parsed) = cvelist::load_any(&args.cvelist, &entry.cve, catalog)? {
                extra.insert(entry.cve.clone(), parsed);
            }
        }
    }

    let vendor_products: BTreeSet<String> = nvd
        .records
        .values()
        .flat_map(|record| record.products.keys().cloned())
        .chain(
            index
                .records
                .values()
                .flat_map(|parsed| &parsed.affected)
                .filter_map(|entry| entry.product.strip_prefix("cpe:").map(String::from)),
        )
        .collect();
    let names_path = args.state.join("cpe-names.json.gz");
    let mut names: translate::Names = read_gzip_json(&names_path)?;
    if !args.no_nvd {
        translate::update(&client, &cache, &mut names, &vendor_products, args.offline).await?;
        write_gzip_json(&names_path, &names)?;
    }
    Ok(Gathered {
        kev,
        epss,
        microsoft,
        nvd,
        linux,
        linux_releases,
        index,
        extra,
        vendor_products,
        names,
    })
}

/// Affected versions of a Linux channel's packages, from `Gathered::linux`.
type LinuxEntries<'a> = Vec<(&'a (String, String), &'a Vec<feed::Span>)>;

/// What one channel's records are made from. A channel's records are made
/// only when it is published and dropped right after: the Linux channels
/// repeat their CVE records, and all of them at once outgrow the runner.
enum Plan<'a> {
    Main {
        affected: Entries,
        listed: Vec<feed::Product>,
        optional: Vec<feed::Product>,
    },
    Linux(LinuxEntries<'a>),
}

impl Plan<'_> {
    /// Every record of the channel's next version.
    fn records(self, sources: &CveSources<'_>) -> BTreeMap<String, Record> {
        match self {
            Plan::Main {
                affected,
                listed,
                optional,
            } => channel_records(sources, affected, listed, optional, false),
            Plan::Linux(entries) => {
                let (affected, products) = linux_entries(&entries);
                channel_records(sources, affected, Vec::new(), products, true)
            }
        }
    }
}

impl<'a> CveSources<'a> {
    fn of(gathered: &'a Gathered) -> Self {
        CveSources {
            index: &gathered.index,
            extra: &gathered.extra,
            kev: &gathered.kev,
            epss: &gathered.epss,
            nvd: &gathered.nvd,
        }
    }
}

/// Every channel of the next version: "main" and, unless skipped, the
/// Linux channels, which servers read for the releases they manage.
fn assemble<'a>(
    catalog: &catalog::Catalog,
    gathered: &'a Gathered,
    with_linux: bool,
    now: DateTime<Utc>,
) -> BTreeMap<String, Plan<'a>> {
    let inferred = translate::products(catalog, &gathered.names, &gathered.vendor_products);
    let inferred_keys = inferred.iter().map(|product| product.key.clone()).collect();
    let (mut main, windows) = curated_affected(&gathered.index, &gathered.microsoft);
    add_inferred_cna(&mut main, &gathered.index, &inferred_keys);
    add_nvd(&mut main, catalog, &gathered.nvd, &inferred_keys);
    let published = |cve: &str| {
        let parsed = gathered.index.records.get(cve);
        parsed.or_else(|| gathered.extra.get(cve))?.record.published
    };
    let esr: HashSet<&str> = catalog
        .products
        .iter()
        .filter(|entry| entry.esr_lines)
        .map(|entry| entry.key.as_str())
        .collect();
    let relieved = esr::apply(main.values_mut(), &esr, &published);
    eprintln!("Extended support lines: {relieved} entries name no fix for a supported line");
    for (product, cves) in drop_stale(&mut main, &published, now) {
        eprintln!(
            "warning: {product}: dropped {} old CVEs that affect its newest release: {}{}",
            cves.len(),
            cves.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
            if cves.len() > 5 { ", ..." } else { "" }
        );
    }
    let listed = catalog
        .products
        .iter()
        .map(catalog::Entry::product)
        .collect();
    let mut optional = windows;
    optional.extend(inferred);
    let mut channels = BTreeMap::new();
    channels.insert(
        feed::MAIN_CHANNEL.to_string(),
        Plan::Main {
            affected: main,
            listed,
            optional,
        },
    );
    if with_linux {
        let mut linux = linux_plans(&gathered.linux, &gathered.linux_releases);
        // Older servers read the legacy channels even when they are empty.
        for channel in feed::LEGACY_LINUX_CHANNELS {
            linux.entry(channel.to_string()).or_default();
        }
        channels.extend(
            linux
                .into_iter()
                .map(|(channel, entries)| (channel, Plan::Linux(entries))),
        );
    }
    channels
}

/// Linux entries of the active releases per channel: each release's own
/// and its distribution's legacy channel.
fn linux_plans<'a>(
    linux: &'a BTreeMap<(String, String), Vec<feed::Span>>,
    releases: &BTreeSet<(String, String)>,
) -> BTreeMap<String, LinuxEntries<'a>> {
    let mut channels: BTreeMap<String, LinuxEntries<'a>> = BTreeMap::new();
    for (key, spans) in linux {
        let product = &key.1;
        let Some((distro, release)) = osv::release_of(product) else {
            continue;
        };
        if !releases.contains(&(distro.to_string(), release.to_string())) {
            continue;
        }
        let Some((channel, legacy)) = linux_channels(product) else {
            continue;
        };
        for channel in [channel, legacy.to_string()] {
            channels.entry(channel).or_default().push((key, spans));
        }
    }
    channels
}

/// A Linux channel's affected entries and the products they refer to.
fn linux_entries(
    entries: &[(&(String, String), &Vec<feed::Span>)],
) -> (Entries, Vec<feed::Product>) {
    let affected: Entries = entries
        .iter()
        .map(|((cve, product), spans)| {
            let entry = Affected {
                cve: cve.clone(),
                product: product.clone(),
                fixed: cvelist::fixed_text(spans),
                scheme: osv::scheme(product),
                spans: spans.to_vec(),
                default_affected: false,
                fix_url: None,
            };
            ((cve.clone(), product.clone()), entry)
        })
        .collect();
    let mut keys: Vec<&String> = affected.keys().map(|(_, product)| product).collect();
    keys.sort();
    keys.dedup();
    let products = keys
        .into_iter()
        .filter_map(|key| osv::feed_product(key))
        .collect();
    (affected, products)
}

/// Releases the workflow must keep: those holding the listed snapshots and
/// deltas, this one, and the previous one for servers reading its manifests.
fn keep_tags(state: &FeedState, tag: &str, prefix: &str, release: u64) -> Vec<String> {
    let mut keep: Vec<String> = state
        .channels
        .values()
        .flat_map(|channel| {
            channel
                .snapshot
                .iter()
                .map(|snapshot| snapshot.path.clone())
                .chain(channel.deltas.iter().map(|delta| delta.file.path.clone()))
                .collect::<Vec<_>>()
        })
        .filter_map(|path| release_of(&path).map(String::from))
        .chain([tag.to_string()])
        .chain((release > 1).then(|| format!("{prefix}{}", release - 1)))
        .collect();
    keep.sort_by_key(|tag| {
        (
            tag.strip_prefix(prefix)
                .and_then(|number| number.parse::<u64>().ok()),
            tag.clone(),
        )
    });
    keep.dedup();
    keep
}

async fn build(args: BuildArgs) -> Result<()> {
    let key = load_private_key(&args.key)?;
    if feed::parse_public_key(EMBEDDED_PUBLIC_KEY).ok() != Some(RsaPublicKey::from(&key)) {
        eprintln!("warning: the signing key does not match the key embedded in Remotto Server");
    }
    let catalog_bytes = std::fs::read(&args.catalog)
        .with_context(|| format!("Cannot read {}", args.catalog.display()))?;
    let catalog = catalog::Catalog::load(&args.catalog)?;
    let mut parsed_with = catalog_bytes;
    parsed_with.extend_from_slice(format!("\nparser revision {PARSER_REVISION}\n").as_bytes());
    let catalog_sha256 = feed::sha256_hex(&parsed_with);
    std::fs::create_dir_all(&args.state)?;
    // The workflow publishes a release only when this run writes release.env.
    for marker in ["release.env", "keep-tags.txt"] {
        let _ = std::fs::remove_file(args.out.join(marker));
    }
    let state_path = args.state.join("feed.json");
    let mut state: FeedState = match std::fs::read(&state_path) {
        Ok(bytes) => serde_json::from_slice(&bytes).context("Invalid feed state")?,
        Err(_) => FeedState::default(),
    };
    let full = state.catalog_sha256.as_deref() != Some(catalog_sha256.as_str());

    let gathered = gather(&args, &catalog, full).await?;
    let channels = assemble(&catalog, &gathered, !args.no_linux, Utc::now());
    if !args.no_linux {
        // A release no longer published leaves the latest release: servers
        // then find no manifest for it and report the release as uncovered.
        let ended: Vec<String> = state
            .channels
            .keys()
            .filter(|name| name.starts_with("linux-") && !channels.contains_key(*name))
            .cloned()
            .collect();
        for name in ended {
            println!("{name} is no longer published");
            state.channels.remove(&name);
            let layout = Layout {
                channel: &name,
                release: args.release_tag_prefix.is_some(),
            };
            let _ = std::fs::remove_file(args.state.join(layout.published()));
            let _ = std::fs::remove_file(args.state.join("manifests").join(layout.manifest()));
        }
    }

    let release = state.release.or(state.version).unwrap_or(0) + 1;
    let named_cves = named_cves(&gathered.linux);
    let run = Run {
        key: &key,
        out: &args.out,
        state: &args.state,
        release_tag: args
            .release_tag_prefix
            .as_ref()
            .map(|prefix| format!("{prefix}{release}")),
        generated_at: Utc::now(),
        new_lineage: args.new_lineage,
        keep_deltas: args.keep_deltas,
        allow_shrink: args.allow_shrink,
        named_cves: &named_cves,
    };
    let sources = CveSources::of(&gathered);
    let mut changed = false;
    let mut published = BTreeSet::new();
    for (name, plan) in channels {
        let layout = Layout {
            channel: &name,
            release: run.release_tag.is_some(),
        };
        let channel = state.channels.entry(name.clone()).or_default();
        if run.publish(&layout, channel, plan.records(&sources))? {
            changed = true;
            published.insert(name);
        }
    }
    state.catalog_sha256 = Some(catalog_sha256);
    if !changed {
        write_atomic(&state_path, &serde_json::to_vec_pretty(&state)?)?;
        println!("No changes since release {}", release - 1);
        return Ok(());
    }
    if let (Some(tag), Some(prefix)) = (&run.release_tag, &args.release_tag_prefix) {
        // Every release carries every manifest, since servers read them from
        // the latest release; unchanged ones, and the Linux ones when this
        // run skips Linux, are copied as published.
        for name in state
            .channels
            .keys()
            .filter(|name| !published.contains(*name))
        {
            let layout = Layout {
                channel: name,
                release: true,
            };
            let saved = run.saved_manifest(&layout);
            std::fs::copy(&saved, run.out.join(layout.manifest()))
                .with_context(|| format!("Cannot copy {}", saved.display()))?;
        }
        let keep = keep_tags(&state, tag, prefix, release);
        write_atomic(
            &args.out.join("keep-tags.txt"),
            format!("{}\n", keep.join("\n")).as_bytes(),
        )?;
        write_atomic(
            &args.out.join("release.env"),
            format!("TAG={tag}\nVERSION={release}\n").as_bytes(),
        )?;
    }
    state.release = Some(release);
    write_atomic(&state_path, &serde_json::to_vec_pretty(&state)?)?;
    Ok(())
}

fn keygen(private_path: &Path, public_path: &Path) -> Result<()> {
    if private_path.exists() {
        bail!("{} already exists", private_path.display());
    }
    let key = RsaPrivateKey::new(&mut rand::thread_rng(), KEY_BITS)?;
    let private = key.to_pkcs8_pem(LineEnding::LF)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(private_path)
        .with_context(|| format!("Cannot create {}", private_path.display()))?
        .write_all(private.as_bytes())?;
    std::fs::write(
        public_path,
        RsaPublicKey::from(&key).to_public_key_pem(LineEnding::LF)?,
    )?;
    println!(
        "Wrote {} and {}. Replace crates/server/vuln_feed_public_key.pem with the public key.",
        private_path.display(),
        public_path.display()
    );
    Ok(())
}

fn verify(path: &Path, public_key: Option<&Path>) -> Result<()> {
    let pem = match public_key {
        Some(path) => std::fs::read_to_string(path)?,
        None => EMBEDDED_PUBLIC_KEY.to_string(),
    };
    let key = feed::parse_public_key(&pem).map_err(|error| anyhow::anyhow!(error.0))?;
    let bytes = std::fs::read(path).with_context(|| format!("Cannot read {}", path.display()))?;
    if let Ok(manifest) = feed::open_manifest(&key, &bytes) {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        return Ok(());
    }
    let (header, body) = feed::open_data(&key, &bytes).map_err(|error| anyhow::anyhow!(error.0))?;
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for op in feed::decode_ops(body) {
        let label = match op.map_err(|error| anyhow::anyhow!(error.0))? {
            Op::Put { record } => format!("put {:?}", record.kind()),
            Op::Delete { kind, .. } => format!("delete {kind:?}"),
        };
        *counts.entry(label).or_default() += 1;
    }
    println!("{}", serde_json::to_string_pretty(&header)?);
    for (label, count) in counts {
        println!("{label}: {count}");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen {
            private_key,
            public_key,
        } => keygen(&private_key, &public_key),
        Command::Build(args) => build(args).await,
        Command::Verify { file, public_key } => verify(&file, public_key.as_deref()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use feed::{CveRecord, Product};

    fn cve(id: &str) -> Record {
        Record::Cve(CveRecord {
            id: id.into(),
            published: None,
            modified: None,
            title: None,
            description: String::new(),
            scores: vec![],
            epss: None,
            kev: None,
            ssvc: None,
            references: vec![],
        })
    }

    #[test]
    fn deltas_put_changes_and_delete_vanished_records() {
        let mut records = BTreeMap::new();
        records.insert("cve:CVE-1".to_string(), cve("CVE-1"));
        records.insert("cve:CVE-2".to_string(), cve("CVE-2"));
        records.insert(
            "product:p".to_string(),
            Record::Product(Product {
                key: "p".into(),
                name: "P".into(),
                matchers: vec![feed::Matcher::Macos],
                confidence: feed::Confidence::Curated,
            }),
        );
        let current = Published(
            records
                .iter()
                .map(|(k, r)| (k.clone(), Published::digest(r).unwrap()))
                .collect(),
        );
        let mut previous = Published(current.0.clone());
        previous.0.insert("cve:CVE-2".into(), Digest::default());
        previous
            .0
            .insert("affected:CVE-0|p".into(), Digest::default());
        let ops = delta_ops(&previous, &current, &records);
        assert_eq!(ops.len(), 2);
        assert!(matches!(&ops[0], Op::Put { record: Record::Cve(c) } if c.id == "CVE-2"));
        assert!(
            matches!(&ops[1], Op::Delete { kind: RecordKind::Affected, id } if id == "CVE-0|p")
        );
        assert!(delta_ops(&current, &current, &records).is_empty());

        // Snapshots list products before the records that refer to them,
        // written as puts of each record would be.
        let mut puts: Vec<Op> = records
            .values()
            .map(|record| Op::Put {
                record: record.clone(),
            })
            .collect();
        puts.sort_by_key(|op| match op {
            Op::Put { record } => order(record.kind()),
            Op::Delete { .. } => unreachable!(),
        });
        assert!(matches!(
            &puts[0],
            Op::Put {
                record: Record::Product(_)
            }
        ));
        let body = snapshot_body(&records).unwrap();
        assert_eq!(body, feed::encode_ops(&puts));
        let snapshot: Vec<Op> = feed::decode_ops(&body).map(Result::unwrap).collect();
        assert_eq!(snapshot, puts);
    }

    #[test]
    fn published_records_are_kept_as_digests_and_older_states_still_read() {
        let record = cve("CVE-1");
        let json = serde_json::to_string(&record).unwrap();
        let digest = Published::digest(&record).unwrap();
        // States of earlier builds hold each record's JSON.
        let older: Published =
            serde_json::from_value(serde_json::json!({ "cve:CVE-1": json })).unwrap();
        assert_eq!(older.0["cve:CVE-1"], digest);
        let current = Published(BTreeMap::from([("cve:CVE-1".to_string(), digest)]));
        let saved = serde_json::to_string(&current).unwrap();
        assert_eq!(
            saved,
            format!(r#"{{"cve:CVE-1":"{}"}}"#, hex::encode(digest))
        );
        assert_eq!(serde_json::from_str::<Published>(&saved).unwrap(), current);
        let records = BTreeMap::from([("cve:CVE-1".to_string(), record)]);
        assert!(delta_ops(&older, &current, &records).is_empty());
    }

    fn chrome_record(fixed: &str) -> String {
        serde_json::json!({
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2025-0001", "state": "PUBLISHED"},
            "containers": {"cna": {
                "providerMetadata": {"shortName": "Chrome"},
                "descriptions": [{"lang": "en", "value": "Bug."}],
                "affected": [{"vendor": "Google", "product": "Chrome", "versions": [
                    {"version": fixed, "status": "affected", "lessThan": fixed, "versionType": "custom"}]}]
            }}
        })
        .to_string()
    }

    #[tokio::test]
    async fn release_layout_points_manifests_into_tagged_releases() {
        let root = std::env::temp_dir().join(format!("vuln-feed-test-{}", uuid::Uuid::new_v4()));
        let record = root.join("cvelist/cves/2025/0xxx/CVE-2025-0001.json");
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("state/sources")).unwrap();
        std::fs::write(&record, chrome_record("140.0.1")).unwrap();
        std::fs::write(
            root.join("state/sources/kev.json"),
            br#"{"vulnerabilities":[{"cveID":"CVE-2025-0001","dateAdded":"2025-01-02"}]}"#,
        )
        .unwrap();
        let mut epss = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        epss.write_all(b"cve,epss,percentile\nCVE-2025-0001,0.5,0.9\n")
            .unwrap();
        std::fs::write(
            root.join("state/sources/epss.csv.gz"),
            epss.finish().unwrap(),
        )
        .unwrap();
        let key = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
        std::fs::write(
            root.join("key.pem"),
            key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        // State of the single feed published before channels: release
        // numbers continue after its version, so tags stay unique.
        std::fs::write(
            root.join("state/feed.json"),
            br#"{"feed_id": "old", "version": 7, "catalog_sha256": null}"#,
        )
        .unwrap();
        let args = || BuildArgs {
            cvelist: root.join("cvelist"),
            pull: false,
            catalog: Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml"),
            state: root.join("state"),
            out: root.join("out"),
            key: root.join("key.pem"),
            msrc: false,
            no_nvd: true,
            no_linux: true,
            msrc_months: 24,
            offline: true,
            keep_deltas: 240,
            new_lineage: false,
            allow_shrink: false,
            release_tag_prefix: Some("feed-".into()),
        };

        build(args()).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("out/release.env")).unwrap(),
            "TAG=feed-8\nVERSION=8\n"
        );
        // Only channel files are published.
        assert!(!root.join("out/manifest.rvf").exists());
        // Nothing changed: no release.
        build(args()).await.unwrap();
        assert!(!root.join("out/release.env").exists());

        std::fs::write(&record, chrome_record("141.0.1")).unwrap();
        build(args()).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("out/release.env")).unwrap(),
            "TAG=feed-9\nVERSION=9\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("out/keep-tags.txt")).unwrap(),
            "feed-8\nfeed-9\n"
        );
        let public = RsaPublicKey::from(&key);
        let manifest = feed::open_manifest(
            &public,
            &std::fs::read(root.join("out/manifest-v2-main.rvf")).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest.version, 2);
        assert_eq!(
            manifest.snapshot.path,
            "../../download/feed-9/snapshot-v2-main.rvf"
        );
        assert_eq!(manifest.deltas.len(), 1);
        assert_eq!(
            manifest.deltas[0].file.path,
            "../../download/feed-9/delta-v2-main-1-2.rvf"
        );
        let delta = std::fs::read(root.join("out/delta-v2-main-1-2.rvf")).unwrap();
        assert_eq!(feed::sha256_hex(&delta), manifest.deltas[0].file.sha256);
        let (header, body) = feed::open_data(&public, &delta).unwrap();
        assert_eq!((header.base_version, header.version), (Some(1), 2));
        assert_eq!(header.channel, "main");
        assert_eq!(feed::decode_ops(body).count(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn entry(
        cve: &str,
        product: &str,
        spans: serde_json::Value,
        default_affected: bool,
    ) -> Affected {
        Affected {
            cve: cve.into(),
            product: product.into(),
            spans: serde_json::from_value(spans).unwrap(),
            default_affected,
            fixed: None,
            fix_url: None,
            scheme: feed::VersionScheme::Generic,
        }
    }

    #[test]
    fn old_cves_do_not_stay_on_the_newest_release_of_a_curated_product() {
        let day = |date: &str| {
            DateTime::parse_from_rfc3339(&format!("{date}T00:00:00Z"))
                .unwrap()
                .with_timezone(&Utc)
        };
        let now = day("2026-12-01");
        let dates: HashMap<&str, DateTime<Utc>> = [
            ("CVE-2026-1", day("2026-10-01")),
            ("CVE-2026-2", day("2026-11-01")),
            ("CVE-2021-1", day("2021-05-01")),
            ("CVE-2021-2", day("2021-05-01")),
            ("CVE-2021-3", day("2021-05-01")),
            ("CVE-2021-4", day("2021-05-01")),
            ("CVE-2025-1", day("2025-06-01")),
            ("CVE-2012-1", day("2012-09-15")),
        ]
        .into();
        let below = |end: &str| serde_json::json!([{"affected": true, "end": end}]);
        let mut affected: Entries = [
            // This year's fixes tell the newest release: 27.2.
            entry("CVE-2026-1", "macos", below("27.1"), false),
            entry("CVE-2026-2", "macos", below("27.2"), false),
            // Fixed years ago; still affects an old release.
            entry("CVE-2021-1", "macos", below("11.3"), false),
            // A year read as a version, a range without an end and a default
            // status without a fixed release: all still affect 27.2.
            entry("CVE-2021-2", "macos", below("2021"), false),
            entry(
                "CVE-2021-3",
                "macos",
                serde_json::json!([{"affected": true, "start": "10.15"}]),
                false,
            ),
            entry("CVE-2021-4", "macos", serde_json::json!([]), true),
            // Not old enough to tell: it may still be unfixed.
            entry("CVE-2025-1", "macos", serde_json::json!([]), true),
            // A product without a recent CVE has no known newest release.
            entry("CVE-2021-2", "putty", below("2021"), false),
            // Inferred products are not checked.
            entry("CVE-2026-1", "cpe:acme:tool", below("3.0"), false),
            entry("CVE-2012-1", "cpe:acme:tool", serde_json::json!([]), true),
        ]
        .into_iter()
        .map(|entry| ((entry.cve.clone(), entry.product.clone()), entry))
        .collect();
        let removed = drop_stale(&mut affected, &|cve| dates.get(cve).copied(), now);
        assert_eq!(
            removed,
            BTreeMap::from([(
                "macos".to_string(),
                vec![
                    "CVE-2021-2".to_string(),
                    "CVE-2021-3".to_string(),
                    "CVE-2021-4".to_string()
                ]
            )])
        );
        assert_eq!(affected.len(), 7);
        assert!(affected.contains_key(&("CVE-2021-1".into(), "macos".into())));
        assert!(affected.contains_key(&("CVE-2021-2".into(), "putty".into())));
    }

    #[test]
    fn nvd_ranges_widen_entries_that_leave_versions_out() {
        let catalog =
            catalog::Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml"))
                .unwrap();
        let spans = |value: serde_json::Value| -> Vec<feed::Span> {
            serde_json::from_value(value).unwrap()
        };
        let point = |version: &str| serde_json::json!({"affected": true, "start": version, "end": version, "end_inclusive": true});
        let mut index = nvd::Index::default();
        let mut nvd_record = |cve: &str, product: &str, value: serde_json::Value| {
            index
                .records
                .entry(cve.to_string())
                .or_default()
                .products
                .insert(product.to_string(), spans(value));
        };
        // WinRAR: the CNA names the tested version, NVD the range.
        nvd_record(
            "CVE-1",
            "rarlab:winrar",
            serde_json::json!([{"affected": true, "end": "7.12"}]),
        );
        // Adobe Reader: the CNA bounds the classic track, NVD the continuous.
        nvd_record(
            "CVE-2",
            "adobe:acrobat_reader_dc",
            serde_json::json!([{"affected": true, "start": "15.007.20033", "end": "23.006.20320"}]),
        );
        // Chrome: the vendor's range stays, whatever NVD says.
        nvd_record(
            "CVE-3",
            "google:chrome",
            serde_json::json!([{"affected": true, "start": "100.0", "end": "150.0"}]),
        );
        // Java: Oracle's notation is not compared with NVD's.
        nvd_record(
            "CVE-4",
            "oracle:jre",
            serde_json::json!([{"affected": true, "end": "30.0"}]),
        );
        // Git: two CPE names of one product, each with a range of its own,
        // on a tested version (CVE-5) and with no vendor entry (CVE-6).
        for cve in ["CVE-5", "CVE-6"] {
            nvd_record(
                cve,
                "git:git",
                serde_json::json!([{"affected": true, "end": "2.45.1"}]),
            );
            nvd_record(
                cve,
                "gitforwindows:git",
                serde_json::json!([{"affected": true, "start": "2.46.0", "end": "2.46.1"}]),
            );
        }
        let mut affected = Entries::new();
        for known in [
            entry("CVE-5", "git", serde_json::json!([point("2.45.0")]), false),
            entry("CVE-1", "winrar", serde_json::json!([point("7.11")]), false),
            entry(
                "CVE-2",
                "adobe-acrobat-reader",
                serde_json::json!([{"affected": true, "end": "20.005.30514", "end_inclusive": true}]),
                false,
            ),
            entry(
                "CVE-3",
                "google-chrome",
                serde_json::json!([{"affected": true, "end": "140.0.7339.185"}]),
                false,
            ),
            entry(
                "CVE-4",
                "oracle-java-se",
                serde_json::json!([point("27")]),
                false,
            ),
        ] {
            affected.insert((known.cve.clone(), known.product.clone()), known);
        }
        add_nvd(&mut affected, &catalog, &index, &HashSet::new());
        let of = |cve: &str, product: &str| &affected[&(cve.to_string(), product.to_string())];
        let winrar = of("CVE-1", "winrar");
        assert_eq!(winrar.affects("7.00"), Some(true));
        assert_eq!(winrar.affects("7.11"), Some(true));
        assert_eq!(winrar.affects("7.12"), Some(false));
        assert_eq!(winrar.fixed.as_deref(), Some("7.12"));
        let reader = of("CVE-2", "adobe-acrobat-reader");
        assert_eq!(reader.affects("23.003.20244"), Some(true));
        assert_eq!(reader.affects("23.006.20320"), Some(false));
        assert_eq!(reader.affects("20.005.30514"), Some(true));
        assert_eq!(reader.affects("26.001.21529"), Some(false));
        assert_eq!(reader.spans.len(), 2, "{:?}", reader.spans);
        let chrome = of("CVE-3", "google-chrome");
        assert_eq!(chrome.affects("141.0"), Some(false));
        assert_eq!(chrome.spans.len(), 1);
        assert_eq!(of("CVE-4", "oracle-java-se").spans.len(), 1);
        for cve in ["CVE-5", "CVE-6"] {
            let git = of(cve, "git");
            assert_eq!(git.affects("2.44.0"), Some(true), "{cve}");
            assert_eq!(git.affects("2.45.1"), Some(false), "{cve}");
            assert_eq!(git.affects("2.46.0"), Some(true), "{cve}");
            assert_eq!(git.affects("2.46.1"), Some(false), "{cve}");
        }
    }

    #[test]
    fn nvd_spans_without_a_version_are_left_out() {
        let catalog =
            catalog::Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml"))
                .unwrap();
        let spans = |value: serde_json::Value| -> Vec<feed::Span> {
            serde_json::from_value(value).unwrap()
        };
        // As an index written by an earlier version holds them.
        let mut index = nvd::Index::default();
        index.records.insert(
            "CVE-2012-4929".into(),
            nvd::NvdRecord {
                products: BTreeMap::from([
                    ("google:chrome".to_string(), spans(serde_json::json!([{"affected": true}]))),
                    (
                        "acme:tool".to_string(),
                        spans(serde_json::json!([{"affected": true}, {"affected": true, "end": "2.0"}])),
                    ),
                    (
                        "adobe:acrobat_reader_dc".to_string(),
                        spans(serde_json::json!([{"affected": true, "end": "2020.013.20074"}])),
                    ),
                ]),
                ..Default::default()
            },
        );
        let mut affected = Entries::new();
        let inferred = HashSet::from(["cpe:acme:tool".to_string()]);
        add_nvd(
            &mut affected,
            &catalog,
            &index,
            &inferred.into_iter().collect(),
        );
        let products: Vec<&str> = affected
            .keys()
            .map(|(_, product)| product.as_str())
            .collect();
        assert_eq!(products, vec!["adobe-acrobat-reader", "cpe:acme:tool"]);
        let tool = &affected[&("CVE-2012-4929".to_string(), "cpe:acme:tool".to_string())];
        assert_eq!(tool.affects("1.9"), Some(true));
        assert_eq!(tool.affects("2.0"), Some(false));
        let reader = &affected[&(
            "CVE-2012-4929".to_string(),
            "adobe-acrobat-reader".to_string(),
        )];
        assert_eq!(reader.affects("20.013.20064"), Some(true));
        assert_eq!(reader.affects("26.003.20112"), Some(false));
    }

    fn nvd_feed(modified: &str, keepass_fixed: &str) -> Vec<u8> {
        let feed = serde_json::json!({"vulnerabilities": [{"cve": {
            "id": "CVE-2025-0002", "lastModified": modified, "vulnStatus": "Analyzed",
            "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": true, "criteria": "cpe:2.3:a:keepass:keepass:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": keepass_fixed}]}]}]
        }}]});
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(feed.to_string().as_bytes()).unwrap();
        gzip.finish().unwrap()
    }

    fn records_of(public: &RsaPublicKey, file: &[u8]) -> Vec<Record> {
        let (_, body) = feed::open_data(public, file).unwrap();
        feed::decode_ops(body)
            .filter_map(|op| match op.unwrap() {
                Op::Put { record } => Some(record),
                Op::Delete { .. } => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn unchanged_channels_are_republished_as_they_were() {
        let root = std::env::temp_dir().join(format!("vuln-feed-test-{}", uuid::Uuid::new_v4()));
        let cves = root.join("cvelist/cves/2025/0xxx");
        std::fs::create_dir_all(&cves).unwrap();
        std::fs::create_dir_all(root.join("state/sources/nvd")).unwrap();
        std::fs::write(cves.join("CVE-2025-0001.json"), chrome_record("140.0.1")).unwrap();
        // The CNA names KeePass without comparable versions; NVD has a range.
        std::fs::write(
            cves.join("CVE-2025-0002.json"),
            serde_json::json!({
                "cveMetadata": {"cveId": "CVE-2025-0002", "state": "PUBLISHED"},
                "containers": {"cna": {
                    "descriptions": [{"lang": "en", "value": "KeePass bug."}],
                    "affected": [{"vendor": "n/a", "product": "n/a", "versions": [{"version": "n/a", "status": "affected"}]}]
                }}
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            root.join("state/sources/kev.json"),
            br#"{"vulnerabilities":[{"cveID":"CVE-2025-0001","dateAdded":"2025-01-02"}]}"#,
        )
        .unwrap();
        let mut epss = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        epss.write_all(b"cve,epss\nCVE-2025-0001,0.5\n").unwrap();
        std::fs::write(
            root.join("state/sources/epss.csv.gz"),
            epss.finish().unwrap(),
        )
        .unwrap();
        // A recent update: only the modified feed is read.
        write_gzip_json(
            &root.join("state/nvd-index.json.gz"),
            &nvd::Index {
                updated_at: Some(Utc::now()),
                records: BTreeMap::new(),
            },
        )
        .unwrap();
        let modified = root.join("state/sources/nvd/modified.json.gz");
        std::fs::write(&modified, nvd_feed("2025-01-01T00:00:00.000", "2.57")).unwrap();
        // Distribution data: a recent Debian 12 advisory and an old one of
        // the ended Debian 10, other archives empty.
        let osv = root.join("state/sources/osv");
        std::fs::create_dir_all(&osv).unwrap();
        let write_osv = |debian_12_published: &str| {
            for source in osv::SOURCES {
                let slug = source.directory.to_ascii_lowercase().replace(' ', "-");
                let mut zip = zip::ZipWriter::new(
                    std::fs::File::create(osv.join(format!("{slug}.zip"))).unwrap(),
                );
                if source.directory == "Debian" {
                    for (id, release, published) in [
                        ("DEBIAN-CVE-2025-0003", "12", debian_12_published),
                        ("DEBIAN-CVE-2020-0001", "10", "2020-01-01T00:00:00Z"),
                    ] {
                        zip.start_file(
                            format!("{id}.json"),
                            zip::write::SimpleFileOptions::default(),
                        )
                        .unwrap();
                        zip.write_all(
                            serde_json::json!({
                                "id": id, "modified": "2025-01-01T00:00:00Z", "published": published,
                                "upstream": [id.strip_prefix("DEBIAN-").unwrap()],
                                "affected": [{"package": {"name": "openssh", "ecosystem": format!("Debian:{release}")},
                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}]}]}]
                            })
                            .to_string()
                            .as_bytes(),
                        )
                        .unwrap();
                    }
                }
                zip.finish().unwrap();
            }
        };
        write_osv(&Utc::now().to_rfc3339());
        let key = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
        std::fs::write(
            root.join("key.pem"),
            key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let args = || BuildArgs {
            cvelist: root.join("cvelist"),
            pull: false,
            catalog: Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml"),
            state: root.join("state"),
            out: root.join("out"),
            key: root.join("key.pem"),
            msrc: false,
            no_nvd: false,
            no_linux: false,
            msrc_months: 24,
            offline: true,
            keep_deltas: 240,
            new_lineage: false,
            allow_shrink: false,
            release_tag_prefix: Some("feed-".into()),
        };
        let public = RsaPublicKey::from(&key);

        build(args()).await.unwrap();
        let debian_manifest = std::fs::read(root.join("out/manifest-v2-linux-debian.rvf")).unwrap();
        // Debian 12 has its own channel and stays in the legacy one; the
        // ended Debian 10 is in neither.
        for channel in ["linux-debian-12", "linux-debian"] {
            let debian = records_of(
                &public,
                &std::fs::read(root.join(format!("out/snapshot-v2-{channel}.rvf"))).unwrap(),
            );
            assert!(debian.iter().any(|record| matches!(record,
                Record::Affected(entry) if entry.product == "deb:debian:12:openssh"
                    && entry.affects("1:9.2p1-2+deb12u2") == Some(true))));
            assert!(!debian.iter().any(|record| matches!(record,
                Record::Affected(entry) if entry.product.starts_with("deb:debian:10:"))));
        }
        assert!(!root.join("out/manifest-v2-linux-debian-10.rvf").exists());
        // Legacy channels are published even without data.
        assert!(root.join("out/manifest-v2-linux-ubuntu.rvf").exists());
        let main = records_of(
            &public,
            &std::fs::read(root.join("out/snapshot-v2-main.rvf")).unwrap(),
        );
        let keepass = main
            .iter()
            .find_map(|record| match record {
                Record::Product(product) if product.key == "cpe:keepass:keepass" => {
                    Some(product.clone())
                }
                _ => None,
            })
            .expect("inferred KeePass product");
        assert_eq!(keepass.confidence, feed::Confidence::Inferred);
        assert!(main.iter().any(|record| matches!(record,
            Record::Affected(entry) if entry.product == "cpe:keepass:keepass"
                && entry.affects("2.56") == Some(true))));

        // Each run starts from an empty output directory, as in the workflow.
        std::fs::remove_dir_all(root.join("out")).unwrap();
        std::fs::write(&modified, nvd_feed("2025-02-01T00:00:00.000", "2.58")).unwrap();
        build(args()).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("out/release.env")).unwrap(),
            "TAG=feed-2\nVERSION=2\n"
        );
        // Debian did not change: its manifest is republished as is and its
        // snapshot stays in release 1.
        assert_eq!(
            std::fs::read(root.join("out/manifest-v2-linux-debian.rvf")).unwrap(),
            debian_manifest
        );
        assert!(!root.join("out/snapshot-v2-linux-debian.rvf").exists());
        assert_eq!(
            std::fs::read_to_string(root.join("out/keep-tags.txt")).unwrap(),
            "feed-1\nfeed-2\n"
        );
        let manifest = feed::open_manifest(
            &public,
            &std::fs::read(root.join("out/manifest-v2-main.rvf")).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest.version, 2);
        assert_eq!(
            manifest.deltas[0].file.path,
            "../../download/feed-2/delta-v2-main-1-2.rvf"
        );
        let delta = records_of(
            &public,
            &std::fs::read(root.join("out/delta-v2-main-1-2.rvf")).unwrap(),
        );
        assert_eq!(delta.len(), 1);
        assert!(root.join("out/manifest-v2-linux-debian-12.rvf").exists());

        // A year without Debian 12 advisories ends its channel: the next
        // release no longer carries its manifest, and the state forgets it.
        std::fs::remove_dir_all(root.join("out")).unwrap();
        write_osv("2025-01-01T00:00:00Z");
        build(args()).await.unwrap();
        assert!(!root.join("out/manifest-v2-linux-debian-12.rvf").exists());
        assert!(root.join("out/manifest-v2-linux-debian.rvf").exists());
        let state: FeedState =
            serde_json::from_slice(&std::fs::read(root.join("state/feed.json")).unwrap()).unwrap();
        assert!(!state.channels.contains_key("linux-debian-12"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn record_keys_round_trip() {
        let key = record_key(RecordKind::Affected, "CVE-1|windows-client-26100");
        assert_eq!(
            parse_record_key(&key),
            Some((RecordKind::Affected, "CVE-1|windows-client-26100"))
        );
        assert_eq!(parse_record_key("bogus"), None);
    }

    /// Affected entries "CVE-<n>|<product>" for n in `numbers`.
    fn linux_records(product: &str, numbers: std::ops::Range<u32>) -> BTreeMap<String, Record> {
        numbers
            .map(|number| {
                let entry = Affected {
                    cve: format!("CVE-2026-{number}"),
                    product: product.into(),
                    spans: Vec::new(),
                    default_affected: true,
                    fixed: None,
                    fix_url: None,
                    scheme: feed::VersionScheme::Dpkg,
                };
                let id = feed::affected_id(&entry.cve, product);
                (
                    record_key(RecordKind::Affected, &id),
                    Record::Affected(entry),
                )
            })
            .collect()
    }

    fn lost(before: usize, unread: usize, gone: usize) -> Losses {
        Losses {
            before,
            unread,
            gone,
        }
    }

    fn published(records: &BTreeMap<String, Record>) -> Published {
        Published(
            records
                .iter()
                .map(|(key, record)| (key.clone(), Published::digest(record).unwrap()))
                .collect(),
        )
    }

    #[test]
    fn a_run_may_remove_a_small_share_of_the_entries_only() {
        // Ordinary runs: 512 of 721,169 (Ubuntu 24.04), 25 of 64,000 (Debian 12).
        assert!(!shrunk(721_169, 512));
        assert!(!shrunk(64_000, 25));
        assert!(!shrunk(64_000, 1_280));
        assert!(shrunk(64_000, 1_281));
        assert!(shrunk(64_000, 64_000));
        // A young release with few entries.
        assert!(!shrunk(300, 100));
        assert!(shrunk(300, 101));
        assert!(!shrunk(0, 0));

        assert_eq!(
            linux_release_of("affected:CVE-1|deb:ubuntu:20.04:curl"),
            Some("deb:ubuntu:20.04")
        );
        assert_eq!(
            linux_release_of("affected:CVE-1|rpm:rhel:9:curl"),
            Some("rpm:rhel:9")
        );
        assert_eq!(linux_release_of("affected:CVE-1|cpe:haxx:curl"), None);
        assert_eq!(linux_release_of("cve:CVE-1"), None);

        let none = BTreeSet::new();
        let mut before = linux_records("deb:ubuntu:20.04:curl", 0..400);
        before.extend(linux_records("deb:ubuntu:24.04:curl", 0..600));
        before.insert("cve:CVE-2026-1".into(), cve("CVE-2026-1"));
        let before = published(&before);
        // Entries gone from a release that is still there are lost...
        let mut after = linux_records("deb:ubuntu:20.04:curl", 0..400);
        after.extend(linux_records("deb:ubuntu:24.04:curl", 0..450));
        assert_eq!(
            lost_entries(&before, &published(&after), &none),
            lost(1000, 150, 150)
        );
        // ...those of a release that ended are not.
        let after = published(&linux_records("deb:ubuntu:24.04:curl", 0..590));
        assert_eq!(lost_entries(&before, &after, &none), lost(1000, 10, 10));
        // A channel of other products counts every entry.
        let main = published(&linux_records("google-chrome", 0..500));
        let less = published(&linux_records("google-chrome", 0..200));
        assert_eq!(lost_entries(&main, &less, &none), lost(500, 300, 300));
    }

    #[test]
    fn packages_a_release_still_has_advisories_for_were_triaged_again() {
        // Ubuntu marked a kernel flavour "not-affected" in 3,400 CVEs whose
        // advisories still name the other kernels of the release.
        let none = BTreeSet::new();
        let mut before = linux_records("deb:ubuntu:26.04:linux", 0..400);
        before.extend(linux_records("deb:ubuntu:26.04:linux-gcp-nvidia", 0..400));
        let before = published(&before);
        let after = published(&linux_records("deb:ubuntu:26.04:linux", 0..400));
        assert_eq!(lost_entries(&before, &after, &none), lost(800, 0, 400));

        // Advisories gone altogether are what a truncated download leaves.
        let after = published(&linux_records("deb:ubuntu:26.04:linux", 0..300));
        assert_eq!(lost_entries(&before, &after, &none), lost(800, 200, 500));

        // Entries of another release in the channel say nothing by
        // themselves: whether the advisory was read is in `named_cves`.
        let mut after = linux_records("deb:ubuntu:24.04:linux", 0..400);
        after.extend(linux_records("deb:ubuntu:26.04:linux", 0..1));
        assert_eq!(
            lost_entries(&before, &published(&after), &none),
            lost(800, 798, 799)
        );
    }

    fn spans_of(products: &[(&str, u32)]) -> BTreeMap<(String, String), Vec<feed::Span>> {
        products
            .iter()
            .map(|(product, number)| ((format!("CVE-2026-{number}"), product.to_string()), vec![]))
            .collect()
    }

    #[test]
    fn releases_an_advisory_no_longer_names_were_triaged_again() {
        // Ubuntu published 390 kernel CVEs as "needs-triage" in every
        // release and two days later marked the kernels of 14.04
        // "not-affected": the CVEs left that release and stayed in others.
        let before = published(&linux_records("deb:ubuntu:14.04:linux", 0..400));
        let after = published(&linux_records("deb:ubuntu:14.04:linux", 0..10));
        let elsewhere: Vec<(&str, u32)> = (0..400).map(|n| ("deb:ubuntu:24.04:linux", n)).collect();
        let linux = spans_of(&elsewhere);
        assert_eq!(
            lost_entries(&before, &after, &named_cves(&linux)),
            lost(400, 0, 390)
        );

        // Advisories gone from every release were not read.
        let linux = spans_of(&elsewhere[..300]);
        assert_eq!(
            lost_entries(&before, &after, &named_cves(&linux)),
            lost(400, 100, 390)
        );

        // Another distribution's advisory is another record.
        let debian: Vec<(&str, u32)> = (0..400).map(|n| ("deb:debian:12:linux", n)).collect();
        let linux = spans_of(&debian);
        assert_eq!(
            lost_entries(&before, &after, &named_cves(&linux)),
            lost(400, 390, 390)
        );
    }

    #[test]
    fn errata_of_another_release_do_not_vouch_for_a_lost_one() {
        // Red Hat, AlmaLinux and Rocky Linux publish an erratum per update:
        // the one for release 8 is read whether or not the one for 9 was.
        let before = published(&linux_records("rpm:rhel:9:kernel", 0..400));
        let after = published(&linux_records("rpm:rhel:9:kernel", 0..10));
        let elsewhere: Vec<(&str, u32)> = (0..400).map(|n| ("rpm:rhel:8:kernel", n)).collect();
        let linux = spans_of(&elsewhere);
        assert!(named_cves(&linux).is_empty());
        assert_eq!(
            lost_entries(&before, &after, &named_cves(&linux)),
            lost(400, 390, 390)
        );
    }

    #[test]
    fn a_channel_that_lost_many_entries_is_not_published() {
        let root = std::env::temp_dir().join(format!("vuln-feed-test-{}", uuid::Uuid::new_v4()));
        let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
        let none = BTreeSet::new();
        let run = |allow_shrink: bool| Run {
            key: &key,
            out: &root,
            state: &root,
            release_tag: None,
            generated_at: Utc::now(),
            new_lineage: false,
            keep_deltas: 10,
            allow_shrink,
            named_cves: &none,
        };
        let layout = Layout {
            channel: "linux-debian-12",
            release: false,
        };
        let records = |count: u32| linux_records("deb:debian:12:curl", 0..count);
        let mut channel = ChannelState::default();
        assert!(run(false)
            .publish(&layout, &mut channel, records(1000))
            .unwrap());
        // A few entries go away in any run.
        assert!(run(false)
            .publish(&layout, &mut channel, records(990))
            .unwrap());
        assert_eq!(channel.version, Some(2));
        // Most of them gone: a source was not read. Nothing is written.
        let state = std::fs::read(root.join(layout.published())).unwrap();
        let error = run(false)
            .publish(&layout, &mut channel, records(400))
            .unwrap_err();
        assert!(error.to_string().contains("590 of 990"), "{error}");
        assert_eq!(channel.version, Some(2));
        assert_eq!(std::fs::read(root.join(layout.published())).unwrap(), state);
        // Unless the loss is meant.
        assert!(run(true)
            .publish(&layout, &mut channel, records(400))
            .unwrap());
        assert_eq!((channel.version, channel.deltas.len()), (Some(3), 2));

        // Without the records it published, a channel cannot say what to
        // delete: it starts over from a snapshot.
        let lineage = channel.feed_id.clone();
        std::fs::remove_file(root.join(layout.published())).unwrap();
        assert!(run(false)
            .publish(&layout, &mut channel, records(400))
            .unwrap());
        assert_ne!(channel.feed_id, lineage);
        assert_eq!((channel.version, channel.deltas.len()), (Some(4), 0));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_release_may_lose_some_of_the_cves_its_distribution_still_names() {
        let root = std::env::temp_dir().join(format!("vuln-feed-test-{}", uuid::Uuid::new_v4()));
        let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
        // Every CVE stays in another release of Ubuntu.
        let elsewhere: Vec<(&str, u32)> =
            (0..2000).map(|n| ("deb:ubuntu:24.04:linux", n)).collect();
        let linux = spans_of(&elsewhere);
        let named = named_cves(&linux);
        let none = BTreeSet::new();
        let run = |named_cves, allow_shrink: bool| Run {
            key: &key,
            out: &root,
            state: &root,
            release_tag: None,
            generated_at: Utc::now(),
            new_lineage: false,
            keep_deltas: 10,
            allow_shrink,
            named_cves,
        };
        let layout = Layout {
            channel: "linux-ubuntu-14.04",
            release: false,
        };
        let records = |count: u32| linux_records("deb:ubuntu:14.04:linux", 0..count);
        let mut channel = ChannelState::default();
        assert!(run(&named, false)
            .publish(&layout, &mut channel, records(2000))
            .unwrap());
        // 6% of the entries: too many to lose with their advisories...
        let error = run(&none, false)
            .publish(&layout, &mut channel, records(1880))
            .unwrap_err();
        assert!(error.to_string().contains("120 of 2000"), "{error}");
        // ...but the advisories are there, and no longer name the release.
        assert!(run(&named, false)
            .publish(&layout, &mut channel, records(1880))
            .unwrap());
        assert_eq!(channel.version, Some(2));
        // A fifth of them: the release itself may have been read in part.
        let error = run(&named, false)
            .publish(&layout, &mut channel, records(1500))
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("380 of 1880"), "{message}");
        assert!(
            message.contains("0 of them with their advisories"),
            "{message}"
        );
        assert_eq!(channel.version, Some(2));
        assert!(run(&named, true)
            .publish(&layout, &mut channel, records(1500))
            .unwrap());
        assert_eq!(channel.version, Some(3));
        std::fs::remove_dir_all(root).unwrap();
    }
}
