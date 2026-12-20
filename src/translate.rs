//! Products inferred from CPE names, a translation dictionary from CPE names
//! to program names: each CPE "vendor:product" with affected versions becomes
//! a product whose Alias matcher recognises the program names its NVD
//! dictionary titles use, published by the CPE vendor, on the platform its
//! names are for when they agree on one. `[[override]]` entries in the
//! catalog stop, extend, restrict or promote them.
use crate::catalog::Catalog;
use crate::feed::{publisher_key, software_key, Confidence, Matcher, Platform, Product};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Read,
    path::Path,
};

pub const DICTIONARY_URL: &str = "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz";
/// The dictionary is large and changes slowly.
const DICTIONARY_REFRESH: Duration = Duration::days(7);
/// How long the cached dictionary may stand in for a download that keeps
/// failing: new products appear with the names of their CPE only meanwhile.
const DICTIONARY_FALLBACK_DAYS: i64 = 30;
/// Layout of the saved names; names saved by an older build are read again.
const NAMES_REVISION: u32 = 1;
/// Names in this share of a product's titles (or the most common one).
const NAME_SHARE: f64 = 0.2;
const MAX_NAMES: usize = 4;

/// Program names per CPE "vendor:product", from dictionary titles.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Names {
    pub fetched_at: Option<DateTime<Utc>>,
    /// vendor:product -> (display name, software keys)
    pub products: BTreeMap<String, (String, Vec<String>)>,
    /// vendor:product -> the one desktop platform its CPE names are for.
    #[serde(default)]
    pub platforms: BTreeMap<String, Platform>,
    #[serde(default)]
    pub revision: u32,
}

/// What the dictionary says about the wanted products.
#[derive(Debug, Default, PartialEq)]
pub struct Dictionary {
    pub products: BTreeMap<String, (String, Vec<String>)>,
    pub platforms: BTreeMap<String, Platform>,
}

/// Desktop platforms the CPE names of a product are for (target_sw).
#[derive(Debug, Default, Clone, Copy)]
struct Targets {
    windows: bool,
    macos: bool,
    /// Names for any platform ("*"): the product is not tied to one.
    any: bool,
}

impl Targets {
    /// Mobile systems and ecosystems (android, node.js) say nothing about
    /// the desktop program.
    fn add(&mut self, target_sw: &str) {
        if target_sw.contains("windows") {
            self.windows = true;
        } else if target_sw.contains("mac") {
            self.macos = true;
        } else if matches!(target_sw, "*" | "-" | "") {
            self.any = true;
        }
    }

    /// The platform every name agrees on, else the one the product is named
    /// after unless a name is for the other one ("Windows App" for macOS).
    fn platform(self, vendor_product: &str) -> Option<Platform> {
        match (self.windows, self.macos, self.any) {
            (true, false, false) => Some(Platform::Windows),
            (false, true, false) => Some(Platform::Macos),
            _ => named_platform(vendor_product).filter(|named| match named {
                Platform::Windows => !self.macos,
                _ => !self.windows,
            }),
        }
    }
}

/// The platform a CPE product is named after: "git_for_windows",
/// "vdi_windows_meeting_clients", "pdf_editor_for_mac", "macos_meeting_sdk".
/// Whole words only ("for_machines"), and never a bare "mac" (a MAC address).
fn named_platform(vendor_product: &str) -> Option<Platform> {
    let product = vendor_product
        .split_once(':')
        .map_or(vendor_product, |p| p.1);
    let product = unescape(product).to_ascii_lowercase();
    let words: Vec<&str> = product
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let windows = words
        .iter()
        .any(|word| matches!(*word, "windows" | "win32" | "win64"));
    let macos = words
        .iter()
        .any(|word| matches!(*word, "macos" | "osx" | "macintosh"))
        || words
            .windows(2)
            .any(|pair| matches!(pair, ["for", "mac"] | ["mac", "os"]));
    match (windows, macos) {
        (true, false) => Some(Platform::Windows),
        (false, true) => Some(Platform::Macos),
        _ => None,
    }
}

#[derive(Deserialize)]
struct Chunk {
    #[serde(default)]
    products: Vec<DictionaryItem>,
}

#[derive(Deserialize)]
struct DictionaryItem {
    cpe: DictionaryEntry,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DictionaryEntry {
    cpe_name: String,
    #[serde(default)]
    titles: Vec<Title>,
}

#[derive(Deserialize)]
struct Title {
    title: String,
    #[serde(default)]
    lang: String,
}

fn unescape(value: &str) -> String {
    value.replace('\\', "")
}

/// Platform notes of dictionary titles ("Zoom 5.0 for Windows").
const PLATFORM_SUFFIXES: &[&str] = &[
    " for windows",
    " for microsoft windows",
    " for mac os x",
    " for macos",
    " for mac",
    " for linux",
];

/// The title without a platform note; None for mobile editions.
fn desktop_title(title: &str) -> Option<String> {
    let lower = title.to_lowercase();
    if ["android", "iphone os", " ios", "ipad"]
        .iter()
        .any(|mobile| lower.contains(mobile))
    {
        return None;
    }
    let cut = PLATFORM_SUFFIXES
        .iter()
        .filter_map(|suffix| lower.find(suffix))
        .min()
        .unwrap_or(title.len());
    Some(title[..cut].trim().to_string()).filter(|title| !title.is_empty())
}

/// "Google Chrome 110.0.5481.77" -> "Google Chrome": the title without its
/// trailing words that carry digits (versions, builds).
fn display_name(title: &str) -> String {
    let mut words: Vec<&str> = title.split_whitespace().collect();
    while words.len() > 1
        && words
            .last()
            .is_some_and(|word| word.chars().any(|c| c.is_ascii_digit()))
    {
        words.pop();
    }
    words.join(" ")
}

/// Program names of a CPE product: its dictionary titles, "vendor product"
/// spelled out and, when specific enough, the product name alone.
fn names_of(vendor_product: &str, titles: &[String]) -> (String, Vec<String>) {
    let (vendor, product) = vendor_product
        .split_once(':')
        .unwrap_or(("", vendor_product));
    let spelled = |value: &str| unescape(value).replace('_', " ");
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut display: HashMap<String, String> = HashMap::new();
    for title in titles.iter().filter_map(|title| desktop_title(title)) {
        let title = title.as_str();
        let key = software_key(title);
        if key.is_empty() {
            continue;
        }
        *counts.entry(key.clone()).or_default() += 1;
        display.entry(key).or_insert_with(|| display_name(title));
    }
    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let total: usize = ranked.iter().map(|(_, count)| count).sum();
    let mut names: BTreeSet<String> = ranked
        .iter()
        .enumerate()
        .filter(|(rank, (_, count))| *rank == 0 || *count as f64 >= total as f64 * NAME_SHARE)
        .take(MAX_NAMES)
        .map(|(_, (key, _))| key.clone())
        .collect();
    names.insert(software_key(&format!(
        "{} {}",
        spelled(vendor),
        spelled(product)
    )));
    // A bare product phrase ("pdf reader" for foxit:pdf_reader) names other
    // vendors' programs too, and macOS matching has no publisher to check:
    // only when no title names the product, when it carries the vendor or
    // when it is one word ("itunes", "forticlient").
    let bare = software_key(&spelled(product));
    if titles.is_empty() || bare.contains(&software_key(&spelled(vendor))) || !bare.contains(' ') {
        names.insert(bare);
    }
    // One- or two-letter and numeric names match far too much.
    names.retain(|name| name.len() >= 3 && name.chars().any(char::is_alphabetic));
    let name = ranked
        .first()
        .and_then(|(key, _)| display.get(key).cloned())
        .unwrap_or_else(|| spelled(product));
    (name, names.into_iter().collect())
}

/// Reads dictionary titles and platforms for the wanted products from the
/// tar.gz archive of JSON chunks.
pub fn parse_dictionary(archive: &[u8], wanted: &BTreeSet<String>) -> Result<Dictionary> {
    let mut titles: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut targets: BTreeMap<String, Targets> = BTreeMap::new();
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    for entry in tar.entries().context("Invalid CPE dictionary")? {
        let mut entry = entry.context("Invalid CPE dictionary")?;
        if !entry.path()?.to_string_lossy().ends_with(".json") {
            continue;
        }
        let mut json = Vec::new();
        entry.read_to_end(&mut json)?;
        let chunk: Chunk = serde_json::from_slice(&json).context("Invalid CPE dictionary chunk")?;
        for DictionaryItem { cpe } in chunk.products {
            let Some(key) = crate::catalog::cpe_product(&cpe.cpe_name) else {
                continue;
            };
            if !cpe.cpe_name.starts_with("cpe:2.3:a:") || !wanted.contains(&key) {
                continue;
            }
            if let Some(target_sw) = crate::catalog::cpe_fields(&cpe.cpe_name)
                .as_ref()
                .and_then(|fields| fields.get(10))
            {
                targets.entry(key.clone()).or_default().add(target_sw);
            }
            if let Some(title) = cpe
                .titles
                .iter()
                .find(|title| title.lang.to_ascii_lowercase().starts_with("en"))
                .or(cpe.titles.first())
            {
                titles.entry(key).or_default().push(title.title.clone());
            }
        }
    }
    let mut dictionary = Dictionary::default();
    for key in wanted {
        let titles = titles.remove(key).unwrap_or_default();
        dictionary
            .products
            .insert(key.clone(), names_of(key, &titles));
        let targets = targets.get(key).copied().unwrap_or_default();
        if let Some(platform) = targets.platform(key) {
            dictionary.platforms.insert(key.clone(), platform);
        }
    }
    Ok(dictionary)
}

/// Refreshes names from the dictionary weekly, or when products appear that
/// the cached names do not cover.
pub async fn update(
    client: &reqwest::Client,
    cache: &Path,
    names: &mut Names,
    wanted: &BTreeSet<String>,
    offline: bool,
) -> Result<()> {
    update_from(client, DICTIONARY_URL, cache, names, wanted, offline).await
}

async fn update_from(
    client: &reqwest::Client,
    url: &str,
    cache: &Path,
    names: &mut Names,
    wanted: &BTreeSet<String>,
    offline: bool,
) -> Result<()> {
    let stale = names
        .fetched_at
        .is_none_or(|fetched| Utc::now() - fetched > DICTIONARY_REFRESH);
    let missing = wanted.iter().any(|key| !names.products.contains_key(key));
    if !stale && !missing && names.revision == NAMES_REVISION {
        return Ok(());
    }
    let path = cache.join("nvdcpe-2.0.tar.gz");
    if offline && !path.exists() {
        eprintln!("warning: no cached CPE dictionary; inferred names come from CPE names only");
        names.products = wanted
            .iter()
            .map(|key| (key.clone(), names_of(key, &[])))
            .collect();
        names.platforms = wanted
            .iter()
            .filter_map(|key| Some((key.clone(), named_platform(key)?)))
            .collect();
        return Ok(());
    }
    let (archive, current) = if stale || !path.exists() {
        let max_age = Duration::days(DICTIONARY_FALLBACK_DAYS);
        crate::sources::cached_within(client, url, &path, offline, max_age).await?
    } else {
        (std::fs::read(&path)?, false)
    };
    let dictionary = parse_dictionary(&archive, wanted)?;
    names.products = dictionary.products;
    names.platforms = dictionary.platforms;
    names.revision = NAMES_REVISION;
    // A copy that stood in for a failed download is tried again next time.
    if current {
        names.fetched_at = Some(Utc::now());
    }
    Ok(())
}

/// Inferred products for CPE "vendor:product" names that no curated product
/// claims, with their overrides applied. A program name an override adds
/// names that product only: other products lose it from their dictionary
/// names, so a "Docker" app (Docker Desktop on macOS) is not also taken for
/// the Docker Engine, whose versions are numbered differently. A product
/// matches on the platforms its override lists, else on the one platform
/// its CPE names are for, else on Windows and macOS.
pub fn products(catalog: &Catalog, names: &Names, wanted: &BTreeSet<String>) -> Vec<Product> {
    let mut claimed: HashMap<String, Vec<&str>> = HashMap::new();
    for adjustment in catalog
        .overrides
        .iter()
        .filter(|adjustment| !adjustment.disabled)
    {
        for name in &adjustment.names {
            claimed
                .entry(software_key(name))
                .or_default()
                .push(&adjustment.cpe);
        }
    }
    let mut products = Vec::new();
    for vendor_product in wanted {
        if catalog.curated_cpe(vendor_product).is_some() {
            continue;
        }
        let adjustment = catalog.override_for(vendor_product);
        if adjustment.is_some_and(|adjustment| adjustment.disabled) {
            continue;
        }
        let (name, mut aliases) = names
            .products
            .get(vendor_product)
            .cloned()
            .unwrap_or_else(|| names_of(vendor_product, &[]));
        aliases.retain(|alias| {
            claimed.get(alias).map_or(true, |owners| {
                owners
                    .iter()
                    .any(|owner| crate::catalog::same(owner, vendor_product))
            })
        });
        let vendor = vendor_product.split(':').next().unwrap_or("");
        let mut publishers = vec![publisher_key(&unescape(vendor).replace('_', " "))];
        let mut name = name;
        let mut confidence = Confidence::Inferred;
        let mut platforms: Vec<Platform> = names
            .platforms
            .get(vendor_product)
            .into_iter()
            .copied()
            .collect();
        if let Some(adjustment) = adjustment {
            if !adjustment.platforms.is_empty() {
                platforms = adjustment.platforms.clone();
            }
            aliases.extend(adjustment.names.iter().map(|name| software_key(name)));
            publishers.extend(adjustment.publishers.iter().map(|p| publisher_key(p)));
            if let Some(display) = &adjustment.name {
                name = display.clone();
            }
            if adjustment.curated {
                confidence = Confidence::Curated;
            }
        }
        aliases.sort();
        aliases.dedup();
        publishers.retain(|publisher| !publisher.is_empty());
        publishers.sort();
        publishers.dedup();
        if aliases.is_empty() {
            continue;
        }
        products.push(Product {
            key: product_key(vendor_product),
            name,
            matchers: vec![Matcher::Alias {
                platforms,
                names: aliases,
                publishers,
            }],
            confidence,
        });
    }
    products
}

/// Feed key of an inferred product.
pub fn product_key(vendor_product: &str) -> String {
    format!("cpe:{vendor_product}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn catalog(extra: &str) -> Catalog {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml"))
                .unwrap();
        toml::from_str(&format!("{text}\n{extra}")).unwrap()
    }

    fn archive(products: serde_json::Value) -> Vec<u8> {
        let json = serde_json::json!({"products": products}).to_string();
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(json.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(
                &mut header,
                "nvdcpe-2.0-chunks/nvdcpe-2.0-chunk-00001.json",
                json.as_bytes(),
            )
            .unwrap();
        let tar = builder.into_inner().unwrap();
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&tar).unwrap();
        gzip.finish().unwrap()
    }

    #[test]
    fn dictionary_titles_become_program_names() {
        let item = |name: &str, title: &str| {
            serde_json::json!({"cpe": {"cpeName": name, "titles": [
                {"title": "タイトル", "lang": "ja"}, {"title": title, "lang": "en"}]}})
        };
        let bytes = archive(serde_json::json!([
            item(
                "cpe:2.3:a:keepass:keepass:2.55:*:*:*:*:*:*:*",
                "KeePass Password Safe 2.55"
            ),
            item(
                "cpe:2.3:a:keepass:keepass:2.56:*:*:*:*:*:*:*",
                "KeePass Password Safe 2.56"
            ),
            item("cpe:2.3:a:keepass:keepass:1.0:*:*:*:*:*:*:*", "KeePass 1.0"),
            item("cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*", "Other Thing 1.0"),
        ]));
        let wanted: BTreeSet<String> = ["keepass:keepass".to_string(), "x:no_titles".to_string()]
            .into_iter()
            .collect();
        let names = parse_dictionary(&bytes, &wanted).unwrap().products;
        assert_eq!(names.len(), 2);
        let (display, keys) = &names["keepass:keepass"];
        // Titles name it, so no bare "pdf reader"-like alias is added
        // unless it carries the vendor (as "keepass" does).
        assert_eq!(display, "KeePass Password Safe");
        assert_eq!(
            keys,
            &vec![
                "keepass".to_string(),
                "keepass keepass".to_string(),
                "keepass password safe".to_string()
            ]
        );
        assert_eq!(names["x:no_titles"].1, vec!["no titles", "x no titles"]);
    }

    #[test]
    fn platform_notes_and_mobile_titles_are_left_out() {
        let titles = vec![
            "Zoom 0.9.10042.0911 for Windows".to_string(),
            "Zoom 5.0 for Mac OS X".to_string(),
            "ZOOM Cloud Meetings for Android".to_string(),
        ];
        let (name, names) = names_of("zoom:zoom", &titles);
        assert_eq!(name, "Zoom");
        assert_eq!(names, vec!["zoom", "zoom zoom"]);
        let (_, names) = names_of("apple:itunes", &["Apple iTunes 12.0".to_string()]);
        assert_eq!(names, vec!["apple itunes", "itunes"]);
    }

    #[test]
    fn bare_product_names_need_the_vendor_or_missing_titles() {
        let titles = vec!["Foxit PDF Reader 2024.1".to_string()];
        let (_, names) = names_of("foxit:pdf_reader", &titles);
        assert_eq!(names, vec!["foxit pdf reader"]);
        let (_, names) = names_of("foxit:pdf_reader", &[]);
        assert_eq!(names, vec!["foxit pdf reader", "pdf reader"]);
    }

    #[test]
    fn curated_and_disabled_products_are_not_inferred() {
        let catalog = catalog(
            r#"
[[override]]
cpe = "acme:noisy"
disabled = true

[[override]]
cpe = "keepass:keepass"
names = ["KeePass 2"]
publishers = ["Dominik Reichl"]
curated = true
"#,
        );
        let wanted: BTreeSet<String> = [
            "google:chrome",
            "python:python",
            "acme:noisy",
            "keepass:keepass",
            "videolan:vlc_media_player",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let products = products(&catalog, &Names::default(), &wanted);
        // Chrome and VLC are curated catalog products; acme:noisy is disabled.
        assert_eq!(products.len(), 1);
        let keepass = &products[0];
        assert_eq!(keepass.key, "cpe:keepass:keepass");
        assert_eq!(keepass.confidence, Confidence::Curated);
        let Matcher::Alias {
            names, publishers, ..
        } = &keepass.matchers[0]
        else {
            panic!()
        };
        assert!(names.contains(&"keepass 2".to_string()));
        assert_eq!(publishers, &vec!["dominik reichl", "keepass"]);
    }

    #[test]
    fn names_an_override_adds_belong_to_that_product_only() {
        let mut names = Names::default();
        for (cpe, display, keys) in [
            (
                "docker:docker",
                "Docker",
                vec!["docker", "docker community edition"],
            ),
            ("docker:desktop", "Docker Desktop", vec!["docker desktop"]),
            (
                "synology:docker",
                "Synology Docker",
                vec!["docker", "synology docker"],
            ),
        ] {
            names.products.insert(
                cpe.into(),
                (display.into(), keys.into_iter().map(String::from).collect()),
            );
        }
        let wanted: BTreeSet<String> = names.products.keys().cloned().collect();
        let products = products(&catalog(""), &names, &wanted);
        let aliases = |key: &str| {
            let product = products.iter().find(|product| product.key == key).unwrap();
            let Matcher::Alias { names, .. } = &product.matchers[0] else {
                panic!()
            };
            names.clone()
        };
        // catalog.toml gives "Docker" to Docker Desktop.
        assert_eq!(aliases("cpe:docker:desktop"), ["docker", "docker desktop"]);
        assert_eq!(aliases("cpe:docker:docker"), ["docker community edition"]);
        assert_eq!(aliases("cpe:synology:docker"), ["synology docker"]);
    }

    fn platforms_of(product: &Product) -> Vec<Platform> {
        let Matcher::Alias { platforms, .. } = &product.matchers[0] else {
            panic!()
        };
        platforms.clone()
    }

    #[test]
    fn cpe_names_for_one_platform_restrict_the_product() {
        let item = |name: &str| serde_json::json!({"cpe": {"cpeName": name, "titles": []}});
        let bytes = archive(serde_json::json!([
            // Every name is for Windows; mobile editions say nothing.
            item("cpe:2.3:a:acme:agent:1.0:*:*:*:*:windows:*:*"),
            item("cpe:2.3:a:acme:agent:2.0:*:*:*:*:windows_10:*:*"),
            item("cpe:2.3:a:acme:agent:2.0:*:*:*:*:android:*:*"),
            item("cpe:2.3:a:acme:viewer:1.0:*:*:*:*:macos:*:*"),
            item("cpe:2.3:a:acme:viewer:1.1:*:*:*:*:mac_os_x:*:*"),
            // Names for both, or for any platform: not tied to one.
            item("cpe:2.3:a:acme:both:1.0:*:*:*:*:windows:*:*"),
            item("cpe:2.3:a:acme:both:1.0:*:*:*:*:macos:*:*"),
            item("cpe:2.3:a:apple:itunes:12.0:*:*:*:*:*:*:*"),
            item("cpe:2.3:a:apple:itunes:12.0:*:*:*:*:windows:*:*"),
            // Named after a platform, unless a name is for the other one.
            item("cpe:2.3:a:gfw:git_for_windows:2.0:*:*:*:*:*:*:*"),
            item("cpe:2.3:a:microsoft:windows_app:1.0:*:*:*:*:windows:*:*"),
            item("cpe:2.3:a:microsoft:windows_app:1.0:*:*:*:*:macos:*:*"),
        ]));
        let wanted: BTreeSet<String> = [
            "acme:agent",
            "acme:viewer",
            "acme:both",
            "apple:itunes",
            "gfw:git_for_windows",
            "microsoft:windows_app",
            "foxit:pdf_editor_for_mac",
            "acme:tools_for_machines",
            "acme:mac_address_changer",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let dictionary = parse_dictionary(&bytes, &wanted).unwrap();
        let expected: BTreeMap<String, Platform> = [
            ("acme:agent", Platform::Windows),
            ("acme:viewer", Platform::Macos),
            ("gfw:git_for_windows", Platform::Windows),
            ("foxit:pdf_editor_for_mac", Platform::Macos),
        ]
        .into_iter()
        .map(|(key, platform)| (key.to_string(), platform))
        .collect();
        assert_eq!(dictionary.platforms, expected);
        assert_eq!(
            named_platform("zoom:vdi_windows_meeting_clients"),
            Some(Platform::Windows)
        );
        assert_eq!(
            named_platform("zoom:macos_meeting_sdk"),
            Some(Platform::Macos)
        );
        assert_eq!(named_platform("x:windows_and_macos_agent"), None);

        // The matcher carries the platform; an override decides otherwise.
        let names = Names {
            products: dictionary.products,
            platforms: dictionary.platforms,
            ..Names::default()
        };
        let catalog = catalog(
            r#"
[[override]]
cpe = "acme:viewer"
platforms = ["windows", "macos"]

[[override]]
cpe = "acme:both"
platforms = ["macos"]
"#,
        );
        let products = products(&catalog, &names, &wanted);
        let platforms =
            |key: &str| platforms_of(products.iter().find(|product| product.key == key).unwrap());
        assert_eq!(platforms("cpe:acme:agent"), [Platform::Windows]);
        assert_eq!(
            platforms("cpe:acme:viewer"),
            [Platform::Windows, Platform::Macos]
        );
        assert_eq!(platforms("cpe:acme:both"), [Platform::Macos]);
        assert!(platforms("cpe:apple:itunes").is_empty());
    }

    #[tokio::test]
    async fn a_dictionary_that_could_not_be_downloaded_is_asked_for_again() {
        let directory =
            std::env::temp_dir().join(format!("vuln-feed-names-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let bytes = archive(serde_json::json!([{"cpe": {
            "cpeName": "cpe:2.3:a:keepass:keepass:2.55:*:*:*:*:*:*:*",
            "titles": [{"title": "KeePass Password Safe 2.55", "lang": "en"}]}}]));
        std::fs::write(directory.join("nvdcpe-2.0.tar.gz"), bytes).unwrap();
        let wanted: BTreeSet<String> = ["keepass:keepass".to_string()].into_iter().collect();
        let client = crate::sources::client().unwrap();
        let dead = "http://127.0.0.1:1/nvdcpe-2.0.tar.gz";
        let mut names = Names::default();
        update_from(&client, dead, &directory, &mut names, &wanted, false)
            .await
            .unwrap();
        // The cached copy gives the names, but it was not refreshed.
        assert_eq!(names.products["keepass:keepass"].0, "KeePass Password Safe");
        assert_eq!(names.fetched_at, None);
        assert_eq!(names.revision, NAMES_REVISION);
        // Names of an older layout are read again although they are recent.
        let mut old = Names {
            fetched_at: Some(Utc::now()),
            products: names.products.clone(),
            ..Names::default()
        };
        old.products.get_mut("keepass:keepass").unwrap().0 = "Old".into();
        update_from(&client, dead, &directory, &mut old, &wanted, false)
            .await
            .unwrap();
        assert_eq!(old.products["keepass:keepass"].0, "KeePass Password Safe");
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Product keys the bundled catalog finds for programs as endpoints
    /// report them: (name, version, publisher, source, bundle identifier).
    fn found(os: &str, programs: &[(&str, &str, &str, &str, Option<&str>)]) -> Vec<Vec<String>> {
        let catalog = catalog("");
        let wanted: BTreeSet<String> = [
            "zoom:zoom",
            "zoom:meetings",
            "zoom:workplace_desktop",
            "zoom:rooms",
            "teamviewer:teamviewer",
            "teamviewer:remote",
            "teamviewer:full_client",
            "teamviewer:host",
            "fortinet:forticlient",
            "fortinet:forticlientwindows",
            "fortinet:forticlientmac",
            "fortinet:forticlientems",
            "microsoft:.net",
            "microsoft:.net_sdk",
            "microsoft:asp.net_core",
            "postgresql:postgresql",
            "apache:tomcat",
            "tera_term_project:tera_term",
            "python:python",
            "python_software_foundation:python",
            "git:git",
            "gitforwindows:git",
            "microsoft:outlook",
            "arc:arc",
            "arc_project:arc",
            "the_browser_company:arc",
            "thebrowser:arc",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut all: Vec<Product> = catalog
            .products
            .iter()
            .map(crate::catalog::Entry::product)
            .collect();
        all.extend(products(&catalog, &Names::default(), &wanted));
        programs
            .iter()
            .map(|(name, version, publisher, source, package_name)| {
                let endpoint = crate::feed::Endpoint {
                    os_version: os,
                    os_build: "",
                    software: vec![crate::feed::SoftwareRef {
                        name,
                        version,
                        publisher,
                        source,
                        package_name: *package_name,
                    }],
                };
                let mut keys: Vec<String> = crate::feed::observe(&all, &endpoint)
                    .into_iter()
                    .map(|observation| observation.product)
                    // The operating system itself.
                    .filter(|key| key != "macos")
                    .collect();
                keys.sort();
                keys
            })
            .collect()
    }

    #[test]
    fn windows_programs_find_the_products_their_records_are_under() {
        const ZOOM: [&str; 3] = [
            "cpe:zoom:meetings",
            "cpe:zoom:workplace_desktop",
            "cpe:zoom:zoom",
        ];
        let cases: Vec<((&str, &str, &str, &str, Option<&str>), Vec<&str>)> = vec![
            (
                (
                    "Zoom Workplace (64-bit)",
                    "6.1.1 (41705)",
                    "Zoom Communications, Inc.",
                    "registry",
                    None,
                ),
                ZOOM.to_vec(),
            ),
            (
                (
                    "Zoom",
                    "5.17.11 (34827)",
                    "Zoom Video Communications, Inc.",
                    "registry",
                    None,
                ),
                ZOOM.to_vec(),
            ),
            (
                ("TeamViewer", "15.54.5", "TeamViewer", "registry", None),
                vec![
                    "cpe:teamviewer:full_client",
                    "cpe:teamviewer:remote",
                    "cpe:teamviewer:teamviewer",
                ],
            ),
            (
                ("TeamViewer Host", "15.54.5", "TeamViewer", "registry", None),
                vec!["cpe:teamviewer:host"],
            ),
            (
                (
                    "FortiClient VPN",
                    "7.2.4.0972",
                    "Fortinet Technologies Inc",
                    "registry",
                    None,
                ),
                vec![
                    "cpe:fortinet:forticlient",
                    "cpe:fortinet:forticlientwindows",
                ],
            ),
            (
                (
                    "Microsoft .NET Runtime - 8.0.6 (x64)",
                    "8.0.6.33720",
                    "Microsoft Corporation",
                    "registry",
                    None,
                ),
                vec!["cpe:microsoft:.net"],
            ),
            (
                (
                    "Microsoft Windows Desktop Runtime - 6.0.31 (x64)",
                    "6.0.31.33720",
                    "Microsoft Corporation",
                    "registry",
                    None,
                ),
                vec!["cpe:microsoft:.net"],
            ),
            (
                (
                    "Microsoft ASP.NET Core 8.0.6 - Shared Framework (x64)",
                    "8.0.6.24269",
                    "Microsoft Corporation",
                    "registry",
                    None,
                ),
                vec!["cpe:microsoft:asp.net_core"],
            ),
            (
                (
                    "Microsoft Edge WebView2 Runtime",
                    "126.0.2592.87",
                    "Microsoft Corporation",
                    "registry",
                    None,
                ),
                vec!["microsoft-edge"],
            ),
            (
                (
                    "PostgreSQL 16",
                    "16.3-1",
                    "PostgreSQL Global Development Group",
                    "registry",
                    None,
                ),
                vec!["cpe:postgresql:postgresql"],
            ),
            (
                (
                    "Apache Tomcat 9.0 Tomcat9 (remove only)",
                    "9.0.89",
                    "The Apache Software Foundation",
                    "registry",
                    None,
                ),
                vec!["cpe:apache:tomcat"],
            ),
            (
                ("Tera Term 5.2", "5.2", "TeraTerm Project", "registry", None),
                vec!["cpe:tera_term_project:tera_term"],
            ),
            // Git for Windows is the curated product, with its own records.
            (
                (
                    "Git",
                    "2.45.2",
                    "The Git Development Community",
                    "registry",
                    None,
                ),
                vec!["git"],
            ),
            // The installer's version cannot be compared, under either name.
            (
                (
                    "Python 3.12.4 (64-bit)",
                    "3.12.4150.0",
                    "Python Software Foundation",
                    "registry",
                    None,
                ),
                vec![],
            ),
            // The new Outlook app is not the Outlook of the records.
            (
                (
                    "Outlook (new)",
                    "1.2024.619.100",
                    "Microsoft Corporation",
                    "msix",
                    Some("Microsoft.OutlookForWindows"),
                ),
                vec![],
            ),
            (
                (
                    "Arc",
                    "1.26.0",
                    "The Browser Company of New York Inc.",
                    "msix",
                    None,
                ),
                vec!["cpe:the_browser_company:arc", "cpe:thebrowser:arc"],
            ),
        ];
        let programs: Vec<_> = cases.iter().map(|(program, _)| *program).collect();
        for ((program, expected), keys) in cases.iter().zip(found("Windows 11 Pro", &programs)) {
            assert_eq!(&keys, expected, "{}", program.0);
        }
    }

    #[test]
    fn macos_apps_find_the_products_their_records_are_under() {
        let cases: Vec<((&str, &str, &str, &str, Option<&str>), Vec<&str>)> = vec![
            (
                (
                    "zoom.us",
                    "6.1.1 (37851)",
                    "",
                    "app_bundle",
                    Some("us.zoom.xos"),
                ),
                vec![
                    "cpe:zoom:meetings",
                    "cpe:zoom:workplace_desktop",
                    "cpe:zoom:zoom",
                ],
            ),
            // The full client's and the host's records are about Windows.
            (
                (
                    "TeamViewer",
                    "15.54.5",
                    "",
                    "app_bundle",
                    Some("com.teamviewer.TeamViewer"),
                ),
                vec!["cpe:teamviewer:remote", "cpe:teamviewer:teamviewer"],
            ),
            (
                (
                    "FortiClient",
                    "7.4.0.1645",
                    "",
                    "app_bundle",
                    Some("com.fortinet.FortiClient"),
                ),
                vec!["cpe:fortinet:forticlient", "cpe:fortinet:forticlientmac"],
            ),
            // Not the archiver of 2005, nor the record about Arc for Windows.
            (
                (
                    "Arc",
                    "1.70.0",
                    "",
                    "app_bundle",
                    Some("company.thebrowser.Browser"),
                ),
                vec!["cpe:the_browser_company:arc"],
            ),
            (
                (
                    "Microsoft Outlook",
                    "16.90",
                    "",
                    "app_bundle",
                    Some("com.microsoft.Outlook"),
                ),
                vec!["microsoft-office-mac"],
            ),
        ];
        let programs: Vec<_> = cases.iter().map(|(program, _)| *program).collect();
        for ((program, expected), keys) in cases.iter().zip(found("macOS 15.5", &programs)) {
            assert_eq!(&keys, expected, "{}", program.0);
        }
    }
}
