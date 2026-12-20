//! Product catalog (catalog.toml): curated products with their endpoint
//! matchers and CVE selectors, and overrides of products inferred from CPE
//! names.
use crate::feed::{Confidence, Matcher, Platform, Product};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct Selector {
    pub vendor: String,
    pub product: String,
    /// Take the entry only when it lists fixed versions and no affected
    /// range. Mozilla's records since 2025 name no "Firefox ESR": "Firefox"
    /// lists the first fixed version of every line, ESR lines included,
    /// while older "Firefox" entries ("below 120") say nothing about ESR.
    #[serde(default)]
    pub fixed_only: bool,
}

/// How a CNA writes the affected versions of a product.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Listing {
    /// CVE JSON 5 versions and ranges.
    #[default]
    Ranges,
    /// Oracle's "supported versions that are affected": the newest affected
    /// version of each release line ("8u451", "17.0.15"); older versions of
    /// that line are affected too.
    LatestPerLine,
}

/// How a version bound that starts with a four-digit year is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Years {
    /// A version like any other.
    #[default]
    Version,
    /// Not a version of the product: Apple lists "Security Update 2021-004"
    /// as "2021", which every macOS version would fall below.
    Skip,
    /// The installed version with a two-digit year: Adobe's "2020.013.20074"
    /// is reported as "20.013.20074".
    Short,
}

/// How MSRC's fixed builds relate to the versions endpoints report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsrcBuilds {
    /// The same numbers.
    #[default]
    Reported,
    /// Office for Mac: build "16.114.26101123" of version "16.114"
    /// (`crate::sources`).
    OfficeMac,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Entry {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub cve: Vec<Selector>,
    #[serde(default)]
    pub versions: Listing,
    #[serde(default)]
    pub years: Years,
    /// (release line, year it came out): see `Entry::bound`.
    #[serde(default)]
    pub released: Vec<(u64, i32)>,
    /// Versions X.Y with Y above 0 are extended support releases of line X
    /// (Firefox ESR 140.6 next to Firefox 146.0): see `crate::esr`.
    #[serde(default)]
    pub esr_lines: bool,
    #[serde(default)]
    pub cpe: Vec<String>,
    /// A single version the CNA lists is the newest affected release of its
    /// major line, and the earlier releases of that line are affected too
    /// (`crate::cvelist::extend_to_major_lines`).
    #[serde(default)]
    pub latest_of_major: bool,
    /// The CNA describes one release track and NVD, under this product's
    /// CPE names, the other: NVD's ranges are always added to the CNA's.
    #[serde(default)]
    pub add_nvd_ranges: bool,
    /// Keys of products that update a part of this one on its older release
    /// lines: see `crate::cvelist::start_at_named_lines`.
    #[serde(default)]
    pub updated_by: Vec<String>,
    #[serde(default)]
    pub msrc: Vec<String>,
    #[serde(default)]
    pub msrc_builds: MsrcBuilds,
    /// Channels and editions whose fixed builds the Microsoft 365 Apps
    /// security release notes list for this product ("Current Channel").
    #[serde(default)]
    pub office_channels: Vec<String>,
    #[serde(rename = "match")]
    pub matchers: Vec<Matcher>,
}

/// Adjusts a product inferred from CPE names (`translate`).
#[derive(Debug, Clone, Deserialize)]
pub struct Override {
    /// CPE "vendor:product", escaped as in CPE names.
    pub cpe: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Program names added to the inferred ones (any spelling; normalized).
    #[serde(default)]
    pub names: Vec<String>,
    /// Publishers accepted instead of the CPE vendor.
    #[serde(default)]
    pub publishers: Vec<String>,
    /// Where the product is matched, instead of the platform its CPE names
    /// are for (`translate`): a program of the same name on the other
    /// platform is something else, or its versions are numbered differently.
    #[serde(default)]
    pub platforms: Vec<Platform>,
    /// Stop matching the product, e.g. after false positives.
    #[serde(default)]
    pub disabled: bool,
    /// Reviewed: findings are no longer shown as inferred.
    #[serde(default)]
    pub curated: bool,
    /// How version bounds starting with a year are read (`Entry::bound`).
    #[serde(default)]
    pub years: Years,
}

/// The year a version starts with ("2021", "2021-005", "2020.013.20074")
/// and what follows it.
fn leading_year(version: &str) -> Option<(&str, &str)> {
    let digits = version.bytes().take_while(u8::is_ascii_digit).count();
    let (year, rest) = version.split_at(digits);
    (digits == 4 && (1990..2100).contains(&year.parse::<u32>().ok()?)).then_some((year, rest))
}

impl Years {
    /// A version bound of a CVE record in the notation endpoints report, or
    /// None when it is not a version of the product.
    pub fn bound(self, version: &str) -> Option<String> {
        match (self, leading_year(version.trim())) {
            (Years::Skip, Some(_)) => None,
            (Years::Short, Some((year, rest))) => Some(format!("{}{rest}", &year[2..])),
            _ => Some(version.to_string()),
        }
    }
}

impl Entry {
    /// A version bound of a CVE record published in `year`, in the notation
    /// endpoints report; None when it is not a version of the product. With
    /// `released`, that includes a version of a release line that came out
    /// after the record: Apple's older records list iOS and watchOS versions
    /// under macOS ("below 15.1" in 2021, three years before macOS 15). A
    /// version between two listed lines counts as the later one, since the
    /// product had no such release before it; lines above the last listed
    /// one are not judged.
    pub fn bound(&self, version: &str, year: Option<i32>) -> Option<String> {
        let bound = self.years.bound(version)?;
        let digits = bound.bytes().take_while(u8::is_ascii_digit).count();
        if let (Some(year), Ok(line)) = (year, bound[..digits].parse::<u64>()) {
            let released = self
                .released
                .iter()
                .filter(|(listed, _)| *listed >= line)
                .min_by_key(|(listed, _)| *listed);
            if released.is_some_and(|(_, released)| *released > year) {
                return None;
            }
        }
        Some(bound)
    }

    pub fn product(&self) -> Product {
        Product {
            key: self.key.clone(),
            name: self.name.clone(),
            matchers: self.matchers.clone(),
            confidence: Confidence::Curated,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Catalog {
    #[serde(rename = "product")]
    pub products: Vec<Entry>,
    #[serde(default, rename = "override")]
    pub overrides: Vec<Override>,
}

/// Whether two CPE "vendor:product" names are the same.
pub fn same(left: &str, right: &str) -> bool {
    left.trim().eq_ignore_ascii_case(right.trim())
}

impl Catalog {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("Cannot read catalog {}", path.display()))?;
        let catalog: Catalog =
            toml::from_str(&text).with_context(|| format!("Invalid catalog {}", path.display()))?;
        let mut keys = std::collections::HashSet::new();
        for entry in &catalog.products {
            if !keys.insert(entry.key.as_str()) {
                bail!("Duplicate catalog product {}", entry.key);
            }
            if entry.key.starts_with("windows-") {
                bail!(
                    "{}: windows-* keys are reserved for derived Windows releases",
                    entry.key
                );
            }
            if entry.matchers.is_empty() {
                bail!("{}: no endpoint matcher", entry.key);
            }
        }
        Ok(catalog)
    }

    /// The curated product that claims a CPE "vendor:product".
    pub fn curated_cpe(&self, vendor_product: &str) -> Option<&Entry> {
        self.products
            .iter()
            .find(|entry| entry.cpe.iter().any(|wanted| same(wanted, vendor_product)))
    }

    pub fn override_for(&self, vendor_product: &str) -> Option<&Override> {
        self.overrides
            .iter()
            .find(|entry| same(&entry.cpe, vendor_product))
    }

    /// How the product claiming a CPE "vendor:product", curated or inferred,
    /// reads version bounds that start with a year.
    /// The curated product of `key`; None for inferred products.
    pub fn product(&self, key: &str) -> Option<&Entry> {
        self.products.iter().find(|entry| entry.key == key)
    }

    pub fn years(&self, vendor_product: &str) -> Years {
        match self.curated_cpe(vendor_product) {
            Some(entry) => entry.years,
            None => self
                .override_for(vendor_product)
                .map(|entry| entry.years)
                .unwrap_or_default(),
        }
    }

    /// Catalog products selected by a CVE "affected" entry, and whether
    /// each takes it only when it lists nothing but fixed versions
    /// (`Selector::fixed_only`).
    pub fn select(&self, vendor: &str, product: &str, cpes: &[String]) -> Vec<(&Entry, bool)> {
        self.products
            .iter()
            .filter_map(|entry| {
                let named: Vec<&Selector> = entry
                    .cve
                    .iter()
                    .filter(|wanted| same(&wanted.vendor, vendor) && same(&wanted.product, product))
                    .collect();
                let by_cpe = entry.cpe.iter().any(|wanted| {
                    same(wanted, &format!("{vendor}:{product}"))
                        || cpes
                            .iter()
                            .any(|cpe| cpe_product(cpe).is_some_and(|name| same(wanted, &name)))
                });
                (by_cpe || !named.is_empty()).then(|| {
                    let fixed_only = !by_cpe && named.iter().all(|wanted| wanted.fixed_only);
                    (entry, fixed_only)
                })
            })
            .collect()
    }
}

/// "vendor:product" of a CPE 2.3 name such as cpe:2.3:a:google:chrome:*:...
pub fn cpe_product(cpe: &str) -> Option<String> {
    let parts = cpe_fields(cpe)?;
    (parts.len() >= 5).then(|| format!("{}:{}", parts[3], parts[4]))
}

/// Fields of a CPE 2.3 name split on unescaped colons, escapes kept:
/// ["cpe", "2.3", part, vendor, product, version, update, ...].
pub fn cpe_fields(cpe: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for c in cpe.chars() {
        if escaped {
            current.push('\\');
            current.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == ':' {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }
    parts.push(current);
    (parts.len() >= 5 && parts[0] == "cpe" && parts[1] == "2.3").then_some(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_catalog_is_valid_and_selects_by_name_or_cpe() {
        let catalog =
            Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml")).unwrap();
        let keys = |entries: Vec<(&Entry, bool)>| {
            entries
                .iter()
                .map(|(entry, _)| entry.key.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            keys(catalog.select("Google", "Chrome", &[])),
            vec!["google-chrome"]
        );
        // Firefox ESR reads "Firefox" entries too, but only those that list
        // the fixed versions of every line.
        let firefox = catalog.select("mozilla", "firefox", &[]);
        assert_eq!(
            firefox
                .iter()
                .map(|(entry, fixed_only)| (entry.key.as_str(), *fixed_only))
                .collect::<Vec<_>>(),
            vec![("mozilla-firefox", false), ("mozilla-firefox-esr", true)]
        );
        assert_eq!(
            keys(catalog.select("Mozilla", "Firefox ESR", &[])),
            vec!["mozilla-firefox-esr"]
        );
        assert_eq!(
            keys(catalog.select(
                "n/a",
                "n/a",
                &["cpe:2.3:a:videolan:vlc_media_player:*:*:*:*:*:*:*:*".into()]
            )),
            vec!["vlc"]
        );
        assert_eq!(keys(catalog.select("putty", "putty", &[])), vec!["putty"]);
        assert_eq!(
            keys(catalog.select(
                "x",
                "y",
                &["cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.0:*:*:*:*:*:*:*".into()]
            )),
            vec!["notepad-plus-plus"]
        );
        assert!(catalog.select("Siemens", "CADRA", &[]).is_empty());
    }

    #[test]
    fn year_bounds_are_read_as_the_product_writes_versions() {
        let catalog =
            Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml")).unwrap();
        let entry = |key: &str| catalog.products.iter().find(|e| e.key == key).unwrap();
        // Apple: "Security Update 2021-004" is no macOS version.
        let macos = entry("macos");
        assert_eq!(macos.years.bound("2021"), None);
        assert_eq!(macos.years.bound("2021-005"), None);
        assert_eq!(macos.years.bound("11.3").as_deref(), Some("11.3"));
        assert_eq!(macos.years.bound("10.15.7").as_deref(), Some("10.15.7"));
        // A release line that came out after the record was published is
        // another product's version: iOS 15.1 in 2021, iOS 16 in 2022.
        assert_eq!(macos.bound("15.1", Some(2021)), None);
        assert_eq!(macos.bound("16", Some(2022)), None);
        assert_eq!(macos.bound("2021-005", Some(2021)), None);
        assert_eq!(macos.bound("12.0.1", Some(2021)).as_deref(), Some("12.0.1"));
        assert_eq!(
            macos.bound("10.15.7", Some(2019)).as_deref(),
            Some("10.15.7")
        );
        assert_eq!(macos.bound("15.1", Some(2024)).as_deref(), Some("15.1"));
        assert_eq!(macos.bound("26.2", Some(2025)).as_deref(), Some("26.2"));
        // Lines the catalog does not list yet, and records without a date.
        assert_eq!(macos.bound("99.1", Some(2021)).as_deref(), Some("99.1"));
        assert_eq!(macos.bound("15.1", None).as_deref(), Some("15.1"));
        // Adobe: four-digit years of the versions endpoints report.
        let reader = entry("adobe-acrobat-reader");
        // Without `released` any line may be named.
        assert_eq!(
            reader.bound("2025.001.20428", Some(2019)).as_deref(),
            Some("25.001.20428")
        );
        assert_eq!(
            reader.years.bound("2020.013.20074").as_deref(),
            Some("20.013.20074")
        );
        assert_eq!(
            reader.years.bound("25.001.20428").as_deref(),
            Some("25.001.20428")
        );
        // Other products keep what the record says, and five digits are no year.
        assert_eq!(entry("putty").years.bound("2010").as_deref(), Some("2010"));
        assert_eq!(reader.years.bound("20200.1").as_deref(), Some("20200.1"));
        // Inferred products take the notation from their override: NVD names
        // Office releases by year, endpoints report 16.0 builds.
        assert_eq!(catalog.years("microsoft:excel"), Years::Skip);
        assert_eq!(catalog.years("adobe:acrobat_reader_dc"), Years::Short);
        assert_eq!(catalog.years("acme:tool"), Years::Version);
    }

    #[test]
    fn cpe_names_split_on_unescaped_colons() {
        assert_eq!(
            cpe_product("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*").as_deref(),
            Some("google:chrome")
        );
        assert_eq!(
            cpe_product("cpe:2.3:a:vendor\\:x:prod:1").as_deref(),
            Some("vendor\\:x:prod")
        );
        assert_eq!(cpe_product("cpe:/a:google:chrome"), None);
    }
}
