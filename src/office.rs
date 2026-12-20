//! Microsoft 365 Apps and Click-to-Run Office fixes from Microsoft's
//! "Release notes for Microsoft 365 Apps Security Updates": each Patch
//! Tuesday lists the fixed build of every update channel and edition
//! ("Current Channel: Version 2609 (Build 20430.20182)") and the CVEs it
//! fixes. MSRC names no builds for these products, or one channel's only.
//!
//! The notes omit some CVEs that MSRC lists for these products, mostly ones
//! published between two Patch Tuesdays. When MSRC names the fixed build of
//! an edition with a single update channel (Office LTSC), that build counts.
//! Otherwise, Office builds being cumulative, such a CVE counts as fixed by
//! the first release on or after the day MSRC published it; until that
//! release appears in the notes it is left out.
use crate::catalog::Catalog;
use crate::feed::{Affected, Span, VersionScheme};
use crate::sources::OfficeCve;
use anyhow::{bail, Result};
use chrono::{Duration, NaiveDate, Utc};
use std::{collections::BTreeMap, path::Path};

pub const RELEASE_NOTES_URL: &str =
    "https://learn.microsoft.com/en-us/officeupdates/microsoft365-apps-security-updates";
/// How long the cached page may stand in for a download that keeps failing.
const FALLBACK_DAYS: i64 = 7;
/// Patch Tuesdays are at most 35 days apart: a newest release older than
/// this is reported, since the page was not updated or is no longer read
/// in full, and one that missed two Patch Tuesdays stops the build.
const NEWEST_RELEASE_REPORTED_DAYS: i64 = 40;
const NEWEST_RELEASE_MAX_DAYS: i64 = 70;

/// One monthly security release.
#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub date: NaiveDate,
    /// (channel or edition, build major, build minor): "16.0.<major>.<minor>".
    pub builds: Vec<(String, u32, u32)>,
    pub cves: Vec<String>,
}

/// The page's text, one line per element.
fn text_lines(html: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        current.push_str(&rest[..start]);
        let tag = &rest[start..];
        let lower = tag.get(..8).unwrap_or(tag).to_ascii_lowercase();
        // Skip script and style bodies entirely.
        let close = if lower.starts_with("<script") {
            "</script>"
        } else if lower.starts_with("<style") {
            "</style>"
        } else {
            ">"
        };
        let end = tag
            .to_ascii_lowercase()
            .find(close)
            .map_or(tag.len(), |end| end + close.len());
        lines.push(std::mem::take(&mut current));
        rest = &tag[end..];
    }
    current.push_str(rest);
    lines.push(current);
    lines
        .into_iter()
        .map(|line| {
            line.replace("&nbsp;", " ")
                .replace("&amp;", "&")
                .replace("&#39;", "'")
                .replace("&quot;", "\"")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .trim()
                .to_string()
        })
        .filter(|line| !line.is_empty())
        .collect()
}

/// "Current Channel: Version 2609 (Build 20430.20182)".
fn build_line(line: &str) -> Option<(String, u32, u32)> {
    let (label, rest) = line.split_once(": Version ")?;
    let build = rest.split_once("(Build ")?.1.strip_suffix(')')?;
    let (major, minor) = build.split_once('.')?;
    Some((
        label.trim().to_string(),
        major.parse().ok()?,
        minor.parse().ok()?,
    ))
}

fn is_cve(line: &str) -> bool {
    line.strip_prefix("CVE-").is_some_and(|rest| {
        let mut parts = rest.split('-');
        let (year, number) = (parts.next(), parts.next());
        parts.next().is_none()
            && [year, number].iter().all(|part| {
                part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            })
    })
}

/// Every dated section of the page, with the builds and CVEs it lists.
fn sections(html: &str) -> Vec<Release> {
    let mut releases: Vec<Release> = Vec::new();
    for line in text_lines(html) {
        if let Ok(date) = NaiveDate::parse_from_str(&line, "%B %d, %Y") {
            releases.push(Release {
                date,
                builds: Vec::new(),
                cves: Vec::new(),
            });
        } else if let Some(release) = releases.last_mut() {
            if let Some(build) = build_line(&line) {
                release.builds.push(build);
            } else if is_cve(&line) {
                release.cves.push(line);
            }
        }
    }
    releases
}

/// A section the page no longer gives in the form read here: builds
/// without CVEs or CVEs without builds.
fn is_partial(release: &Release) -> bool {
    release.builds.is_empty() != release.cves.is_empty()
}

pub fn parse(html: &str) -> Vec<Release> {
    let mut releases = sections(html);
    releases.retain(|release| !release.builds.is_empty() && !release.cves.is_empty());
    releases
}

/// What to report about the newest release read from the page as of
/// `today`; an error once it is too old to be the page's real state.
fn newest_release_report(releases: &[Release], today: NaiveDate) -> Result<Option<String>> {
    let Some(newest) = releases.iter().map(|release| release.date).max() else {
        bail!("No releases in the Microsoft 365 Apps security release notes");
    };
    let age = (today - newest).num_days();
    let said = format!("the newest Microsoft 365 Apps release read from the notes is of {newest}");
    if age > NEWEST_RELEASE_MAX_DAYS {
        bail!("{said}, more than {NEWEST_RELEASE_MAX_DAYS} days ago: the page changed or is not updated");
    }
    Ok((age > NEWEST_RELEASE_REPORTED_DAYS)
        .then(|| format!("{said}, more than {NEWEST_RELEASE_REPORTED_DAYS} days ago")))
}

fn build(major: u32, minor: &str) -> String {
    format!("16.0.{major}.{minor}")
}

/// Whether a release notes label ("Semi-Annual Enterprise Channel
/// (Preview)") is one of a product's channels ("Semi-Annual").
fn listed(channels: &[String], label: &str) -> bool {
    channels
        .iter()
        .any(|channel| label.starts_with(channel.as_str()))
}

/// The fixed build of each build line a release lists for the channels.
fn fixed_builds(release: &Release, channels: &[String]) -> BTreeMap<u32, u32> {
    let mut fixed: BTreeMap<u32, u32> = BTreeMap::new();
    for (_, major, minor) in release
        .builds
        .iter()
        .filter(|(label, _, _)| listed(channels, label))
    {
        // Channels on one line may differ ("20228.20274" Semi-Annual,
        // "20228.20276" Monthly Enterprise): the earliest fix counts.
        let entry = fixed.entry(*major).or_insert(*minor);
        *entry = (*entry).min(*minor);
    }
    fixed
}

/// Versions a release leaves affected on the given channels: every build
/// before the newest fixed build, except each line's fixed build and later.
/// Builds of lines the release does not list (out of support, superseded)
/// count as affected; newer lines (previews) as fixed.
fn spans(release: &Release, channels: &[String]) -> Vec<Span> {
    let fixed = fixed_builds(release, channels);
    let Some((&newest, &newest_minor)) = fixed.iter().next_back() else {
        return Vec::new();
    };
    let mut spans: Vec<Span> = fixed
        .iter()
        .map(|(major, minor)| Span {
            affected: false,
            start: Some(build(*major, &minor.to_string())),
            start_inclusive: true,
            end: Some(build(*major, "*")),
            end_inclusive: true,
            module_builds: false,
        })
        .collect();
    spans.push(Span {
        affected: true,
        start: None,
        start_inclusive: true,
        end: Some(build(newest, &newest_minor.to_string())),
        end_inclusive: false,
        module_builds: false,
    });
    spans
}

fn entry(cve: &str, product: &str, release: &Release, channels: &[String]) -> Option<Affected> {
    let spans = spans(release, channels);
    if spans.is_empty() {
        return None;
    }
    // The builds the spans count from, newest lines first.
    let fixed = fixed_builds(release, channels)
        .iter()
        .rev()
        .take(3)
        .map(|(major, minor)| format!("{major}.{minor}"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(Affected {
        cve: cve.to_string(),
        product: product.to_string(),
        spans,
        default_affected: false,
        fixed: Some(fixed),
        fix_url: Some(RELEASE_NOTES_URL.into()),
        scheme: VersionScheme::Generic,
    })
}

/// Build major and minor of "16.0.14334.21048".
fn office_build(version: &str) -> Option<(u32, u32)> {
    let mut parts = version.strip_prefix("16.0.")?.split('.');
    let build = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
    parts.next().is_none().then_some(build)
}

/// Fixes of every CVE for the catalog products with `office_channels`: from
/// the first release listing it, or for a CVE of `msrc` that no release
/// lists, from the build MSRC names or else the first release on or after
/// its publication.
pub fn affected(catalog: &Catalog, releases: &[Release], msrc: &[OfficeCve]) -> Vec<Affected> {
    let products: Vec<(&str, &[String])> = catalog
        .products
        .iter()
        .filter(|entry| !entry.office_channels.is_empty())
        .map(|entry| (entry.key.as_str(), entry.office_channels.as_slice()))
        .collect();
    let mut first: BTreeMap<&str, &Release> = BTreeMap::new();
    for release in releases {
        for cve in &release.cves {
            let known = first.entry(cve.as_str()).or_insert(release);
            if release.date < known.date {
                *known = release;
            }
        }
    }
    let mut affected = Vec::new();
    for (cve, release) in &first {
        for (product, channels) in &products {
            affected.extend(entry(cve, product, release, channels));
        }
    }
    for listed in msrc
        .iter()
        .filter(|listed| !first.contains_key(listed.cve.as_str()))
    {
        let Some((_, channels)) = products.iter().find(|(key, _)| *key == listed.product) else {
            continue;
        };
        // One channel, one build: MSRC's own is the fix.
        if let (Some((major, minor)), [channel]) =
            (listed.fixed.as_deref().and_then(office_build), *channels)
        {
            let release = Release {
                date: listed.published,
                builds: vec![(channel.clone(), major, minor)],
                cves: Vec::new(),
            };
            affected.extend(entry(&listed.cve, &listed.product, &release, channels));
            continue;
        }
        // A release that names none of the product's builds (an edition out
        // of support, or not yet out) cannot fix it.
        let release = releases
            .iter()
            .filter(|release| release.date >= listed.published)
            .filter(|release| {
                release
                    .builds
                    .iter()
                    .any(|(label, _, _)| self::listed(channels, label))
            })
            .min_by_key(|release| release.date);
        if let Some(release) = release {
            affected.extend(entry(&listed.cve, &listed.product, release, channels));
        }
    }
    affected
}

/// Fixes from the release notes, read from the cached copy when offline;
/// offline runs without a cached copy skip them. The build stops when the
/// page could not be downloaded for `FALLBACK_DAYS`, or when its newest
/// release is older than `NEWEST_RELEASE_MAX_DAYS`: Microsoft publishes
/// every month, so the page moved or is no longer read as it is laid out.
pub async fn update(
    client: &reqwest::Client,
    cache: &Path,
    catalog: &Catalog,
    msrc: &[OfficeCve],
    offline: bool,
) -> Result<Vec<Affected>> {
    let path = cache.join("office-security-updates.html");
    if offline && !path.exists() {
        eprintln!("warning: no cached Microsoft 365 Apps release notes");
        return Ok(Vec::new());
    }
    let max_age = Duration::days(FALLBACK_DAYS);
    let (html, _) =
        crate::sources::cached_within(client, RELEASE_NOTES_URL, &path, offline, max_age).await?;
    let html = String::from_utf8_lossy(&html);
    for section in sections(&html).iter().filter(|section| is_partial(section)) {
        eprintln!(
            "warning: Microsoft 365 Apps release notes of {}: {} builds and {} CVEs read; left out",
            section.date,
            section.builds.len(),
            section.cves.len()
        );
    }
    let releases = parse(&html);
    if releases.is_empty() {
        bail!("No releases in the Microsoft 365 Apps security release notes");
    }
    if !offline {
        if let Some(report) = newest_release_report(&releases, Utc::now().date_naive())? {
            eprintln!("warning: {report}");
        }
    }
    let affected = affected(catalog, &releases, msrc);
    let listed: std::collections::HashSet<&str> = releases
        .iter()
        .flat_map(|release| release.cves.iter().map(String::as_str))
        .collect();
    let added: std::collections::HashSet<&str> = affected
        .iter()
        .map(|entry| entry.cve.as_str())
        .filter(|cve| !listed.contains(cve))
        .collect();
    eprintln!(
        "Microsoft 365 Apps: {} releases, {} entries, {} CVEs from MSRC that the notes omit",
        releases.len(),
        affected.len(),
        added.len()
    );
    Ok(affected)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = r#"<html><head><script>var x = "<h2>October 1, 2000</h2>";</script></head><body>
<h2 id="october-13-2026">October 13, 2026</h2>
<p>Current Channel: Version 2609 (Build 20430.20182)<br>
Monthly Enterprise Channel: Version 2608 (Build 20326.20232)<br>
Semi-Annual Enterprise Channel (receives Monthly Enterprise Channel builds): Version 2607 (Build 20228.20274)<br>
Monthly Enterprise Channel: Version 2607 (Build 20228.20276)<br>
Office LTSC 2021 Volume Licensed: Version 2108 (Build 14334.20974)</p>
<h3>Excel</h3><p>CVE-2026-97003<br>CVE-2026-97004</p>
<h2>September 8, 2026</h2>
<p>Current Channel: Version 2608 (Build 20326.20200)</p>
<p>CVE-2026-90001<br>CVE-2026-97003</p>
</body></html>"#;

    #[test]
    fn release_notes_list_builds_and_cves_per_month() {
        let releases = parse(PAGE);
        assert_eq!(releases.len(), 2);
        assert_eq!(
            releases[0].date,
            NaiveDate::from_ymd_opt(2026, 10, 13).unwrap()
        );
        assert_eq!(releases[0].builds.len(), 5);
        assert_eq!(
            releases[0].builds[2],
            (
                "Semi-Annual Enterprise Channel (receives Monthly Enterprise Channel builds)"
                    .into(),
                20228,
                20274
            )
        );
        assert_eq!(releases[0].cves, vec!["CVE-2026-97003", "CVE-2026-97004"]);
    }

    fn channels() -> Vec<String> {
        [
            "Current Channel",
            "Monthly Enterprise Channel",
            "Semi-Annual",
        ]
        .map(String::from)
        .to_vec()
    }

    #[test]
    fn builds_before_each_lines_fix_are_affected() {
        let releases = parse(PAGE);
        let entry = Affected {
            cve: "CVE-2026-97004".into(),
            product: "office".into(),
            spans: spans(&releases[0], &channels()),
            default_affected: false,
            fixed: None,
            fix_url: None,
            scheme: VersionScheme::Generic,
        };
        for (version, affected) in [
            ("16.0.20430.20160", true),
            ("16.0.20430.20182", false),
            ("16.0.20430.20200", false),
            ("16.0.20326.20230", true),
            ("16.0.20326.20232", false),
            // Semi-Annual's fix on the shared line counts for both channels.
            ("16.0.20228.20274", false),
            // Out-of-support lines.
            ("16.0.19725.20100", true),
            // Previews newer than the newest fix.
            ("16.0.20527.20000", false),
        ] {
            assert_eq!(entry.affects(version), Some(affected), "{version}");
        }
    }

    #[test]
    fn the_fixed_text_names_the_builds_the_spans_count_from() {
        let releases = parse(PAGE);
        let entry = entry("CVE-2026-97004", "office", &releases[0], &channels()).unwrap();
        // Line 20228 has two builds: the earlier one fixes, as in the spans.
        assert_eq!(
            entry.fixed.as_deref(),
            Some("20430.20182, 20326.20232, 20228.20274")
        );
        for build in ["16.0.20430.20182", "16.0.20326.20232", "16.0.20228.20274"] {
            assert_eq!(entry.affects(build), Some(false), "{build}");
        }
        assert_eq!(entry.affects("16.0.20228.20273"), Some(true));
    }

    #[test]
    fn a_page_that_stopped_changing_is_reported_then_refused() {
        let releases = parse(PAGE);
        let day = |month, day| NaiveDate::from_ymd_opt(2026, month, day).unwrap();
        // The newest release is of October 13.
        assert_eq!(newest_release_report(&releases, day(11, 10)).unwrap(), None);
        let late = newest_release_report(&releases, day(11, 23)).unwrap();
        assert!(late.unwrap().contains("2026-10-13"));
        assert!(newest_release_report(&releases, day(12, 23)).is_err());
        assert!(newest_release_report(&[], day(10, 13)).is_err());
        // A section that lost its CVEs or its builds is told apart from a
        // heading without either.
        let page = "<h2>March 10, 2026</h2><p>Current Channel: Version 2602 (Build 19725.20100)</p>
<h2>February 10, 2026</h2><p>CVE-2026-1</p><h2>January 13, 2026</h2><p>Nothing.</p>";
        let partial: Vec<NaiveDate> = sections(page)
            .iter()
            .filter(|section| is_partial(section))
            .map(|section| section.date)
            .collect();
        assert_eq!(partial, [day(3, 10), day(2, 10)]);
        assert!(parse(page).is_empty());
    }

    #[test]
    fn editions_are_judged_by_their_own_lines() {
        // A volume edition whose line moved on (14332 -> 14334) is fixed by
        // its newer line, not mistaken for an old line of another edition.
        let page = r#"<h2>March 10, 2026</h2><p>Office LTSC 2021 Volume Licensed: Version 2108 (Build 14332.20900)</p>
<p>Current Channel: Version 2602 (Build 19725.20100)</p><p>CVE-2026-1</p>"#;
        let release = &parse(page)[0];
        let entry = |channels: &[&str]| Affected {
            cve: "CVE-2026-1".into(),
            product: "office".into(),
            spans: spans(
                release,
                &channels.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ),
            default_affected: false,
            fixed: None,
            fix_url: None,
            scheme: VersionScheme::Generic,
        };
        let ltsc = entry(&["Office LTSC 2021 Volume Licensed"]);
        assert_eq!(ltsc.affects("16.0.14334.20974"), Some(false));
        assert_eq!(ltsc.affects("16.0.14332.20800"), Some(true));
        let apps = entry(&["Current Channel"]);
        assert_eq!(apps.affects("16.0.19725.20000"), Some(true));
        assert_eq!(apps.affects("16.0.20430.20182"), Some(false));
    }

    #[test]
    fn a_cve_counts_from_its_first_release() {
        let catalog =
            Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml")).unwrap();
        let entries = affected(&catalog, &parse(PAGE), &[]);
        let cve = entries
            .iter()
            .find(|entry| entry.cve == "CVE-2026-97003")
            .unwrap();
        assert_eq!(cve.product, "microsoft-365-apps");
        assert_eq!(cve.fixed.as_deref(), Some("20326.20200"));
        assert_eq!(cve.affects("16.0.20326.20100"), Some(true));
        assert_eq!(cve.affects("16.0.20430.20182"), Some(false));
        // Microsoft 365 Apps on all three and LTSC 2021 on the one first
        // listed in October; the other editions are not in these releases.
        let products = |cve: &str| -> Vec<&str> {
            entries
                .iter()
                .filter(|entry| entry.cve == cve)
                .map(|entry| entry.product.as_str())
                .collect()
        };
        assert_eq!(products("CVE-2026-90001"), ["microsoft-365-apps"]);
        assert_eq!(
            products("CVE-2026-97004"),
            ["microsoft-365-apps", "microsoft-office-ltsc-2021"]
        );
        assert_eq!(entries.len(), 4);
    }

    #[test]
    fn a_cve_the_notes_omit_counts_from_the_next_release() {
        let catalog =
            Catalog::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.toml")).unwrap();
        let listed = |cve: &str, product: &str, (month, day): (u32, u32)| OfficeCve {
            cve: cve.into(),
            product: product.into(),
            published: NaiveDate::from_ymd_opt(2026, month, day).unwrap(),
            fixed: None,
        };
        let msrc = [
            // Published between two Patch Tuesdays.
            listed("CVE-2026-50001", "microsoft-365-apps", (9, 24)),
            listed("CVE-2026-50001", "microsoft-office-ltsc-2021", (9, 24)),
            // Published on a Patch Tuesday the notes forgot it on.
            listed("CVE-2026-50002", "microsoft-365-apps", (9, 8)),
            // No release yet: left out until the notes list one.
            listed("CVE-2026-50003", "microsoft-365-apps", (10, 20)),
            // The notes list it: they decide.
            listed("CVE-2026-97003", "microsoft-365-apps", (10, 13)),
            // No release names a build of this edition.
            listed("CVE-2026-50001", "microsoft-office-2019-volume", (9, 24)),
            // MSRC names the build of an edition with one channel, before
            // any release in the notes; for several channels it cannot.
            OfficeCve {
                fixed: Some("16.0.17932.21140".into()),
                ..listed("CVE-2026-50004", "microsoft-office-ltsc-2024", (10, 20))
            },
            OfficeCve {
                fixed: Some("16.0.20430.20300".into()),
                ..listed("CVE-2026-50004", "microsoft-365-apps", (10, 20))
            },
        ];
        let entries = affected(&catalog, &parse(PAGE), &msrc);
        let find = |cve: &str, product: &str| {
            entries
                .iter()
                .find(|entry| entry.cve == cve && entry.product == product)
        };
        let between = find("CVE-2026-50001", "microsoft-365-apps").unwrap();
        assert_eq!(between.affects("16.0.20326.20200"), Some(true));
        assert_eq!(between.affects("16.0.20430.20182"), Some(false));
        let ltsc = find("CVE-2026-50001", "microsoft-office-ltsc-2021").unwrap();
        assert_eq!(ltsc.affects("16.0.14334.20906"), Some(true));
        assert_eq!(ltsc.affects("16.0.14334.20974"), Some(false));
        let same_day = find("CVE-2026-50002", "microsoft-365-apps").unwrap();
        assert_eq!(same_day.affects("16.0.20326.20100"), Some(true));
        assert_eq!(same_day.affects("16.0.20326.20200"), Some(false));
        assert!(find("CVE-2026-50003", "microsoft-365-apps").is_none());
        assert!(find("CVE-2026-50001", "microsoft-office-2019-volume").is_none());
        assert_eq!(
            find("CVE-2026-97003", "microsoft-365-apps")
                .unwrap()
                .fixed
                .as_deref(),
            Some("20326.20200")
        );
        let named = find("CVE-2026-50004", "microsoft-office-ltsc-2024").unwrap();
        assert_eq!(named.affects("16.0.17932.21056"), Some(true));
        assert_eq!(named.affects("16.0.17932.21140"), Some(false));
        assert_eq!(named.fixed.as_deref(), Some("17932.21140"));
        assert!(find("CVE-2026-50004", "microsoft-365-apps").is_none());
        assert_eq!(entries.len(), 4 + 4);
        assert_eq!(office_build("16.0.14334.21048"), Some((14334, 21048)));
        assert_eq!(office_build("16.115.26110837"), None);
        assert_eq!(office_build("https://aka.ms/OfficeSecurityReleases"), None);
    }
}
