# remotto-vuln-feed

Builds and publishes the signed vulnerability data used by [Remotto](https://kionas.co.jp/en/remotto/). A GitHub Actions workflow builds it regularly and, when anything changed, publishes a new version as a GitHub Release.

Remotto で利用する、署名付きの脆弱性データを作成・公開するツールです。GitHub Actions で定期的に作成し、変更があれば GitHub Releases に新しいバージョンを公開します。

## What is published

The data is split into channels, each a lineage of its own, so that servers download only the data for the systems they manage.

| Channel | Contents |
| --- | --- |
| `main` | Windows, macOS and applications |
| `linux-<distribution>-<release>` | Packages of one Linux release, e.g. `linux-ubuntu-26.04`, `linux-debian-13`, `linux-rhel-10`, `linux-almalinux-9`, `linux-rocky-9` |
| `linux-debian`, `linux-ubuntu`, `linux-rhel` | Every release of the distribution in one channel, for Remotto Server versions before release channels. To be removed |

Linux releases are not listed by hand. A Debian, Ubuntu, RHEL, AlmaLinux or Rocky Linux release gets a channel while its distribution publishes advisories for it, so a new release appears with its first advisories. A release ends its channel one year after its last advisory: its manifest then leaves the latest release, and Remotto Server reports the release as not covered by the data. Distributions publish new advisories only for the releases they support, while old advisories keep being modified for every release they name, so the publication date of the advisories decides.

AlmaLinux and Rocky Linux rebuild Red Hat's packages with the same versions, but their OSV records often name only the source package (`glibc` where Red Hat lists `glibc-common`, `glibc-devel`…), and some updates have no erratum of theirs at all. A package their own records leave out takes Red Hat's fix when the distribution published the same erratum or the Red Hat erratum is more than 30 days old (the rebuilds ship within days; a newer one may not be installable yet). A distribution's own record of a package always wins. Module packages carry build numbers of their own, so a fix taken from Red Hat for a module stream is compared up to the `.module` part of the release only.

A CVE that several minor releases fix (`el9_8` and `el9_9`) keeps every fix: a build of a later minor release needs that release's fix, not the lower one of the release before.

Ubuntu Pro (ESM) packages are read where the release itself lists none for the package: the fixed version is then the ESM one, which a host without Ubuntu Pro cannot install. FIPS, Realtime and BlueField variants are left out. Ubuntu's records do not tell "needs triage", "ignored" and "deferred" apart; all three are listed as affected without a fix.

A module erratum (`postgresql:16`, `perl:5.32`) fixes the builds of its stream only. Its spans carry `module_builds: true`, so that a release's own package of the same name and version (the default perl 5.26's `perl-Text-ParseWords 3.30-395.el8`) is not judged by the stream's fix (`3.30-396.module+el8.6.0…`). Remotto Server versions that do not know the field apply such spans to every build, as before. Streams that share a release line (`ruby:3.3` and `ruby:4.0`) are fixed each on their own, and the builds errata name for one stream are not judged by a fix that belongs to another stream or to the release's own package.

A build stops without publishing when a source or a channel lost more than 2% (and more than 100) of its records since the last run, which is what a truncated download looks like. A Linux entry is not counted when its CVE still has entries for the same release: the advisory was read and no longer names that package, as when Ubuntu re-triaged a kernel flavour in thousands of CVEs at once. For Debian and Ubuntu, which keep one advisory per CVE for all their releases, an entry is not counted either when the CVE still has entries for any release of the distribution: the advisory was read and no longer names that release, as when Ubuntu publishes a batch of kernel CVEs for every release and marks an old release "not-affected" days later. Whatever became of the advisories, a channel that lost more than 10% (and more than 100) of its entries in one run is not published either: a release read in part, as after a change in how the distribution writes its data, also loses entries whose advisories are still there (the two re-triages above took 2.1% and 3.6%). If the loss is real (a product was disabled in the catalog, a distribution withdrew advisories), run the workflow once with "allow_shrink" (`--allow-shrink`). A source that cannot be downloaded is replaced by its cached copy for a few days with a warning in the log, and fails the build after that; an OSV record that fails to download keeps its old entries and is fetched again by the next run.

Every release holds the manifest of every channel; snapshots and deltas are attached to the release in which they were built.

| File | Contents |
| --- | --- |
| `manifest-v2-<channel>.rvf` | The channel's latest version and the files that reach it, with their SHA-256 |
| `snapshot-v2-<channel>.rvf` | All records of the channel, for first and offline imports |
| `delta-v2-<channel>-<from>-<to>.rvf` | Changes from one version to the next |
| `state.tar.gz` | What the next build continues from (latest release only) |

Remotto Server checks `https://github.com/kionas-co-jp/remotto-vuln-feed/releases/latest/download/manifest-v2-main.rvf`, plus the manifests next to it of the Linux releases it and its devices run, and downloads only the deltas it lacks. For an offline server, download `snapshot-v2-main.rvf` and the `snapshot-v2-linux-<distribution>-<release>.rvf` files of the releases you use from the latest release and import them in the Remotto console.

## How the data is built

Affected versions come from machine-readable sources and are matched to installed programs through the product catalog and the NVD CPE dictionary.

- **Sources:** CVE records of the CVE Program ([cvelistV5](https://github.com/CVEProject/cvelistV5)), CISA KEV and Vulnrichment, FIRST EPSS, NVD CVE feeds and the CPE dictionary, MSRC and the Microsoft 365 Apps security release notes, and Debian, Ubuntu, Red Hat, AlmaLinux and Rocky Linux advisories through [OSV.dev](https://osv.dev).
- **Curated products** ([catalog.toml](catalog.toml)) are reviewed against real CVE records and device reports: Windows, macOS, Microsoft 365 Apps and Office, Oracle Java SE, browsers and common applications.
- **Inferred products** cover every other CPE product with known affected versions. They are matched by program name and publisher from CPE data, and Remotto Server shows their findings as inferred.
- **Linux packages** are compared with each distribution's fixed versions under dpkg or rpm ordering.

## Verifying files

Every file carries an RSA-PSS signature over its header, and the header carries the SHA-256 of the body. Remotto Server accepts only files signed by the key in [`vuln_feed_public_key.pem`](vuln_feed_public_key.pem). The signature protects the files from tampering; it does not hide them: the body is gzip-compressed JSON that anyone can read. To inspect a file:

```bash
cargo run --release -- verify manifest-v2-main.rvf --public-key vuln_feed_public_key.pem
```

## Data sources and disclaimer

Data sourced from the CVE Program, NVD, CISA KEV and Vulnrichment, FIRST EPSS, the Microsoft Security Response Center, Microsoft Learn and OSV.dev (Debian, Ubuntu, Red Hat, AlmaLinux and Rocky Linux). The terms and credits of each source are in [NOTICE.md](NOTICE.md).

The data is provided as is, without warranty of accuracy or completeness. Vulnerability databases contain gaps and errors, and scores such as EPSS are estimates that cannot predict future attacks. The authors are not liable for any damages arising from the use of the data or of its results.

## License

The source code is under the [MIT License](LICENSE). The published data is subject to the terms of its sources, listed in [NOTICE.md](NOTICE.md).
