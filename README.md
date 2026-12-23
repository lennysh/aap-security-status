# Ansible Automation Platform - Security Status

[![GitHub last commit](https://img.shields.io/github/last-commit/lennysh/aap-security-status.svg)](https://github.com/lennysh/aap-security-status/commits/main) [![GitHub license](https://img.shields.io/github/license/lennysh/aap-security-status.svg)](https://github.com/lennysh/aap-security-status/blob/main/LICENSE) [![Contributions welcome](https://img.shields.io/badge/contributions-welcome-brightgreen.svg)](https://github.com/lennysh/aap-security-status/pulls) ![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/lennysh/aap-security-status/update-status.yml)

A daily, per-version summary of security information for Red Hat Ansible Automation Platform (AAP), built from public Red Hat data. For each supported AAP version it shows:

* **Security bulletins** and whether each one affects that AAP version, including bulletins that only list RHEL but affect packages inside AAP images,
* **fixes released** recently, grouped by advisory,
* **new CVEs without a fix** yet,
* **CVEs inherited from RHEL packages** in the latest AAP images, and
* the **current images** with their CVE counts.

> [!IMPORTANT]
> This is an unofficial, community-maintained summary. It is generated automatically from public Red Hat data and may be incomplete or out of date. For official guidance, see the [Red Hat Customer Portal](https://access.redhat.com/security/), the [CVE database](https://access.redhat.com/security/security-updates/cve), and the [AAP life cycle](https://access.redhat.com/support/policy/updates/ansible-automation-platform). Open a support case for questions about your environment.

## 📋 Versions

Click a version to see its details. Each version also has a machine-readable `data.json`.

[comment]: <> (BEGIN Ansible Managed)
🕒 **Last updated:** December 23, 2026 at 14:27 UTC. That's when the data last changed; it's checked daily ([workflow runs](https://github.com/lennysh/aap-security-status/actions/workflows/update-status.yml)).

| Version (click for details) | Support phase | Bulletins affecting it (90 days) | Fixes released (30 days) | New CVEs without a fix (30 days) | All open CVEs | Critical CVEs in current images |
| :-- | :-- | --: | --: | --: | --: | --: |
| [AAP 2.7](./versions/2.7/README.md) | Full Support | 1 | 4 | 21 | [221](./versions/2.7/open-cves.md) | 0 |
| [AAP 2.6](./versions/2.6/README.md) | Maintenance Support | 2 | 3 | 21 | [216](./versions/2.6/open-cves.md) | 1 |
| [AAP 2.5](./versions/2.5/README.md) | Maintenance Support | 2 | 3 | 23 | [170](./versions/2.5/open-cves.md) | 1 |
| [AAP 2.4](./versions/2.4/README.md) | Maintenance Support | 2 | 1 | 21 | [145](./versions/2.4/open-cves.md) | 1 |

### Recent security bulletins

Whether each bulletin affects the latest AAP images or AAP packages, per version. Bulletins usually list only RHEL for packages that AAP images inherit from RHEL.

| Bulletin | Severity | Published | AAP 2.7 | AAP 2.6 | AAP 2.5 | AAP 2.4 |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| [RHSB-2026-023](https://access.redhat.com/security/vulnerabilities/RHSB-2026-023) Multiple vulnerabilities, December 2026 release - PHP | Important | 2026-12-17 | Not found | Not found | Not found | Not found |
| [RHSB-2026-024](https://access.redhat.com/security/vulnerabilities/RHSB-2026-024) kTLS Local Privilege Escalation - Linux Kernel ("DirtyWrap") | Important | 2026-12-16 | Not found | Not found | Not found | Not found |
| [RHSB-2026-022](https://access.redhat.com/security/vulnerabilities/RHSB-2026-022) OLMv0 role aggregation privilege escalation - Operator Lifecycle Manager Classic | Important | 2026-12-08 | Not found | Not found | Not found | Not found |
| [RHSB-2026-021](https://access.redhat.com/security/vulnerabilities/RHSB-2026-021) One-byte heap overflow - ruby ("ruby2shell") | Critical | 2026-11-19 | Not found | Not found | Not found | Not found |
| [RHSB-2026-020](https://access.redhat.com/security/vulnerabilities/RHSB-2026-020) Multiple vulnerabilities - PHP | Critical | 2026-11-19 | Not found | Not found | Not found | Not found |
| [RHSB-2026-019](https://access.redhat.com/security/vulnerabilities/RHSB-2026-019) Heap overflow - nginx HTTP/2 ("NGINX2Root") | Critical | 2026-11-18 | Not found | Not found | Not found | Not found |
| [RHSB-2026-018](https://access.redhat.com/security/vulnerabilities/RHSB-2026-018) Remote Code Execution via memory corruption on x86-64 systems - OpenJDK ("java4shell") | Critical | 2026-11-17 | Not found | Not found | Not found | Not found |
| [RHSB-2026-017](https://access.redhat.com/security/vulnerabilities/RHSB-2026-017) Remote Code Execution - Apache HTTP Server | Critical | 2026-11-11 | Not found | Not found | Not found | Not found |
| [RHSB-2026-014](https://access.redhat.com/security/vulnerabilities/RHSB-2026-014) Multiple kernel vulnerabilities | Important | 2026-11-07 | Not found | Not found | Not found | Not found |
| [RHSB-2026-015](https://access.redhat.com/security/vulnerabilities/RHSB-2026-015) Out-of-Bounds Write - Google Brotli Decoder ("node2shell") | Important | 2026-10-22 | ✅ Fixed in AAP packages | ✅ Fixed in AAP packages | ⚠️ 1 image | ⚠️ 1 image |
| [RHSB-2026-013](https://access.redhat.com/security/vulnerabilities/RHSB-2026-013) Request handling memory corruption - php ("php2shell") | Important | 2026-10-21 | Not found | Not found | Not found | Not found |
| [RHSB-2026-012](https://access.redhat.com/security/vulnerabilities/RHSB-2026-012) Certificate compromise - eMudhra | Critical | 2026-10-20 | Not found | ⚠️ 2 images | ⚠️ 1 image | ⚠️ 1 image |
| [RHSB-2026-016](https://access.redhat.com/security/vulnerabilities/RHSB-2026-016) Use-after-free - Linux kernel IPv4 | Critical | 2026-10-15 | Not found | Not found | Not found | Not found |

⚠️ *N images*: the latest AAP images for that version still contain affected packages. ⚠️ *Open* / ✅ *Fixed in AAP packages*: Red Hat lists AAP packages for the bulletin's CVEs. *Not found*: neither applies. That is not a Red Hat "Not affected" assessment, and RHEL hosts may still need the RHEL update.

[comment]: <> (END Ansible Managed)

## ❓ Why bulletins and images are checked separately

Red Hat's CVE pages and Security Bulletins list the product that owns each affected package. When a CVE is in a RHEL package (for example nginx), RHEL is listed, and AAP is usually not, even though AAP container images include that package. The [Red Hat Container Catalog](https://catalog.redhat.com/) checks every published image against RHEL advisories, so this repository uses it to show which current AAP images still contain affected packages. Those CVEs are fixed when AAP publishes rebuilt images.

## 📚 Data sources

Everything comes from public Red Hat sources. No login, subscription, or API key is used.

| Source | Used for | How it's read | Limitations |
| :-- | :-- | :-- | :-- |
| [Red Hat Product Life Cycle API](https://access.redhat.com/product-life-cycles/api/v1/products?name=Red%20Hat%20Ansible%20Automation%20Platform) | Which AAP versions are tracked, and each one's support phase | Every version not listed as End of life, from 2.4 up (configurable) | None known |
| [Red Hat Security Data API](https://access.redhat.com/hydra/rest/securitydata/cve.json) ([about](https://access.redhat.com/security/data)) | Fixes released (grouped by advisory) and new CVEs without a fix | CVE lists filtered on the server to the AAP product, by severity and CVSS, with pagination; then each CVE's detail record (fixed releases and package states) | Lists only CVEs Red Hat files under AAP. CVEs in RHEL packages inside AAP images are filed under RHEL (see the Container Catalog row). Unfixed RPM packages are listed for "AAP 2" with no minor version |
| [Red Hat Security Bulletins](https://access.redhat.com/security/vulnerabilities) | High-profile named vulnerabilities, and whether each affects each AAP version | The bulletin index page (ID, title, CVEs, severity, status, date), cross-checked against the other two sources | No API or feed, so the HTML page is parsed. If its layout changes, the run logs a warning and the bulletin sections are left out until it's fixed |
| [Red Hat Container Catalog API](https://catalog.redhat.com/api/containers/v1) | CVEs in the latest AAP images, including ones inherited from RHEL packages, plus the current image list | Repositories discovered per version (`ansible-automation-platform-NN/*`, skipping operators and developer tools), then the latest `amd64` image tagged `latest` and the CVEs the catalog reports for it | Covers the **latest** image only, not older tags a customer may still run. Images built into a setup bundle may differ; see the [bundle version matrix](https://github.com/lennysh/aap-containerized-setup-bundle-version-matrix) |

Red Hat's CVE pages and advisories remain the official record. If this repository disagrees with them, they're right.

## ⚙️ How It Works

1. **Collect** (`security_status.yml`): the `aap_security_status` module reads the [data sources](#-data-sources) above and writes `versions/<version>/data.json` and `versions/index.json`. API responses are cached for a few hours. Each file's only timestamp is `last_updated`, which changes only when the rest of the file changes, so the files (and the workflow's commits) only change when the status changes.
2. **Markdown** (`md_generator.yml`): renders `versions/<version>/README.md` and the table above.

Do **not** edit the generated files. Run the playbooks instead.

Versions are parsed from release CPEs (`ansible_automation_platform:2.6::el9`) for fixes and from image prefixes (`ansible-automation-platform-26/...`) for open packages. Open packages Red Hat lists for "AAP 2" without a version (RPM names) appear under "version not specified" on every version page.

## 🛠 Updating

### GitHub Actions

The **Update security status** workflow runs daily and can be started manually. It commits to `main` only when something changed. No secrets are needed; every source is public.

### Local

```bash
pip install -r requirements.txt
ansible-playbook security_status.yml   # collect data
ansible-playbook md_generator.yml      # regenerate Markdown
```

### Settings

Everything is in [`config.yml`](config.yml): versions (discovered from the life cycle API by default), qualifying severities and CVSS score, time windows, and on/off switches for bulletins (`aap_security_status_bulletins`) and the image check (`aap_security_status_container_images`), plus which image repositories to skip.

## 🔗 Related

* [AAP Containerized Setup Bundle Version Matrix](https://github.com/lennysh/aap-containerized-setup-bundle-version-matrix): package and image versions inside each containerized setup bundle
* [AAP Operator Images Version Matrix](https://github.com/lennysh/aap-operator-images-version-matrix): images shipped by each AAP operator release
* [Red Hat CVE Checker](https://github.com/vdanen/rh-cve-checker): have vulnerability scanner results? It checks them against Red Hat's VEX data to find false positives and severity or CVSS mismatches. This repository shows what Red Hat reports for each AAP version; the checker validates what your scanner found.

## 📄 License

[MIT](LICENSE)
