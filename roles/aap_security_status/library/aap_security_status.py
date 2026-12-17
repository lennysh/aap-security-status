#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) 2026 Lenny Shirley
# MIT License (see LICENSE)
"""Collect per-version security status for Red Hat Ansible Automation Platform from public Red Hat data."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

DOCUMENTATION = r'''
---
module: aap_security_status
short_description: Per-version AAP security status from public Red Hat data
description:
  - Combines three public sources into one report per AAP minor version.
  - B(Security Data API) (C(/hydra/rest/securitydata/cve.json)), queried with a server-side product filter
    by severity and by CVSSv3 score, with pagination. Gives recent fixes (grouped by advisory) and newly
    published CVEs that still have open packages.
  - B(Security Bulletins) (U(https://access.redhat.com/security/vulnerabilities)), the high-profile named
    vulnerabilities. Each bulletin gets an AAP impact per version, even when the bulletin does not list AAP.
  - B(Container Catalog) (U(https://catalog.redhat.com/api/containers/v1)), the CVEs Red Hat reports for the
    latest published image in each C(ansible-automation-platform-NN/*) repository. This catches CVEs AAP
    inherits from RHEL packages (for example nginx), which the Security Data API files under RHEL only.
  - Fixed versions are parsed from release CPEs (C(ansible_automation_platform:2.6::el9)), not product names,
    because some non-AAP products are labelled "Red Hat Ansible Automation Platform 2.2".
  - Open versions come from package prefixes (C(ansible-automation-platform-26/...)). Open packages with no
    version prefix (RPM names) are reported as unversioned.
  - API responses are cached on disk.
options:
  versions:
    description: Minor versions to report. Empty means every version the lifecycle API does not list as End of life.
    type: list
    elements: str
    default: []
  min_version:
    description: Oldest version to report when versions are discovered.
    type: str
    default: "2.4"
  exclude_versions:
    description: Discovered versions to skip.
    type: list
    elements: str
    default: []
  severities:
    description: Red Hat severities that qualify a CVE.
    type: list
    elements: str
    default: [critical, important]
  min_cvss_score:
    description: CVSSv3 score that qualifies a CVE regardless of severity. 0 disables.
    type: float
    default: 8.0
  days_published:
    description: Report CVEs made public within this many days.
    type: int
    default: 30
  days_fixed:
    description: Report fixes released within this many days.
    type: int
    default: 30
  days_open:
    description: >-
      Report every CVE published within this many days that is still open (the "all open CVEs" list).
      Two years captures nearly all open AAP CVEs.
    type: int
    default: 730
  lookback_days:
    description: How far back to look for CVEs that may have been fixed recently.
    type: int
    default: 180
  unfixed_states:
    description: Package fix states reported as open.
    type: list
    elements: str
    default: [Affected, Fix deferred, Under investigation]
  exclude_package_patterns:
    description: Packages containing any of these substrings are ignored.
    type: list
    elements: str
    default: [tech-preview]
  include_unversioned:
    description: Include open packages that carry no version (RPM names).
    type: bool
    default: true
  bulletins:
    description: Include Security Bulletins.
    type: bool
    default: true
  days_bulletins:
    description: Report bulletins published within this many days.
    type: int
    default: 90
  container_images:
    description: Include Container Catalog findings for the latest images.
    type: bool
    default: true
  image_registry:
    description: Registry whose repositories are checked.
    type: str
    default: registry.access.redhat.com
  image_architecture:
    description: Image architecture to check.
    type: str
    default: amd64
  image_exclude_patterns:
    description: Repositories containing any of these substrings are skipped.
    type: list
    elements: str
    default: [-operator, must-gather, ansible-builder, ansible-dev-tools, ansible-devspaces]
  images:
    description: Explicit repository names per version (for example C({"2.7": ["gateway-rhel9"]})). Replaces discovery for that version.
    type: dict
    default: {}
  image_severities:
    description: Image CVE severities listed individually. Bulletin CVEs are always listed.
    type: list
    elements: str
    default: [Critical]
  cache_dir:
    description: Directory for cached API responses.
    type: path
    default: .cache/api
  cache_hours:
    description: How long cached responses stay valid. 0 disables the cache.
    type: float
    default: 6
  workers:
    description: Parallel requests.
    type: int
    default: 8
author:
  - Lenny Shirley
'''

EXAMPLES = r'''
- name: Collect AAP security status
  aap_security_status:
    min_version: "2.4"
  register: status
'''

RETURN = r'''
versions:
  description: One entry per version with advisories, open_issues, bulletins, images and image_findings.
  returned: always
  type: list
bulletins:
  description: Bulletins published within days_bulletins, newest first.
  returned: always
  type: list
warnings_list:
  description: Non-fatal problems (for example the bulletin page could not be parsed).
  returned: always
  type: list
stats:
  description: Request counts, for tuning.
  returned: always
  type: dict
'''

import hashlib
import html
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.six.moves.urllib.parse import quote, urlencode
from ansible.module_utils.urls import open_url

SECDATA = "https://access.redhat.com/hydra/rest/securitydata"
CATALOG = "https://catalog.redhat.com/api/containers/v1"
LIFECYCLE = "https://access.redhat.com/product-life-cycles/api/v1/products"
BULLETINS = "https://access.redhat.com/security/vulnerabilities"
PRODUCT = "Ansible Automation Platform"
LIFECYCLE_PRODUCT = "Red Hat Ansible Automation Platform"
CPE_PREFIX = "cpe:/a:redhat:ansible_automation_platform"
CPE_VERSION = re.compile(r"^cpe:/a:redhat:ansible_automation_platform(?:_[a-z]+)?:(\d+\.\d+)")
PKG_VERSION = re.compile(r"^ansible-automation-platform-(\d)(\d+)/")
AGENT = "aap-security-status/1.0 (+https://github.com/lennysh/aap-security-status)"
SEVERITY_RANK = {"critical": 0, "important": 1, "moderate": 2, "low": 3}


# --------------------------------------------------------------------------- HTTP + cache

class Fetcher(object):
    def __init__(self, cache_dir, hours):
        self.path = os.path.expanduser(cache_dir)
        self.ttl = hours * 3600
        self.requests = 0
        if self.ttl > 0 and not os.path.isdir(self.path):
            os.makedirs(self.path)

    def _file(self, key):
        return os.path.join(self.path, hashlib.sha1(key.encode()).hexdigest())

    def get(self, url, as_json=True):
        f = self._file(url)
        if self.ttl > 0 and os.path.exists(f) and time.time() - os.path.getmtime(f) < self.ttl:
            with open(f) as fh:
                body = fh.read()
        else:
            self.requests += 1
            last = None
            for attempt in range(3):
                try:
                    body = open_url(url, timeout=60, http_agent=AGENT,
                                    headers={"Accept": "application/json" if as_json else "text/html"}).read().decode("utf-8")
                    break
                except Exception as e:  # retry transient errors
                    last = e
                    time.sleep(2 * (attempt + 1))
            else:
                raise last
            if self.ttl > 0:
                with open(f + ".tmp", "w") as fh:
                    fh.write(body)
                os.replace(f + ".tmp", f)
        return json.loads(body) if as_json else body


# --------------------------------------------------------------------------- helpers

def date_only(value):
    return (value or "")[:10]


def vkey(v):
    return [int(x) for x in v.split(".")]


def sev_rank(s):
    return SEVERITY_RANK.get((s or "").lower(), 9)


def clean_summary(text):
    """'vite: vite-plus: Vite: RCE ...' -> 'Vite: RCE ...' (drop repeated component prefixes)."""
    parts = [p.strip() for p in (text or "").split(": ")]
    out = []
    for p in parts[:-1]:
        if out and out[-1].lower() == p.lower():
            continue
        out.append(p)
    if parts:
        out.append(parts[-1])
    if len(out) > 2:
        out = [out[-2], out[-1]]
    return ": ".join(out)


def short_package(pkg):
    """'ansible-automation-platform-26/gateway-rhel9:1794' -> 'gateway'; 'python-x-0:1.2-3.el9' -> 'python-x'."""
    name = pkg.split("/")[-1]
    name = re.sub(r"-\d+:.*$", "", name)
    name = name.split(":")[0]
    name = re.sub(r"-rhel\d+", "", name)
    return name


def short_image(repo):
    """'ansible-automation-platform-27/gateway-rhel9' -> 'gateway'."""
    return re.sub(r"-rhel\d+$", "", repo.split("/")[-1])


def srpm_name(nevra):
    """'nginx-1:1.24.0-9.module+el9.9.0+25361+10e8035d.4.src' -> 'nginx'."""
    n = re.sub(r"\.(src|noarch|x86_64|aarch64)$", "", nevra or "")
    return n.rsplit("-", 2)[0] if n.count("-") >= 2 else n


def rpm_advisory(adv_id, adv_type):
    if not adv_id:
        return ""
    return adv_id if "-" in adv_id else "%s-%s" % (adv_type or "RHSA", adv_id)


# --------------------------------------------------------------------------- per-CVE analysis

def analyze(d, opts):
    """Return ({version: {"fixes": {rhsa: date}, "open": {pkg: state}}}, [unversioned open]) for AAP entries."""
    per_version, unversioned = {}, {}
    for rel in d.get("affected_release") or []:
        m = CPE_VERSION.match(rel.get("cpe") or "")
        if not m or any(x in (rel.get("package") or "") for x in opts["exclude_package_patterns"]):
            continue
        e = per_version.setdefault(m.group(1), {"fixes": {}, "open": {}})
        if rel.get("advisory"):
            e["fixes"][rel["advisory"]] = date_only(rel.get("release_date"))
    for st in d.get("package_state") or []:
        state, pkg = st.get("fix_state") or "", st.get("package_name") or ""
        if state.lower() not in opts["unfixed_states"] or not (st.get("cpe") or "").startswith(CPE_PREFIX):
            continue
        if any(x in pkg for x in opts["exclude_package_patterns"]):
            continue
        m = PKG_VERSION.match(pkg)
        version = "%s.%s" % (m.group(1), m.group(2)) if m else None
        if version is None:
            m2 = CPE_VERSION.match(st.get("cpe") or "")
            version = m2.group(1) if m2 else None
        if version is None:
            if opts["include_unversioned"]:
                unversioned.setdefault(short_package(pkg), state)
            continue
        per_version.setdefault(version, {"fixes": {}, "open": {}})["open"][short_package(pkg)] = state
    return per_version, [{"package": k, "state": s} for k, s in sorted(unversioned.items())]


def cve_brief(cve, d, row=None):
    row = row or {}
    cvss = (d.get("cvss3") or {}).get("cvss3_base_score") or row.get("cvss3_score")
    try:
        cvss = float(cvss)
    except (TypeError, ValueError):
        cvss = None
    return {
        "cve": cve,
        "severity": (d.get("threat_severity") or row.get("severity") or "unknown").capitalize(),
        "cvss3": cvss,
        "public_date": date_only(d.get("public_date") or row.get("public_date")),
        "summary": clean_summary((d.get("bugzilla") or {}).get("description") or row.get("bugzilla_description") or ""),
    }


# Order of the "all open CVEs" groups: a fix is likely for Affected; least likely for Fix deferred.
OPEN_GROUPS = ["Affected", "Under investigation", "Fix deferred", "Version not specified"]


def open_group(opened):
    states = set(o["state"] for o in opened)
    return next((g for g in OPEN_GROUPS[:3] if g in states), "Affected")


def rank(c):
    return (sev_rank(c["severity"]), -(c["cvss3"] or 0), c["cve"])


def version_status(entry):
    if not entry:
        return None
    fixes = [{"advisory": a, "release_date": dt} for a, dt in sorted(entry["fixes"].items(), key=lambda x: (x[1], x[0]), reverse=True)]
    opened = [{"package": k, "state": s} for k, s in sorted(entry["open"].items())]
    return {"status": "partial" if fixes and opened else ("fixed" if fixes else "open"), "fixes": fixes, "open": opened}


# --------------------------------------------------------------------------- sources

def discover_versions(fetch, opts):
    data = fetch.get("%s?%s" % (LIFECYCLE, urlencode({"name": LIFECYCLE_PRODUCT})))
    phases = {}
    for p in data.get("data", []):
        for v in p.get("versions", []):
            if re.match(r"^\d+\.\d+$", v.get("name") or ""):
                phases[v["name"]] = v.get("type") or ""
    return phases


def list_cves(fetch, params):
    rows, page = [], 1
    while True:
        data = fetch.get("%s/cve.json?%s" % (SECDATA, urlencode(dict(params, per_page=1000, page=page))))
        if not isinstance(data, list):
            raise ValueError("Unexpected Security Data API response for %s: %s" % (params, data))
        rows.extend(data)
        if len(data) < 1000:
            return rows
        page += 1


def parse_bulletins(page):
    """Rows of the bulletin index table -> list of dicts."""
    out = []
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", page, re.S):
        m = re.search(r'href="(/security/vulnerabilities/(RHSB-[\d-]+))"[^>]*>(.*?)</a>', row, re.S)
        if not m:
            continue
        cells = {}
        for hdr, val in re.findall(r'<td headers="([^"]+)"[^>]*>(.*?)</td>', row, re.S):
            cells[hdr] = html.unescape(re.sub(r"<[^>]+>", "", val)).strip()
        title = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m.group(3)))).strip()
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d+", title)), key=lambda c: [int(x) for x in c[4:].split("-")])
        nick = re.search(r'-\s*"([^"]+)"\s*$', title)
        clean = re.sub(r"^RHSB-[\d-]+\s*", "", title)
        clean = re.sub(r"\s*\(CVE-[^)]*\)", "", clean)
        clean = re.sub(r'\s*-\s*"[^"]+"\s*$', "", clean).strip()
        date = re.search(r'datetime="([^"]+)"', row)
        out.append({
            "id": m.group(2),
            "url": "https://access.redhat.com" + m.group(1),
            "title": clean,
            "nickname": nick.group(1) if nick else "",
            "cves": cves,
            "severity": next((v for k, v in cells.items() if "severity" in k), ""),
            "status": next((v for k, v in cells.items() if "status" in k), ""),
            "date": date_only(date.group(1)) if date else "",
        })
    return out


def catalog_all(fetch, path, params, page_size=100):
    items, page = [], 0
    while True:
        q = dict(params, page_size=page_size, page=page)
        data = fetch.get("%s%s?%s" % (CATALOG, path, urlencode(q)))
        batch = data.get("data") or []
        items.extend(batch)
        total = data.get("total")
        if not batch or (total is not None and len(items) >= total) or len(batch) < page_size:
            return items
        page += 1


def latest_image(fetch, opts, repo):
    imgs = catalog_all(fetch, "/repositories/registry/%s/repository/%s/images" % (opts["image_registry"], quote(repo, safe="/")), {
        "filter": "architecture==%s and repositories.tags.name==latest" % opts["image_architecture"],
        "sort_by": "creation_date[desc]",
        "include": "data._id,data.creation_date,data.repositories.tags.name,data.repositories.repository",
    }, page_size=5)
    if not imgs:
        return None
    img = imgs[0]
    tags = [t["name"] for r in img.get("repositories", []) if r.get("repository") == repo for t in r.get("tags", [])]
    tag = next((t for t in tags if "." in t and "-" not in t), next((t for t in tags if t != "latest"), "latest"))
    vulns = catalog_all(fetch, "/images/id/%s/vulnerabilities" % img["_id"], {
        "include": "data.cve_id,data.severity,data.advisory_id,data.advisory_type,data.packages,total"}, page_size=500)
    out = {}
    for v in vulns:
        cve = v.get("cve_id")
        if not cve:
            continue
        pkgs = sorted(set(srpm_name(p.get("srpm_nevra") or p.get("rpm_nevra") or "") for p in v.get("packages") or []) - {""})
        e = out.setdefault(cve, {"severity": (v.get("severity") or "unknown").capitalize(), "advisories": set(), "packages": set()})
        adv = rpm_advisory(v.get("advisory_id"), v.get("advisory_type"))
        if adv:
            e["advisories"].add(adv)
        e["packages"].update(pkgs)
    return {"tag": tag, "created": date_only(img.get("creation_date")), "image_id": img["_id"], "vulns": out}


# --------------------------------------------------------------------------- main

def run_module():
    module = AnsibleModule(
        argument_spec=dict(
            versions=dict(type="list", elements="str", default=[]),
            min_version=dict(type="str", default="2.4"),
            exclude_versions=dict(type="list", elements="str", default=[]),
            severities=dict(type="list", elements="str", default=["critical", "important"]),
            min_cvss_score=dict(type="float", default=8.0),
            days_published=dict(type="int", default=30),
            days_fixed=dict(type="int", default=30),
            days_open=dict(type="int", default=730),
            lookback_days=dict(type="int", default=180),
            unfixed_states=dict(type="list", elements="str", default=["Affected", "Fix deferred", "Under investigation"]),
            exclude_package_patterns=dict(type="list", elements="str", default=["tech-preview"]),
            include_unversioned=dict(type="bool", default=True),
            bulletins=dict(type="bool", default=True),
            days_bulletins=dict(type="int", default=90),
            container_images=dict(type="bool", default=True),
            image_registry=dict(type="str", default="registry.access.redhat.com"),
            image_architecture=dict(type="str", default="amd64"),
            image_exclude_patterns=dict(type="list", elements="str",
                                        default=["-operator", "must-gather", "ansible-builder", "ansible-dev-tools", "ansible-devspaces"]),
            images=dict(type="dict", default={}),
            image_severities=dict(type="list", elements="str", default=["Critical"]),
            cache_dir=dict(type="path", default=".cache/api"),
            cache_hours=dict(type="float", default=6),
            workers=dict(type="int", default=8),
        ),
        supports_check_mode=True,
    )
    p = dict(module.params)
    p["unfixed_states"] = set(s.lower() for s in p["unfixed_states"])
    image_sevs = set(s.lower() for s in p["image_severities"])
    fetch = Fetcher(p["cache_dir"], p["cache_hours"])
    pool = ThreadPoolExecutor(max_workers=max(1, p["workers"]))
    warnings = []
    now = datetime.now(timezone.utc)
    cut = lambda days: (now - timedelta(days=days)).strftime("%Y-%m-%d")  # noqa: E731
    published_cutoff, fixed_cutoff, bulletin_cutoff = cut(p["days_published"]), cut(p["days_fixed"]), cut(p["days_bulletins"])
    open_cutoff = min(cut(p["days_open"]), published_cutoff)

    # Versions and support phase
    try:
        phases = discover_versions(fetch, p)
    except Exception as e:
        phases = {}
        warnings.append("Lifecycle API unavailable: %s" % e)
    if p["versions"]:
        versions = sorted(set(str(v).strip() for v in p["versions"]), key=vkey, reverse=True)
    else:
        versions = sorted((v for v, ph in phases.items()
                           if "end of life" not in ph.lower() and vkey(v) >= vkey(p["min_version"]) and v not in p["exclude_versions"]),
                          key=vkey, reverse=True)
    if not versions:
        module.fail_json(msg="No AAP versions to report (lifecycle discovery returned none and versions is empty).", warnings_list=warnings)

    # 1. Security Data API candidates
    try:
        after = min(cut(p["lookback_days"]), open_cutoff)
        rows = {}
        queries = [dict(product=PRODUCT, after=after, severity=s) for s in sorted(set(x.lower() for x in p["severities"]))]
        if p["min_cvss_score"] > 0:
            queries.append(dict(product=PRODUCT, after=after, cvss3_score=p["min_cvss_score"]))
        for q in queries:
            for r in list_cves(fetch, q):
                rows[r["CVE"]] = r
    except Exception as e:
        module.fail_json(msg="Security Data API query failed: %s" % e)
    wanted_cves = set(c for c, r in rows.items() if date_only(r.get("public_date")) >= open_cutoff or r.get("advisories"))

    # 2. Bulletins
    bulletins = []
    if p["bulletins"]:
        try:
            parsed = parse_bulletins(fetch.get(BULLETINS, as_json=False))
            if not parsed:
                warnings.append("Security Bulletins page returned no rows; its layout may have changed.")
            bulletins = sorted((b for b in parsed if b["date"] >= bulletin_cutoff), key=lambda b: (b["date"], b["id"]), reverse=True)
        except Exception as e:
            warnings.append("Security Bulletins page unavailable: %s" % e)
    bulletin_cves = set(c for b in bulletins for c in b["cves"])

    # 3. Container images per version
    images_by_version = {}
    if p["container_images"]:
        def repos_for(version):
            explicit = p["images"].get(version)
            ns = "ansible-automation-platform-%s" % version.replace(".", "")
            if explicit:
                out = {}
                for r in explicit:
                    repo = "%s/%s" % (ns, r) if "/" not in r else r
                    rec = fetch.get("%s/repositories/registry/%s/repository/%s" % (CATALOG, p["image_registry"], quote(repo, safe="/")))
                    out[repo] = rec.get("_id", "")
                return out
            repos = catalog_all(fetch, "/repositories", {"filter": "namespace==%s" % ns,
                                                         "include": "data._id,data.repository,data.registry,total"}, page_size=200)
            return dict((r["repository"], r.get("_id", "")) for r in repos if r.get("registry") == p["image_registry"]
                        and not any(x in r["repository"] for x in p["image_exclude_patterns"]))
        try:
            repo_lists = dict(zip(versions, pool.map(repos_for, versions)))
            jobs = [(v, repo) for v in versions for repo in sorted(repo_lists[v])]

            def safe_latest(job):
                try:
                    return latest_image(fetch, p, job[1])
                except Exception as e:
                    warnings.append("Catalog lookup failed for %s: %s" % (job[1], e))
                    return None
            for (v, repo), info in zip(jobs, pool.map(safe_latest, jobs)):
                if info:
                    info["repository_id"] = repo_lists[v].get(repo, "")
                    images_by_version.setdefault(v, {})[repo] = info
        except Exception as e:
            warnings.append("Container Catalog unavailable: %s" % e)

    image_cves = set()
    for v, imgs in images_by_version.items():
        for info in imgs.values():
            for cve, e in info["vulns"].items():
                if e["severity"].lower() in image_sevs or cve in bulletin_cves:
                    image_cves.add(cve)

    # 4. CVE details for everything we need
    need = sorted(wanted_cves | bulletin_cves | image_cves)

    def detail(cve):
        try:
            d = fetch.get("%s/cve/%s.json" % (SECDATA, cve))
            return d if isinstance(d, dict) else None
        except Exception:
            return None
    details = dict(zip(need, pool.map(detail, need)))
    pool.shutdown()
    failed = sorted(c for c, d in details.items() if not d)
    analyzed = dict((c, analyze(d, p)) for c, d in details.items() if d)

    # 5. Per-version reports
    out_versions = []
    for v in versions:
        # Fixes and open issues (product-tracked)
        groups, open_issues, all_open = {}, [], []
        for cve in wanted_cves:
            if cve not in analyzed:
                continue
            per_version, unversioned = analyzed[cve]
            entry = per_version.get(v)
            if not entry and not unversioned:
                continue
            brief = cve_brief(cve, details[cve], rows.get(cve))
            for adv, dt in (entry or {}).get("fixes", {}).items():
                if dt >= fixed_cutoff:
                    groups.setdefault((adv, dt), []).append(brief)
            is_open = bool((entry and entry["open"]) or unversioned)
            if is_open and brief["public_date"] >= published_cutoff:
                open_issues.append(dict(brief, open=version_status(entry)["open"] if entry else [], unversioned_open=unversioned))
            if is_open and brief["public_date"] >= open_cutoff:
                opened = version_status(entry)["open"] if entry else []
                all_open.append(dict(brief, open=opened, unversioned_open=unversioned,
                                     status=open_group(opened) if opened else "Version not specified",
                                     fixes=version_status(entry)["fixes"] if entry else []))
        merged = {}
        for (adv, dt), cves in groups.items():
            key = (dt, tuple(sorted(c["cve"] for c in cves)))
            merged.setdefault(key, {"advisories": [], "release_date": dt, "cves": sorted(cves, key=rank)})["advisories"].append(adv)
        advisories = []
        for g in merged.values():
            g["advisories"].sort()
            counts = {}
            for c in g["cves"]:
                counts[c["severity"]] = counts.get(c["severity"], 0) + 1
            g["severity_counts"] = [{"severity": s, "count": counts[s]} for s in sorted(counts, key=sev_rank)]
            advisories.append(g)
        advisories.sort(key=lambda g: (g["release_date"], g["advisories"]), reverse=True)
        open_issues.sort(key=rank)
        all_open.sort(key=lambda c: (OPEN_GROUPS.index(c["status"]),) + rank(c))

        # Images
        imgs = images_by_version.get(v, {})
        images, findings = [], {}
        for repo in sorted(imgs):
            info = imgs[repo]
            counts = {}
            for cve, e in info["vulns"].items():
                counts[e["severity"]] = counts.get(e["severity"], 0) + 1
                if e["severity"].lower() in image_sevs or cve in bulletin_cves:
                    f = findings.setdefault(cve, {"images": set(), "packages": set(), "rhel_advisories": set(), "severity": e["severity"]})
                    f["images"].add(short_image(repo))
                    f["packages"].update(e["packages"])
                    f["rhel_advisories"].update(e["advisories"])
            images.append({
                "repository": repo, "name": short_image(repo), "tag": info["tag"], "created": info["created"],
                "catalog_url": ("https://catalog.redhat.com/en/software/containers/%s/%s" % (repo, info["repository_id"])
                                if info.get("repository_id") else
                                "https://catalog.redhat.com/en/search?searchType=containers&q=%s" % quote(repo.split("/")[-1])),
                "counts": dict((s, counts.get(s, 0)) for s in ("Critical", "Important", "Moderate", "Low")),
            })
        image_findings = []
        for cve, f in findings.items():
            d = details.get(cve) or {}
            brief = cve_brief(cve, d) if d else {"cve": cve, "severity": f["severity"], "cvss3": None, "public_date": "", "summary": ""}
            image_findings.append(dict(brief,
                                       images=sorted(f["images"]), packages=sorted(f["packages"]),
                                       rhel_advisories=sorted(f["rhel_advisories"]),
                                       bulletins=sorted(b["id"] for b in bulletins if cve in b["cves"]),
                                       aap_tracked=bool(cve in analyzed and analyzed[cve][0].get(v))))
        image_findings.sort(key=lambda c: (not c["bulletins"],) + rank(c))

        # Bulletins with AAP impact for this version
        v_bulletins = []
        for b in bulletins:
            product, unversioned_open, rhel = {}, {}, False
            for cve in b["cves"]:
                d = details.get(cve) or {}
                rhel = rhel or any((x.get("product_name") or "").startswith("Red Hat Enterprise Linux")
                                   for x in (d.get("affected_release") or []) + (d.get("package_state") or []))
                if cve in analyzed:
                    entry = analyzed[cve][0].get(v)
                    if entry:
                        st = version_status(entry)
                        product[cve] = st
                    for u in analyzed[cve][1]:
                        unversioned_open.setdefault(u["package"], u["state"])
            affected_images = sorted(set(short_image(repo) for repo, info in imgs.items() if set(b["cves"]) & set(info["vulns"])))
            v_bulletins.append(dict(b, aap={
                "product": [dict(st, cve=c) for c, st in sorted(product.items())],
                "unversioned_open": [{"package": k, "state": s} for k, s in sorted(unversioned_open.items())],
                "images": affected_images,
                "images_checked": bool(imgs),
                "rhel_listed": rhel,
            }))

        out_versions.append({
            "version": v,
            "support_phase": phases.get(v, ""),
            "advisories": advisories,
            "open_issues": open_issues,
            "all_open": all_open,
            "bulletins": v_bulletins,
            "images": images,
            "image_findings": image_findings,
        })

    module.exit_json(changed=False, versions=out_versions, bulletins=bulletins, warnings_list=warnings, settings={
        "days_published": p["days_published"], "days_fixed": p["days_fixed"], "days_bulletins": p["days_bulletins"],
        "days_open": p["days_open"],
        "severities": p["severities"], "min_cvss_score": p["min_cvss_score"],
        "image_severities": p["image_severities"], "bulletins": p["bulletins"], "container_images": p["container_images"],
    }, stats={"requests": fetch.requests, "cve_candidates": len(rows), "details": len(need), "detail_failures": failed,
              "images": sum(len(i) for i in images_by_version.values())})


def main():
    run_module()


if __name__ == "__main__":
    main()
